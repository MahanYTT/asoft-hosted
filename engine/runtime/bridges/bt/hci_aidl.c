// SPDX-License-Identifier: MIT
// Bluetooth back end: the phone's AIDL Bluetooth HAL, spoken to directly over /dev/binder.
//
// On Android 15+ devices such as the Galaxy S26 Ultra (SM8850), Qualcomm's Bluetooth HAL is the
// stable-AIDL service android.hardware.bluetooth.IBluetoothHci/default (init service
// vendor.bluetooth-aidl-qti) instead of HIDL @1.0/@1.1 over /dev/hwbinder. The HAL owns power,
// the UART/bus and firmware download; its only client is Android's Bluetooth app, which is gone
// during a takeover session. This file implements that client on top of wifi/aidl.h (no Android
// library linked; xnuhost is static).
#define _GNU_SOURCE
#include "bridges/bridges.h"
#include "bridges/port.h"
#include "../wifi/aidl.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BT_AIDL_IFACE "android.hardware.bluetooth.IBluetoothHci"
#define BT_AIDL_CB    "android.hardware.bluetooth.IBluetoothHciCallbacks"
#define BT_AIDL_VER   1
#define BT_AIDL_HASH  "f0eb2eb6d3b970cef8fb1b6e22c4ec39a4da5119"

// Transaction codes of android.hardware.bluetooth.IBluetoothHci (V1).
enum {
  BT_AIDL_CLOSE = 1,
  BT_AIDL_INITIALIZE = 2,
  BT_AIDL_SEND_ACL = 3,
  BT_AIDL_SEND_CMD = 4,
  BT_AIDL_SEND_ISO = 5,
  BT_AIDL_SEND_SCO = 6,
};

// Transaction codes of android.hardware.bluetooth.IBluetoothHciCallbacks (V1).
enum {
  BT_AIDL_CB_ACL = 1,
  BT_AIDL_CB_EVENT = 2,
  BT_AIDL_CB_INIT_COMPLETE = 3,
  BT_AIDL_CB_ISO = 4,
  BT_AIDL_CB_SCO = 5,
};

#define BT_AIDL_CALLBACK_OBJ 0x4f424342ull        // "OBCB"
#define BT_AIDL_DEATH_COOKIE 0x4f424144ull        // "OBAD"
#define BT_AIDL_INIT_TIMEOUT_MS 15000u
#define BT_AIDL_QUEUE_PACKETS 512u

static const char *hal_instance(void) { return br_port_text_or("bluetooth.hal_instance", BR_SHAPE_SNAKE31, "default"); }

int br_hci_aidl_service_name(char *out, size_t size)
{
  const char *backend = br_port_text_or("bluetooth.hal", BR_SHAPE_SNAKE32, "hidl");
  const char *instance = hal_instance();
  if (!*backend || (strcmp(backend, "aidl") && strcmp(backend, "hidl"))) return -ENOTSUP;
  if (!*instance) return -ENOTSUP;
  int n = snprintf(out, size, "%s/%s", BT_AIDL_IFACE, instance);
  return n > 0 && (size_t)n < size ? 0 : -ENAMETOOLONG;
}

// Decodes one incoming call on IBluetoothHciCallbacks and fills `reply` (all V1 callbacks are two-way).
// Sets *type to the H4 packet type (2/3/4/5) or 0 for non-packet calls; *status for initializationComplete.
int br_hci_aidl_callback(uint32_t code, ab_reader *r, ab_parcel *reply, uint8_t *type, const uint8_t **packet, size_t *length, int32_t *status)
{
  *type = 0;
  *packet = NULL;
  *length = 0;
  *status = 0;
  if (ab_standard(code, BT_AIDL_CB, BT_AIDL_VER, BT_AIDL_HASH, reply)) return 0;
  if (!ab_get_token(r, BT_AIDL_CB)) return AB_BAD_TYPE;
  ab_init(reply);
  switch (code) {
  case BT_AIDL_CB_ACL:
  case BT_AIDL_CB_EVENT:
  case BT_AIDL_CB_ISO:
  case BT_AIDL_CB_SCO: {
    static const uint8_t h4[] = { [BT_AIDL_CB_ACL] = 2, [BT_AIDL_CB_EVENT] = 4, [BT_AIDL_CB_ISO] = 5, [BT_AIDL_CB_SCO] = 3 };
    if (!ab_get_bytes(r, packet, length)) return AB_BAD_TYPE;
    *type = h4[code];
    ab_put_ok(reply);
    return 0;
  }
  case BT_AIDL_CB_INIT_COMPLETE:
    *status = ab_get_i32(r);
    if (r->bad) return AB_BAD_TYPE;
    ab_put_ok(reply);
    return 0;
  default:
    return AB_UNKNOWN_TRANSACTION;
  }
}

#ifdef __linux__
enum { OP_OPEN = 1, OP_CLOSE, OP_SEND, OP_QUIT };
typedef struct { uint8_t op, type; uint16_t length; uint8_t *data; } work;

typedef struct {
  ab *b;
  br_hci *hci;
  pthread_t caller;
  pthread_mutex_t lock;
  pthread_cond_t more;
  work queue[BT_AIDL_QUEUE_PACKETS];
  unsigned head, count;
  uint32_t service;
  bool have_service;
  bool waiting_init;
  uint64_t dropped, events;
} aidl_bt;

static unsigned init_timeout_ms(void)
{
  const char *t = getenv("ONEIOS_BT_INIT_TIMEOUT_MS");
  long v = t ? strtol(t, NULL, 10) : 0;
  return v > 0 && v < 600000 ? (unsigned)v : BT_AIDL_INIT_TIMEOUT_MS;
}

static const char *why(int rc) { return rc == -ETIMEDOUT ? "no answer in 5 s" : strerror(rc < 0 ? -rc : rc); }

static int on_incoming(void *ctx, uint64_t object, uint32_t code, uint32_t flags, ab_reader *r, ab_parcel *reply)
{
  aidl_bt *a = ctx;
  (void)flags;
  if (object != BT_AIDL_CALLBACK_OBJ) return AB_UNKNOWN_TRANSACTION;
  uint8_t type = 0;
  const uint8_t *packet = NULL;
  size_t length = 0;
  int32_t status = 0;
  int rc = br_hci_aidl_callback(code, r, reply, &type, &packet, &length, &status);
  if (!rc && type && packet && length) {
    if (__atomic_fetch_add(&a->events, 1, __ATOMIC_RELAXED) == 0)
      br_log(1, "bluetooth: first packet from the AIDL controller (H4 type %u, %zu bytes)", type, length);
    br_hci_deliver(a->hci, type, packet, length);
  }
  if (rc && code < 0x0f000000u) br_log(0, "bluetooth: the AIDL HAL called back with code %u and a parcel not understood: answered %d", code, rc);
  if (!rc && code == BT_AIDL_CB_INIT_COMPLETE) {
    pthread_mutex_lock(&a->lock);
    bool expected = a->waiting_init;
    a->waiting_init = false;
    pthread_mutex_unlock(&a->lock);
    br_log(status ? 0 : 1, "bluetooth: AIDL HAL initialisation %s (status %d)%s", status ? "failed" : "complete: the controller is on", status,
           expected ? "" : " (not waited for)");
    br_hci_set_state(a->hci, status == 0 ? 1 : 2);
  }
  return rc;
}

static void on_death(void *ctx, uint64_t cookie)
{
  aidl_bt *a = ctx;
  if (cookie != BT_AIDL_DEATH_COOKIE) return;
  pthread_mutex_lock(&a->lock);
  a->have_service = false;
  a->waiting_init = false;
  pthread_mutex_unlock(&a->lock);
  br_log(0, "bluetooth: the AIDL HAL process died (init restarts it; bluetoothd's next start opens it again)");
  if (a->hci) br_hci_set_state(a->hci, 2);
}

static void connect_hal(aidl_bt *a)
{
  char name[128];
  if (br_hci_aidl_service_name(name, sizeof name)) {
    br_log(0, "bluetooth: off: no AIDL HAL name configured");
    br_hci_set_state(a->hci, 2);
    return;
  }
  uint32_t handle = 0;
  int32_t specific = 0;
  int rc = ab_find_service(a->b, name, 2000, &handle, &specific);
  if (rc) {
    br_log(0, "bluetooth: off: no %s from servicemanager: %s%s", name, why(rc),
           rc == -ENOENT ? " (not registered, or SELinux denies find to this domain)" : "");
    br_hci_set_state(a->hci, 2);
    return;
  }
  (void)ab_watch(a->b, handle, BT_AIDL_DEATH_COOKIE);
  pthread_mutex_lock(&a->lock);
  a->service = handle;
  a->have_service = true;
  a->waiting_init = true;
  pthread_mutex_unlock(&a->lock);

  ab_parcel p;
  ab_init(&p);
  ab_put_token(&p, BT_AIDL_IFACE);
  ab_put_local(&p, BT_AIDL_CALLBACK_OBJ);
  rc = ab_call(a->b, handle, BT_AIDL_INITIALIZE, &p, &specific, NULL, NULL);
  if (rc) {
    pthread_mutex_lock(&a->lock);
    a->waiting_init = false;
    a->have_service = false;
    pthread_mutex_unlock(&a->lock);
    ab_release(a->b, handle);
    br_log(0, "bluetooth: off: IBluetoothHci::initialize (AIDL): %s (specific %d)", why(rc), specific);
    br_hci_set_state(a->hci, 2);
    return;
  }
  br_log(1, "bluetooth: AIDL HAL found (%s), initialising (power and firmware are the HAL's)", name);
}

static void disconnect_hal(aidl_bt *a)
{
  pthread_mutex_lock(&a->lock);
  bool have = a->have_service;
  uint32_t handle = a->service;
  a->have_service = false;
  a->waiting_init = false;
  pthread_mutex_unlock(&a->lock);
  if (!have) return;
  ab_parcel p;
  ab_init(&p);
  ab_put_token(&p, BT_AIDL_IFACE);
  int32_t specific = 0;
  int rc = ab_call(a->b, handle, BT_AIDL_CLOSE, &p, &specific, NULL, NULL);
  ab_release(a->b, handle);
  br_log(rc ? 0 : 1, "bluetooth: AIDL HAL closed%s%s (%llu packets from the controller, %llu dropped: queue full)", rc ? ": " : "", rc ? why(rc) : "",
         (unsigned long long)__atomic_load_n(&a->events, __ATOMIC_RELAXED), (unsigned long long)a->dropped);
}

static void send_packet(aidl_bt *a, const work *w)
{
  static const uint32_t code[] = { [1] = BT_AIDL_SEND_CMD, [2] = BT_AIDL_SEND_ACL, [3] = BT_AIDL_SEND_SCO, [5] = BT_AIDL_SEND_ISO };
  pthread_mutex_lock(&a->lock);
  bool have = a->have_service;
  uint32_t handle = a->service;
  pthread_mutex_unlock(&a->lock);
  if (!have || w->type > 5 || !code[w->type]) return;
  ab_parcel p;
  ab_init(&p);
  ab_put_token(&p, BT_AIDL_IFACE);
  ab_put_bytes(&p, w->data, w->length);
  int32_t specific = 0;
  int rc = ab_call(a->b, handle, code[w->type], &p, &specific, NULL, NULL);
  if (rc) br_log(0, "bluetooth: sending an H4 type %u packet to the AIDL HAL: %s (specific %d)", w->type, why(rc), specific);
}

static void *caller(void *arg)
{
  aidl_bt *a = arg;
  struct timespec init_deadline = { 0 };
  for (;;) {
    pthread_mutex_lock(&a->lock);
    while (!a->count) {
      if (a->waiting_init) {
        if (!init_deadline.tv_sec) {
          unsigned ms = init_timeout_ms();
          clock_gettime(CLOCK_MONOTONIC, &init_deadline);
          init_deadline.tv_sec += ms / 1000;
          init_deadline.tv_nsec += (long)(ms % 1000) * 1000000L;
          if (init_deadline.tv_nsec >= 1000000000L) { init_deadline.tv_sec++; init_deadline.tv_nsec -= 1000000000L; }
        }
        if (pthread_cond_timedwait(&a->more, &a->lock, &init_deadline) == ETIMEDOUT && a->waiting_init && !a->count) {
          a->waiting_init = false;
          pthread_mutex_unlock(&a->lock);
          br_log(0, "bluetooth: off: no initializationComplete from the AIDL HAL in %u ms (is the HAL allowed to call into this domain? "
                    "look for avc denials with scontext=...hal_bluetooth in dmesg)", init_timeout_ms());
          br_hci_set_state(a->hci, 2);
          pthread_mutex_lock(&a->lock);
        }
      } else {
        init_deadline.tv_sec = 0;
        pthread_cond_wait(&a->more, &a->lock);
      }
    }
    work w = a->queue[a->head];
    a->head = (a->head + 1) % BT_AIDL_QUEUE_PACKETS;
    a->count--;
    pthread_mutex_unlock(&a->lock);
    if (w.op == OP_OPEN) { init_deadline.tv_sec = 0; connect_hal(a); }
    else if (w.op == OP_CLOSE) disconnect_hal(a);
    else if (w.op == OP_SEND) send_packet(a, &w);
    free(w.data);
    if (w.op == OP_QUIT) { disconnect_hal(a); break; }
  }
  return NULL;
}

static int enqueue(aidl_bt *a, uint8_t op, uint8_t type, const uint8_t *packet, size_t length)
{
  uint8_t *copy = NULL;
  if (length) {
    if (length > 0xffff || !(copy = malloc(length))) return -ENOMEM;
    memcpy(copy, packet, length);
  }
  pthread_mutex_lock(&a->lock);
  if (a->count == BT_AIDL_QUEUE_PACKETS) {
    a->dropped++;
    pthread_mutex_unlock(&a->lock);
    free(copy);
    return -EAGAIN;
  }
  a->queue[(a->head + a->count) % BT_AIDL_QUEUE_PACKETS] = (work){ op, type, (uint16_t)length, copy };
  a->count++;
  pthread_cond_signal(&a->more);
  pthread_mutex_unlock(&a->lock);
  return 0;
}

static int aidl_open(void *ctx) { return enqueue(ctx, OP_OPEN, 0, NULL, 0); }
static void aidl_close(void *ctx) { (void)enqueue(ctx, OP_CLOSE, 0, NULL, 0); }
static int aidl_send(void *ctx, uint8_t type, const uint8_t *packet, size_t length) { return enqueue(ctx, OP_SEND, type, packet, length); }

static const br_hci_backend aidl_backend = { .open = aidl_open, .send = aidl_send, .close = aidl_close };

br_hci *br_hci_open_aidl(br_hci_rx_fn rx, br_hci_state_fn state, void *ctx)
{
  aidl_bt *a = calloc(1, sizeof *a);
  if (!a) return NULL;
  a->b = ab_open(NULL, on_incoming, on_death, a);
  if (!a->b) { br_log(0, "bluetooth: off: AIDL binder open failed: %s", strerror(errno)); free(a); return NULL; }
  pthread_mutex_init(&a->lock, NULL);
  pthread_condattr_t attr;
  pthread_condattr_init(&attr);
  pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
  pthread_cond_init(&a->more, &attr);
  pthread_condattr_destroy(&attr);
  a->hci = br_hci_create(&aidl_backend, a, rx, state, ctx);
  if (!a->hci || pthread_create(&a->caller, NULL, caller, a)) {
    br_log(0, "bluetooth: off: no AIDL binder caller thread");
    return NULL;
  }
  return a->hci;
}

int br_hci_aidl_probe(void)
{
  char name[128];
  if (br_hci_aidl_service_name(name, sizeof name)) return -ENODEV;
  ab *b = ab_open(NULL, NULL, NULL, NULL);
  if (!b) return -ENODEV;
  uint32_t handle = 0;
  int32_t specific = 0;
  int rc = ab_find_service(b, name, 0, &handle, &specific);
  if (!rc) {
    ab_release(b, handle);
    rc = 1;
  } else {
    br_log(0, "bluetooth: no %s from servicemanager: %s%s", name, why(rc),
           rc == -ENOENT ? " (not registered, or SELinux denies find to this domain)" : "");
  }
  ab_close(b);
  return rc;
}
#else
br_hci *br_hci_open_aidl(br_hci_rx_fn rx, br_hci_state_fn state, void *ctx) { (void)rx; (void)state; (void)ctx; return NULL; }
int br_hci_aidl_probe(void) { return -ENODEV; }
#endif
