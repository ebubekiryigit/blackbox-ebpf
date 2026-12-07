// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#ifndef BLACKBOX_DEVICE_METRICS_H
#define BLACKBOX_DEVICE_METRICS_H
#include "common.h"
struct device_key {
  __u64 disk_seq;
  __u32 major;
  __u32 minor;
};
struct device_operation {
  __u64 histogram[BLACKBOX_DEVICE_HISTOGRAM_BUCKETS];
  __u64 count;
  __u64 bytes;
  __u64 anomalies;
  __u64 critical;
};
struct device_stats {
  struct device_operation operations[4];
};
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, 1);
  __type(key, struct device_key);
  __type(value, struct device_stats);
} devices SEC(".maps");
// Read-only map storage avoids a 768-byte stack initializer on first admission.
const struct device_stats empty_device = {};

static __always_inline void device_observation(struct stats *s,
                                               struct event *e, __u64 latency) {
  if (!e->major && !e->minor) {
    __sync_fetch_and_add(&s->device_attribution_misses, 1);
    return;
  }
  struct device_key key = {.disk_seq = e->disk_seq, .major = e->major,
                           .minor = e->minor};
  struct device_stats *v = bpf_map_lookup_elem(&devices, &key);
  if (!v) {
    bpf_map_update_elem(&devices, &key, &empty_device, BPF_NOEXIST);
    v = bpf_map_lookup_elem(&devices, &key);
  }
  if (!v) {
    __sync_fetch_and_add(&s->device_attribution_misses, 1);
    return;
  }
  __u64 operation = e->operation;
  // Keep the normalized index in one 64-bit verifier-tracked register.
  asm volatile("" : "+r"(operation));
  if (operation > 2)
    operation = 3;
  struct device_operation *o = &v->operations[operation];
  __u32 bucket = 0;
  __u64 limit = BLACKBOX_DEVICE_HISTOGRAM_MIN_NS;
#pragma unroll
  for (int i = 0; i < BLACKBOX_DEVICE_HISTOGRAM_BUCKETS - 1; i++) {
    if (latency >= limit)
      bucket = i + 1;
    limit *= 2;
  }
  __sync_fetch_and_add(&o->histogram[bucket], 1);
  __sync_fetch_and_add(&o->count, 1);
  if (operation != 2)
    __sync_fetch_and_add(&o->bytes, e->bytes);
  if (latency >= threshold_ns)
    __sync_fetch_and_add(&o->anomalies, 1);
  if (latency >= critical_threshold_ns)
    __sync_fetch_and_add(&o->critical, 1);
}
#endif
