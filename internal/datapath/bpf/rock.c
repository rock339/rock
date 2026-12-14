// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 rock authors.
//
// P1 datapath: tc ingress/egress, connection state, dual-slot rule tables and
// direct/block forwarding. No DNS, proxy redirect or domain bitmaps yet.
//
// The ABI (struct layouts, enum values, map names) must match pkg/ebpfabi.
// Layout changes require a version bump on both sides.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_MATCH_SETS 1024
#define SLOT_COUNT 2
#define ROCK_MAX_RULES (MAX_MATCH_SETS * SLOT_COUNT)

#define OUTBOUND_DIRECT 0x00
#define OUTBOUND_BLOCK 0x01
#define OUTBOUND_LOGICAL_OR 0xFE
#define OUTBOUND_LOGICAL_MASK 0xFE

#define MATCH_DOMAIN 0
#define MATCH_IP_SET 1
#define MATCH_SOURCE_IP_SET 2
#define MATCH_PORT 3
#define MATCH_SOURCE_PORT 4
#define MATCH_L4PROTO 5
#define MATCH_IPVERSION 6
#define MATCH_MAC 7
#define MATCH_PROCESS 8
#define MATCH_DSCP 9
#define MATCH_FALLBACK 10

#define L4_TCP 1
#define L4_UDP 2
#define IPV4 1
#define IPV6 2

#define STATE_GOOD 1
#define STATE_BAD 2

enum stat_key {
	STAT_PARSE_ERROR = 0,
	STAT_NO_MATCH = 1,
	STAT_DIRECT = 2,
	STAT_BLOCK = 3,
	STAT_PROXY_PASSTHROUGH = 4,
	STAT_CONN_REUSED = 5,
	STAT_CONN_OVERFLOW = 6,
	STAT_RULE_LOOP_ERROR = 7,
	STAT_MAX = 8,
};

struct rock_params {
	__u32 tproxy_port;
	__u16 generation;
	__u8 hook_role; /* 1 = lan ingress, 2 = wan egress */
	__u8 pad;
	__u32 so_mark;
	__u32 lan_ifindex;
	__u32 wan_ifindex;
	__u32 max_rules;
	__u32 reserved;
} __attribute__((packed));

const volatile struct rock_params PARAM = {};

struct rock_match_set {
	__u8 value[16];
	__u8 not_;
	__u8 type;
	__u8 outbound;
	__u8 must;
	__u32 mark;
	__u32 flags;
	__u32 reserved;
} __attribute__((packed));

struct rock_tuple {
	__u8 sip[16];
	__u8 dip[16];
	__be16 sport;
	__be16 dport;
	__u8 l4proto;
	__u8 pad[3];
} __attribute__((packed));

struct rock_conn_state {
	__u64 last_seen_ns;
	__u32 mark;
	__u8 outbound;
	__u8 must;
	__u8 protocol;
	__u8 tcp_state;
	__u8 mac[6];
	__u8 pad[2];
	__u16 generation;
	__u16 slot;
	__u32 reserved;
} __attribute__((packed));

struct rock_lpm_key {
	__u32 prefixlen;
	__u8 data[16];
} __attribute__((packed));

/* Force BTF emission of the full key type: it is otherwise only referenced
 * through a pointer inside the inner map template and some compilers prune
 * the definition, which makes cilium/ebpf reject the inner map. */
struct rock_lpm_key rock_lpm_key_proto __attribute__((used));

struct rock_lpm_def {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 200000);
	__type(key, struct rock_lpm_key);
	__type(value, __u32);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} rock_ifindex SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ROCK_MAX_RULES);
	__type(key, __u32);
	__type(value, struct rock_match_set);
} rock_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, SLOT_COUNT);
	__type(key, __u32);
	__type(value, __u32);
} rock_rules_meta SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} rock_active_slot SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, ROCK_MAX_RULES);
	__type(key, __u32);
	__array(values, struct rock_lpm_def);
} rock_lpm SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 16384);
	__type(key, struct rock_tuple);
	__type(value, struct rock_conn_state);
} rock_conn_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} rock_stats SEC(".maps");

struct route_ctx {
	__u32 sip[4];
	__u32 dip[4];
	__u32 lpm_key_src[4];
	__u32 lpm_key_dst[4];
	__u16 sport;
	__u16 dport;
	__u8 l4proto;
	__u8 ipver;
	__u8 state;
	__u8 done;
	__u32 count;
	__u32 slot;
	__s64 result;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct route_ctx);
} rock_scratch SEC(".maps");

struct route_loop_ctx {
	struct route_ctx *work;
};

static __always_inline void bump(__u32 key)
{
	__u64 *v = bpf_map_lookup_elem(&rock_stats, &key);
	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline int lpm_match(struct route_ctx *ctx, __u32 lpm_index,
				     int source)
{
	if (lpm_index >= MAX_MATCH_SETS)
		return 0;
	__u32 idx = ctx->slot * MAX_MATCH_SETS + lpm_index;
	void *inner = bpf_map_lookup_elem(&rock_lpm, &idx);
	if (!inner)
		return 0;

	struct rock_lpm_key key = {};
	key.prefixlen = 128;
	if (source)
		__builtin_memcpy(key.data, ctx->lpm_key_src, 16);
	else
		__builtin_memcpy(key.data, ctx->lpm_key_dst, 16);
	return bpf_map_lookup_elem(inner, &key) != NULL;
}

static __always_inline int evaluate(struct route_ctx *ctx,
				    struct rock_match_set *ms)
{
	switch (ms->type) {
	case MATCH_IP_SET:
		return lpm_match(ctx, *(__u32 *)ms->value, 0);
	case MATCH_SOURCE_IP_SET:
		return lpm_match(ctx, *(__u32 *)ms->value, 1);
	case MATCH_PORT: {
		__u16 lo = (__u16)ms->value[0] | ((__u16)ms->value[1] << 8);
		__u16 hi = (__u16)ms->value[2] | ((__u16)ms->value[3] << 8);
		return ctx->dport >= lo && ctx->dport <= hi;
	}
	case MATCH_SOURCE_PORT: {
		__u16 lo = (__u16)ms->value[0] | ((__u16)ms->value[1] << 8);
		__u16 hi = (__u16)ms->value[2] | ((__u16)ms->value[3] << 8);
		return ctx->sport >= lo && ctx->sport <= hi;
	}
	case MATCH_L4PROTO:
		return (ms->flags & ctx->l4proto) != 0;
	case MATCH_IPVERSION:
		return (ms->flags & ctx->ipver) != 0;
	case MATCH_FALLBACK:
		return 1;
	default:
		/* Domain/MAC/process/DSCP are P2/P3 features. */
		return 0;
	}
}

static long route_cb(__u32 index, void *data)
{
	struct route_loop_ctx *loop = data;
	struct route_ctx *ctx = loop->work;
	if (ctx->done)
		return 1;
	if (ctx->slot >= SLOT_COUNT || index >= MAX_MATCH_SETS ||
	    index >= ctx->count)
		return 1;
	__u32 k = ctx->slot * MAX_MATCH_SETS + index;
	struct rock_match_set *ms = bpf_map_lookup_elem(&rock_rules, &k);
	if (!ms)
		return 1;

	if (!(ctx->state & (STATE_GOOD | STATE_BAD))) {
		if (evaluate(ctx, ms))
			ctx->state |= STATE_GOOD;
	}

	__u8 out = ms->outbound;
	/* A subrule ends at every non-OR connector; LOGICAL_AND ends the
	 * condition but not the rule. */
	if (out != OUTBOUND_LOGICAL_OR) {
		if (!!(ctx->state & STATE_GOOD) == ms->not_)
			ctx->state |= STATE_BAD;
		ctx->state &= ~STATE_GOOD;
	}
	if ((out & OUTBOUND_LOGICAL_MASK) != OUTBOUND_LOGICAL_MASK) {
		if (!(ctx->state & STATE_BAD)) {
			ctx->result = (__s64)out |
				      ((__s64)ms->mark << 8) |
				      ((__s64)ms->must << 40);
			ctx->done = 1;
			return 1;
		}
		ctx->state &= ~STATE_BAD;
	}
	return 0;
}

static __always_inline __s64 route(struct rock_tuple *t, __u8 ipver)
{
	__u32 zero = 0;
	struct route_ctx *ctx = bpf_map_lookup_elem(&rock_scratch, &zero);
	if (!ctx)
		return -1;
	__builtin_memset(ctx, 0, sizeof(*ctx));
	__builtin_memcpy(ctx->sip, t->sip, 16);
	__builtin_memcpy(ctx->dip, t->dip, 16);
	__builtin_memcpy(ctx->lpm_key_src, t->sip, 16);
	__builtin_memcpy(ctx->lpm_key_dst, t->dip, 16);
	ctx->sport = bpf_ntohs(t->sport);
	ctx->dport = bpf_ntohs(t->dport);
	ctx->l4proto = t->l4proto == IPPROTO_TCP ? L4_TCP : L4_UDP;
	ctx->ipver = ipver;

	__u32 slot = 0;
	__u32 *sp = bpf_map_lookup_elem(&rock_active_slot, &zero);
	if (sp)
		slot = *sp;
	if (slot >= SLOT_COUNT)
		slot = 0;
	ctx->slot = slot;

	__u32 count = 0;
	__u32 *cp = bpf_map_lookup_elem(&rock_rules_meta, &slot);
	if (cp)
		count = *cp;
	if (count > MAX_MATCH_SETS) {
		bump(STAT_RULE_LOOP_ERROR);
		count = MAX_MATCH_SETS;
	}
	ctx->count = count;
	if (count == 0)
		return -1;

	struct route_loop_ctx loop = {
		.work = ctx,
	};
	long ret = bpf_loop(count, route_cb, &loop, 0);
	if (ret < 0) {
		bump(STAT_RULE_LOOP_ERROR);
		return -1;
	}
	if (!ctx->done)
		return -1;
	return ctx->result;
}

static __always_inline void apply_result(struct __sk_buff *skb, __s64 result)
{
	if (result < 0) {
		bump(STAT_NO_MATCH);
		return;
	}
	__u8 out = (__u8)(result & 0xff);
	__u32 mark = (__u32)((result >> 8) & 0xffffffff);
	if (out == OUTBOUND_DIRECT) {
		skb->mark = mark;
		bump(STAT_DIRECT);
		return;
	}
	if (out == OUTBOUND_BLOCK) {
		bump(STAT_BLOCK);
		return;
	}
	/* P2 will redirect to tproxy here. P1 forwards so a misconfigured
	 * outbound cannot silently blackhole traffic; the counter makes it
	 * visible in /api/v1/runtime. */
	bump(STAT_PROXY_PASSTHROUGH);
}

static __always_inline int handle(struct __sk_buff *skb, int egress)
{
	struct ethhdr eth = {};
	struct rock_tuple t = {};
	__u32 l3 = sizeof(struct ethhdr);
	__u32 l4 = 0;
	__u16 proto = 0;
	__u8 ipver = 0;

	/* On WAN egress only locally generated packets belong to this role.
	 * Forwarded packets already received their decision on LAN ingress. */
	if (egress && skb->ingress_ifindex != 0)
		return TC_ACT_OK;

	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)))
		goto parse_error;
	proto = bpf_ntohs(eth.h_proto);
	if (proto == ETH_P_8021Q) {
		__be16 inner = 0;
		if (bpf_skb_load_bytes(skb, 16, &inner, sizeof(inner)))
			goto parse_error;
		proto = bpf_ntohs(inner);
		l3 = 18;
	}

	if (proto == ETH_P_IP) {
		struct iphdr ip = {};
		if (bpf_skb_load_bytes(skb, l3, &ip, sizeof(ip)))
			goto parse_error;
		if (ip.version != 4 || ip.ihl < 5)
			goto parse_error;
		__u32 ihl = (__u32)ip.ihl * 4;
		if (ihl < sizeof(ip))
			goto parse_error;
		__builtin_memcpy(&t.sip[12], &ip.saddr, 4);
		__builtin_memcpy(&t.dip[12], &ip.daddr, 4);
		t.l4proto = ip.protocol;
		ipver = IPV4;
		l4 = l3 + ihl;
		if (ip.frag_off & bpf_htons(0x1fff))
			return TC_ACT_OK; /* non-first fragment: pass */
	} else if (proto == ETH_P_IPV6) {
		struct ipv6hdr ip6 = {};
		if (bpf_skb_load_bytes(skb, l3, &ip6, sizeof(ip6)))
			goto parse_error;
		if (ip6.version != 6)
			goto parse_error;
		if (ip6.nexthdr != IPPROTO_TCP && ip6.nexthdr != IPPROTO_UDP) {
			/* Extension headers are a P2 item. */
			return TC_ACT_OK;
		}
		__builtin_memcpy(t.sip, &ip6.saddr, 16);
		__builtin_memcpy(t.dip, &ip6.daddr, 16);
		t.l4proto = ip6.nexthdr;
		ipver = IPV6;
		l4 = l3 + sizeof(ip6);
	} else {
		return TC_ACT_OK;
	}

	if (t.l4proto == IPPROTO_TCP) {
		struct tcphdr th = {};
		if (bpf_skb_load_bytes(skb, l4, &th, sizeof(th)))
			goto parse_error;
		t.sport = th.source;
		t.dport = th.dest;
	} else if (t.l4proto == IPPROTO_UDP) {
		struct udphdr uh = {};
		if (bpf_skb_load_bytes(skb, l4, &uh, sizeof(uh)))
			goto parse_error;
		t.sport = uh.source;
		t.dport = uh.dest;
	} else {
		return TC_ACT_OK;
	}

	struct rock_conn_state *st = bpf_map_lookup_elem(&rock_conn_state, &t);
	if (st) {
		st->last_seen_ns = bpf_ktime_get_ns();
		bump(STAT_CONN_REUSED);
		apply_result(skb, (__s64)st->outbound | ((__s64)st->mark << 8));
		if (st->outbound == OUTBOUND_BLOCK)
			return TC_ACT_SHOT;
		return TC_ACT_OK;
	}

	__s64 result = route(&t, ipver);
	if (result >= 0) {
		struct rock_conn_state ns = {};
		ns.last_seen_ns = bpf_ktime_get_ns();
		ns.outbound = (__u8)(result & 0xff);
		ns.mark = (__u32)((result >> 8) & 0xffffffff);
		ns.must = (__u8)((result >> 40) & 1);
		ns.protocol = t.l4proto;
		ns.generation = PARAM.generation;
		__u32 slot_zero = 0;
		__u32 *sp = bpf_map_lookup_elem(&rock_active_slot, &slot_zero);
		ns.slot = sp ? (__u16)*sp : 0;
		if (bpf_map_update_elem(&rock_conn_state, &t, &ns, BPF_NOEXIST))
			bump(STAT_CONN_OVERFLOW);
	}
	apply_result(skb, result);
	if (result >= 0 && (__u8)(result & 0xff) == OUTBOUND_BLOCK)
		return TC_ACT_SHOT;
	return TC_ACT_OK;

parse_error:
	bump(STAT_PARSE_ERROR);
	return TC_ACT_OK;
}

SEC("tc")
int rock_tc_ingress(struct __sk_buff *skb)
{
	return handle(skb, 0);
}

SEC("tc")
int rock_tc_egress(struct __sk_buff *skb)
{
	return handle(skb, 1);
}

char _license[] SEC("license") = "GPL";
