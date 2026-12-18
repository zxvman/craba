// SPDX-License-Identifier: GPL-2.0-only
// Per-interface IPv4/IPv6 NAT and filter on TC. Algorithms follow the
// landscape ICMP-id / fragment-cache approach and Cilium SNAT/error rewrite,
// written independently.

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef __uint
#define __uint(name, val) int (*name)[val]
#endif
#ifndef __type
#define __type(name, val) typeof(val) *name
#endif

#define CRABA_TCP 6
#define CRABA_UDP 17
#define CRABA_ICMP 1
#define CRABA_ICMP6 58

/* cilium bpf/lib/ipv6.h: skip at most four extension headers. */
#define IPV6_MAX_HEADERS 4
/* landscape base/ipv6.h IP6_SCAN_MAX_OFFSET. */
#define IP6_SCAN_MAX_OFFSET 20480U
#define NEXTHDR_HOP 0
#define NEXTHDR_ROUTING 43
#define NEXTHDR_FRAGMENT 44
#define NEXTHDR_ESP 50
#define NEXTHDR_AUTH 51
#define NEXTHDR_NONE 59
#define NEXTHDR_DEST 60

#define F_MASQ 1u
#define F_EGRESS_DENY 2u
#define F_INGRESS_DENY 4u
#define F_MASQ_FROM 8u
#define F_NOMASK_FROM 16u
#define F_NOMASK_TO 32u
#define F_MASQ6 64u
#define F_MASQ_FROM6 128u
#define F_NOMASK_FROM6 256u
#define F_NOMASK_TO6 512u
#define F_HAIRPIN 1024u
#define F_MASQ_IFACE 2048u
#define STEER_L3 1u
#define STEER_VIA4 2u

#ifndef BPF_F_MARK_MANGLED_0
#define BPF_F_MARK_MANGLED_0 (1U << 5)
#endif
#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

#define DIR_EGRESS 1
#define DIR_INGRESS 2
#define ACT_ALLOW 0
#define ACT_DENY 1
#define ACT_MARK 2
#define ACT_REJECT 3
#define ACT_LIMIT 4
#define CT_SYN 1

#define ST_SNAT 0
#define ST_DNAT 1
#define ST_REV 2
#define ST_DROP 3
#define ST_ERR 4
#define ST_FRAG 5
#define ST_ICMPERR 6
#define ST_HAIRPIN 7
#define ST_REJECT 8
#define ST_LIMIT 9

struct craba_cfg {
	__u32 ext_ip;
	__u32 gen;
	__u32 l3_off;
	__u32 flags;
	__u32 nfilter;
	__u32 nfilter6;
	__u32 tcp_sec;
	__u32 udp_sec;
	__u32 syn_sec;
	__u32 ext_ip6[4];
	__u32 self_ip;
	__u32 self_ip6[4];
};

struct ct_key {
	__u32 src;
	__u32 dst;
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 pad[3];
};

struct ct_val {
	__u32 new_src;
	__u32 new_dst;
	__u16 new_sport;
	__u16 new_dport;
	__u8 do_src;
	__u8 do_dst;
	__u8 flags;
	__u8 pad;
	__u32 gen;
	__u64 last_seen;
};

struct dnat_key {
	__u8 proto;
	__u8 pad[3];
	__u16 port;
	__u16 pad2;
};

struct dnat_val {
	__u32 ip;
	__u16 port;
	__u8 nfrom;
	__u8 pad;
	__u32 from_net[4];
	__u32 from_mask[4];
};

struct dnat6_val {
	__u32 ip[4];
	__u16 port;
	__u8 nfrom;
	__u8 pad;
	__u32 from_net[16];
	__u32 from_mask[16];
};

struct lpm_v4 {
	__u32 prefixlen;
	__u32 addr;
};

struct lpm_v6 {
	__u32 prefixlen;
	__u8 addr[16];
};

struct frag6_key {
	__u32 src[4];
	__u32 dst[4];
	__u32 id;
	__u8 proto;
	__u8 pad[3];
};

struct frag6_val {
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 pad[3];
};

struct filter_rule {
	__u32 from;
	__u32 from_mask;
	__u32 to;
	__u32 to_mask;
	__u16 sport0;
	__u16 sport1;
	__u16 dport0;
	__u16 dport1;
	__u8 proto;
	__u8 dir;
	__u8 action;
	__u8 pad;
	__u32 match_mark;
	__u32 match_mask;
	__u32 set_mark;
	__u32 set_mask;
	__u64 limit_interval_ns;
	__u32 limit_burst;
	__u32 pad2;
	__u32 iif_ifindex;
	__u32 ct_mask;
};

struct filter6_rule {
	__u32 from[4];
	__u32 from_mask[4];
	__u32 to[4];
	__u32 to_mask[4];
	__u16 sport0;
	__u16 sport1;
	__u16 dport0;
	__u16 dport1;
	__u8 proto;
	__u8 dir;
	__u8 action;
	__u8 pad;
	__u32 match_mark;
	__u32 match_mask;
	__u32 set_mark;
	__u32 set_mask;
	__u64 limit_interval_ns;
	__u32 limit_burst;
	__u32 pad2;
	__u32 iif_ifindex;
	__u32 ct_mask;
};

struct limit_state {
	__u64 last_ns;
	__u64 credit_ns;
};

struct rule_stat {
	__u64 hits;
	__u64 bytes;
	__u64 last_ns;
};

struct hook_stat {
	__u64 pkts;
	__u64 bytes;
};

struct trace_event {
	__u64 ts;
	__u32 rule;
	__u32 pkt_len;
	__u32 saddr[4];
	__u32 daddr[4];
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 action;
	__u8 dir;
	__u8 family;
};

struct frag_key {
	__u32 src;
	__u32 dst;
	__u16 id;
	__u8 proto;
	__u8 pad;
};

struct frag_val {
	__u16 sport;
	__u16 dport;
};

struct ct6_key {
	__u32 src[4];
	__u32 dst[4];
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 pad[3];
};

struct ct6_val {
	__u32 new_src[4];
	__u32 new_dst[4];
	__u16 new_sport;
	__u16 new_dport;
	__u8 do_src;
	__u8 do_dst;
	__u8 flags;
	__u8 pad;
	__u32 gen;
	__u64 last_seen;
};

struct tuple {
	__u32 src;
	__u32 dst;
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 icmp_type;
	__u8 ipver;
	__u8 frag_more;
	__u16 ip_id;
	__u16 frag_off;
	__u32 l3;
	__u32 l4;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct craba_cfg);
} cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, struct ct_key);
	__type(value, struct ct_val);
} ct_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct dnat_key);
	__type(value, struct dnat_val);
} dnat_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct dnat_key);
	__type(value, struct dnat6_val);
} dnat6_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} masq_ifindex SEC(".maps");

struct steer_cfg {
	__u32 target;
	__u32 flags;
	__u32 via4;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct steer_cfg);
} steer_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4);
	__type(value, __u32);
} masq_src SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4);
	__type(value, __u32);
} nomask_src SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4);
	__type(value, __u32);
} nomask_dst SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct filter_rule);
} filter_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, struct filter6_rule);
} filter6_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct frag_key);
	__type(value, struct frag_val);
} frag_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct ct6_key);
	__type(value, struct ct6_val);
} ct6_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6);
	__type(value, __u32);
} masq_src6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6);
	__type(value, __u32);
} nomask_src6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6);
	__type(value, __u32);
} nomask_dst6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct frag6_key);
	__type(value, struct frag6_val);
} frag6_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 10);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct limit_state);
} limit_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, struct limit_state);
} limit6_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 80);
	__type(key, __u32);
	__type(value, struct rule_stat);
} rule_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct hook_stat);
} hook_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *val = bpf_map_lookup_elem(&stats, &idx);
	if (val)
		*val += 1;
}

static __noinline int limit_allow(int is6, __u32 idx, __u64 interval_ns, __u32 burst)
{
	struct limit_state *st;
	__u64 now, max_credit, delta;

	if (interval_ns == 0 || burst == 0)
		return 1;
	st = is6 ? bpf_map_lookup_elem(&limit6_map, &idx)
		 : bpf_map_lookup_elem(&limit_map, &idx);
	if (!st)
		return 1;
	max_credit = interval_ns * (__u64)burst;
	now = bpf_ktime_get_ns();
	if (st->last_ns == 0) {
		st->last_ns = now;
		st->credit_ns = max_credit;
	} else {
		delta = now > st->last_ns ? now - st->last_ns : 0;
		st->last_ns = now;
		if (delta > max_credit)
			delta = max_credit;
		if (st->credit_ns > max_credit - delta)
			st->credit_ns = max_credit;
		else
			st->credit_ns += delta;
	}
	if (st->credit_ns >= interval_ns) {
		st->credit_ns -= interval_ns;
		return 1;
	}
	return 0;
}

static __noinline int rule_stat_inc(__u32 idx, __u32 bytes)
{
	struct rule_stat *st = bpf_map_lookup_elem(&rule_stats, &idx);

	if (!st)
		return 0;
	st->hits += 1;
	st->bytes += bytes;
	st->last_ns = bpf_ktime_get_ns();
	return 0;
}

static __always_inline void hook_stat_inc(int egress, __u32 bytes)
{
	__u32 idx = egress ? 0 : 1;
	struct hook_stat *st = bpf_map_lookup_elem(&hook_stats, &idx);

	if (st) {
		st->pkts += 1;
		st->bytes += bytes;
	}
}

static __always_inline void emit_event4(struct __sk_buff *skb, __u32 rule, __u8 action,
					__u8 dir, const struct tuple *t)
{
	struct trace_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;
	e->ts = bpf_ktime_get_ns();
	e->rule = rule;
	e->pkt_len = skb->len;
	e->saddr[0] = t->src;
	e->saddr[1] = 0;
	e->saddr[2] = 0;
	e->saddr[3] = 0;
	e->daddr[0] = t->dst;
	e->daddr[1] = 0;
	e->daddr[2] = 0;
	e->daddr[3] = 0;
	e->sport = t->sport;
	e->dport = t->dport;
	e->proto = t->proto;
	e->action = action;
	e->dir = dir;
	e->family = 4;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_event6(struct __sk_buff *skb, __u32 rule, __u8 action,
					__u8 dir, const __u32 src[4], const __u32 dst[4],
					__u16 sport, __u16 dport, __u8 proto)
{
	struct trace_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;
	e->ts = bpf_ktime_get_ns();
	e->rule = rule;
	e->pkt_len = skb->len;
	__builtin_memcpy(e->saddr, src, 16);
	__builtin_memcpy(e->daddr, dst, 16);
	e->sport = sport;
	e->dport = dport;
	e->proto = proto;
	e->action = action;
	e->dir = dir;
	e->family = 6;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline struct craba_cfg *load_cfg(void)
{
	__u32 idx = 0;
	return bpf_map_lookup_elem(&cfg_map, &idx);
}

static __always_inline void touch(struct ct_val *v)
{
	v->last_seen = bpf_ktime_get_ns();
}

static __always_inline int ip6_eq(const __u32 a[4], const __u32 b[4])
{
	return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

static __always_inline __u32 l3_offset(struct __sk_buff *skb, __u32 family)
{
	__u16 etype = 0;

	if (family == 0)
		return 0;
	if (bpf_skb_load_bytes(skb, 12, &etype, 2) < 0)
		return 14;
	etype = bpf_ntohs(etype);
	if (etype == 0x0800 || etype == 0x86dd)
		return 14;
	if (etype == 0x8100 || etype == 0x88a8 || etype == 0x9100) {
		if (bpf_skb_load_bytes(skb, 16, &etype, 2) < 0)
			return 18;
		etype = bpf_ntohs(etype);
		if (etype == 0x0800 || etype == 0x86dd)
			return 18;
		if (etype == 0x8100 || etype == 0x88a8)
			return 22;
		return 18;
	}
	return 14;
}

static __always_inline int lpm_hit(void *map, __u32 addr)
{
	struct lpm_v4 key = {};
	__u32 *val;

	key.prefixlen = 32;
	key.addr = addr;
	val = bpf_map_lookup_elem(map, &key);
	return val != 0;
}

static __always_inline int masq_iface_ok(const struct craba_cfg *cfg, __u32 in_if)
{
	__u8 *hit;

	if (!(cfg->flags & F_MASQ_IFACE))
		return 1;
	if (in_if == 0)
		return 0;
	hit = bpf_map_lookup_elem(&masq_ifindex, &in_if);
	return hit != 0;
}

static __always_inline int want_snat(const struct craba_cfg *cfg, const struct tuple *t, __u32 in_if)
{
	if (!(cfg->flags & F_MASQ))
		return 0;
	if (!masq_iface_ok(cfg, in_if))
		return 0;
	if (cfg->flags & F_NOMASK_TO && lpm_hit(&nomask_dst, t->dst))
		return 0;
	if (cfg->flags & F_NOMASK_FROM && lpm_hit(&nomask_src, t->src))
		return 0;
	if (cfg->flags & F_MASQ_FROM)
		return lpm_hit(&masq_src, t->src);
	return 1;
}

static __always_inline int lpm6_hit(void *map, const __u32 addr[4])
{
	struct lpm_v6 key = {};
	__u32 *val;

	key.prefixlen = 128;
	__builtin_memcpy(key.addr, addr, 16);
	val = bpf_map_lookup_elem(map, &key);
	return val != 0;
}

static __always_inline int want_snat6(const struct craba_cfg *cfg, const __u32 src[4],
				      const __u32 dst[4], __u32 in_if)
{
	if (!(cfg->flags & F_MASQ6))
		return 0;
	if (!masq_iface_ok(cfg, in_if))
		return 0;
	if ((cfg->flags & F_NOMASK_TO6) && lpm6_hit(&nomask_dst6, dst))
		return 0;
	if ((cfg->flags & F_NOMASK_FROM6) && lpm6_hit(&nomask_src6, src))
		return 0;
	if (cfg->flags & F_MASQ_FROM6)
		return lpm6_hit(&masq_src6, src);
	return 1;
}

static __always_inline int port_in(__u16 p, __u16 a, __u16 b)
{
	if (a == 0 && b == 0)
		return 1;
	return p >= a && p <= b;
}

static __always_inline void apply_set_mark(struct __sk_buff *skb, __u32 set_mark, __u32 set_mask)
{
	if (!skb || !set_mask)
		return;
	skb->mark = (skb->mark & ~set_mask) | (set_mark & set_mask);
}

static __always_inline int mark_hit(__u32 skb_mark, __u32 match_mark, __u32 match_mask)
{
	if (!match_mask)
		return 1;
	return (skb_mark & match_mask) == (match_mark & match_mask);
}

static __always_inline int filter_hit(const struct filter_rule *r, const struct tuple *t, __u8 dir,
				      __u32 skb_mark, __u32 iif, int has_ct)
{
	if (r->dir != dir)
		return 0;
	if (r->iif_ifindex && iif != r->iif_ifindex)
		return 0;
	if (r->ct_mask) {
		__u32 st = has_ct ? 6u : 1u;
		if (!(st & r->ct_mask))
			return 0;
	}
	if (r->proto && r->proto != t->proto)
		return 0;
	if ((t->src & r->from_mask) != r->from)
		return 0;
	if ((t->dst & r->to_mask) != r->to)
		return 0;
	if (!port_in(bpf_ntohs(t->sport), r->sport0, r->sport1))
		return 0;
	if (!port_in(bpf_ntohs(t->dport), r->dport0, r->dport1))
		return 0;
	if (!mark_hit(skb_mark, r->match_mark, r->match_mask))
		return 0;
	return 1;
}

static __always_inline int ip6_masked_eq(const __u32 a[4], const __u32 net[4], const __u32 mask[4])
{
	int i;

#pragma unroll
	for (i = 0; i < 4; i++) {
		if ((a[i] & mask[i]) != net[i])
			return 0;
	}
	return 1;
}

static __always_inline int filter6_hit(const struct filter6_rule *r, const __u32 src[4],
				       const __u32 dst[4], __u16 sport, __u16 dport, __u8 proto,
				       __u8 dir, __u32 skb_mark, __u32 iif, int has_ct)
{
	if (r->dir != dir)
		return 0;
	if (r->iif_ifindex && iif != r->iif_ifindex)
		return 0;
	if (r->ct_mask) {
		__u32 st = has_ct ? 6u : 1u;
		if (!(st & r->ct_mask))
			return 0;
	}
	if (r->proto && r->proto != proto)
		return 0;
	if (!ip6_masked_eq(src, r->from, r->from_mask))
		return 0;
	if (!ip6_masked_eq(dst, r->to, r->to_mask))
		return 0;
	if (!port_in(bpf_ntohs(sport), r->sport0, r->sport1))
		return 0;
	if (!port_in(bpf_ntohs(dport), r->dport0, r->dport1))
		return 0;
	if (!mark_hit(skb_mark, r->match_mark, r->match_mask))
		return 0;
	return 1;
}

struct filter6_args {
	const struct craba_cfg *cfg;
	struct __sk_buff *skb;
	__u32 src[4];
	__u32 dst[4];
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 dir;
	__u8 explicit_only;
	__u8 has_ct;
};

static __always_inline int filter6_slot(__u32 i, __u32 n, const struct filter6_args *a)
{
	struct filter6_rule *r;
	__u32 skb_mark = a->skb ? a->skb->mark : 0;

	if (i >= n)
		return -1;
	r = bpf_map_lookup_elem(&filter6_map, &i);
	if (!r)
		return -1;
	if (filter6_hit(r, a->src, a->dst, a->sport, a->dport, a->proto, a->dir, skb_mark,
			a->skb ? a->skb->ingress_ifindex : 0, a->has_ct)) {
		if (r->action == ACT_MARK) {
			apply_set_mark(a->skb, r->set_mark, r->set_mask);
			return ACT_ALLOW;
		}
		return r->action;
	}
	return -1;
}

/* First-match chain like v4 filter_decide. Cilium policy.h is one LPM
 * lookup; a C loop or an inlined 16-slot walk inside craba6 trips the
 * 6.12 verifier. Keep the walk in a noinline subprogram so parse6/NAT
 * and the 128-bit compares are verified apart. BPF-to-BPF calls take at
 * most five registers, so the tuple is packed into one stack struct. */
static __always_inline int filter_decide6(struct filter6_args *a)
{
	const struct craba_cfg *cfg;
	__u32 n;
	int act;

	if (!a || !a->cfg)
		return ACT_ALLOW;
	cfg = a->cfg;
	n = cfg->nfilter6;
	if (n > 16)
		n = 16;
#define FILTER6_TRY(i)                                        \
	do {                                                  \
		act = filter6_slot((i), n, a);                \
		if (act >= 0)                                 \
			return (((int)(i) + 1) << 8) | (act & 0xff); \
	} while (0)
	FILTER6_TRY(0);
	FILTER6_TRY(1);
	FILTER6_TRY(2);
	FILTER6_TRY(3);
	FILTER6_TRY(4);
	FILTER6_TRY(5);
	FILTER6_TRY(6);
	FILTER6_TRY(7);
	FILTER6_TRY(8);
	FILTER6_TRY(9);
	FILTER6_TRY(10);
	FILTER6_TRY(11);
	FILTER6_TRY(12);
	FILTER6_TRY(13);
	FILTER6_TRY(14);
	FILTER6_TRY(15);
#undef FILTER6_TRY
	if (a->explicit_only)
		return ACT_ALLOW;
	if (a->dir == DIR_EGRESS)
		return (cfg->flags & F_EGRESS_DENY) ? ACT_DENY : ACT_ALLOW;
	return (cfg->flags & F_INGRESS_DENY) ? ACT_DENY : ACT_ALLOW;
}

static __always_inline int v6_denied(const struct craba_cfg *cfg, struct __sk_buff *skb,
				    const __u32 src[4], const __u32 dst[4], __u16 sport,
				    __u16 dport, __u8 proto, int egress, int explicit_only)
{
	struct filter6_args a = {};

	a.cfg = cfg;
	a.skb = skb;
	__builtin_memcpy(a.src, src, 16);
	__builtin_memcpy(a.dst, dst, 16);
	a.sport = sport;
	a.dport = dport;
	a.proto = proto;
	a.dir = egress ? DIR_EGRESS : DIR_INGRESS;
	a.explicit_only = explicit_only ? 1 : 0;
	{
		struct ct6_key ck = {};
		struct ct6_val *ct;

		__builtin_memcpy(ck.src, src, 16);
		__builtin_memcpy(ck.dst, dst, 16);
		ck.sport = sport;
		ck.dport = dport;
		ck.proto = proto;
		ct = bpf_map_lookup_elem(&ct6_map, &ck);
		a.has_ct = (ct && ct->gen == cfg->gen) ? 1 : 0;
	}
	{
		int ret = filter_decide6(&a);
		int act = ret & 0xff;
		__u32 hit = (__u32)ret >> 8;

		if (hit > 0) {
			hit -= 1;
			if (act == ACT_LIMIT) {
				struct filter6_rule *r = bpf_map_lookup_elem(&filter6_map, &hit);

				if (r && limit_allow(1, hit, r->limit_interval_ns, r->limit_burst))
					act = ACT_ALLOW;
			}
			if (skb)
				rule_stat_inc(64 + hit, skb->len);
			if (skb && (act == ACT_DENY || act == ACT_REJECT || act == ACT_LIMIT))
				emit_event6(skb, hit, act, a.dir, a.src, a.dst, a.sport, a.dport,
					    a.proto);
		}
		if (act == ACT_DENY) {
			stat_inc(ST_DROP);
			return 1;
		}
		if (act == ACT_REJECT) {
			stat_inc(ST_REJECT);
			return 1;
		}
		if (act == ACT_LIMIT) {
			stat_inc(ST_LIMIT);
			return 1;
		}
	}
	return 0;
}

static __always_inline int filter_slot(__u32 i, __u32 n, const struct tuple *t, __u8 dir,
				       struct __sk_buff *skb, int has_ct)
{
	struct filter_rule *r;

	if (i >= n)
		return -1;
	r = bpf_map_lookup_elem(&filter_map, &i);
	if (!r)
		return -1;
	if (filter_hit(r, t, dir, skb->mark, skb->ingress_ifindex, has_ct)) {
		if (r->action == ACT_MARK) {
			apply_set_mark(skb, r->set_mark, r->set_mask);
			return ACT_ALLOW;
		}
		return r->action;
	}
	return -1;
}

/* Walk slots by constant index. A C loop trips the 6.12 verifier
 * ("infinite loop detected") even with a 64-iteration bound. */
static __always_inline int filter_decide(const struct craba_cfg *cfg, const struct tuple *t,
					 __u8 dir, struct __sk_buff *skb, int explicit_only,
					 int has_ct)
{
	__u32 n = cfg->nfilter;
	int act;

	if (n > 64)
		n = 64;
#define FILTER_TRY(i)                                        \
	do {                                                 \
		act = filter_slot((i), n, t, dir, skb, has_ct); \
		if (act >= 0)                                \
			return (((int)(i) + 1) << 8) | (act & 0xff); \
	} while (0)
	FILTER_TRY(0);
	FILTER_TRY(1);
	FILTER_TRY(2);
	FILTER_TRY(3);
	FILTER_TRY(4);
	FILTER_TRY(5);
	FILTER_TRY(6);
	FILTER_TRY(7);
	FILTER_TRY(8);
	FILTER_TRY(9);
	FILTER_TRY(10);
	FILTER_TRY(11);
	FILTER_TRY(12);
	FILTER_TRY(13);
	FILTER_TRY(14);
	FILTER_TRY(15);
	FILTER_TRY(16);
	FILTER_TRY(17);
	FILTER_TRY(18);
	FILTER_TRY(19);
	FILTER_TRY(20);
	FILTER_TRY(21);
	FILTER_TRY(22);
	FILTER_TRY(23);
	FILTER_TRY(24);
	FILTER_TRY(25);
	FILTER_TRY(26);
	FILTER_TRY(27);
	FILTER_TRY(28);
	FILTER_TRY(29);
	FILTER_TRY(30);
	FILTER_TRY(31);
	FILTER_TRY(32);
	FILTER_TRY(33);
	FILTER_TRY(34);
	FILTER_TRY(35);
	FILTER_TRY(36);
	FILTER_TRY(37);
	FILTER_TRY(38);
	FILTER_TRY(39);
	FILTER_TRY(40);
	FILTER_TRY(41);
	FILTER_TRY(42);
	FILTER_TRY(43);
	FILTER_TRY(44);
	FILTER_TRY(45);
	FILTER_TRY(46);
	FILTER_TRY(47);
	FILTER_TRY(48);
	FILTER_TRY(49);
	FILTER_TRY(50);
	FILTER_TRY(51);
	FILTER_TRY(52);
	FILTER_TRY(53);
	FILTER_TRY(54);
	FILTER_TRY(55);
	FILTER_TRY(56);
	FILTER_TRY(57);
	FILTER_TRY(58);
	FILTER_TRY(59);
	FILTER_TRY(60);
	FILTER_TRY(61);
	FILTER_TRY(62);
	FILTER_TRY(63);
#undef FILTER_TRY
	if (explicit_only)
		return ACT_ALLOW;
	if (dir == DIR_EGRESS)
		return (cfg->flags & F_EGRESS_DENY) ? ACT_DENY : ACT_ALLOW;
	return (cfg->flags & F_INGRESS_DENY) ? ACT_DENY : ACT_ALLOW;
}

static __always_inline int filter_drop(struct __sk_buff *skb, const struct craba_cfg *cfg,
				       const struct tuple *t, __u8 dir, int explicit_only,
				       int has_ct)
{
	int ret = filter_decide(cfg, t, dir, skb, explicit_only, has_ct);
	int act = ret & 0xff;
	__u32 hit = (__u32)ret >> 8;

	if (hit > 0) {
		hit -= 1;
		if (act == ACT_LIMIT) {
			struct filter_rule *r = bpf_map_lookup_elem(&filter_map, &hit);

			if (r && limit_allow(0, hit, r->limit_interval_ns, r->limit_burst))
				act = ACT_ALLOW;
		}
		rule_stat_inc(hit, skb->len);
		if (act == ACT_DENY || act == ACT_REJECT || act == ACT_LIMIT)
			emit_event4(skb, hit, act, dir, t);
	}
	if (act == ACT_DENY) {
		stat_inc(ST_DROP);
		return 1;
	}
	if (act == ACT_REJECT) {
		stat_inc(ST_REJECT);
		return 1;
	}
	if (act == ACT_LIMIT) {
		stat_inc(ST_LIMIT);
		return 1;
	}
	return 0;
}

static __always_inline int parse4(struct __sk_buff *skb, __u32 l3, struct tuple *t)
{
	__u8 ver_ihl = 0, proto = 0;
	__u16 frag = 0, ip_id = 0;
	__u32 ihl, fhost;

	__builtin_memset(t, 0, sizeof(*t));
	if (bpf_skb_load_bytes(skb, l3, &ver_ihl, 1) < 0)
		return -1;
	if ((ver_ihl >> 4) != 4)
		return 1;
	ihl = (__u32)(ver_ihl & 0x0f) * 4;
	if (ihl < 20 || ihl > 60)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 4, &ip_id, 2) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 6, &frag, 2) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 9, &proto, 1) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 12, &t->src, 4) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 16, &t->dst, 4) < 0)
		return -1;
	t->proto = proto;
	t->ipver = 4;
	t->l3 = l3;
	t->l4 = l3 + ihl;
	t->ip_id = ip_id;
	fhost = bpf_ntohs(frag);
	t->frag_more = (fhost & 0x2000) ? 1 : 0;
	t->frag_off = fhost & 0x1fff;
	if (t->frag_off) {
		struct frag_key fk = {};
		struct frag_val *fv;

		fk.src = t->src;
		fk.dst = t->dst;
		fk.id = t->ip_id;
		fk.proto = proto;
		fv = bpf_map_lookup_elem(&frag_map, &fk);
		if (!fv)
			return -3;
		t->sport = fv->sport;
		t->dport = fv->dport;
		t->l4 = 0;
		return 0;
	}
	if (proto != CRABA_TCP && proto != CRABA_UDP && proto != CRABA_ICMP)
		return -2;
	if (skb->len < t->l4 + 8)
		return -1;
	if (proto == CRABA_ICMP) {
		__u8 type = 0;
		__u16 id = 0;

		if (bpf_skb_load_bytes(skb, t->l4, &type, 1) < 0)
			return -1;
		if (bpf_skb_load_bytes(skb, t->l4 + 4, &id, 2) < 0)
			return -1;
		t->icmp_type = type;
		t->sport = id;
		t->dport = id;
	} else {
		if (bpf_skb_load_bytes(skb, t->l4, &t->sport, 2) < 0)
			return -1;
		if (bpf_skb_load_bytes(skb, t->l4 + 2, &t->dport, 2) < 0)
			return -1;
	}
	if (t->frag_more) {
		struct frag_key fk = {};
		struct frag_val fv = {};

		fk.src = t->src;
		fk.dst = t->dst;
		fk.id = t->ip_id;
		fk.proto = proto;
		fv.sport = t->sport;
		fv.dport = t->dport;
		bpf_map_update_elem(&frag_map, &fk, &fv, BPF_ANY);
	}
	return 0;
}

static __always_inline __u32 l4_flags(const struct tuple *t, int pseudo)
{
	__u32 flags = pseudo ? BPF_F_PSEUDO_HDR : 0;

	if (t->proto == CRABA_UDP)
		flags |= BPF_F_MARK_MANGLED_0;
	return flags;
}

static __always_inline int fix_l4_ip(struct __sk_buff *skb, struct tuple *t, __u32 old_ip, __u32 new_ip)
{
	__u32 off;

	if (t->l4 == 0 || t->proto == CRABA_ICMP)
		return 0;
	if (t->proto == CRABA_TCP && skb->len < t->l4 + 18)
		return 0;
	if (t->proto == CRABA_UDP && skb->len < t->l4 + 8)
		return 0;
	off = t->l4 + (t->proto == CRABA_TCP ? 16 : 6);
	return bpf_l4_csum_replace(skb, off, old_ip, new_ip, l4_flags(t, 1) | 4);
}

static __always_inline int fix_l4_port(struct __sk_buff *skb, struct tuple *t, __u16 old_p, __u16 new_p)
{
	__u32 off;

	if (old_p == new_p || t->l4 == 0)
		return 0;
	if (t->proto == CRABA_ICMP) {
		if (bpf_l4_csum_replace(skb, t->l4 + 2, old_p, new_p, 2) < 0)
			return -1;
		return bpf_skb_store_bytes(skb, t->l4 + 4, &new_p, 2, 0);
	}
	if (t->proto == CRABA_TCP && skb->len < t->l4 + 18)
		return 0;
	if (t->proto == CRABA_UDP && skb->len < t->l4 + 8)
		return 0;
	off = t->l4 + (t->proto == CRABA_TCP ? 16 : 6);
	return bpf_l4_csum_replace(skb, off, old_p, new_p, l4_flags(t, 0) | 2);
}

static __always_inline int apply(struct __sk_buff *skb, struct tuple *t, const struct ct_val *v)
{
	if (v->do_src && v->new_src != t->src) {
		if (bpf_l3_csum_replace(skb, t->l3 + 10, t->src, v->new_src, 4) < 0)
			return -1;
		if (fix_l4_ip(skb, t, t->src, v->new_src) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, t->l3 + 12, &v->new_src, 4, 0) < 0)
			return -1;
		t->src = v->new_src;
	}
	if (v->do_dst && v->new_dst != t->dst) {
		if (bpf_l3_csum_replace(skb, t->l3 + 10, t->dst, v->new_dst, 4) < 0)
			return -1;
		if (fix_l4_ip(skb, t, t->dst, v->new_dst) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, t->l3 + 16, &v->new_dst, 4, 0) < 0)
			return -1;
		t->dst = v->new_dst;
	}
	if (t->l4 == 0)
		return 0;
	if (t->proto == CRABA_ICMP) {
		__u16 new_id = t->sport;

		if (v->do_src && v->new_sport != t->sport)
			new_id = v->new_sport;
		else if (v->do_dst && v->new_dport != t->dport)
			new_id = v->new_dport;
		if (new_id != t->sport) {
			if (fix_l4_port(skb, t, t->sport, new_id) < 0)
				return -1;
			t->sport = new_id;
			t->dport = new_id;
		}
		return 0;
	}
	if (v->do_src && v->new_sport != t->sport) {
		if (fix_l4_port(skb, t, t->sport, v->new_sport) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, t->l4, &v->new_sport, 2, 0) < 0)
			return -1;
		t->sport = v->new_sport;
	}
	if (v->do_dst && v->new_dport != t->dport) {
		if (fix_l4_port(skb, t, t->dport, v->new_dport) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, t->l4 + 2, &v->new_dport, 2, 0) < 0)
			return -1;
		t->dport = v->new_dport;
	}
	return 0;
}

static __always_inline void fill_key(struct ct_key *key, const struct tuple *t)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->src = t->src;
	key->dst = t->dst;
	key->sport = t->sport;
	key->dport = t->dport;
	key->proto = t->proto;
}

static __always_inline __u16 pick_icmp_id(const struct tuple *t, __u32 ext_ip, __u32 gen)
{
	__u16 base = bpf_ntohs(t->sport);
	int i;

	/* cilium snat_v4_new_mapping: walk consecutive ids from the original. */
#pragma unroll
	for (i = 0; i < 16; i++) {
		struct ct_key rev = {};
		struct ct_val *v;
		__u16 id = bpf_htons(base + (__u16)i);

		if (id == 0)
			id = bpf_htons(1);
		rev.src = t->dst;
		rev.dst = ext_ip;
		rev.sport = id;
		rev.dport = id;
		rev.proto = CRABA_ICMP;
		v = bpf_map_lookup_elem(&ct_map, &rev);
		if (!v || v->gen != gen || (v->do_dst && v->new_dst == t->src && v->new_dport == t->sport))
			return id;
	}
	return t->sport;
}

static __always_inline __u16 pick_icmp6_id(const __u32 src[4], const __u32 dst[4], const __u32 ext[4],
					  __u16 orig, __u32 gen)
{
	__u16 base = bpf_ntohs(orig);
	int i;

#pragma unroll
	for (i = 0; i < 16; i++) {
		struct ct6_key rev = {};
		struct ct6_val *v;
		__u16 id = bpf_htons(base + (__u16)i);

		if (id == 0)
			id = bpf_htons(1);
		__builtin_memcpy(rev.src, dst, 16);
		__builtin_memcpy(rev.dst, ext, 16);
		rev.sport = id;
		rev.dport = id;
		rev.proto = CRABA_ICMP6;
		v = bpf_map_lookup_elem(&ct6_map, &rev);
		if (!v || v->gen != gen || (v->do_dst && ip6_eq(v->new_dst, src) && v->new_dport == orig))
			return id;
	}
	return orig;
}

static __always_inline int tcp_syn_off(struct __sk_buff *skb, __u32 l4, __u8 proto)
{
	__u8 flags = 0;

	if (proto != CRABA_TCP || l4 == 0)
		return 0;
	if (bpf_skb_load_bytes(skb, l4 + 13, &flags, 1) < 0)
		return 0;
	return (flags & 0x02) && !(flags & 0x10);
}

static __always_inline int tcp_syn(struct __sk_buff *skb, const struct tuple *t)
{
	return tcp_syn_off(skb, t->l4, t->proto);
}

static __always_inline int is_forwarded(struct __sk_buff *skb, const struct tuple *t)
{
	struct bpf_fib_lookup fib;
	int rc;

	if (skb->ingress_ifindex == 0)
		return 0;
	__builtin_memset(&fib, 0, sizeof(fib));
	fib.family = 2;
	fib.l4_protocol = t->proto;
	fib.sport = t->sport;
	fib.dport = t->dport;
	fib.tot_len = (__u16)skb->len;
	fib.ifindex = skb->ifindex;
	fib.ipv4_src = t->src;
	fib.ipv4_dst = t->dst;
	rc = bpf_fib_lookup(skb, &fib, sizeof(fib), 0);
	if (rc == BPF_FIB_LKUP_RET_NOT_FWDED)
		return 0;
	return 1;
}

/* cilium snat_v4_nat default is NAT_PUNT_TO_STACK; landscape skips unknown L4.
 * honk fail-closed: when masquerade is required, drop so private sources never leak. */
static __always_inline int drop_unknown4(struct __sk_buff *skb, const struct craba_cfg *cfg,
					 const struct tuple *t, int egress)
{
	if (egress) {
		if (cfg->flags & F_EGRESS_DENY) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		if (is_forwarded(skb, t) && want_snat(cfg, t, skb->ingress_ifindex) &&
		    t->src != cfg->ext_ip) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		return TC_ACT_OK;
	}
	if ((cfg->flags & F_INGRESS_DENY) && t->dst == cfg->ext_ip) {
		stat_inc(ST_DROP);
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

static __always_inline int is_local_dest(struct __sk_buff *skb, const struct tuple *t, __u32 ext_ip)
{
	struct bpf_fib_lookup fib;
	int rc;

	if (t->dst == ext_ip)
		return 1;
	__builtin_memset(&fib, 0, sizeof(fib));
	fib.family = 2;
	fib.l4_protocol = t->proto;
	fib.sport = t->sport;
	fib.dport = t->dport;
	fib.tot_len = (__u16)skb->len;
	fib.ifindex = skb->ifindex;
	fib.ipv4_src = t->src;
	fib.ipv4_dst = t->dst;
	rc = bpf_fib_lookup(skb, &fib, sizeof(fib), 0);
	return rc == BPF_FIB_LKUP_RET_NOT_FWDED;
}

static __always_inline int is_local_dest6(struct __sk_buff *skb, const __u32 src[4],
					 const __u32 dst[4], const __u32 ext[4])
{
	struct bpf_fib_lookup fib;
	int rc;

	if (ip6_eq(dst, ext))
		return 1;
	__builtin_memset(&fib, 0, sizeof(fib));
	fib.family = AF_INET6;
	fib.ifindex = skb->ifindex;
	__builtin_memcpy(fib.ipv6_src, src, 16);
	__builtin_memcpy(fib.ipv6_dst, dst, 16);
	rc = bpf_fib_lookup(skb, &fib, sizeof(fib), 0);
	return rc == BPF_FIB_LKUP_RET_NOT_FWDED;
}

static __always_inline int dnat_src_ok(const struct dnat_val *dv, __u32 src)
{
	int i;

	if (dv->nfrom == 0)
		return 1;
#pragma unroll
	for (i = 0; i < 4; i++) {
		if (i >= dv->nfrom)
			break;
		if ((src & dv->from_mask[i]) == dv->from_net[i])
			return 1;
	}
	return 0;
}

static __always_inline int dnat6_src_ok(const struct dnat6_val *dv, const __u32 src[4])
{
	int i;

	if (dv->nfrom == 0)
		return 1;
#pragma unroll
	for (i = 0; i < 4; i++) {
		const __u32 *net;
		const __u32 *mask;

		if (i >= dv->nfrom)
			break;
		net = &dv->from_net[i * 4];
		mask = &dv->from_mask[i * 4];
		if ((src[0] & mask[0]) == net[0] && (src[1] & mask[1]) == net[1] &&
		    (src[2] & mask[2]) == net[2] && (src[3] & mask[3]) == net[3])
			return 1;
	}
	return 0;
}

static __always_inline int rewrite_icmp_error(struct __sk_buff *skb, struct tuple *outer,
					      const struct craba_cfg *cfg, int egress)
{
	struct tuple inner;
	struct ct_key key;
	struct ct_val *found;
	__u32 inner_l3;
	int rc;
	int inner_has_l4_csum = 0;

	if (outer->icmp_type != 3 && outer->icmp_type != 11 && outer->icmp_type != 12)
		return 0;
	inner_l3 = outer->l4 + 8;
	rc = parse4(skb, inner_l3, &inner);
	if (rc != 0)
		return 0;
	/* Inner is the wire (post-NAT) copy. Swap to the reverse CT key. */
	__builtin_memset(&key, 0, sizeof(key));
	key.src = inner.dst;
	key.dst = inner.src;
	key.sport = inner.dport;
	key.dport = inner.sport;
	key.proto = inner.proto;
	found = bpf_map_lookup_elem(&ct_map, &key);
	if (!found || found->gen != cfg->gen)
		return 0;
	/* ICMPv4 checksum covers the embedded packet. Use the same
	 * cancellation rules as cilium snat_v4_calc_icmp_error_csum_diff:
	 * with an embedded L4 checksum only the address delta survives;
	 * without one only the port delta survives.
	 */
	if (inner.l4 && inner.proto == CRABA_UDP) {
		__be16 ucsum = 0;

		if (bpf_skb_load_bytes(skb, inner.l4 + 6, &ucsum, 2) < 0)
			return 0;
		inner_has_l4_csum = ucsum != 0;
	} else if (inner.l4 && inner.proto == CRABA_TCP) {
		inner_has_l4_csum = skb->len > inner.l3 &&
			(skb->len - inner.l3) >= (inner.l4 - inner.l3) + 18;
	}
	if (found->do_dst) {
		if (inner.proto != CRABA_ICMP && inner_has_l4_csum &&
		    inner.src != found->new_dst &&
		    bpf_l4_csum_replace(skb, outer->l4 + 2, inner.src,
					found->new_dst, 4) < 0)
			return -1;
		if (bpf_l3_csum_replace(skb, inner.l3 + 10, inner.src, found->new_dst, 4) < 0)
			return -1;
		if (fix_l4_ip(skb, &inner, inner.src, found->new_dst) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, inner.l3 + 12, &found->new_dst, 4, 0) < 0)
			return -1;
		if (inner.l4 && found->new_dport && found->new_dport != inner.sport) {
			if (inner.proto != CRABA_ICMP && !inner_has_l4_csum &&
			    bpf_l4_csum_replace(skb, outer->l4 + 2, inner.sport,
						found->new_dport, 2) < 0)
				return -1;
			if (fix_l4_port(skb, &inner, inner.sport, found->new_dport) < 0)
				return -1;
			if (inner.proto != CRABA_ICMP &&
			    bpf_skb_store_bytes(skb, inner.l4, &found->new_dport, 2, 0) < 0)
				return -1;
		}
		if (!egress && found->new_dst != outer->dst) {
			if (bpf_l3_csum_replace(skb, outer->l3 + 10, outer->dst, found->new_dst, 4) < 0)
				return -1;
			if (bpf_skb_store_bytes(skb, outer->l3 + 16, &found->new_dst, 4, 0) < 0)
				return -1;
			outer->dst = found->new_dst;
		}
		if (egress && cfg->ext_ip && outer->src != cfg->ext_ip) {
			if (bpf_l3_csum_replace(skb, outer->l3 + 10, outer->src, cfg->ext_ip, 4) < 0)
				return -1;
			if (bpf_skb_store_bytes(skb, outer->l3 + 12, &cfg->ext_ip, 4, 0) < 0)
				return -1;
			outer->src = cfg->ext_ip;
		}
	}
	if (found->do_src) {
		if (inner.proto != CRABA_ICMP && inner_has_l4_csum &&
		    inner.dst != found->new_src &&
		    bpf_l4_csum_replace(skb, outer->l4 + 2, inner.dst,
					found->new_src, 4) < 0)
			return -1;
		if (bpf_l3_csum_replace(skb, inner.l3 + 10, inner.dst, found->new_src, 4) < 0)
			return -1;
		if (fix_l4_ip(skb, &inner, inner.dst, found->new_src) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, inner.l3 + 16, &found->new_src, 4, 0) < 0)
			return -1;
		if (inner.l4 && found->new_sport && found->new_sport != inner.dport) {
			if (inner.proto != CRABA_ICMP && !inner_has_l4_csum &&
			    bpf_l4_csum_replace(skb, outer->l4 + 2, inner.dport,
						found->new_sport, 2) < 0)
				return -1;
			if (fix_l4_port(skb, &inner, inner.dport, found->new_sport) < 0)
				return -1;
			if (inner.proto != CRABA_ICMP &&
			    bpf_skb_store_bytes(skb, inner.l4 + 2, &found->new_sport, 2, 0) < 0)
				return -1;
		}
	}
	stat_inc(ST_ICMPERR);
	return 1;
}

static __always_inline int install_pair(struct ct_key *fwd_key, struct ct_val *fwd, struct ct_key *rev_key,
					struct ct_val *rev)
{
	/* Reverse entries of a SYN must use the short timeout too. */
	rev->flags = fwd->flags;
	fwd->last_seen = bpf_ktime_get_ns();
	rev->last_seen = fwd->last_seen;
	if (bpf_map_update_elem(&ct_map, fwd_key, fwd, BPF_ANY) < 0)
		return -1;
	if (bpf_map_update_elem(&ct_map, rev_key, rev, BPF_ANY) < 0)
		return -1;
	return 0;
}

static __always_inline int craba_egress(struct __sk_buff *skb, __u32 family)
{
	struct tuple t;
	struct ct_key key;
	struct ct_val *found;
	struct craba_cfg *cfg;
	struct ct_val fwd;
	struct ct_val back;
	struct ct_key rev;
	__u32 l3;
	int rc;
	__u16 ext_id;

	cfg = load_cfg();
	if (!cfg || cfg->ext_ip == 0)
		return TC_ACT_OK;
	l3 = l3_offset(skb, family);
	if (family == 0 && cfg->l3_off != 0)
		return TC_ACT_OK;
	if (family != 0 && cfg->l3_off == 0)
		return TC_ACT_OK;
	rc = parse4(skb, l3, &t);
	if (rc == 1)
		return TC_ACT_OK;
	if (rc == -2)
		return drop_unknown4(skb, cfg, &t, 1);
	if (rc < 0 && rc != -3)
		return TC_ACT_OK;

	fill_key(&key, &t);
	found = rc == -3 ? NULL : bpf_map_lookup_elem(&ct_map, &key);
	{
		int has_ct = found && found->gen == cfg->gen;

	/* honk applies routing (block / direct(mark:)) on every packet so
	 * skb->mark is visible to ip rule fwmark and intercept is not
	 * skipped after conntrack. Host-originated traffic only matches
	 * explicit rules. A fragment-cache miss has no L4 header, so it
	 * shares this filter check and then fails closed when masquerade
	 * would have rewritten it. */
	{
		int forwarded = is_forwarded(skb, &t);

		if (filter_drop(skb, cfg, &t, DIR_EGRESS, !forwarded, has_ct))
			return TC_ACT_SHOT;
		if (rc == -3) {
			stat_inc(ST_FRAG);
			if (forwarded && want_snat(cfg, &t, skb->ingress_ifindex) &&
			    t.src != cfg->ext_ip) {
				stat_inc(ST_DROP);
				return TC_ACT_SHOT;
			}
			return TC_ACT_OK;
		}
		if (found && found->gen == cfg->gen) {
			touch(found);
			if ((found->flags & CT_SYN) && t.proto == CRABA_TCP && !tcp_syn(skb, &t))
				found->flags &= (__u8)~CT_SYN;
			if (apply(skb, &t, found) < 0) {
				stat_inc(ST_ERR);
				return TC_ACT_SHOT;
			}
			if (t.frag_off)
				stat_inc(ST_FRAG);
			if (found->do_src)
				stat_inc(ST_SNAT);
			else
				stat_inc(ST_REV);
			return TC_ACT_OK;
		}
		if (!forwarded)
			return TC_ACT_OK;
	}
	}

	if (t.proto == CRABA_ICMP && t.icmp_type != 8) {
		if (rewrite_icmp_error(skb, &t, cfg, 1) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
	}

	if (!want_snat(cfg, &t, skb->ingress_ifindex))
		return TC_ACT_OK;
	if (t.src == cfg->ext_ip)
		return TC_ACT_OK;
	if (t.proto == CRABA_ICMP && t.icmp_type != 8) {
		__builtin_memset(&fwd, 0, sizeof(fwd));
		fwd.do_src = 1;
		fwd.new_src = cfg->ext_ip;
		fwd.new_dst = t.dst;
		fwd.new_sport = t.sport;
		fwd.new_dport = t.dport;
		fwd.gen = cfg->gen;
		if (apply(skb, &t, &fwd) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		stat_inc(ST_SNAT);
		return TC_ACT_OK;
	}
	ext_id = t.sport;
	if (t.proto == CRABA_ICMP)
		ext_id = pick_icmp_id(&t, cfg->ext_ip, cfg->gen);

	__builtin_memset(&fwd, 0, sizeof(fwd));
	fwd.do_src = 1;
	fwd.new_src = cfg->ext_ip;
	fwd.new_dst = t.dst;
	fwd.new_sport = ext_id;
	fwd.new_dport = t.dport;
	fwd.gen = cfg->gen;
	if (tcp_syn(skb, &t))
		fwd.flags = CT_SYN;

	__builtin_memset(&rev, 0, sizeof(rev));
	rev.src = t.dst;
	rev.dst = cfg->ext_ip;
	rev.sport = t.proto == CRABA_ICMP ? ext_id : t.dport;
	rev.dport = ext_id;
	rev.proto = t.proto;

	__builtin_memset(&back, 0, sizeof(back));
	back.do_dst = 1;
	back.new_src = t.dst;
	back.new_dst = t.src;
	back.new_sport = t.dport;
	back.new_dport = t.sport;
	back.gen = cfg->gen;

	if (install_pair(&key, &fwd, &rev, &back) < 0)
		return TC_ACT_OK;
	if (apply(skb, &t, &fwd) < 0) {
		stat_inc(ST_ERR);
		return TC_ACT_SHOT;
	}
	if (t.frag_off || t.frag_more)
		stat_inc(ST_FRAG);
	stat_inc(ST_SNAT);
	return TC_ACT_OK;
}

static __always_inline int craba_ingress(struct __sk_buff *skb, __u32 family)
{
	struct tuple t;
	struct ct_key key;
	struct ct_val *found;
	struct craba_cfg *cfg;
	struct dnat_key dk;
	struct dnat_val *dv;
	struct ct_val fwd;
	struct ct_val back;
	struct ct_key rev;
	__u32 l3;
	int rc;

	cfg = load_cfg();
	if (!cfg || cfg->ext_ip == 0)
		return TC_ACT_OK;
	l3 = l3_offset(skb, family);
	if (family == 0 && cfg->l3_off != 0)
		return TC_ACT_OK;
	if (family != 0 && cfg->l3_off == 0)
		return TC_ACT_OK;
	rc = parse4(skb, l3, &t);
	if (rc == 1)
		return TC_ACT_OK;
	if (rc == -2)
		return drop_unknown4(skb, cfg, &t, 0);
	if (rc < 0 && rc != -3)
		return TC_ACT_OK;

	fill_key(&key, &t);
	found = rc == -3 ? NULL : bpf_map_lookup_elem(&ct_map, &key);
	{
		int has_ct = found && found->gen == cfg->gen;

	/* dest==ext_ip (SSH, DNAT, reverse SNAT) only matches explicit
	 * rules so default ingress deny still leaves host services up.
	 * Fragment-cache misses share that check, then pass: ingress
	 * cannot DNAT without ports, and the host still needs its own
	 * fragments. */
	if (filter_drop(skb, cfg, &t, DIR_INGRESS,
			is_local_dest(skb, &t, cfg->ext_ip) || t.dst == cfg->ext_ip, has_ct))
		return TC_ACT_SHOT;
	if (rc == -3) {
		stat_inc(ST_FRAG);
		return TC_ACT_OK;
	}
	if (found && found->gen == cfg->gen) {
		touch(found);
		if ((found->flags & CT_SYN) && t.proto == CRABA_TCP && !tcp_syn(skb, &t))
			found->flags &= (__u8)~CT_SYN;
		if (apply(skb, &t, found) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		if (t.frag_off)
			stat_inc(ST_FRAG);
		stat_inc(ST_REV);
		return TC_ACT_OK;
	}

	if (t.proto == CRABA_ICMP && t.icmp_type != 8) {
		if (rewrite_icmp_error(skb, &t, cfg, 0) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
	}

	__builtin_memset(&dk, 0, sizeof(dk));
	dk.proto = t.proto;
	dk.port = t.dport;
	dv = NULL;
	if (t.dst == cfg->ext_ip && t.proto != CRABA_ICMP)
		dv = bpf_map_lookup_elem(&dnat_map, &dk);
	if (dv) {
		if (!dnat_src_ok(dv, t.src)) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		__builtin_memset(&fwd, 0, sizeof(fwd));
		fwd.do_dst = 1;
		fwd.new_src = t.src;
		fwd.new_dst = dv->ip;
		fwd.new_sport = t.sport;
		fwd.new_dport = dv->port;
		fwd.gen = cfg->gen;
		if (tcp_syn(skb, &t))
			fwd.flags = CT_SYN;

		if (cfg->flags & F_HAIRPIN) {
			__u32 self_ip = cfg->self_ip ? cfg->self_ip : cfg->ext_ip;
			__u32 orig_src = t.src;
			__u16 orig_sport = t.sport;
			__u16 orig_dport = t.dport;

			/* ingress: DNAT only so the source stays non-local */
			__builtin_memset(&rev, 0, sizeof(rev));
			rev.src = dv->ip;
			rev.dst = self_ip;
			rev.sport = dv->port;
			rev.dport = orig_sport;
			rev.proto = t.proto;
			__builtin_memset(&back, 0, sizeof(back));
			back.do_dst = 1;
			back.new_src = dv->ip;
			back.new_dst = orig_src;
			back.new_sport = dv->port;
			back.new_dport = orig_sport;
			back.gen = cfg->gen;
			if (install_pair(&key, &fwd, &rev, &back) < 0)
				return TC_ACT_OK;
			if (apply(skb, &t, &fwd) < 0) {
				stat_inc(ST_ERR);
				return TC_ACT_SHOT;
			}

			/* egress: SNAT to the LAN address; reverse un-DNATs to ext_ip */
			__builtin_memset(&key, 0, sizeof(key));
			key.src = orig_src;
			key.dst = dv->ip;
			key.sport = orig_sport;
			key.dport = dv->port;
			key.proto = t.proto;
			__builtin_memset(&fwd, 0, sizeof(fwd));
			fwd.do_src = 1;
			fwd.new_src = self_ip;
			fwd.new_dst = dv->ip;
			fwd.new_sport = orig_sport;
			fwd.new_dport = dv->port;
			fwd.gen = cfg->gen;
			if (tcp_syn(skb, &t))
				fwd.flags = CT_SYN;
			__builtin_memset(&rev, 0, sizeof(rev));
			rev.src = dv->ip;
			rev.dst = orig_src;
			rev.sport = dv->port;
			rev.dport = orig_sport;
			rev.proto = t.proto;
			__builtin_memset(&back, 0, sizeof(back));
			back.do_src = 1;
			back.new_src = cfg->ext_ip;
			back.new_dst = orig_src;
			back.new_sport = orig_dport;
			back.new_dport = orig_sport;
			back.gen = cfg->gen;
			if (install_pair(&key, &fwd, &rev, &back) < 0)
				return TC_ACT_OK;
			stat_inc(ST_HAIRPIN);
			return TC_ACT_OK;
		}

		__builtin_memset(&rev, 0, sizeof(rev));
		rev.src = dv->ip;
		rev.dst = t.src;
		rev.sport = dv->port;
		rev.dport = t.sport;
		rev.proto = t.proto;

		__builtin_memset(&back, 0, sizeof(back));
		back.do_src = 1;
		back.new_src = cfg->ext_ip;
		back.new_dst = t.src;
		back.new_sport = t.dport;
		back.new_dport = t.sport;
		back.gen = cfg->gen;

		if (install_pair(&key, &fwd, &rev, &back) < 0)
			return TC_ACT_OK;
		if (apply(skb, &t, &fwd) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		stat_inc(ST_DNAT);
		return TC_ACT_OK;
	}

	if (is_local_dest(skb, &t, cfg->ext_ip))
		return TC_ACT_OK;
	return TC_ACT_OK;
	}
}

static __always_inline int ip6_nonzero(const __u32 *ip)
{
	return ip[0] | ip[1] | ip[2] | ip[3];
}

static __always_inline int parse6_ports(struct __sk_buff *skb, __u32 l4, __u8 proto,
					__u16 *sport, __u16 *dport)
{
	__u8 type = 0;
	__u16 id = 0;

	if (proto == CRABA_TCP || proto == CRABA_UDP) {
		if (bpf_skb_load_bytes(skb, l4, sport, 2) < 0)
			return -1;
		if (bpf_skb_load_bytes(skb, l4 + 2, dport, 2) < 0)
			return -1;
		return 0;
	}
	if (proto == CRABA_ICMP6) {
		if (bpf_skb_load_bytes(skb, l4, &type, 1) < 0)
			return -1;
		if (type == 128 || type == 129) {
			if (bpf_skb_load_bytes(skb, l4 + 4, &id, 2) < 0)
				return -1;
			*sport = id;
			*dport = id;
			return 0;
		}
		if (type == 1 || type == 2 || type == 3 || type == 4)
			return -4;
		return -2;
	}
	return -2;
}

/* Walk at most IPV6_MAX_HEADERS like cilium ipv6_hdrlen_offset / landscape ip6_scan_ext. */
static __always_inline int parse6(struct __sk_buff *skb, __u32 l3, __u32 src[4], __u32 dst[4],
				  __u16 *sport, __u16 *dport, __u8 *proto, __u32 *l4_off)
{
	__u8 ver = 0, nxt = 0, frag_proto = 0;
	__u32 off;
	__u32 frag_id = 0;
	int i, seen_frag = 0, later_frag = 0;

	*sport = 0;
	*dport = 0;
	if (bpf_skb_load_bytes(skb, l3, &ver, 1) < 0)
		return -1;
	if ((ver >> 4) != 6)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 6, &nxt, 1) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 8, src, 16) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 24, dst, 16) < 0)
		return -1;
	off = l3 + 40;

#pragma unroll
	for (i = 0; i < IPV6_MAX_HEADERS; i++) {
		__u8 ext[2];
		__u16 foff = 0;

		if (nxt == CRABA_TCP || nxt == CRABA_UDP || nxt == CRABA_ICMP6)
			break;
		if (nxt == NEXTHDR_NONE || nxt == NEXTHDR_ESP)
			return -2;
		if (off > l3 + IP6_SCAN_MAX_OFFSET)
			return -1;
		if (nxt == NEXTHDR_FRAGMENT) {
			if (seen_frag)
				return -1;
			if (bpf_skb_load_bytes(skb, off, &nxt, 1) < 0)
				return -1;
			frag_proto = nxt;
			if (bpf_skb_load_bytes(skb, off + 2, &foff, 2) < 0)
				return -1;
			if (bpf_skb_load_bytes(skb, off + 4, &frag_id, 4) < 0)
				return -1;
			off += 8;
			seen_frag = 1;
			if (bpf_ntohs(foff) & 0xfff8) {
				later_frag = 1;
				break;
			}
			continue;
		}
		if (nxt == NEXTHDR_HOP || nxt == NEXTHDR_ROUTING || nxt == NEXTHDR_DEST) {
			if (bpf_skb_load_bytes(skb, off, ext, 2) < 0)
				return -1;
			nxt = ext[0];
			off += ((__u32)ext[1] + 1) << 3;
			continue;
		}
		if (nxt == NEXTHDR_AUTH) {
			if (bpf_skb_load_bytes(skb, off, ext, 2) < 0)
				return -1;
			nxt = ext[0];
			off += ((__u32)ext[1] + 2) << 2;
			continue;
		}
		return -2;
	}

	*proto = nxt;
	if (later_frag) {
		struct frag6_key fk = {};
		struct frag6_val *fv;

		__builtin_memcpy(fk.src, src, 16);
		__builtin_memcpy(fk.dst, dst, 16);
		fk.id = frag_id;
		fk.proto = frag_proto;
		fv = bpf_map_lookup_elem(&frag6_map, &fk);
		if (!fv)
			return -3;
		*sport = fv->sport;
		*dport = fv->dport;
		*proto = fv->proto;
		*l4_off = 0;
		return 0;
	}
	if (nxt != CRABA_TCP && nxt != CRABA_UDP && nxt != CRABA_ICMP6)
		return -2;
	*l4_off = off;
	{
		int rc = parse6_ports(skb, off, nxt, sport, dport);

		if (rc < 0)
			return rc;
	}
	if (seen_frag) {
		struct frag6_key fk = {};
		struct frag6_val fv = {};

		__builtin_memcpy(fk.src, src, 16);
		__builtin_memcpy(fk.dst, dst, 16);
		fk.id = frag_id;
		fk.proto = frag_proto;
		fv.sport = *sport;
		fv.dport = *dport;
		fv.proto = nxt;
		bpf_map_update_elem(&frag6_map, &fk, &fv, BPF_ANY);
	}
	return 0;
}

static __always_inline int fix6_addr(struct __sk_buff *skb, __u32 csum_off, const __u32 *old,
				     const __u32 *neu, int flags);

/* landscape nat/tc_nat6.h inner_l4_checksum_offset */
static __always_inline __u32 l4_csum_off(__u8 proto, __u32 l4)
{
	if (!l4)
		return 0;
	if (proto == CRABA_TCP)
		return l4 + 16;
	if (proto == CRABA_UDP)
		return l4 + 6;
	return 0;
}

static __always_inline int rewrite_icmp6_error(struct __sk_buff *skb, __u32 l3, __u32 l4,
					       const __u32 outer_src[4], const __u32 outer_dst[4],
					       const struct craba_cfg *cfg, int egress)
{
	__u32 isrc[4], idst[4];
	__u16 isport = 0, idport = 0;
	__u8 iproto = 0;
	__u32 il4 = 0, inner_l3;
	struct ct6_key key = {};
	struct ct6_val *found;
	int rc;

	inner_l3 = l4 + 8;
	rc = parse6(skb, inner_l3, isrc, idst, &isport, &idport, &iproto, &il4);
	if (rc != 0)
		return 0;
	__builtin_memcpy(key.src, idst, 16);
	__builtin_memcpy(key.dst, isrc, 16);
	key.sport = idport;
	key.dport = isport;
	key.proto = iproto;
	found = bpf_map_lookup_elem(&ct6_map, &key);
	if (!found || found->gen != cfg->gen)
		return 0;
	{
		__u32 inner_csum = l4_csum_off(iproto, il4);
		__u32 pflags = 2;

		if (iproto == CRABA_UDP)
			pflags |= BPF_F_MARK_MANGLED_0;
		if (found->do_dst) {
			if (fix6_addr(skb, l4 + 2, isrc, found->new_dst, 0) < 0)
				return -1;
			if (inner_csum &&
			    fix6_addr(skb, inner_csum, isrc, found->new_dst, BPF_F_PSEUDO_HDR) < 0)
				return -1;
			if (bpf_skb_store_bytes(skb, inner_l3 + 8, found->new_dst, 16, 0) < 0)
				return -1;
			if (il4 && found->new_dport && found->new_dport != isport) {
				if (bpf_l4_csum_replace(skb, l4 + 2, isport, found->new_dport, 2) < 0)
					return -1;
				if (inner_csum &&
				    bpf_l4_csum_replace(skb, inner_csum, isport, found->new_dport, pflags) < 0)
					return -1;
				if (iproto == CRABA_ICMP6) {
					if (bpf_skb_store_bytes(skb, il4 + 4, &found->new_dport, 2, 0) < 0)
						return -1;
				} else if (bpf_skb_store_bytes(skb, il4, &found->new_dport, 2, 0) < 0) {
					return -1;
				}
			}
			if (!egress) {
				if (fix6_addr(skb, l4 + 2, outer_dst, found->new_dst, BPF_F_PSEUDO_HDR) < 0)
					return -1;
				if (bpf_skb_store_bytes(skb, l3 + 24, found->new_dst, 16, 0) < 0)
					return -1;
			}
			if (egress && ip6_nonzero(cfg->ext_ip6) && !ip6_eq(outer_src, cfg->ext_ip6)) {
				if (fix6_addr(skb, l4 + 2, outer_src, cfg->ext_ip6, BPF_F_PSEUDO_HDR) < 0)
					return -1;
				if (bpf_skb_store_bytes(skb, l3 + 8, cfg->ext_ip6, 16, 0) < 0)
					return -1;
			}
		}
		if (found->do_src) {
			if (fix6_addr(skb, l4 + 2, idst, found->new_src, 0) < 0)
				return -1;
			if (inner_csum &&
			    fix6_addr(skb, inner_csum, idst, found->new_src, BPF_F_PSEUDO_HDR) < 0)
				return -1;
			if (bpf_skb_store_bytes(skb, inner_l3 + 24, found->new_src, 16, 0) < 0)
				return -1;
			if (il4 && found->new_sport && found->new_sport != idport) {
				if (bpf_l4_csum_replace(skb, l4 + 2, idport, found->new_sport, 2) < 0)
					return -1;
				if (inner_csum &&
				    bpf_l4_csum_replace(skb, inner_csum, idport, found->new_sport, pflags) < 0)
					return -1;
				if (iproto != CRABA_ICMP6 &&
				    bpf_skb_store_bytes(skb, il4 + 2, &found->new_sport, 2, 0) < 0)
					return -1;
			}
		}
	}
	stat_inc(ST_ICMPERR);
	return 1;
}

static __always_inline int fix6_addr(struct __sk_buff *skb, __u32 csum_off, const __u32 *old,
				     const __u32 *neu, int flags)
{
	int i;

#pragma unroll
	for (i = 0; i < 4; i++) {
		if (old[i] == neu[i])
			continue;
		if (bpf_l4_csum_replace(skb, csum_off, old[i], neu[i], flags | 4) < 0)
			return -1;
	}
	return 0;
}

static __always_inline int apply6(struct __sk_buff *skb, __u32 l3, __u32 l4, __u8 proto, const struct ct6_val *v)
{
	__u32 csum_off = 0;
	__u32 old[4];
	__u16 old_p = 0;
	__u32 cflags = BPF_F_PSEUDO_HDR;
	__u32 pflags = 2;

	if (l4) {
		if (proto == CRABA_TCP)
			csum_off = l4 + 16;
		else if (proto == CRABA_UDP)
			csum_off = l4 + 6;
		else if (proto == CRABA_ICMP6)
			csum_off = l4 + 2;
	}
	if (proto == CRABA_UDP) {
		cflags |= BPF_F_MARK_MANGLED_0;
		pflags |= BPF_F_MARK_MANGLED_0;
	}
	if (v->do_src) {
		if (bpf_skb_load_bytes(skb, l3 + 8, old, 16) < 0)
			return -1;
		if (csum_off && fix6_addr(skb, csum_off, old, v->new_src, cflags) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, l3 + 8, v->new_src, 16, 0) < 0)
			return -1;
		if (l4 && v->new_sport) {
			if (proto == CRABA_ICMP6) {
				if (bpf_skb_load_bytes(skb, l4 + 4, &old_p, 2) < 0)
					return -1;
				if (csum_off && old_p != v->new_sport &&
				    bpf_l4_csum_replace(skb, csum_off, old_p, v->new_sport, pflags) < 0)
					return -1;
				if (bpf_skb_store_bytes(skb, l4 + 4, &v->new_sport, 2, 0) < 0)
					return -1;
			} else {
				if (bpf_skb_load_bytes(skb, l4, &old_p, 2) < 0)
					return -1;
				if (csum_off && old_p != v->new_sport &&
				    bpf_l4_csum_replace(skb, csum_off, old_p, v->new_sport, pflags) < 0)
					return -1;
				if (bpf_skb_store_bytes(skb, l4, &v->new_sport, 2, 0) < 0)
					return -1;
			}
		}
	}
	if (v->do_dst) {
		if (bpf_skb_load_bytes(skb, l3 + 24, old, 16) < 0)
			return -1;
		if (csum_off && fix6_addr(skb, csum_off, old, v->new_dst, cflags) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, l3 + 24, v->new_dst, 16, 0) < 0)
			return -1;
		if (l4 && v->new_dport) {
			if (proto == CRABA_ICMP6) {
				if (bpf_skb_load_bytes(skb, l4 + 4, &old_p, 2) < 0)
					return -1;
				if (csum_off && old_p != v->new_dport &&
				    bpf_l4_csum_replace(skb, csum_off, old_p, v->new_dport, pflags) < 0)
					return -1;
				if (bpf_skb_store_bytes(skb, l4 + 4, &v->new_dport, 2, 0) < 0)
					return -1;
			} else {
				if (bpf_skb_load_bytes(skb, l4 + 2, &old_p, 2) < 0)
					return -1;
				if (csum_off && old_p != v->new_dport &&
				    bpf_l4_csum_replace(skb, csum_off, old_p, v->new_dport, pflags) < 0)
					return -1;
				if (bpf_skb_store_bytes(skb, l4 + 2, &v->new_dport, 2, 0) < 0)
					return -1;
			}
		}
	}
	return 0;
}

/* Default policy covers forwarded packets, including ones that already
 * have conntrack. Explicit v6 [[filter]] rules run in the TCX program
 * first and own the chain tail, so do not deny again when nfilter6 != 0. */
static __always_inline int v6_policy_drop(const struct craba_cfg *cfg, struct __sk_buff *skb,
					  const __u32 src[4], const __u32 dst[4], int egress)
{
	if (cfg->nfilter6)
		return 0;
	if (egress) {
		if (skb->ingress_ifindex == 0)
			return 0;
		if (cfg->flags & F_EGRESS_DENY) {
			stat_inc(ST_DROP);
			return 1;
		}
		return 0;
	}
	if (is_local_dest6(skb, src, dst, cfg->ext_ip6))
		return 0;
	if (cfg->flags & F_INGRESS_DENY) {
		stat_inc(ST_DROP);
		return 1;
	}
	return 0;
}

static __always_inline int craba6(struct __sk_buff *skb, __u32 family, int egress)
{
	struct craba_cfg *cfg;
	struct ct6_key key = {};
	struct ct6_val *found;
	struct ct6_val fwd = {};
	struct ct6_val back = {};
	struct ct6_key rev = {};
	struct dnat_key dk = {};
	struct dnat6_val *dv;
	__u32 l3, l4 = 0, src[4], dst[4];
	__u16 sport = 0, dport = 0, orig_sport;
	__u8 proto = 0;
	int prc;

	cfg = load_cfg();
	if (!cfg || !ip6_nonzero(cfg->ext_ip6))
		return TC_ACT_OK;
	l3 = l3_offset(skb, family);
	prc = parse6(skb, l3, src, dst, &sport, &dport, &proto, &l4);
	if (prc == -3) {
		stat_inc(ST_FRAG);
		if (v6_policy_drop(cfg, skb, src, dst, egress))
			return TC_ACT_SHOT;
		if (egress && skb->ingress_ifindex != 0 &&
		    want_snat6(cfg, src, dst, skb->ingress_ifindex) && !ip6_eq(src, cfg->ext_ip6)) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		return TC_ACT_OK;
	}
	if (prc == -4) {
		int er = rewrite_icmp6_error(skb, l3, l4, src, dst, cfg, egress);

		if (er < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		if (er == 1)
			return TC_ACT_OK;
		if (egress && (cfg->flags & F_EGRESS_DENY)) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		if (!egress && is_local_dest6(skb, src, dst, cfg->ext_ip6))
			return TC_ACT_OK;
		if (!egress && (cfg->flags & F_INGRESS_DENY)) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		if (egress && want_snat6(cfg, src, dst, skb->ingress_ifindex) &&
		    !ip6_eq(src, cfg->ext_ip6)) {
			if (fix6_addr(skb, l4 + 2, src, cfg->ext_ip6, BPF_F_PSEUDO_HDR) < 0) {
				stat_inc(ST_ERR);
				return TC_ACT_SHOT;
			}
			if (bpf_skb_store_bytes(skb, l3 + 8, cfg->ext_ip6, 16, 0) < 0) {
				stat_inc(ST_ERR);
				return TC_ACT_SHOT;
			}
			stat_inc(ST_SNAT);
		}
		return TC_ACT_OK;
	}
	if (prc < 0) {
		if (prc == -2 && is_local_dest6(skb, src, dst, cfg->ext_ip6))
			return TC_ACT_OK;
		if (!egress && (cfg->flags & F_INGRESS_DENY)) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		if (egress && (cfg->flags & F_EGRESS_DENY)) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		if (prc == -2 && egress && want_snat6(cfg, src, dst, skb->ingress_ifindex) &&
		    !ip6_eq(src, cfg->ext_ip6)) {
			stat_inc(ST_DROP);
			return TC_ACT_SHOT;
		}
		return TC_ACT_OK;
	}
	__builtin_memcpy(key.src, src, 16);
	__builtin_memcpy(key.dst, dst, 16);
	key.sport = sport;
	key.dport = dport;
	key.proto = proto;
	found = bpf_map_lookup_elem(&ct6_map, &key);
	if (found && found->gen == cfg->gen) {
		if (v6_policy_drop(cfg, skb, src, dst, egress))
			return TC_ACT_SHOT;
		found->last_seen = bpf_ktime_get_ns();
		if ((found->flags & CT_SYN) && proto == CRABA_TCP && !tcp_syn_off(skb, l4, proto))
			found->flags &= (__u8)~CT_SYN;
		if (apply6(skb, l3, l4, proto, found) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		if (found->do_src)
			stat_inc(ST_SNAT);
		else
			stat_inc(ST_REV);
		return TC_ACT_OK;
	}
	if (skb->ingress_ifindex == 0)
		return TC_ACT_OK;
	if (v6_policy_drop(cfg, skb, src, dst, egress))
		return TC_ACT_SHOT;
	if (egress) {
		if (!want_snat6(cfg, src, dst, skb->ingress_ifindex))
			return TC_ACT_OK;
		orig_sport = sport;
		if (proto == CRABA_ICMP6)
			sport = pick_icmp6_id(src, dst, cfg->ext_ip6, orig_sport, cfg->gen);
		if (sport == 0)
			sport = bpf_htons(1);
		fwd.do_src = 1;
		__builtin_memcpy(fwd.new_src, cfg->ext_ip6, 16);
		__builtin_memcpy(fwd.new_dst, dst, 16);
		fwd.new_sport = sport;
		fwd.new_dport = dport;
		fwd.gen = cfg->gen;
		fwd.last_seen = bpf_ktime_get_ns();
		if (tcp_syn_off(skb, l4, proto))
			fwd.flags = CT_SYN;
		__builtin_memcpy(rev.src, dst, 16);
		__builtin_memcpy(rev.dst, cfg->ext_ip6, 16);
		rev.sport = proto == CRABA_ICMP6 ? sport : dport;
		rev.dport = sport;
		rev.proto = proto;
		back.do_dst = 1;
		__builtin_memcpy(back.new_src, dst, 16);
		__builtin_memcpy(back.new_dst, src, 16);
		back.new_sport = dport;
		back.new_dport = orig_sport;
		back.gen = cfg->gen;
		back.flags = fwd.flags;
		back.last_seen = fwd.last_seen;
		if (bpf_map_update_elem(&ct6_map, &key, &fwd, BPF_ANY) < 0)
			return TC_ACT_OK;
		if (bpf_map_update_elem(&ct6_map, &rev, &back, BPF_ANY) < 0)
			return TC_ACT_OK;
		if (apply6(skb, l3, l4, proto, &fwd) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		stat_inc(ST_SNAT);
		return TC_ACT_OK;
	}
	if (is_local_dest6(skb, src, dst, cfg->ext_ip6) && !ip6_eq(dst, cfg->ext_ip6))
		return TC_ACT_OK;
	if (!ip6_eq(dst, cfg->ext_ip6))
		return TC_ACT_OK;
	dk.proto = proto;
	dk.port = dport;
	dv = bpf_map_lookup_elem(&dnat6_map, &dk);
	if (!dv)
		return TC_ACT_OK;
	if (!dnat6_src_ok(dv, src)) {
		stat_inc(ST_DROP);
		return TC_ACT_SHOT;
	}
	fwd.do_dst = 1;
	__builtin_memcpy(fwd.new_src, src, 16);
	__builtin_memcpy(fwd.new_dst, dv->ip, 16);
	fwd.new_sport = sport;
	fwd.new_dport = dv->port;
	fwd.gen = cfg->gen;
	fwd.last_seen = bpf_ktime_get_ns();
	if (tcp_syn_off(skb, l4, proto))
		fwd.flags = CT_SYN;
	/* Same shape as v4 hairpin and Cilium's forward+reverse NAT entry:
	 * DNAT on ingress, SNAT to this NIC on egress, reverse restores the
	 * WAN address the client connected to. Addresses stay in the ct
	 * slots already on the stack. No LAN address means the reply would
	 * not come back here, so leave the packet alone. */
	if (cfg->flags & F_HAIRPIN) {
		__u16 odport = dport;

		if (!ip6_nonzero(cfg->self_ip6))
			return TC_ACT_OK;
		__builtin_memset(&rev, 0, sizeof(rev));
		__builtin_memset(&back, 0, sizeof(back));
		__builtin_memcpy(rev.src, dv->ip, 16);
		__builtin_memcpy(rev.dst, cfg->self_ip6, 16);
		rev.sport = dv->port;
		rev.dport = sport;
		rev.proto = proto;
		back.do_dst = 1;
		__builtin_memcpy(back.new_dst, src, 16);
		back.new_sport = dv->port;
		back.new_dport = sport;
		back.gen = cfg->gen;
		back.flags = fwd.flags;
		back.last_seen = fwd.last_seen;
		if (bpf_map_update_elem(&ct6_map, &key, &fwd, BPF_ANY) < 0)
			return TC_ACT_OK;
		if (bpf_map_update_elem(&ct6_map, &rev, &back, BPF_ANY) < 0)
			return TC_ACT_OK;
		if (apply6(skb, l3, l4, proto, &fwd) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}

		/* key was client -> wan:ext. Egress sees client -> server:int.
		 * rev.dst still holds the LAN address; dst is the WAN address. */
		__builtin_memcpy(key.dst, fwd.new_dst, 16);
		key.dport = fwd.new_dport;
		fwd.do_src = 1;
		fwd.do_dst = 0;
		__builtin_memcpy(fwd.new_src, rev.dst, 16);
		__builtin_memset(&rev, 0, sizeof(rev));
		__builtin_memset(&back, 0, sizeof(back));
		__builtin_memcpy(rev.src, key.dst, 16);
		__builtin_memcpy(rev.dst, key.src, 16);
		rev.sport = key.dport;
		rev.dport = key.sport;
		rev.proto = proto;
		back.do_src = 1;
		__builtin_memcpy(back.new_src, dst, 16);
		__builtin_memcpy(back.new_dst, key.src, 16);
		back.new_sport = odport;
		back.new_dport = key.sport;
		back.gen = fwd.gen;
		back.flags = fwd.flags;
		back.last_seen = fwd.last_seen;
		if (bpf_map_update_elem(&ct6_map, &key, &fwd, BPF_ANY) < 0)
			return TC_ACT_OK;
		if (bpf_map_update_elem(&ct6_map, &rev, &back, BPF_ANY) < 0)
			return TC_ACT_OK;
		stat_inc(ST_HAIRPIN);
		return TC_ACT_OK;
	}
	__builtin_memcpy(rev.src, dv->ip, 16);
	__builtin_memcpy(rev.dst, src, 16);
	rev.sport = dv->port;
	rev.dport = sport;
	rev.proto = proto;
	back.do_src = 1;
	__builtin_memcpy(back.new_src, cfg->ext_ip6, 16);
	__builtin_memcpy(back.new_dst, src, 16);
	back.new_sport = dport;
	back.new_dport = sport;
	back.gen = cfg->gen;
	back.flags = fwd.flags;
	back.last_seen = fwd.last_seen;
	if (bpf_map_update_elem(&ct6_map, &key, &fwd, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (bpf_map_update_elem(&ct6_map, &rev, &back, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (apply6(skb, l3, l4, proto, &fwd) < 0) {
		stat_inc(ST_ERR);
		return TC_ACT_SHOT;
	}
	stat_inc(ST_DNAT);
	return TC_ACT_OK;
}

static __always_inline int dispatch4(struct __sk_buff *skb, __u32 family, int egress)
{
	__u8 ver = 0;
	__u32 l3 = l3_offset(skb, family);

	if (bpf_skb_load_bytes(skb, l3, &ver, 1) < 0)
		return TC_ACT_OK;
	if ((ver >> 4) == 6)
		return TC_ACT_UNSPEC;
	hook_stat_inc(egress, skb->len);
	return egress ? craba_egress(skb, family) : craba_ingress(skb, family);
}

static __always_inline int dispatch6(struct __sk_buff *skb, __u32 family, int egress)
{
	__u8 ver = 0;
	__u32 l3 = l3_offset(skb, family);

	if (bpf_skb_load_bytes(skb, l3, &ver, 1) < 0)
		return TC_ACT_OK;
	if ((ver >> 4) != 6)
		return TC_ACT_UNSPEC;
	hook_stat_inc(egress, skb->len);
	return craba6(skb, family, egress);
}

/* Walk the same extension headers as parse6 so a port rule still matches
 * Hop-by-Hop, Routing, Dest and Auth. Later fragments have no L4 header
 * here; leave the ports at 0 and let the address / default policy match. */
static __always_inline int peek6(struct __sk_buff *skb, __u32 l3, __u32 src[4], __u32 dst[4],
				 __u8 *proto, __u16 *sport, __u16 *dport)
{
	__u8 ver = 0, nxt = 0;
	__u32 off;
	int i;

	*sport = 0;
	*dport = 0;
	*proto = 0;
	if (bpf_skb_load_bytes(skb, l3, &ver, 1) < 0)
		return -1;
	if ((ver >> 4) != 6)
		return 1;
	if (bpf_skb_load_bytes(skb, l3 + 6, &nxt, 1) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 8, src, 16) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 24, dst, 16) < 0)
		return -1;
	off = l3 + 40;
#pragma unroll
	for (i = 0; i < IPV6_MAX_HEADERS; i++) {
		__u8 ext[2];
		__u16 foff = 0;

		if (nxt == CRABA_TCP || nxt == CRABA_UDP || nxt == CRABA_ICMP6)
			break;
		if (nxt == NEXTHDR_NONE || nxt == NEXTHDR_ESP)
			break;
		if (off > l3 + IP6_SCAN_MAX_OFFSET)
			break;
		if (nxt == NEXTHDR_FRAGMENT) {
			if (bpf_skb_load_bytes(skb, off, &nxt, 1) < 0)
				return -1;
			if (bpf_skb_load_bytes(skb, off + 2, &foff, 2) < 0)
				return -1;
			off += 8;
			if (bpf_ntohs(foff) & 0xfff8) {
				*proto = nxt;
				return 0;
			}
			continue;
		}
		if (nxt == NEXTHDR_HOP || nxt == NEXTHDR_ROUTING || nxt == NEXTHDR_DEST) {
			if (bpf_skb_load_bytes(skb, off, ext, 2) < 0)
				return -1;
			nxt = ext[0];
			off += ((__u32)ext[1] + 1) << 3;
			continue;
		}
		if (nxt == NEXTHDR_AUTH) {
			if (bpf_skb_load_bytes(skb, off, ext, 2) < 0)
				return -1;
			nxt = ext[0];
			off += ((__u32)ext[1] + 2) << 2;
			continue;
		}
		break;
	}
	*proto = nxt;
	if (nxt == CRABA_TCP || nxt == CRABA_UDP) {
		if (bpf_skb_load_bytes(skb, off, sport, 2) < 0)
			return -1;
		if (bpf_skb_load_bytes(skb, off + 2, dport, 2) < 0)
			return -1;
	}
	return 0;
}

/* Separate TCX program so the 6.12 verifier does not combine the v6
 * filter walk with parse6+NAT. TC_ACT_UNSPEC is TCX_NEXT: keep going
 * to the NAT classifier. */
static __always_inline int dispatch_filter6(struct __sk_buff *skb, __u32 family, int egress)
{
	struct craba_cfg *cfg;
	__u32 src[4], dst[4];
	__u16 sport = 0, dport = 0;
	__u8 proto = 0;
	int rc;

	cfg = load_cfg();
	if (!cfg || !ip6_nonzero(cfg->ext_ip6) || cfg->nfilter6 == 0)
		return TC_ACT_UNSPEC;
	rc = peek6(skb, l3_offset(skb, family), src, dst, &proto, &sport, &dport);
	if (rc != 0)
		return TC_ACT_UNSPEC;
	if (v6_denied(cfg, skb, src, dst, sport, dport, proto, egress,
		      !egress && is_local_dest6(skb, src, dst, cfg->ext_ip6)))
		return TC_ACT_SHOT;
	return TC_ACT_UNSPEC;
}

static __always_inline int steer_mcast4(__u32 dst)
{
	__u32 d = bpf_ntohl(dst);

	return d >= 0xe0000000;
}

static __always_inline int steer_local4(struct __sk_buff *skb, __u32 src, __u32 dst)
{
	struct bpf_fib_lookup fib;

	__builtin_memset(&fib, 0, sizeof(fib));
	fib.family = 2;
	fib.ifindex = skb->ifindex;
	fib.ipv4_src = src;
	fib.ipv4_dst = dst;
	fib.tot_len = (__u16)skb->len;
	return bpf_fib_lookup(skb, &fib, sizeof(fib), 0) == BPF_FIB_LKUP_RET_NOT_FWDED;
}

static __always_inline int steer_local6(struct __sk_buff *skb, const __u32 src[4], const __u32 dst[4])
{
	struct bpf_fib_lookup fib;

	__builtin_memset(&fib, 0, sizeof(fib));
	fib.family = AF_INET6;
	fib.ifindex = skb->ifindex;
	__builtin_memcpy(fib.ipv6_src, src, 16);
	__builtin_memcpy(fib.ipv6_dst, dst, 16);
	return bpf_fib_lookup(skb, &fib, sizeof(fib), 0) == BPF_FIB_LKUP_RET_NOT_FWDED;
}

static __always_inline int steer_send(struct __sk_buff *skb, const struct steer_cfg *cfg, __u32 dst4,
				      const __u32 dst6[4], int v6)
{
	struct bpf_redir_neigh nh;

	if (cfg->target == 0 || cfg->target == skb->ifindex)
		return TC_ACT_OK;
	if (cfg->flags & STEER_L3)
		return bpf_redirect(cfg->target, 0);
	__builtin_memset(&nh, 0, sizeof(nh));
	if (v6) {
		nh.nh_family = AF_INET6;
		__builtin_memcpy(nh.ipv6_nh, dst6, 16);
		return bpf_redirect_neigh(cfg->target, &nh, sizeof(nh), 0);
	}
	nh.nh_family = 2;
	nh.ipv4_nh = (cfg->flags & STEER_VIA4) ? cfg->via4 : dst4;
	return bpf_redirect_neigh(cfg->target, &nh, sizeof(nh), 0);
}

static __always_inline int craba_steer(struct __sk_buff *skb, __u32 family)
{
	const struct steer_cfg *cfg;
	__u32 key = 0, l3, src4 = 0, dst4 = 0, src6[4] = {0}, dst6[4] = {0};
	__u8 ver = 0;

	cfg = bpf_map_lookup_elem(&steer_map, &key);
	if (!cfg || cfg->target == 0)
		return TC_ACT_OK;
	l3 = l3_offset(skb, family);
	if (bpf_skb_load_bytes(skb, l3, &ver, 1) < 0)
		return TC_ACT_OK;
	if ((ver >> 4) == 4) {
		if (bpf_skb_load_bytes(skb, l3 + 12, &src4, 4) < 0)
			return TC_ACT_OK;
		if (bpf_skb_load_bytes(skb, l3 + 16, &dst4, 4) < 0)
			return TC_ACT_OK;
		if (steer_mcast4(dst4) || steer_local4(skb, src4, dst4))
			return TC_ACT_OK;
		return steer_send(skb, cfg, dst4, dst6, 0);
	}
	if ((ver >> 4) == 6) {
		if (bpf_skb_load_bytes(skb, l3 + 8, src6, 16) < 0)
			return TC_ACT_OK;
		if (bpf_skb_load_bytes(skb, l3 + 24, dst6, 16) < 0)
			return TC_ACT_OK;
		if ((bpf_ntohl(dst6[0]) >> 24) == 0xff)
			return TC_ACT_OK;
		if (steer_local6(skb, src6, dst6))
			return TC_ACT_OK;
		return steer_send(skb, cfg, 0, dst6, 1);
	}
	return TC_ACT_OK;
}

SEC("classifier/craba_egress")
int craba_egress_eth(struct __sk_buff *skb)
{
	return dispatch4(skb, 14, 1);
}

SEC("classifier/craba_ingress")
int craba_ingress_eth(struct __sk_buff *skb)
{
	return dispatch4(skb, 14, 0);
}

SEC("classifier/craba_egress_l3")
int craba_egress_l3(struct __sk_buff *skb)
{
	return dispatch4(skb, 0, 1);
}

SEC("classifier/craba_ingress_l3")
int craba_ingress_l3(struct __sk_buff *skb)
{
	return dispatch4(skb, 0, 0);
}

SEC("classifier/craba_egress6")
int craba_egress6_eth(struct __sk_buff *skb)
{
	return dispatch6(skb, 14, 1);
}

SEC("classifier/craba_ingress6")
int craba_ingress6_eth(struct __sk_buff *skb)
{
	return dispatch6(skb, 14, 0);
}

SEC("classifier/craba_egress6_l3")
int craba_egress6_l3(struct __sk_buff *skb)
{
	return dispatch6(skb, 0, 1);
}

SEC("classifier/craba_ingress6_l3")
int craba_ingress6_l3(struct __sk_buff *skb)
{
	return dispatch6(skb, 0, 0);
}

SEC("classifier/craba_filter6_egress")
int craba_filter6_egress_eth(struct __sk_buff *skb)
{
	return dispatch_filter6(skb, 14, 1);
}

SEC("classifier/craba_filter6_ingress")
int craba_filter6_ingress_eth(struct __sk_buff *skb)
{
	return dispatch_filter6(skb, 14, 0);
}

SEC("classifier/craba_filter6_egress_l3")
int craba_filter6_egress_l3(struct __sk_buff *skb)
{
	return dispatch_filter6(skb, 0, 1);
}

SEC("classifier/craba_filter6_ingress_l3")
int craba_filter6_ingress_l3(struct __sk_buff *skb)
{
	return dispatch_filter6(skb, 0, 0);
}

SEC("classifier/craba_steer")
int craba_steer_eth(struct __sk_buff *skb)
{
	return craba_steer(skb, 14);
}

SEC("classifier/craba_steer_l3")
int craba_steer_l3(struct __sk_buff *skb)
{
	return craba_steer(skb, 0);
}

char LICENSE[] SEC("license") = "GPL";
