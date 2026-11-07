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

#define F_MASQ 1u
#define F_EGRESS_DENY 2u
#define F_INGRESS_DENY 4u
#define F_MASQ_FROM 8u
#define F_NOMASK_FROM 16u
#define F_NOMASK_TO 32u
#define F_MASQ6 64u

#define DIR_EGRESS 1
#define DIR_INGRESS 2
#define ACT_ALLOW 0
#define ACT_DENY 1
#define CT_SYN 1

#define ST_SNAT 0
#define ST_DNAT 1
#define ST_REV 2
#define ST_DROP 3
#define ST_ERR 4
#define ST_FRAG 5
#define ST_ICMPERR 6
#define ST_HAIRPIN 7

struct craba_cfg {
	__u32 ext_ip;
	__u32 gen;
	__u32 l3_off;
	__u32 flags;
	__u32 nfilter;
	__u32 tcp_sec;
	__u32 udp_sec;
	__u32 syn_sec;
	__u32 ext_ip6[4];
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
	__u16 pad;
};

struct dnat6_val {
	__u32 ip[4];
	__u16 port;
	__u16 pad;
};

struct lpm_v4 {
	__u32 prefixlen;
	__u32 addr;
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
	__u32 _pad;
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
	__u8 pad[2];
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
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *val = bpf_map_lookup_elem(&stats, &idx);
	if (val)
		*val += 1;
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

static __always_inline int want_snat(const struct craba_cfg *cfg, const struct tuple *t)
{
	if (!(cfg->flags & F_MASQ))
		return 0;
	if (cfg->flags & F_NOMASK_TO && lpm_hit(&nomask_dst, t->dst))
		return 0;
	if (cfg->flags & F_NOMASK_FROM && lpm_hit(&nomask_src, t->src))
		return 0;
	if (cfg->flags & F_MASQ_FROM)
		return lpm_hit(&masq_src, t->src);
	return 1;
}

static __always_inline int port_in(__u16 p, __u16 a, __u16 b)
{
	if (a == 0 && b == 0)
		return 1;
	return p >= a && p <= b;
}

static __always_inline int filter_hit(const struct filter_rule *r, const struct tuple *t, __u8 dir)
{
	if (r->dir != dir)
		return 0;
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
	return 1;
}

static __always_inline int filter_decide(const struct craba_cfg *cfg, const struct tuple *t, __u8 dir)
{
	__u32 i;

#pragma unroll
	for (i = 0; i < 64; i++) {
		struct filter_rule *r;

		if (i >= cfg->nfilter)
			break;
		r = bpf_map_lookup_elem(&filter_map, &i);
		if (!r)
			continue;
		if (filter_hit(r, t, dir))
			return r->action;
	}
	if (dir == DIR_EGRESS)
		return (cfg->flags & F_EGRESS_DENY) ? ACT_DENY : ACT_ALLOW;
	return (cfg->flags & F_INGRESS_DENY) ? ACT_DENY : ACT_ALLOW;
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
			return -2;
		t->sport = fv->sport;
		t->dport = fv->dport;
		t->l4 = 0;
		return 0;
	}
	if (proto != CRABA_TCP && proto != CRABA_UDP && proto != CRABA_ICMP)
		return -1;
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
		if (proto == CRABA_TCP && skb->len < t->l4 + 20)
			return -1;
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

static __always_inline int csum_partial(struct __sk_buff *skb)
{
	return skb->gso_segs != 0;
}

static __always_inline int l4_csum_ok(struct __sk_buff *skb, struct tuple *t)
{
	__be16 csum = 0;

	if (csum_partial(skb) || t->l4 == 0)
		return 0;
	if (t->proto != CRABA_UDP)
		return 1;
	if (bpf_skb_load_bytes(skb, t->l4 + 6, &csum, 2) < 0)
		return 0;
	return csum != 0;
}

static __always_inline int fix_l4_ip(struct __sk_buff *skb, struct tuple *t, __u32 old_ip, __u32 new_ip)
{
	__u32 off;

	if (t->l4 == 0 || t->proto == CRABA_ICMP || !l4_csum_ok(skb, t))
		return 0;
	off = t->l4 + (t->proto == CRABA_TCP ? 16 : 6);
	return bpf_l4_csum_replace(skb, off, old_ip, new_ip, BPF_F_PSEUDO_HDR | 4);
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
	if (!l4_csum_ok(skb, t))
		return 0;
	off = t->l4 + (t->proto == CRABA_TCP ? 16 : 6);
	return bpf_l4_csum_replace(skb, off, old_p, new_p, 2);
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
	__u16 id = t->sport;
	int i;
#pragma unroll
	for (i = 0; i < 16; i++) {
		struct ct_key rev = {};
		struct ct_val *v;

		rev.src = t->dst;
		rev.dst = ext_ip;
		rev.sport = id;
		rev.dport = id;
		rev.proto = CRABA_ICMP;
		v = bpf_map_lookup_elem(&ct_map, &rev);
		if (!v || v->gen != gen || (v->do_dst && v->new_dst == t->src && v->new_dport == t->sport))
			return id;
		id ^= bpf_htons((__u16)((i + 1) * 0x9e37));
		if (id == 0)
			id = bpf_htons(1);
	}
	return id;
}

static __always_inline int tcp_syn(struct __sk_buff *skb, const struct tuple *t)
{
	__u8 flags = 0;

	if (t->proto != CRABA_TCP || t->l4 == 0)
		return 0;
	if (bpf_skb_load_bytes(skb, t->l4 + 13, &flags, 1) < 0)
		return 0;
	return (flags & 0x02) && !(flags & 0x10);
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

static __always_inline int rewrite_icmp_error(struct __sk_buff *skb, struct tuple *outer, __u32 gen)
{
	struct tuple inner;
	struct ct_key key;
	struct ct_val *found;
	__u32 inner_l3;
	int rc;

	if (outer->icmp_type != 3 && outer->icmp_type != 11 && outer->icmp_type != 12)
		return 0;
	inner_l3 = outer->l4 + 8;
	rc = parse4(skb, inner_l3, &inner);
	if (rc != 0)
		return 0;
	fill_key(&key, &inner);
	found = bpf_map_lookup_elem(&ct_map, &key);
	if (!found || found->gen != gen)
		return 0;
	if (apply(skb, &inner, found) < 0)
		return -1;
	stat_inc(ST_ICMPERR);
	return 1;
}

static __always_inline int install_pair(struct ct_key *fwd_key, struct ct_val *fwd, struct ct_key *rev_key,
					struct ct_val *rev)
{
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
	struct dnat_key dk;
	struct dnat_val *dv;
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
	if (rc == -2) {
		stat_inc(ST_ERR);
		return TC_ACT_SHOT;
	}
	if (rc < 0)
		return TC_ACT_OK;

	fill_key(&key, &t);
	found = bpf_map_lookup_elem(&ct_map, &key);
	if (found && found->gen == cfg->gen) {
		touch(found);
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

	if (!is_forwarded(skb, &t))
		return TC_ACT_OK;

	if (t.proto == CRABA_ICMP && t.icmp_type != 8) {
		if (rewrite_icmp_error(skb, &t, cfg->gen) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		return TC_ACT_OK;
	}

	if (t.dst == cfg->ext_ip && t.proto != CRABA_ICMP) {
		__builtin_memset(&dk, 0, sizeof(dk));
		dk.proto = t.proto;
		dk.port = t.dport;
		dv = bpf_map_lookup_elem(&dnat_map, &dk);
		if (dv) {
			__builtin_memset(&fwd, 0, sizeof(fwd));
			fwd.do_src = 1;
			fwd.do_dst = 1;
			fwd.new_src = cfg->ext_ip;
			fwd.new_dst = dv->ip;
			fwd.new_sport = t.sport;
			fwd.new_dport = dv->port;
			fwd.gen = cfg->gen;
			if (tcp_syn(skb, &t))
				fwd.flags = CT_SYN;
			__builtin_memset(&rev, 0, sizeof(rev));
			rev.src = dv->ip;
			rev.dst = cfg->ext_ip;
			rev.sport = dv->port;
			rev.dport = t.sport;
			rev.proto = t.proto;
			__builtin_memset(&back, 0, sizeof(back));
			back.do_src = 1;
			back.do_dst = 1;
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
			stat_inc(ST_HAIRPIN);
			return TC_ACT_OK;
		}
	}

	if (filter_decide(cfg, &t, DIR_EGRESS) == ACT_DENY) {
		stat_inc(ST_DROP);
		return TC_ACT_SHOT;
	}

	if (!want_snat(cfg, &t))
		return TC_ACT_OK;
	if (t.src == cfg->ext_ip)
		return TC_ACT_OK;
	if (t.proto == CRABA_ICMP && t.icmp_type != 8)
		return TC_ACT_OK;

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
	rev.sport = t.dport;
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
	if (rc == -2) {
		stat_inc(ST_ERR);
		return TC_ACT_SHOT;
	}
	if (rc < 0)
		return TC_ACT_OK;

	fill_key(&key, &t);
	found = bpf_map_lookup_elem(&ct_map, &key);
	if (found && found->gen == cfg->gen) {
		touch(found);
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
		if (rewrite_icmp_error(skb, &t, cfg->gen) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		return TC_ACT_OK;
	}

	if (t.dst != cfg->ext_ip)
		goto filter;
	if (t.proto == CRABA_ICMP)
		goto filter;

	__builtin_memset(&dk, 0, sizeof(dk));
	dk.proto = t.proto;
	dk.port = t.dport;
	dv = bpf_map_lookup_elem(&dnat_map, &dk);
	if (!dv)
		goto filter;

	__builtin_memset(&fwd, 0, sizeof(fwd));
	fwd.do_dst = 1;
	fwd.new_src = t.src;
	fwd.new_dst = dv->ip;
	fwd.new_sport = t.sport;
	fwd.new_dport = dv->port;
	fwd.gen = cfg->gen;
	if (tcp_syn(skb, &t))
		fwd.flags = CT_SYN;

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

filter:
	if (filter_decide(cfg, &t, DIR_INGRESS) == ACT_DENY) {
		stat_inc(ST_DROP);
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

static __always_inline int ip6_nonzero(const __u32 *ip)
{
	return ip[0] | ip[1] | ip[2] | ip[3];
}

static __always_inline int parse6(struct __sk_buff *skb, __u32 l3, __u32 src[4], __u32 dst[4],
				  __u16 *sport, __u16 *dport, __u8 *proto)
{
	__u8 ver = 0, nxt = 0, type = 0;
	__u16 id = 0;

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
	*proto = nxt;
	if (nxt == CRABA_TCP || nxt == CRABA_UDP) {
		if (bpf_skb_load_bytes(skb, l3 + 40, sport, 2) < 0)
			return -1;
		if (bpf_skb_load_bytes(skb, l3 + 42, dport, 2) < 0)
			return -1;
		return 0;
	}
	if (nxt == CRABA_ICMP6) {
		if (bpf_skb_load_bytes(skb, l3 + 40, &type, 1) < 0)
			return -1;
		if (type != 128 && type != 129)
			return -1;
		if (bpf_skb_load_bytes(skb, l3 + 44, &id, 2) < 0)
			return -1;
		*sport = id;
		*dport = id;
		return 0;
	}
	return -1;
}

static __always_inline int apply6(struct __sk_buff *skb, __u32 l3, __u8 proto, const struct ct6_val *v)
{
	if (v->do_src) {
		if (bpf_skb_store_bytes(skb, l3 + 8, v->new_src, 16, 0) < 0)
			return -1;
		if (proto == CRABA_ICMP6 && v->new_sport) {
			if (bpf_skb_store_bytes(skb, l3 + 44, &v->new_sport, 2, 0) < 0)
				return -1;
		} else if (proto != CRABA_ICMP6 && v->new_sport) {
			if (bpf_skb_store_bytes(skb, l3 + 40, &v->new_sport, 2, 0) < 0)
				return -1;
		}
	}
	if (v->do_dst) {
		if (bpf_skb_store_bytes(skb, l3 + 24, v->new_dst, 16, 0) < 0)
			return -1;
		if (proto == CRABA_ICMP6 && v->new_dport) {
			if (bpf_skb_store_bytes(skb, l3 + 44, &v->new_dport, 2, 0) < 0)
				return -1;
		} else if (proto != CRABA_ICMP6 && v->new_dport) {
			if (bpf_skb_store_bytes(skb, l3 + 42, &v->new_dport, 2, 0) < 0)
				return -1;
		}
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
	__u32 l3, src[4], dst[4];
	__u16 sport = 0, dport = 0;
	__u8 proto = 0;
	int i;

	cfg = load_cfg();
	if (!cfg || !ip6_nonzero(cfg->ext_ip6))
		return TC_ACT_OK;
	l3 = l3_offset(skb, family);
	if (parse6(skb, l3, src, dst, &sport, &dport, &proto) < 0)
		return TC_ACT_OK;
	__builtin_memcpy(key.src, src, 16);
	__builtin_memcpy(key.dst, dst, 16);
	key.sport = sport;
	key.dport = dport;
	key.proto = proto;
	found = bpf_map_lookup_elem(&ct6_map, &key);
	if (found && found->gen == cfg->gen) {
		found->last_seen = bpf_ktime_get_ns();
		if (apply6(skb, l3, proto, found) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		stat_inc(ST_REV);
		return TC_ACT_OK;
	}
	if (skb->ingress_ifindex == 0)
		return TC_ACT_OK;
	if (egress) {
		if (!(cfg->flags & F_MASQ6))
			return TC_ACT_OK;
		fwd.do_src = 1;
		__builtin_memcpy(fwd.new_src, cfg->ext_ip6, 16);
		__builtin_memcpy(fwd.new_dst, dst, 16);
		fwd.new_sport = sport;
		fwd.new_dport = dport;
		fwd.gen = cfg->gen;
		fwd.last_seen = bpf_ktime_get_ns();
		__builtin_memcpy(rev.src, dst, 16);
		__builtin_memcpy(rev.dst, cfg->ext_ip6, 16);
		rev.sport = dport;
		rev.dport = sport;
		rev.proto = proto;
		back.do_dst = 1;
		__builtin_memcpy(back.new_src, dst, 16);
		__builtin_memcpy(back.new_dst, src, 16);
		back.new_sport = dport;
		back.new_dport = sport;
		back.gen = cfg->gen;
		back.last_seen = fwd.last_seen;
		if (bpf_map_update_elem(&ct6_map, &key, &fwd, BPF_ANY) < 0)
			return TC_ACT_OK;
		if (bpf_map_update_elem(&ct6_map, &rev, &back, BPF_ANY) < 0)
			return TC_ACT_OK;
		if (apply6(skb, l3, proto, &fwd) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		stat_inc(ST_SNAT);
		return TC_ACT_OK;
	}
	for (i = 0; i < 4; i++) {
		if (dst[i] != cfg->ext_ip6[i])
			return TC_ACT_OK;
	}
	dk.proto = proto;
	dk.port = dport;
	dv = bpf_map_lookup_elem(&dnat6_map, &dk);
	if (!dv)
		return TC_ACT_OK;
	fwd.do_dst = 1;
	__builtin_memcpy(fwd.new_src, src, 16);
	__builtin_memcpy(fwd.new_dst, dv->ip, 16);
	fwd.new_sport = sport;
	fwd.new_dport = dv->port;
	fwd.gen = cfg->gen;
	fwd.last_seen = bpf_ktime_get_ns();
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
	back.last_seen = fwd.last_seen;
	if (bpf_map_update_elem(&ct6_map, &key, &fwd, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (bpf_map_update_elem(&ct6_map, &rev, &back, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (apply6(skb, l3, proto, &fwd) < 0) {
		stat_inc(ST_ERR);
		return TC_ACT_SHOT;
	}
	stat_inc(ST_DNAT);
	return TC_ACT_OK;
}

static __always_inline int dispatch(struct __sk_buff *skb, __u32 family, int egress)
{
	__u8 ver = 0;
	__u32 l3 = l3_offset(skb, family);

	if (bpf_skb_load_bytes(skb, l3, &ver, 1) < 0)
		return TC_ACT_OK;
	if ((ver >> 4) == 6)
		return craba6(skb, family, egress);
	return egress ? craba_egress(skb, family) : craba_ingress(skb, family);
}

SEC("classifier/craba_egress")
int craba_egress_eth(struct __sk_buff *skb)
{
	return dispatch(skb, 14, 1);
}

SEC("classifier/craba_ingress")
int craba_ingress_eth(struct __sk_buff *skb)
{
	return dispatch(skb, 14, 0);
}

SEC("classifier/craba_egress_l3")
int craba_egress_l3(struct __sk_buff *skb)
{
	return dispatch(skb, 0, 1);
}

SEC("classifier/craba_ingress_l3")
int craba_ingress_l3(struct __sk_buff *skb)
{
	return dispatch(skb, 0, 0);
}

char LICENSE[] SEC("license") = "GPL";
