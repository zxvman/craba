// SPDX-License-Identifier: GPL-2.0-only
// Per-interface IPv4 masquerade and static port map.
// Addresses in maps are packet byte order: the uint value load_bytes yields.

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define KEEL_TCP 6
#define KEEL_UDP 17
#define KEEL_ICMP 1

struct keel_cfg {
	__u32 ext_ip;
	__u32 gen;
	__u32 l3_off;
	__u32 _pad;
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
	__u8 pad[2];
	__u32 gen;
	__u32 _end;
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

struct tuple {
	__u32 src;
	__u32 dst;
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 icmp_type;
	__u32 l3;
	__u32 l4;
};

_Static_assert(sizeof(struct keel_cfg) == 16, "keel_cfg");
_Static_assert(sizeof(struct ct_key) == 16, "ct_key");
_Static_assert(sizeof(struct ct_val) == 24, "ct_val");
_Static_assert(sizeof(struct dnat_key) == 8, "dnat_key");
_Static_assert(sizeof(struct dnat_val) == 8, "dnat_val");

struct bpf_map_def {
	unsigned int type;
	unsigned int key_size;
	unsigned int value_size;
	unsigned int max_entries;
	unsigned int map_flags;
};

struct bpf_map_def SEC("maps") cfg_map = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct keel_cfg),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") ct_map = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct ct_key),
	.value_size = sizeof(struct ct_val),
	.max_entries = 16384,
};

struct bpf_map_def SEC("maps") dnat_map = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct dnat_key),
	.value_size = sizeof(struct dnat_val),
	.max_entries = 128,
};

struct bpf_map_def SEC("maps") stats = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 4,
};

enum {
	ST_SNAT = 0,
	ST_DNAT = 1,
	ST_REV = 2,
	ST_ERR = 3,
};

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *val = bpf_map_lookup_elem(&stats, &idx);
	if (val)
		__sync_fetch_and_add(val, 1);
}

static __always_inline int parse(struct __sk_buff *skb, __u32 l3, struct tuple *t)
{
	__u8 ver_ihl = 0, proto = 0;
	__u16 frag = 0;
	__u32 ihl;

	__builtin_memset(t, 0, sizeof(*t));
	if (bpf_skb_load_bytes(skb, l3, &ver_ihl, 1) < 0)
		return -1;
	if ((ver_ihl >> 4) != 4)
		return -1;
	ihl = (__u32)(ver_ihl & 0x0f) * 4;
	if (ihl < 20 || ihl > 60)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 6, &frag, 2) < 0)
		return -1;
	if (bpf_ntohs(frag) & 0x3fff)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 9, &proto, 1) < 0)
		return -1;
	if (proto != KEEL_TCP && proto != KEEL_UDP && proto != KEEL_ICMP)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 12, &t->src, 4) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, l3 + 16, &t->dst, 4) < 0)
		return -1;

	t->proto = proto;
	t->l3 = l3;
	t->l4 = l3 + ihl;
	if (skb->len < t->l4 + 8)
		return -1;

	if (proto == KEEL_ICMP) {
		__u8 type = 0;
		__u16 id = 0;
		if (bpf_skb_load_bytes(skb, t->l4, &type, 1) < 0)
			return -1;
		if (bpf_skb_load_bytes(skb, t->l4 + 4, &id, 2) < 0)
			return -1;
		t->icmp_type = type;
		t->sport = id;
		t->dport = id;
		return 0;
	}

	if (proto == KEEL_TCP && skb->len < t->l4 + 20)
		return -1;
	if (bpf_skb_load_bytes(skb, t->l4, &t->sport, 2) < 0)
		return -1;
	if (bpf_skb_load_bytes(skb, t->l4 + 2, &t->dport, 2) < 0)
		return -1;
	return 0;
}

static __always_inline int l4_csum_ok(struct __sk_buff *skb, struct tuple *t)
{
	if (t->proto != KEEL_UDP)
		return 1;
	__be16 csum = 0;
	if (bpf_skb_load_bytes(skb, t->l4 + 6, &csum, 2) < 0)
		return 0;
	return csum != 0;
}

static __always_inline int fix_l4_ip(struct __sk_buff *skb, struct tuple *t, __u32 old_ip, __u32 new_ip)
{
	__u32 off;

	if (t->proto == KEEL_ICMP || !l4_csum_ok(skb, t))
		return 0;
	off = t->l4 + (t->proto == KEEL_TCP ? 16 : 6);
	return bpf_l4_csum_replace(skb, off, old_ip, new_ip, BPF_F_PSEUDO_HDR | 4);
}

static __always_inline int fix_l4_port(struct __sk_buff *skb, struct tuple *t, __u16 old_p, __u16 new_p)
{
	__u32 off;

	if (old_p == new_p)
		return 0;
	if (t->proto == KEEL_ICMP) {
		if (bpf_l4_csum_replace(skb, t->l4 + 2, old_p, new_p, 2) < 0)
			return -1;
		return bpf_skb_store_bytes(skb, t->l4 + 4, &new_p, 2, 0);
	}
	if (!l4_csum_ok(skb, t))
		return 0;
	off = t->l4 + (t->proto == KEEL_TCP ? 16 : 6);
	if (bpf_l4_csum_replace(skb, off, old_p, new_p, 2) < 0)
		return -1;
	return 0;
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
	if (t->proto == KEEL_ICMP) {
		__u16 new_id = t->sport;
		if (v->do_src && v->new_sport != t->sport)
			new_id = v->new_sport;
		else if (v->do_dst && v->new_dport != t->dport)
			new_id = v->new_dport;
		if (new_id != t->sport) {
			if (fix_l4_port(skb, t, t->sport, new_id) < 0)
				return -1;
		}
		return 0;
	}
	if (v->do_src && v->new_sport != t->sport) {
		__u32 off = 0;
		if (fix_l4_port(skb, t, t->sport, v->new_sport) < 0)
			return -1;
		if (bpf_skb_store_bytes(skb, t->l4 + off, &v->new_sport, 2, 0) < 0)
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

static __always_inline struct keel_cfg *load_cfg(void)
{
	__u32 idx = 0;
	return bpf_map_lookup_elem(&cfg_map, &idx);
}

static __always_inline int keel_egress(struct __sk_buff *skb, __u32 l3)
{
	struct tuple t;
	struct ct_key key;
	struct ct_val *found;
	struct keel_cfg *cfg;
	struct ct_val fwd;
	struct ct_val back;
	struct ct_key rev;

	cfg = load_cfg();
	if (!cfg || cfg->ext_ip == 0 || cfg->l3_off != l3)
		return TC_ACT_OK;
	if (parse(skb, l3, &t) < 0)
		return TC_ACT_OK;

	fill_key(&key, &t);
	found = bpf_map_lookup_elem(&ct_map, &key);
	if (found && found->gen == cfg->gen) {
		if (apply(skb, &t, found) < 0) {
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
	if (t.src == cfg->ext_ip)
		return TC_ACT_OK;
	if (t.proto == KEEL_ICMP && t.icmp_type != 8)
		return TC_ACT_OK;

	__builtin_memset(&fwd, 0, sizeof(fwd));
	fwd.do_src = 1;
	fwd.new_src = cfg->ext_ip;
	fwd.new_dst = t.dst;
	fwd.new_sport = t.sport;
	fwd.new_dport = t.dport;
	fwd.gen = cfg->gen;

	__builtin_memset(&rev, 0, sizeof(rev));
	rev.src = t.dst;
	rev.dst = cfg->ext_ip;
	rev.sport = t.dport;
	rev.dport = t.sport;
	rev.proto = t.proto;

	__builtin_memset(&back, 0, sizeof(back));
	back.do_dst = 1;
	back.new_src = t.dst;
	back.new_dst = t.src;
	back.new_sport = t.dport;
	back.new_dport = t.sport;
	back.gen = cfg->gen;

	if (bpf_map_update_elem(&ct_map, &key, &fwd, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (bpf_map_update_elem(&ct_map, &rev, &back, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (apply(skb, &t, &fwd) < 0) {
		stat_inc(ST_ERR);
		return TC_ACT_SHOT;
	}
	stat_inc(ST_SNAT);
	return TC_ACT_OK;
}

static __always_inline int keel_ingress(struct __sk_buff *skb, __u32 l3)
{
	struct tuple t;
	struct ct_key key;
	struct ct_val *found;
	struct keel_cfg *cfg;
	struct dnat_key dk;
	struct dnat_val *dv;
	struct ct_val fwd;
	struct ct_val back;
	struct ct_key rev;

	cfg = load_cfg();
	if (!cfg || cfg->ext_ip == 0 || cfg->l3_off != l3)
		return TC_ACT_OK;
	if (parse(skb, l3, &t) < 0)
		return TC_ACT_OK;

	fill_key(&key, &t);
	found = bpf_map_lookup_elem(&ct_map, &key);
	if (found && found->gen == cfg->gen) {
		if (apply(skb, &t, found) < 0) {
			stat_inc(ST_ERR);
			return TC_ACT_SHOT;
		}
		stat_inc(ST_REV);
		return TC_ACT_OK;
	}

	if (t.dst != cfg->ext_ip || t.proto == KEEL_ICMP)
		return TC_ACT_OK;

	__builtin_memset(&dk, 0, sizeof(dk));
	dk.proto = t.proto;
	dk.port = t.dport;
	dv = bpf_map_lookup_elem(&dnat_map, &dk);
	if (!dv)
		return TC_ACT_OK;

	__builtin_memset(&fwd, 0, sizeof(fwd));
	fwd.do_dst = 1;
	fwd.new_src = t.src;
	fwd.new_dst = dv->ip;
	fwd.new_sport = t.sport;
	fwd.new_dport = dv->port;
	fwd.gen = cfg->gen;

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

	if (bpf_map_update_elem(&ct_map, &key, &fwd, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (bpf_map_update_elem(&ct_map, &rev, &back, BPF_ANY) < 0)
		return TC_ACT_OK;
	if (apply(skb, &t, &fwd) < 0) {
		stat_inc(ST_ERR);
		return TC_ACT_SHOT;
	}
	stat_inc(ST_DNAT);
	return TC_ACT_OK;
}

SEC("classifier/keel_egress")
int keel_egress_eth(struct __sk_buff *skb)
{
	return keel_egress(skb, 14);
}

SEC("classifier/keel_ingress")
int keel_ingress_eth(struct __sk_buff *skb)
{
	return keel_ingress(skb, 14);
}

SEC("classifier/keel_egress_l3")
int keel_egress_l3(struct __sk_buff *skb)
{
	return keel_egress(skb, 0);
}

SEC("classifier/keel_ingress_l3")
int keel_ingress_l3(struct __sk_buff *skb)
{
	return keel_ingress(skb, 0);
}

char LICENSE[] SEC("license") = "GPL";
