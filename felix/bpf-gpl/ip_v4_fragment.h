// Project Calico BPF dataplane programs.
// Copyright (c) 2020-2022 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

#ifndef __CALI_IP_V4_FRAGMENT_H__
#define __CALI_IP_V4_FRAGMENT_H__

#include <linux/ip.h>
#include <time.h> /* CLOCK_MONOTONIC */

#include "cali_bpf.h"
#include "globals.h"
#include "ip_addr.h"
#include "log.h"
#include "parsing.h"
#include "skb.h"
#include "types.h"

struct frags4_key {
	ipv4_addr_t src;
	ipv4_addr_t dst;
	__u16 id;
	__u16 offset;
};

// BPF imposes a 16,000 byte limit on growing the packet; we want enough
// fragments to cover that, but not enough to upset the verifier by making our
// loop too long.
#define MAX_FRAGS 16
#define MAX_FRAG 1504 /* requires multiple of 8 */

struct frags4_value {
	__u16 more_frags:1;
	__u16 len;
	__u32 __pad;
	char data[MAX_FRAG];
};

CALI_MAP(cali_v4_frags, 3, BPF_MAP_TYPE_LRU_HASH, struct frags4_key, struct frags4_value, 10000, 0)

CALI_MAP(cali_v4_frgtmp, 3,
		BPF_MAP_TYPE_PERCPU_ARRAY,
		__u32, struct frags4_value,
		1, 0)

#define CALI_V4_FRGFWD_VER 4
CALI_MAP(cali_v4_frgfwd, CALI_V4_FRGFWD_VER, BPF_MAP_TYPE_LRU_HASH,
		struct frags4_fwd_key, struct frags4_fwd_value, 10000, 0)

struct frags4_fwd_key {
	ipv4_addr_t src;
	ipv4_addr_t dst;
	__u32 ifindex; /* The stream of fragments may be crossing multiple devices */
	__u16 id;
	__u16 __pad;
};

#define FRAGS4_FWD_FLAG_FIRST_OOR  (1<<0) /* Signals that the first fragment was out of order */

struct frags4_fwd_value {
	struct bpf_timer timer;
	__u16 sport;
	__u16 dport;
	__u32 marks;
	__u32 flags;
};

static CALI_BPF_INLINE void frags4_record_ct_flags(struct cali_tc_ctx *ctx, __u32 flags);
static CALI_BPF_INLINE void frags4_remove_ct(struct cali_tc_ctx *ctx);
static CALI_BPF_INLINE struct frags4_fwd_value *frags4_lookup_ct(struct cali_tc_ctx *ctx);

static CALI_BPF_INLINE struct frags4_value *frags4_get_scratch()
{
	__u32 key = 0;
	return cali_v4_frgtmp_lookup_elem(&key);
}

struct f2skb_ctx {
	struct cali_tc_ctx *ctx;
	struct frags4_key *k;
	int iphdr_off;
};

static long frag_to_skb(__u64 i, void *_ctx)
{
	struct f2skb_ctx *ictx = (struct f2skb_ctx *)_ctx;
	struct cali_tc_ctx *ctx = ictx->ctx;

	struct frags4_value *v = cali_v4_frags_lookup_elem(ictx->k);

	if (!v) {
		CALI_DEBUG("IP FRAG: Missing IP fragment at offset %d", ictx->k->offset);
		return 1;
	}

	/* 64-bit and opaque to clang, so 6.1 verifiers link clang's copies of len. */
	__u64 len = v->len;
	barrier_var(len);

	if (len == 0) {
		len = 1; /* prevent verifier from complaining about zero-length copy */
	}

	if (len > MAX_FRAG) {
		return 1;
	}

	CALI_DEBUG("IP FRAG: copy %d bytes to %d", len, ictx->iphdr_off + ictx->k->offset);
	if (bpf_skb_store_bytes(ctx->skb, ictx->iphdr_off + ictx->k->offset, v->data, len, 0)) {
		CALI_DEBUG("IP FRAG: Failed to copy bytes");
		return 1;
	}

	bool last = !v->more_frags;
	cali_v4_frags_delete_elem(ictx->k);

	if(last) {
		return 1;
	}

	ictx->k->offset += v->len;

	return 0;
}

static CALI_BPF_INLINE bool frags4_try_assemble(struct cali_tc_ctx *ctx)
{
	struct frags4_key k = {
		.src = ip_hdr(ctx)->saddr,
		.dst = ip_hdr(ctx)->daddr,
		.id = ip_hdr(ctx)->id,
	};

	int i, tot_len = 0;

	for (i = 0; i < MAX_FRAGS; i++) {
		struct frags4_value *v = cali_v4_frags_lookup_elem(&k);

		if (!v) {
			CALI_DEBUG("Missing IP fragment at offset %d", k.offset);
			return false;
		}

		tot_len += v->len;

		if(!v->more_frags) {
			goto assemble;
		}

		k.offset += v->len;
	}

	return false;

assemble:
	CALI_DEBUG("IP FRAG: Found all fragments!");

	int off = skb_l4hdr_offset(ctx);
	int err = bpf_skb_change_tail(ctx->skb, off + tot_len,  0);
	if (err) {
		CALI_DEBUG("IP FRAG: bpf_skb_change_tail (len=%d) failed (err=%d)", tot_len, err);
		goto out;
	}

	k.offset = 0;

	struct f2skb_ctx f2sctx = {
		.ctx = ctx,
		.k = &k,
		.iphdr_off = off,
	};

	bpf_loop(MAX_FRAGS, frag_to_skb, &f2sctx, 0);

	if (parse_packet_ip(ctx) != PARSING_OK) {
		goto out;
	}

	/* recalculate IP csum of the restored IP header */
	ip_hdr(ctx)->check = 0;
	ip_hdr(ctx)->frag_off = 0;
	ip_hdr(ctx)->tot_len =  bpf_htons(ip_hdr(ctx)->ihl*4 + tot_len);

	__wsum ip_csum = bpf_csum_diff(0, 0, (__u32 *)ctx->ip_header, sizeof(struct iphdr), 0);
	int ret = bpf_l3_csum_replace(ctx->skb, skb_iphdr_offset(ctx) + offsetof(struct iphdr, check), 0, ip_csum, 0);
	if (ret) {
		CALI_DEBUG("IP FRAG: set L3 csum failed");
		goto out;
	}

	/* No need to recalculate L4 csum as the concatenated data should be intact. In
	 * case of TCP/UDP, the pseudo IP header used to calculate the checksum does not
	 * change src/dst IP, protocol and UDP/TCP length stay the same.
	 */

	if (parse_packet_ip(ctx) != PARSING_OK) {
		goto out;
	}

	return true;
out:
	return false;
}

static int frags4_remove_ct_cb(void *map, struct frags4_fwd_key *key, __unused struct frags4_fwd_value *value)
{
	cali_v4_frgfwd_delete_elem(key);

	if (CALI_LOG_LEVEL >= CALI_LOG_LEVEL_DEBUG) {
		bpf_log("IP FRAG: timer expired, removed ct entry ifindex %d id %d", key->ifindex, key->id);
	}
	return 0;
}

#define FRAGS4_HANDLE_UNSUPPORTED	0
#define FRAGS4_HANDLE_FIRST_IN_ORDER 	1
#define FRAGS4_HANDLE_STORE_ONLY	2
#define FRAGS4_HANDLE_REASSEMBLED	3

static CALI_BPF_INLINE int frags4_handle(struct cali_tc_ctx *ctx)
{
	struct frags4_fwd_value *frag_ct_val = frags4_lookup_ct(ctx);

	if (!frag_ct_val) {
		if (ctx->state->flags & CALI_ST_FIRST_FRAG) {
			/* First fragment arrived in order, don't store the fragment,
			 * eventually create a fwd frag CT entry, remaining fragments,
			 * will be allowed by the CT entry.
			 */
			CALI_DEBUG("IP FRAG: first fragment in order will created CT entry");
			return FRAGS4_HANDLE_FIRST_IN_ORDER;
		} else {
			/* Out of order fragment, store the fragment and create a CT entry
			 * to remember that we had an out-of-order fragment.
			 */
			frags4_record_ct_flags(ctx, FRAGS4_FWD_FLAG_FIRST_OOR);
		}
	} else {
		if (!frag_ct_val->flags /* faster test !FRAGS4_FWD_FLAG_FIRST_OOR */) {
			/* We have a CT entry and the first fragment arrived in order,
			 * so all subsequent fragments are allowed.
			 */
			return FRAGS4_HANDLE_FIRST_IN_ORDER;
		}
		/* We had an out-of-order fragment before, continue storing fragments. */
	}

	/* Out of order fragment, we haven't seen the first yet, store it. */

	/* We do not really use bpf_loop() here, but we need to check if the kernel
	 * supports it. If it does not, we cannot handle fragments as the
	 * verifier would not verify the code correctly and woul dnot accept it.
	 */
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_loop)) {
		CALI_DEBUG("IP FRAG: kernel too old, skipping fragment handling");
		return FRAGS4_HANDLE_UNSUPPORTED;
	}

	struct frags4_value *v = frags4_get_scratch();

	if (!v) {
		goto out;
	}

	struct frags4_key k = {
		.src = ip_hdr(ctx)->saddr,
		.dst = ip_hdr(ctx)->daddr,
		.id = ip_hdr(ctx)->id,
		.offset = 8 * (bpf_ntohs(ip_hdr(ctx)->frag_off) & 0x1fff),
	};

	int i;
	int r_off = skb_l4hdr_offset(ctx);
	bool more_frags = bpf_ntohs(ip_hdr(ctx)->frag_off) & 0x2000;

	/* When we get a fragment, it may be larger than the storage in the map.
	 * We may need to break it into multiple fragments to be able to store
	 * it.
	 */
	for (i = 0; i < 10; i++) {
		/* 64-bit, so 6.1 verifiers link clang's copies of sz; the barrier keeps the bound checks. */
		__s64 sz = (__s64)ctx->skb->len - r_off;
		barrier_var(sz);
		if (sz > MAX_FRAG) {
			sz = MAX_FRAG;
		}
		if (sz <= 0) {
			goto out;
		}

		if (bpf_skb_load_bytes(ctx->skb, r_off, v->data, sz)) {
			CALI_DEBUG("IP FRAG: failed to read data");
			goto out;
		}
		v->len = (__u16)sz;
		v->more_frags = more_frags || r_off + sz < ctx->skb->len;
		CALI_DEBUG("IP FRAG: frg off %d", k.offset);
		CALI_DEBUG("IP FRAG: frg size %d r_off %d", sz, r_off);

		if (cali_v4_frags_update_elem(&k, v, 0)) {
			CALI_DEBUG("IP FRAG: Failed to save IP fragment.");
			goto out;
		}

		r_off += sz;
		k.offset += sz;
		if (r_off >= ctx->skb->len) {
			break;
		}
	}

	if (!frags4_try_assemble(ctx)) {
		goto out;
	}


	return FRAGS4_HANDLE_REASSEMBLED;

out:
	return FRAGS4_HANDLE_STORE_ONLY;
}

static CALI_BPF_INLINE void frags4_record_ct_flags(struct cali_tc_ctx *ctx, __u32 flags)
{
	/* We do not really use bpf_loop() here, but we need to check if the kernel
	 * supports it. If it does not, we cannot handle fragments as the
	 * verifier would not verify the code correctly and woul dnot accept it.
	 */
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_loop)) {
		CALI_DEBUG("IP FRAG: kernel too old, skipping fragment handling");
		return;
	}

	/* For flows that were CTLB'd we key on the post-NAT IP because
	 * that's what the packets actually carry. For those packets the
	 * pre-NAT IP is reconstructed from the CTLB map for policy use. */
	bool ctlb = ctx->state->flags & CALI_ST_CTLB_REVERTED;

	struct frags4_fwd_key k = {
		.src = ctx->state->pre_nat_ip_src,
		.dst = ctlb ? ctx->state->post_nat_ip_dst : ctx->state->pre_nat_ip_dst,
		.ifindex = ctx->skb->ifindex,
		.id = ip_hdr(ctx)->id,
	};

	struct frags4_fwd_value vinit = {
		.sport = ctx->state->pre_nat_sport,
		.dport = ctlb ? ctx->state->post_nat_dport : ctx->state->pre_nat_dport,
		.marks = ctx->state->fwd.mark,
		.flags = flags,
	};

	cali_v4_frgfwd_update_elem(&k, &vinit, 0);
	CALI_DEBUG("IP FRAG: created ct from " IP_FMT " to " IP_FMT,
			debug_ip(k.src), debug_ip(k.dst));
	CALI_DEBUG("IP FRAG: created ct from %d to %d",
			vinit.sport, vinit.dport);

	struct frags4_fwd_value *val = cali_v4_frgfwd_lookup_elem(&k);

	if (!val) {
		CALI_DEBUG("IP FRAG: failed to create ct entry");
		return;
	}

	int err = bpf_timer_init(&val->timer, &map_symbol(cali_v4_frgfwd, CALI_V4_FRGFWD_VER), CLOCK_MONOTONIC);
	if (err) {
		CALI_DEBUG("IP FRAG: bpf_timer_init failed %d", err);
		return;
	}

	bpf_timer_set_callback(&val->timer, frags4_remove_ct_cb);
	bpf_timer_start(&val->timer, IPFRAG_TIMEOUT * 1000000000ULL, 0);
}

static CALI_BPF_INLINE void frags4_record_ct(struct cali_tc_ctx *ctx)
{
	frags4_record_ct_flags(ctx, 0);
}

static CALI_BPF_INLINE void frags4_remove_ct(struct cali_tc_ctx *ctx)
{
	/* We do not really use bpf_loop() here, but we need to check if the kernel
	 * supports it. If it does not, we cannot handle fragments as the
	 * verifier would not verify the code correctly and woul dnot accept it.
	 */
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_loop)) {
		CALI_DEBUG("IP FRAG: kernel too old, skipping fragment handling");
		return;
	}

	struct frags4_fwd_key k = {
		.src = ip_hdr(ctx)->saddr,
		.dst = ip_hdr(ctx)->daddr,
		.ifindex = ctx->skb->ifindex,
		.id = ip_hdr(ctx)->id,
	};

	cali_v4_frgfwd_delete_elem(&k);
	CALI_DEBUG("IP FRAG: killed ct from " IP_FMT " to " IP_FMT,
			debug_ip(ctx->state->ip_src), debug_ip(ctx->state->ip_dst));
}

static CALI_BPF_INLINE struct frags4_fwd_value *frags4_lookup_ct(struct cali_tc_ctx *ctx)
{
	/* We do not really use bpf_loop() here, but we need to check if the kernel
	 * supports it. If it does not, we cannot handle fragments as the
	 * verifier would not verify the code correctly and woul dnot accept it.
	 */
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_loop)) {
		CALI_DEBUG("IP FRAG: kernel too old, skipping fragment handling");
		return NULL;
	}

	struct frags4_fwd_key k = {
		.src = ip_hdr(ctx)->saddr,
		.dst = ip_hdr(ctx)->daddr,
		.ifindex = ctx->skb->ifindex,
		.id = ip_hdr(ctx)->id,
	};

	CALI_DEBUG("IP FRAG: lookup ct from " IP_FMT " to " IP_FMT,
			debug_ip(ctx->state->ip_src), debug_ip(ctx->state->ip_dst));
	struct frags4_fwd_value *val = cali_v4_frgfwd_lookup_elem(&k);

	CALI_DEBUG("IP FRAG: lookup ct %s flags 0x%x", val ? "hit" : "miss", val ? val->flags : 0);

	return val;
}

#endif /* __CALI_IP_V4_FRAGMENT_H__ */
