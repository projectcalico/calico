// Project Calico BPF dataplane programs.
// Copyright (c) 2021-2025 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

#ifndef __CALI_CONNTRACK_H__
#define __CALI_CONNTRACK_H__

#include <linux/icmp.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include "allowsources.h"
#include "cali_bpf.h"
#include "conntrack_types.h"
#include "counters.h"
#include "globals.h"
#include "icmp.h"
#include "icmp_ct.h"
#include "ifstate.h"
#include "ip_addr.h"
#include "log.h"
#include "nat.h"
#include "qos.h"
#include "reasons.h"
#include "routes.h"
#include "rpf.h"
#include "skb.h"
#include "types.h"

#ifdef IPVER6
#define IPPROTO_ICMP_46	IPPROTO_ICMPV6
#else
#define IPPROTO_ICMP_46	IPPROTO_ICMP
#endif

// Connection tracking.

/* Is this packet the initial SYN of a TCP connection, as opposed to a SYN-ACK?
 *
 * CT_RES_SYN is set by calico_ct_lookup() from the packet's own flags, and only
 * when the lookup hits, so this answers "SYN on a flow we already track" - which
 * is what the paths that force policy or withhold the bypass mark care about.
 */
static CALI_BPF_INLINE bool is_tcp_syn(struct cali_tc_ctx *ctx)
{
	return ctx->state->ip_proto == IPPROTO_TCP &&
		ct_result_is_syn(ctx->state->ct_result.rc);
}

#define PSNAT_RETRIES	3

static CALI_BPF_INLINE int psnat_get_port(struct cali_tc_ctx *ctx)
{
	return PSNAT_START + (bpf_get_prandom_u32() % PSNAT_LEN);
}

#ifdef IPVER6

static CALI_BPF_INLINE bool  src_lt_dest(ipv6_addr_t *ip_src, ipv6_addr_t *ip_dst, __u16 sport, __u16 dport)
{
	int ret = ipv6_addr_t_cmp(ip_src, ip_dst);

	if (ret != 0) {
		return ret < 0;
	}

	return sport < dport;
}

#else

#define src_lt_dest(ip_src, ip_dst, sport, dport) \
	(*(ip_src) < *(ip_dst)) || ((*(ip_src) == *(ip_dst)) && (sport) < (dport))

#endif /* IPVER6 */

static CALI_BPF_INLINE void fill_ct_key(struct calico_ct_key *k, bool sltd, __u8 proto,
					ipv46_addr_t *ipa, ipv46_addr_t *ipb, __u16 pta, __u16 ptb)
{
	k->protocol = proto;

	if (sltd) {
		k->addr_a = *ipa;
		k->addr_b = *ipb;
		k->port_a = pta;
		k->port_b = ptb;
	} else {
		k->addr_a = *ipb;
		k->addr_b = *ipa;
		k->port_a = ptb;
		k->port_b = pta;
	}
}

#define ct_result_np_node(res)		((res).flags & CALI_CT_FLAG_NP_FWD)

static CALI_BPF_INLINE void dump_ct_key(struct cali_tc_ctx *ctx, struct calico_ct_key *k)
{
	CALI_VERB("CT-ALL   key A=" IP_FMT ":%d proto=%d", debug_ip(k->addr_a), k->port_a, (int)k->protocol);
	CALI_VERB("CT-ALL   key B=" IP_FMT ":%d size=%d", debug_ip(k->addr_b), k->port_b, (int)sizeof(struct calico_ct_key));
}

/* The recycle check below runs on every TCP conntrack hit, on three lookup paths. Written
 * with &&, || and !, each flag test can compile to a conditional jump, and the verifier
 * explores both sides of every jump; with them, from_hep v6 exceeds the 1M instruction limit
 * on kernel 6.1. So the check is plain arithmetic on 0/1 values, with no jumps:
 *
 *   ct_bit(w, f)    is !!(w & f): flag f is a single bit, so dividing by it is a right shift
 *                   that moves the flag to bit 0, and & 1 drops the higher bits.
 *   x & y, x | y    are x && y, x || y. This is safe because every operand is 0 or 1.
 *   x ^ 1           is !x for a 0/1 value.
 *
 * The caller's if (tcp_recycled(...)) is then the only branch.
 */
#define ct_bit(w, f)	(((w) / (f)) & 1)

/* ct_refused is 1 if the responder answered the opener's SYN with an RST and never sent a
 * SYN-ACK: the responder leg has RST_SEEN but not SYN_SEEN, and the opener leg has OPENER
 * and SYN_SEEN. Before the handshake completes, only an RST that ACKs the opener's SYN is
 * recorded (see the RST handling in calico_ct_lookup), so this is a validated refusal.
 */
static CALI_BPF_INLINE __u32 ct_refused(__u32 resp, __u32 opener)
{
	return ct_bit(resp, CALI_CT_LEG_RST_SEEN) & (ct_bit(resp, CALI_CT_LEG_SYN_SEEN) ^ 1) &
		ct_bit(opener, CALI_CT_LEG_OPENER) & ct_bit(opener, CALI_CT_LEG_SYN_SEEN);
}

/* tcp_recycled is 1 if a SYN may replace the entry with a new connection: the old one closed
 * with FINs both ways (ct_bit(a & b, FIN) is 1 only if both legs have FIN_SEEN), or it was
 * refused. Either leg can be the opener, so ct_refused is checked both ways round. An RST on
 * an established connection does not count: it is not seq-checked, so it may be one the
 * endpoint ignored.
 */
static CALI_BPF_INLINE __u32 tcp_recycled(bool syn, struct calico_ct_value *v)
{
	__u32 a = v->a_to_b.bits_word, b = v->b_to_a.bits_word;

	return syn & (ct_bit(a & b, CALI_CT_LEG_FIN_SEEN) | ct_refused(a, b) | ct_refused(b, a));
}

/* qos_connlimit_decrement_for_ct decrements the per-pod connlimit counter(s)
 * for a CT entry that is closing or being purged. Reads the entry's
 * CONNLIMIT_* flags and the per-leg ifindex fields to pick the right
 * (ifindex, direction) pair(s). Decrements exactly once: atomically claims the
 * CONNLIMIT_DEC flag and only the caller that wins the claim decrements, so
 * concurrent callers on other CPUs (the CT entry is in a shared, non-per-CPU
 * map) bail.
 *
 * Called from the packet path on FIN-FIN / RST close, and from
 * conntrack_cleanup when an idle entry is purged with no close packet.
 */
static CALI_BPF_INLINE void qos_connlimit_decrement_for_ct(struct calico_ct_value *v)
{
	__u32 cl_flags = ct_value_get_flags(v);
	if (!(cl_flags & (CALI_CT_FLAG_CONNLIMIT_INGRESS | CALI_CT_FLAG_CONNLIMIT_EGRESS))) {
		return;
	}
	/* Atomically set CONNLIMIT_DEC and bail if it was already set: this is the
	 * exactly-once claim, replacing a non-atomic read/test/set that let two
	 * CPUs both pass the check and both decrement. The bit lives in flags3,
	 * but BPF atomics require a 4-byte-aligned target, so we OR into
	 * type_flags_word, the __u32 overlaying type|flags|flags3|flags4. On the
	 * little-endian BPF dataplane arches (amd64/arm64) the mask's single bit
	 * lands in flags3, leaving type/flags/flags4 untouched -- same bit the old
	 * ct_value_set_flags(v, CONNLIMIT_DEC) set. (s390x builds bpfeb where the
	 * bit lands elsewhere, but the BPF dataplane does not run there.) */
	if (__sync_fetch_and_or(&v->type_flags_word, CALI_CT_FLAG_CONNLIMIT_DEC) & CALI_CT_FLAG_CONNLIMIT_DEC) {
		return;
	}

	/* Skip the ingress decrement if the entry was rejected by the
	 * ingress limit check.
	 */
	/* CT entries are family-typed (v4 BPF programs only see v4 CT entries,
	 * v6 only sees v6), so the family is known at compile time via IPVER6.
	 */
#ifdef IPVER6
	const __u16 family = 6;
#else
	const __u16 family = 4;
#endif

	if ((cl_flags & CALI_CT_FLAG_CONNLIMIT_INGRESS) &&
			!(cl_flags & CALI_CT_FLAG_CONNLIMIT_INGRESS_REJECTED)) {
		/* Ingress: pod is the responder (non-opener). */
		__u32 pod_ifindex = ct_leg_flag(&v->a_to_b, CALI_CT_LEG_OPENER)
			? v->b_to_a.ifindex
			: v->a_to_b.ifindex;
		if (pod_ifindex != CT_INVALID_IFINDEX) {
			qos_connlimit_decrement(pod_ifindex, 1, family);
		}
	}
	if (cl_flags & CALI_CT_FLAG_CONNLIMIT_EGRESS) {
		/* Egress: pod is the opener. */
		__u32 pod_ifindex = ct_leg_flag(&v->a_to_b, CALI_CT_LEG_OPENER)
			? v->a_to_b.ifindex
			: v->b_to_a.ifindex;
		if (pod_ifindex != CT_INVALID_IFINDEX) {
			qos_connlimit_decrement(pod_ifindex, 0, family);
		}
	}
}

/* ct_recycle releases a closed entry's connlimit slot and deletes it, so a new SYN can reuse the tuple. */
static CALI_BPF_INLINE void ct_recycle(struct calico_ct_value *tracking_v, struct calico_ct_key *k)
{
	qos_connlimit_decrement_for_ct(tracking_v);
	cali_ct_delete_elem(k);
}

/* ct_fwd_client_matches_rev reports whether ip:port is rev's original client. Port 0 is a host PSNAT forward entry's wildcard. */
static CALI_BPF_INLINE bool ct_fwd_client_matches_rev(ipv46_addr_t ip, __u16 port, struct calico_ct_value *rev)
{
	return (ip_void(rev->orig_sip) || ip_equal(ip, rev->orig_sip)) &&
		(rev->orig_sport == 0 || port == 0 || port == rev->orig_sport);
}

/* ct_fwd_matches_rev reports whether fk is rev's original client and service. Mirrored by fwdMatchesRev in cleanup.go. */
static CALI_BPF_INLINE bool ct_fwd_matches_rev(struct calico_ct_key *fk, struct calico_ct_value *rev)
{
	if (ip_equal(fk->addr_a, rev->orig_ip) && fk->port_a == rev->orig_port) {
		return ct_fwd_client_matches_rev(fk->addr_b, fk->port_b, rev);
	}
	if (ip_equal(fk->addr_b, rev->orig_ip) && fk->port_b == rev->orig_port) {
		return ct_fwd_client_matches_rev(fk->addr_a, fk->port_a, rev);
	}
	return false;
}

/* ct_fwd_tracking returns the reverse entry that forward entry fwd, keyed fk, tracks, or NULL if fwd is stale. */
static CALI_BPF_INLINE struct calico_ct_value *ct_fwd_tracking(struct calico_ct_key *fk, struct calico_ct_value *fwd)
{
	struct calico_ct_value *rev = cali_ct_lookup_elem(&fwd->nat_rev_key);

	if (!rev || rev->type != CALI_CT_TYPE_NAT_REV || !ct_fwd_matches_rev(fk, rev)) {
		return NULL;
	}
	return rev;
}

/* ct_create_over_closed creates nv at k if the tracking entry old there is closed, else returns EEXIST. */
static CALI_BPF_INLINE int ct_create_over_closed(struct cali_tc_ctx *ctx, struct calico_ct_key *k,
						 struct calico_ct_value *old,
						 struct calico_ct_value *nv)
{
	if (!tcp_recycled(true, old)) {
		return -17; /* EEXIST */
	}
	CALI_DEBUG("CT-ALL recycling closed entry at the post-NAT key");
	ct_recycle(old, k);
	return cali_ct_update_elem(k, nv, BPF_NOEXIST);
}

static CALI_BPF_INLINE int calico_ct_v4_create_tracking(struct cali_tc_ctx *ctx,
							struct ct_create_ctx *ct_ctx,
							struct calico_ct_key *k)
{
	__u16 sport = ct_ctx->sport;
	__u16 dport = ct_ctx->dport;
	__u16 orig_dport = ct_ctx->orig_dport;
	int err = 0;


	__be32 seq = 0;
	bool syn = false, ack = false;
	__u64 now;

	if (ct_ctx->proto == IPPROTO_TCP && !(ctx->state->flags & CALI_ST_NO_L4_HDR)) {
		seq = tcp_hdr(ctx)->seq;
		syn = tcp_hdr(ctx)->syn;
		ack = tcp_hdr(ctx)->ack;
	}

	CALI_DEBUG("CT-ALL packet mark is: 0x%x", ctx->skb->mark);
	if (skb_seen(ctx->skb)) {
		/* Packet already marked as being from another workload, which will
		 * have created a conntrack entry.  Look that one up instead of
		 * creating one.
		 */
		CALI_VERB("CT-ALL Asked to create entry but packet is marked as "
				"from another endpoint, doing lookup");
		bool srcLTDest = src_lt_dest(&ct_ctx->src, &ct_ctx->dst, sport, dport);
		fill_ct_key(k, srcLTDest, ct_ctx->proto, &ct_ctx->src, &ct_ctx->dst, sport, dport);
		struct calico_ct_value *ct_value = cali_ct_lookup_elem(k);
		if (!ct_value) {
			CALI_VERB("CT Packet marked as from workload but got a conntrack miss!");
			if (WORKLOAD_SRC_SPOOFING_CONFIGURED && cali_allowsource_lookup(&ctx->state->ip_src, skb_ingress_ifindex(ctx->skb))) {
				CALI_DEBUG("CT-ALL src IP " IP_FMT " is allowed, skipping CT creation", debug_ip(ctx->state->ip_src));
				return 0;
			}
			goto create;
		}
		if (ct_value->type != CALI_CT_TYPE_NORMAL && ct_value->type != CALI_CT_TYPE_NAT_REV) {
			/* An earlier hop created a tracking entry here; anything else is corrupt state. */
			CALI_DEBUG("CT-ALL marked packet found entry type %d, not a tracking entry", ct_value->type);
			return -1;
		}
		struct calico_ct_leg *pkt_leg, *other_leg;

		if (srcLTDest) {
			CALI_DEBUG("CT-ALL update src_to_dst A->B");
			pkt_leg = &ct_value->a_to_b;
			other_leg = &ct_value->b_to_a;
		} else  {
			CALI_DEBUG("CT-ALL update src_to_dst B->A");
			pkt_leg = &ct_value->b_to_a;
			other_leg = &ct_value->a_to_b;
		}

		/* Set-only: the approval leg is unapproved - that is why lookup returned
		 * NEW - and non-SYN TCP never reaches here.
		 */
		__u32 approval = CALI_CT_LEG_APPROVED | (CALI_F_WEP ? CALI_CT_LEG_WORKLOAD : 0);

		pkt_leg->seqno = seq;
		if (CALI_F_TO_HOST) {
			ct_leg_set_flags(pkt_leg, approval | (syn ? CALI_CT_LEG_SYN_SEEN : 0));
		} else {
			if (syn) {
				ct_leg_set_flags(pkt_leg, CALI_CT_LEG_SYN_SEEN);
			}
			ct_leg_set_flags(other_leg, approval);
		}

		return 0;
	}

create:
	now = bpf_ktime_get_ns();
	CALI_DEBUG("CT-ALL Creating tracking entry type %d at %llu.", ct_ctx->type, now);

	struct calico_ct_value ct_value = {
		.last_seen=now,
		.type = ct_ctx->type,
		.orig_ip = ct_ctx->orig_dst,
		.orig_port = orig_dport,
	};

	ct_value_set_flags(&ct_value, ct_ctx->flags);
	CALI_DEBUG("CT-ALL tracking entry flags 0x%x", ct_value_get_flags(&ct_value));

	ct_value.orig_sip = ct_ctx->orig_src;
	ct_value.orig_sport = ct_ctx->orig_sport;
	CALI_DEBUG("CT-ALL SNAT orig " IP_FMT ":%d", debug_ip(ct_ctx->orig_src),  ct_ctx->orig_sport);


	if (ct_ctx->type == CALI_CT_TYPE_NAT_REV && !ip_void(ct_ctx->tun_ip)) {
		if (ct_ctx->flags & CALI_CT_FLAG_NP_FWD) {
			CALI_DEBUG("CT-ALL nat tunneled to " IP_FMT "", debug_ip(ct_ctx->tun_ip));
		} else {
			struct cali_rt *rt = cali_rt_lookup(&ct_ctx->tun_ip);
			if (!rt || !cali_rt_is_host(rt)) {
				CALI_DEBUG("CT-ALL nat tunnel IP not a host " IP_FMT "", debug_ip(ct_ctx->tun_ip));
				err = -1;
				goto out;
			}
			CALI_DEBUG("CT-ALL nat tunneled from " IP_FMT "", debug_ip(ct_ctx->tun_ip));
		}
		ct_value.tun_ip = ct_ctx->tun_ip;
	}

	struct calico_ct_leg *src_to_dst, *dst_to_src;
	bool srcLTDest = src_lt_dest(&ct_ctx->src, &ct_ctx->dst, sport, dport);

	fill_ct_key(k, srcLTDest, ct_ctx->proto, &ct_ctx->src, &ct_ctx->dst, sport, dport);
	if (srcLTDest) {
		CALI_VERB("CT-ALL src_to_dst A->B");
		src_to_dst = &ct_value.a_to_b;
		dst_to_src = &ct_value.b_to_a;
	} else  {
		CALI_VERB("CT-ALL src_to_dst B->A");
		src_to_dst = &ct_value.b_to_a;
		dst_to_src = &ct_value.a_to_b;
		ct_value_set_flags(&ct_value, CALI_CT_FLAG_BA);
	}

	dump_ct_key(ctx, k);

	__u32 s2d_flags = (syn ? CALI_CT_LEG_SYN_SEEN : 0) | CALI_CT_LEG_OPENER;
	__u32 d2s_flags = 0;

	src_to_dst->seqno = seq;
	src_to_dst->packets = 1;
	src_to_dst->bytes = ctx->skb->len;
	if (CALI_F_TO_HOST) {
		/* Store the host-side primary ifindex. For netkit, skb->ifindex
		 * is the peer (pod-side) ifindex; use host_ifindex from globals
		 * so downstream consumers (connlimit decrement, redirect_peer)
		 * see the primary that maps are keyed by.
		 */
		src_to_dst->ifindex = ctx->globals->data.host_ifindex ?
			ctx->globals->data.host_ifindex : ctx->skb->ifindex;
		if (IFACE_ENCAPS) {
			s2d_flags |= CALI_CT_LEG_TUNNEL;
		}
	} else {
		src_to_dst->ifindex = CT_INVALID_IFINDEX;
	}
	CALI_DEBUG("NEW src_to_dst->ifindex %d", src_to_dst->ifindex);
	dst_to_src->ifindex = CT_INVALID_IFINDEX;

	if (CALI_F_FROM_WEP) {
		/* src is the from the WEP, policy approved this side */
		s2d_flags |= CALI_CT_LEG_APPROVED | CALI_CT_LEG_WORKLOAD;
	} else if (CALI_F_FROM_HEP) {
		/* src is the from the HEP, policy approved this side */
		s2d_flags |= CALI_CT_LEG_APPROVED;

		if (ct_ctx->allow_return) {
			/* When we do NAT and forward through the tunnel, we go through
			 * a single policy, what we forward we also accept back,
			 * approve both sides.
			 */
			d2s_flags |= CALI_CT_LEG_APPROVED;
		}
		CALI_DEBUG("CT-ALL approved source side - from HEP tun allow_return=%d",
				ct_ctx->allow_return);
	} else if (CALI_F_TO_HEP && !skb_seen(ctx->skb) && (ct_ctx->type == CALI_CT_TYPE_NAT_REV)) {
		s2d_flags |= CALI_CT_LEG_APPROVED;
		d2s_flags |= CALI_CT_LEG_APPROVED;
		CALI_DEBUG("CT-ALL approved both due to host source port conflict resolution.");
	} else if (CALI_F_FROM_HOST) {
		if (ctx->state->flags & CALI_ST_CT_NP_LOOP) {
			/* we do not run policy and it should behave like TO_HOST */
			s2d_flags |= CALI_CT_LEG_APPROVED;
			CALI_DEBUG("CT-ALL approved source side - from HEP tun allow_return=%d",
					ct_ctx->allow_return);
		} else {
			/* dst is to the EP, policy approved this side */
			d2s_flags |= CALI_CT_LEG_APPROVED;
			CALI_DEBUG("CT-ALL approved dest side - to EP");
		}
	}

	/* ct_value is still stack-local; nothing else can see these words yet. */
	src_to_dst->bits_word = s2d_flags;
	dst_to_src->bits_word = d2s_flags;

	err = cali_ct_update_elem(k, &ct_value, BPF_NOEXIST);

	if (err == -17 /* EEXIST */ && ct_ctx->type == CALI_CT_TYPE_NAT_REV && syn && !ack) {
		/* Check if the colliding entry can be recycled. This is done at lookup
		 * time for forward entries. */
		struct calico_ct_value *old = cali_ct_lookup_elem(k);
		if (old && old->type == CALI_CT_TYPE_NAT_FWD) {
			/* Another flow's forward entry: judge the connection it tracks. */
			struct calico_ct_value *trk = ct_fwd_tracking(k, old);
			if (!trk) {
				CALI_DEBUG("CT-ALL deleting stale forward entry at the post-NAT key");
				cali_ct_delete_elem(k);
				err = cali_ct_update_elem(k, &ct_value, BPF_NOEXIST);
			} else if (tcp_recycled(true, trk)) {
				CALI_DEBUG("CT-ALL recycling closed NAT connection at the post-NAT key");
				ct_recycle(trk, &old->nat_rev_key);
				cali_ct_delete_elem(k);
				err = cali_ct_update_elem(k, &ct_value, BPF_NOEXIST);
			}
		} else if (old) {
			err = ct_create_over_closed(ctx, k, old, &ct_value);
		}
	}

	if (CALI_F_HEP && err == -17 /* EEXIST */) {
		int i;

		CALI_DEBUG("Source collision for " IP_FMT ":%d", debug_ip(ct_ctx->src), sport);
		counter_inc(ctx, CALI_REASON_SOURCE_COLLISION);

		ct_value.orig_sport = sport;

		bool src_lt_dst = ip_lt(&ct_ctx->src, &ct_ctx->dst);

		for (i = 0; i < PSNAT_RETRIES; i++) {
			sport = psnat_get_port(ctx);
			CALI_DEBUG("New sport %d", sport);

			if (ip_equal(ct_ctx->src, ct_ctx->dst)) {
				src_lt_dst = sport < dport;
			}

			fill_ct_key(k, src_lt_dst, ct_ctx->proto, &ct_ctx->src, &ct_ctx->dst, sport, dport);

			err = cali_ct_update_elem(k, &ct_value, BPF_NOEXIST);
			if (err == -17 /* EEXIST */ && ct_ctx->type == CALI_CT_TYPE_NAT_REV && syn && !ack) {
				struct calico_ct_value *old = cali_ct_lookup_elem(k);
				if (old && old->type != CALI_CT_TYPE_NAT_FWD) {
					err = ct_create_over_closed(ctx, k, old, &ct_value);
				}
			}
			if (!err) {
				ct_ctx->sport = sport;
				break;
			}
		}

		if (i == PSNAT_RETRIES) {
			CALI_INFO("Source collision unresolved " IP_FMT ":%d",
					debug_ip(ct_ctx->src), ct_value.orig_sport);
			err = -17; /* EEXIST */
			counter_inc(ctx, CALI_REASON_SOURCE_COLLISION_FAILED);
		}
	}

out:
	CALI_VERB("CT-ALL Create result: %d.", err);
	return err;
}

static CALI_BPF_INLINE int calico_ct_create_nat_fwd(struct cali_tc_ctx *ctx,
						    struct ct_create_ctx *ct_ctx,
						    struct calico_ct_key *rk)
{
	ipv46_addr_t ip_src = ct_ctx->orig_src;
	ipv46_addr_t ip_dst = ct_ctx->orig_dst;
	__u16 sport = ct_ctx->orig_sport;
	__u16 dport = ct_ctx->orig_dport;

	if (CALI_F_TO_HEP && !CALI_F_NAT_IF && sport != ct_ctx->sport &&
			!(ctx->skb->mark & (CALI_SKB_MARK_FROM_NAT_IFACE_OUT | CALI_SKB_MARK_SEEN))) {
		/* This entry is being created because we have a source port
		 * conflict on a connection from host. We did psnat so we mark
		 * such an entry with a 0 sport.
		 */
		sport = 0;
		CALI_DEBUG("FWD for psnat host conflict");
	}

	__u64 now = bpf_ktime_get_ns();

	CALI_DEBUG("CT-%d Creating FWD entry at %llu.", ct_ctx->proto, now);
	CALI_DEBUG("FWD " IP_FMT " -> " IP_FMT "", debug_ip(ip_src), debug_ip(ip_dst));
	struct calico_ct_value ct_value = {
		.type = CALI_CT_TYPE_NAT_FWD,
		.last_seen = now,
	};

	ct_value.nat_rev_key = *rk;

	/* We do not need rk anymore, we can reuse it for the new key.
	 *
	 * N.B. calico_ct_create_nat_fwd() is called _after_ calico_ct_v4_create_tracking()
	 * which also uses the rk!
	 */
	struct calico_ct_key *k = rk;
	bool srcLTDest = src_lt_dest(&ip_src, &ip_dst, sport, dport);
	fill_ct_key(k, srcLTDest, ct_ctx->proto, &ip_src, &ip_dst, sport, dport);

	if (ct_ctx->orig_sport != ct_ctx->sport) {
		ct_value.nat_sport = ct_ctx->sport;
	}
	int err = cali_ct_update_elem(k, &ct_value, 0);
	CALI_VERB("CT-%d Create result: %d.", ctx->state->ip_proto, err);
	return err;
}

#ifndef IPVER6
/* skb_icmp_err_unpack tries to unpack the inner IP and TCP/UDP header from an ICMP error message.
 * It updates the ct_ctx with the protocol/src/dst/ports of the inner packet.  If the unpack fails
 * (due to packet too short, for example), it returns false and sets the RC in the cali_tc_ctx to
 * TC_ACT_SHOT.
 */
static CALI_BPF_INLINE bool skb_icmp_err_unpack(struct cali_tc_ctx *ctx, struct ct_lookup_ctx *ct_ctx)
{
	/* ICMP packet is an error, its payload should contain the full IP header and
	 * at least the first 8 bytes of the next header. */

	int inner_ip_size;

	if (ctx->ipheader_len == 20) {
		if (skb_refresh_validate_ptrs(ctx, ICMP_SIZE + sizeof(struct iphdr) + 8)) {
			deny_reason(ctx, CALI_REASON_SHORT);
			ctx->state->fwd.res = TC_ACT_SHOT;
			CALI_DEBUG("ICMP v4 reply: too short getting hdr");
			return false;
		}

		struct iphdr *ip_inner;
		ip_inner = (struct iphdr *)(ctx->data_start + skb_iphdr_offset(ctx) + IP_SIZE + ICMP_SIZE);
		CALI_DEBUG("CT-ICMP: proto %d", ip_inner->protocol);

		ct_ctx->proto = ip_inner->protocol;
		ct_ctx->src = ip_inner->saddr;
		ct_ctx->dst = ip_inner->daddr;

		if (ip_inner->ihl == 5) {
			switch (ip_inner->protocol) {
			case IPPROTO_TCP:
				{
					struct tcphdr *tcp = (struct tcphdr *)(ip_inner + 1);
					ct_ctx->sport = bpf_ntohs(tcp->source);
					ct_ctx->dport = bpf_ntohs(tcp->dest);
				}
				break;
			case IPPROTO_UDP:
				{
					struct udphdr *udp = (struct udphdr *)(ip_inner + 1);
					ct_ctx->sport = bpf_ntohs(udp->source);
					ct_ctx->dport = bpf_ntohs(udp->dest);
				}
				break;
			case IPPROTO_ICMP:
				{
					struct icmphdr *icmp = (struct icmphdr *)(ip_inner + 1);
					icmp_ct_ports(icmp->type, icmp->code, icmp_hdr_id(icmp),
							&ct_ctx->sport, &ct_ctx->dport);
				}
				break;
			};

			return true;
		} else {
			inner_ip_size = ip_inner->ihl * 4;
			/* fall through to obtaining l4 using bpf_skb_load_bytes */
		}
	} else {
		__u8 buf[IP_SIZE];
		if (bpf_skb_load_bytes(ctx->skb, skb_l4hdr_offset(ctx) + ICMP_SIZE, buf, IP_SIZE)) {
			CALI_DEBUG("ICMP v4 reply: too short getting ip hdr w/ options");
			return false;
		}
		ct_ctx->proto = ((struct iphdr*)buf)->protocol;
		ct_ctx->src = ((struct iphdr*)buf)->saddr;
		ct_ctx->dst = ((struct iphdr*)buf)->daddr;
		inner_ip_size = ((struct iphdr*)buf)->ihl * 4;
	}

	__u8 buf[8];

	if (bpf_skb_load_bytes(ctx->skb, skb_l4hdr_offset(ctx) + ICMP_SIZE + inner_ip_size, buf, 8)) {
		CALI_DEBUG("ICMP v4 reply: too short getting l4 hdr w/ options");
		return false;
	}

	switch (ct_ctx->proto) {
	case IPPROTO_TCP:
		ct_ctx->sport = bpf_ntohs(((struct tcphdr *)buf)->source);
		ct_ctx->dport = bpf_ntohs(((struct tcphdr *)buf)->dest);
		break;
	case IPPROTO_UDP:
		ct_ctx->sport = bpf_ntohs(((struct udphdr *)buf)->source);
		ct_ctx->dport = bpf_ntohs(((struct udphdr *)buf)->dest);
		break;
	case IPPROTO_ICMP:
		{
			struct icmphdr *icmp = (struct icmphdr *)buf;
			icmp_ct_ports(icmp->type, icmp->code, icmp_hdr_id(icmp),
					&ct_ctx->sport, &ct_ctx->dport);
		}
		break;
	};

	return true;
}

#else /* IPVER6 */

static CALI_BPF_INLINE bool skb_icmp6_err_unpack(struct cali_tc_ctx *ctx, struct ct_lookup_ctx *ct_ctx)
{
	__u8 buf[IP_SIZE];
	CALI_DEBUG("reading inner ipv6 at %d", skb_l4hdr_offset(ctx) + ICMP_SIZE);
	if (bpf_skb_load_bytes(ctx->skb, skb_l4hdr_offset(ctx) + ICMP_SIZE, buf, IP_SIZE)) {
		CALI_DEBUG("ICMP v6 reply: too short getting ip hdr w/ options");
		return false;
	}

	ipv6hdr_ip_to_ipv6_addr_t(&ct_ctx->src, &((struct ipv6hdr*)buf)->saddr);
	ipv6hdr_ip_to_ipv6_addr_t(&ct_ctx->dst, &((struct ipv6hdr*)buf)->daddr);

	int hdr = ((struct ipv6hdr*)buf)->nexthdr;
	int ipoff = skb_l4hdr_offset(ctx) + ICMP_SIZE;
	int len = IP_SIZE;

	CALI_DEBUG("ipv6 next hdr: %d", hdr);

	switch (hdr) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
	case IPPROTO_ICMPV6:
		ct_ctx->proto = hdr;
		goto get_ports;
	case NEXTHDR_NONE:
		return false;
	}

	int i;

	for (i = 0; i < 8; i++) {
		struct ipv6_opt_hdr opt;

		CALI_DEBUG("loading extension at offset %d", ipoff + len);
		if (bpf_skb_load_bytes(ctx->skb, ipoff + len, &opt, sizeof(opt))) {
			CALI_DEBUG("Too short");
			return false;
		}

		CALI_DEBUG("ext nexthdr %d hdrlen %d", opt.nexthdr, opt.hdrlen);

		switch(hdr) {
		case NEXTHDR_FRAGMENT:
			len += 16;
			break;
		case NEXTHDR_HOP:
		case NEXTHDR_ROUTING:
		case NEXTHDR_DEST:
		case NEXTHDR_GRE:
		case NEXTHDR_ESP:
		case NEXTHDR_AUTH:
		case NEXTHDR_MOBILITY:
			len += (opt.hdrlen + 1) * 8;
			break;
		}

		switch(opt.nexthdr) {
			case IPPROTO_TCP:
			case IPPROTO_UDP:
			case IPPROTO_ICMPV6:
				ct_ctx->proto = opt.nexthdr;
				goto get_ports;
			case NEXTHDR_NONE:
				return false;
		}


	}

get_ports:

	if (bpf_skb_load_bytes(ctx->skb, ipoff + len, buf, 8)) {
		CALI_DEBUG("ICMP v6 reply: too short getting l4 hdr w/ options");
		return false;
	}

	switch (ct_ctx->proto) {
	case IPPROTO_TCP:
		ct_ctx->sport = bpf_ntohs(((struct tcphdr *)buf)->source);
		ct_ctx->dport = bpf_ntohs(((struct tcphdr *)buf)->dest);
		break;
	case IPPROTO_UDP:
		ct_ctx->sport = bpf_ntohs(((struct udphdr *)buf)->source);
		ct_ctx->dport = bpf_ntohs(((struct udphdr *)buf)->dest);
		break;
	case IPPROTO_ICMPV6:
		{
			struct icmp6hdr *icmp = (struct icmp6hdr *)buf;
			icmp_ct_ports(icmp->icmp6_type, icmp->icmp6_code, icmp_hdr_id(icmp),
					&ct_ctx->sport, &ct_ctx->dport);
		}
		break;
	};

	return true;
}

#endif /* IPVER6 */

#define CALI_CT_LOG(level, fmt, ...) \
	__CALI_LOG_IF(level, "CT: "fmt, ## __VA_ARGS__)
#define CALI_CT_DEBUG(fmt, ...) \
	CALI_CT_LOG(CALI_LOG_LEVEL_DEBUG, fmt, ## __VA_ARGS__)
#define CALI_CT_VERB(fmt, ...) \
	CALI_CT_LOG(CALI_LOG_LEVEL_VERB, fmt, ## __VA_ARGS__)

#define seqno_add(seq, add) (bpf_htonl((bpf_ntohl(seq) + add)))

static CALI_BPF_INLINE void ct_tcp_entry_update(struct cali_tc_ctx *ctx,
						struct tcphdr *tcp_header,
						struct calico_ct_leg *src_to_dst,
						struct calico_ct_leg *dst_to_src,
						__u32 ifindex)
{
	if (tcp_header->fin) {
		CALI_CT_VERB("FIN seen, marking CT entry.");
		ct_leg_set_flags(src_to_dst, CALI_CT_LEG_FIN_SEEN);
	}

	/* Before any SYN-ACK, store the ISN of every SYN from the opener. A SYN with a new ISN is
	 * a new attempt, e.g. a new socket that got the same source port after the first SYN went
	 * unanswered, and the SYN-ACK or RST that answers it ACKs the new ISN. A retransmit carries
	 * the ISN already stored, so it changes nothing. Once a SYN-ACK has matched, the ISN is
	 * kept.
	 *
	 * Toward the host, only a SYN that arrived on the opener leg's recorded interface may
	 * change the ISN. A SYN from another interface goes through the RPF check further down
	 * and may be dropped, e.g. a pod spoofing another pod's address; it must not change the
	 * stored ISN. A SYN on the recorded interface skips that check, so it is never dropped
	 * by it. (The refresh cannot simply run after the RPF check: there it costs too many
	 * verifier instructions on kernel 6.1.)
	 *
	 * The store is branch-free (see ct_bit) and relies on x ^ (x ^ y) == y, since
	 * x ^ x == 0. When refresh is 1, -refresh is all ones, the mask keeps seqno ^ seq, and
	 * seqno ^ (seqno ^ seq) is seq. When refresh is 0, the mask is zero and seqno ^ 0 is
	 * seqno, unchanged.
	 */
	if (tcp_header->syn && !tcp_header->ack) {
		__u32 refresh = ct_bit(src_to_dst->bits_word, CALI_CT_LEG_OPENER) &
			(ct_bit(dst_to_src->bits_word, CALI_CT_LEG_SYN_SEEN) ^ 1);

		if (CALI_F_TO_HOST && src_to_dst->ifindex != ifindex) {
			refresh = 0;
		}

		src_to_dst->seqno ^= (src_to_dst->seqno ^ tcp_header->seq) & -refresh;
	}

	if (tcp_header->syn && tcp_header->ack) {
		if (ct_leg_flag(dst_to_src, CALI_CT_LEG_SYN_SEEN) &&
				seqno_add(dst_to_src->seqno, 1) == tcp_header->ack_seq) {
			CALI_CT_VERB("SYN+ACK seen, marking CT entry.");
			ct_leg_set_flags(src_to_dst, CALI_CT_LEG_SYN_SEEN | CALI_CT_LEG_ACK_SEEN);
			src_to_dst->seqno = tcp_header->seq;
		} else {
			CALI_CT_VERB("SYN+ACK seen but packet's ACK (%u) "
					"doesn't match other side's SYN (%u).",
					bpf_ntohl(tcp_header->ack_seq),
					bpf_ntohl(dst_to_src->seqno));
			/* XXX Have to let this through so source can reset? */
		}
	} else if (tcp_header->ack && !ct_leg_flag(src_to_dst, CALI_CT_LEG_ACK_SEEN) &&
			ct_leg_flag(src_to_dst, CALI_CT_LEG_SYN_SEEN)) {
		if (ct_leg_flag(dst_to_src, CALI_CT_LEG_SYN_SEEN) &&
				seqno_add(dst_to_src->seqno, 1) == tcp_header->ack_seq) {
			CALI_CT_VERB("ACK seen, marking CT entry.");
			ct_leg_set_flags(src_to_dst, CALI_CT_LEG_ACK_SEEN);
		} else {
			CALI_CT_VERB("ACK seen but packet's ACK (%u) doesn't "
					"match other side's SYN (%u).",
					bpf_ntohl(tcp_header->ack_seq),
					bpf_ntohl(dst_to_src->seqno));
			/* XXX Have to let this through so source can reset? */
		}
	} else {
		/* Normal packet, check that the handshake is complete. */
		if (!ct_leg_flag(dst_to_src, CALI_CT_LEG_ACK_SEEN)) {
			CALI_CT_VERB("Non-flagged packet but other side has never ACKed.");
			/* XXX Have to let this through so source can reset? */
		} else if (ct_leg_flag(src_to_dst, CALI_CT_LEG_RST_SEEN) ||
				ct_leg_flag(dst_to_src, CALI_CT_LEG_RST_SEEN)) {
			/* Remove the flag, we have seen traffic, but we still
			 * have the RST timestamp in case this is some residual
			 * traffic and the connection becomes silent.
			 */
			if (ct_leg_flag(src_to_dst, CALI_CT_LEG_RST_SEEN)) {
				ct_leg_clear_flags(src_to_dst, CALI_CT_LEG_RST_SEEN);
			}
			if (ct_leg_flag(dst_to_src, CALI_CT_LEG_RST_SEEN)) {
				ct_leg_clear_flags(dst_to_src, CALI_CT_LEG_RST_SEEN);
			}
		} else {
			CALI_CT_VERB("Non-flagged packet and other side has ACKed.");
		}
	}
}

/* ct_leg_refresh_kind updates the CT_LEG flags when a packet arrives via
 * the interface that was recorded in the leg.  The interface/flags may have
 * been written by this program, or by the other leg's program after a FIB
 * lookup.  If the flags were ours already, this is a no-op, otherwise we
 * make sure the flags match our knowledge of the interface.
 *
 * After this call:
 * - CALI_CT_LEG_TUNNEL is set equal to IFACE_ENCAPS.
 * - CALI_CT_LEG_CHECKED is cleared if CALI_CT_LEG_TUNNEL had to be
 *   changed.  The opposite leg will set it again after it has checked for an
 *   asymmetric route.
 * - CALI_CT_LEG_PINNED is cleared if set.  PINNED means "recorded from the
 *   FIB lookup". We clear it to record that the information now comes from us.
 *
 * Implementation note: does a read first to avoid paying for an atomic write
 * if the flags are already correct.
 */
static CALI_BPF_INLINE void ct_leg_refresh_kind(struct cali_tc_ctx *ctx,
					       struct calico_ct_leg *leg)
{
	__u32 want = IFACE_ENCAPS ? CALI_CT_LEG_TUNNEL : 0;
	__u32 bits = leg->bits_word;

	if ((bits & CALI_CT_LEG_TUNNEL) != want) {
		if (want) {
			ct_leg_set_flags(leg, CALI_CT_LEG_TUNNEL);
			ct_leg_clear_flags(leg, CALI_CT_LEG_CHECKED | CALI_CT_LEG_PINNED);
		} else {
			ct_leg_clear_flags(leg, CALI_CT_LEG_CLAIMS);
		}
	} else if (bits & CALI_CT_LEG_PINNED) {
		ct_leg_clear_flags(leg, CALI_CT_LEG_PINNED);
	}
}

/* Validate the egress hint a CT leg offers to the opposite direction, and
 * replace it if it cannot carry this flow's forward destination ip_dst (the
 * real, post-NAT destination - the address the packet is routed by).
 *
 * CHECKED is per leg generation: set once per recorded device, cleared
 * whenever the device or its kind claim changes. A destination the FIB cannot
 * resolve stays unchecked, so a later packet retries.
 */
static CALI_BPF_INLINE void ct_leg_validate_fwd(struct cali_tc_ctx *ctx,
						struct calico_ct_leg *leg,
						ipv46_addr_t *ip_dst, __u16 dport)
{
	struct cali_rt *dest_rt = cali_rt_lookup(ip_dst);

	/* Only an encap destination can be misserved by a non-tunnel hint, and a
	 * destination with no Calico route is off-cluster, where the consumer
	 * never uses the hint. A destination that later becomes encap-flagged
	 * keeps this stamp and costs the consumer's per-packet guard;
	 * re-validating every plain flow instead would cost far more.
	 */
	if (!dest_rt || !cali_rt_needs_tunnel_egress(dest_rt) ||
			ct_leg_flag(leg, CALI_CT_LEG_TUNNEL)) {
		ct_leg_set_flags(leg, CALI_CT_LEG_CHECKED);
		return;
	}

	struct bpf_fib_lookup fib_params = {
#ifdef IPVER6
		.family = 10, /* AF_INET6 */
#else
		.family = 2, /* AF_INET */
#endif
		.tot_len = 0,
		.ifindex = ctx->globals->data.host_ifindex ?
			ctx->globals->data.host_ifindex : ctx->skb->ifindex,
		.l4_protocol = ctx->state->ip_proto,
		/* Ports match hep_rpf_check, the other writer, so multipath
		 * hashing agrees. The other inputs differ, so policy routing on
		 * the input device can still make the two disagree.
		 */
		.sport = bpf_htons(ctx->state->sport),
		.dport = bpf_htons(dport),
	};

#ifdef IPVER6
	ipv6_addr_t_to_be32_4_ip(fib_params.ipv6_src, &ctx->state->ip_src);
	ipv6_addr_t_to_be32_4_ip(fib_params.ipv6_dst, ip_dst);
#else
	fib_params.ipv4_src = ctx->state->ip_src;
	fib_params.ipv4_dst = *ip_dst;
#endif

	int rc = bpf_fib_lookup(ctx->skb, &fib_params, sizeof(fib_params),
			BPF_FIB_LOOKUP_SKIP_NEIGH);
	switch (rc) {
	case 0:
	case BPF_FIB_LKUP_RET_NO_NEIGH:
		break;
	case BPF_FIB_LKUP_RET_FRAG_NEEDED:
		/* Routing resolved; the kernel downgraded the result only because
		 * this packet cannot leave the device right now (MTU, device not
		 * up). With tot_len 0 this comes from the post-lookup check, so
		 * the device is already recorded. Refusing it would keep exactly
		 * the large-packet flows that hit it on per-packet lookups.
		 */
		break;
	default:
		/* Routing cannot resolve the destination yet. Leave the leg
		 * unchecked so a later packet retries; the consumer falls back to
		 * its own lookup meanwhile.
		 */
		CALI_CT_DEBUG("fwd hint validation: FIB lookup failed %d", rc);
		return;
	}

	if (fib_params.ifindex == CT_INVALID_IFINDEX) {
		/* Nothing to record; do not replace the hint with no device. */
		return;
	}

	if (!iface_can_encap(fib_params.ifindex)) {
		/* The route wants encap but the kernel resolved a device that
		 * cannot; leave the leg alone rather than cache the disagreement.
		 */
		CALI_CT_DEBUG("fwd hint validation: dev %d cannot encap", fib_params.ifindex);
		return;
	}

	if (fib_params.ifindex == leg->ifindex) {
		if (ct_leg_flag(leg, CALI_CT_LEG_PINNED)) {
			/* A leg the loose arm pinned to this egress, leaving the
			 * kind to us; the device encapsulates, so complete the
			 * claim. No program is attached to a pinned leg, so
			 * nothing competes to flap it.
			 */
			ct_leg_set_flags(leg, CALI_CT_LEG_TUNNEL | CALI_CT_LEG_CHECKED);
			return;
		}
		/* An honest ingress record that already names the right device:
		 * no pin, and no kind claim either - that belongs to the program
		 * attached to the device (ct_leg_refresh_kind); writing it from
		 * route inference would fight that owner forever where the two
		 * permanently disagree (see CALI_CT_LEG_TUNNEL).
		 */
		ct_leg_set_flags(leg, CALI_CT_LEG_CHECKED);
		return;
	}

	CALI_CT_DEBUG("fwd hint %d is not a tunnel for an encap dest, pinning %d",
			leg->ifindex, fib_params.ifindex);
	/* The loose-RPF arm can race these writes and leave the claims beside its
	 * own ifindex. Accepted: both resolve the same route, so the values
	 * differ only if routing moved this instant, and the state heals like any
	 * stale pin. Closing it would take ifindex and flags in one
	 * atomically-written word.
	 */
	ct_leg_repoint(leg, fib_params.ifindex,
			CALI_CT_LEG_TUNNEL | CALI_CT_LEG_PINNED | CALI_CT_LEG_CHECKED);
}

static CALI_BPF_INLINE struct calico_ct_result calico_ct_lookup(struct cali_tc_ctx *ctx)
{
	struct ct_lookup_ctx ct_lookup_ctx = {
		.proto	= STATE->ip_proto,
		.src	= STATE->ip_src,
		.sport	= STATE->sport,
		.dst	= STATE->ip_dst,
		.dport	= STATE->dport,
	};
	struct ct_lookup_ctx *ct_ctx = &ct_lookup_ctx;

	/* A non-first fragment carries no TCP header to track. */
	bool has_tcp_hdr = STATE->ip_proto == IPPROTO_TCP && !(STATE->flags & CALI_ST_NO_L4_HDR);

	if (has_tcp_hdr) {
		if (skb_refresh_validate_ptrs(ctx, TCP_SIZE)) {
			deny_reason(ctx, CALI_REASON_SHORT);
			CALI_DEBUG("Too short");
			bpf_exit(TC_ACT_SHOT);
		}
		ct_lookup_ctx.tcp = tcp_hdr(ctx);
	}

	__u8 proto_orig = STATE->ip_proto;
	struct tcphdr *tcp_header = has_tcp_hdr ? tcp_hdr(ctx) : NULL;
	bool related = false;

	CALI_CT_DEBUG("lookup from " IP_FMT ":%d", debug_ip(STATE->ip_src), STATE->sport);
	CALI_CT_DEBUG("lookup to   " IP_FMT ":%d", debug_ip(STATE->ip_dst), STATE->dport);
	if (tcp_header) {
		CALI_CT_VERB("packet seq = %u", bpf_ntohl(tcp_header->seq));
		CALI_CT_VERB("packet ack_seq = %u", bpf_ntohl(tcp_header->ack_seq));
		CALI_CT_VERB("packet syn = %d", tcp_header->syn);
		CALI_CT_VERB("packet ack = %d", tcp_header->ack);
		CALI_CT_VERB("packet fin = %d", tcp_header->fin);
		CALI_CT_VERB("packet rst = %d", tcp_header->rst);
	}

	struct calico_ct_result result = {
		.rc = CALI_CT_NEW, /* it is zero, but make it explicit in the code */
		.ifindex_created = CT_INVALID_IFINDEX,
	};

	struct calico_ct_key k;
	bool syn = tcp_header && tcp_header->syn && !tcp_header->ack;

	if (ct_ctx->proto == IPPROTO_ICMP_46) {
#ifdef IPVER6
		if (icmp_type_is_err(icmp_hdr(ctx)->icmp6_type)) {
#else
		if (!(STATE->flags & CALI_ST_NO_L4_HDR) && icmp_type_is_err(icmp_hdr(ctx)->type)) {
#endif
			/* ICMP error packets are a response to a failed UDP/TCP/etc
			 * packet.  Try to extract the details of the inner packet.
			 */
			ct_lookup_ctx.sport = 0;
			ct_lookup_ctx.dport = 0;
#ifdef IPVER6
			if (!skb_icmp6_err_unpack(ctx, ct_ctx)) {
#else
			if (!skb_icmp_err_unpack(ctx, ct_ctx)) {
#endif
					CALI_CT_DEBUG("Failed to parse ICMP error packet.");
					goto out_invalid;
			}

			/* skb_icmp_err_unpack updates the ct_ctx with the details of the inner packet;
			 * look for a conntrack entry for the inner packet...
			 */
			CALI_CT_DEBUG("related lookup from " IP_FMT ":%d", debug_ip(ct_ctx->src), ct_ctx->sport);
			CALI_CT_DEBUG("related lookup to   " IP_FMT ":%d", debug_ip(ct_ctx->dst), ct_ctx->dport);
			related = true;
			tcp_header = STATE->ip_proto == IPPROTO_TCP ? tcp_hdr(ctx) : NULL;


			/* We failed to look up the original flow, but it is an ICMP error and we
			 * _do_ have a CT entry for the packet inside the error.  ct_ctx has been
			 * updated to describe the inner packet.
			 */

			ctx->state->sport = ct_ctx->sport;
			ctx->state->dport = ct_ctx->dport;
		} else {
			/* dport in state holds the type and code. */
			icmp_ct_ports(STATE->icmp_type, STATE->icmp_code, STATE->sport,
					&ct_lookup_ctx.sport, &ct_lookup_ctx.dport);
		}
	}

	bool srcLTDest = src_lt_dest(&ct_ctx->src, &ct_ctx->dst, ct_ctx->sport, ct_ctx->dport);
	fill_ct_key(&k, srcLTDest, ct_ctx->proto, &ct_ctx->src, &ct_ctx->dst, ct_ctx->sport, ct_ctx->dport);

	struct calico_ct_value *v = cali_ct_lookup_elem(&k);
	if (!v) {
		if (syn) {
			// SYN packet (new flow); send it to policy.
			CALI_CT_DEBUG("Miss for TCP SYN, NEW flow.");
			goto out_lookup_fail;
		}
		if (CALI_F_FROM_HOST && proto_orig == IPPROTO_TCP) {
			// Mid-flow TCP packet with no conntrack entry leaving the host namespace.
			CALI_DEBUG("BPF CT Miss for mid-flow TCP");
			if ((ctx->skb->mark & CALI_SKB_MARK_CT_ESTABLISHED_MASK) == CALI_SKB_MARK_CT_ESTABLISHED) {
				// Linux Conntrack has marked the packet as part of an established flow.
				// TODO-HEP Create a tracking entry for uplifted flow so that we handle the reverse traffic more efficiently.
				 CALI_DEBUG("BPF CT Miss but have Linux CT entry: established");
				 result.rc = CALI_CT_ESTABLISHED;
				 return result;
			}
			CALI_DEBUG("BPF CT Miss but Linux CT entry not signalled");
			result.rc = CALI_CT_MID_FLOW_MISS;
			return result;
		}
		if (CALI_F_TO_HOST && proto_orig == IPPROTO_TCP) {
			// Miss for a mid-flow TCP packet towards the host.  This may be part of a
			// connection that predates the BPF program so we need to let it fall through
			// to iptables.
			CALI_DEBUG("BPF CT Miss for mid-flow TCP");
			result.rc = CALI_CT_MID_FLOW_MISS;
			return result;
		}
		CALI_CT_DEBUG("Miss.");
		if (related) {
			goto out_related_miss;
		} else {
			goto out_lookup_fail;
		}
	}

	__u64 now = bpf_ktime_get_ns();
	v->last_seen = now;

	result.flags = ct_value_get_flags(v);

	/* Return the if_index where the CT state was created. Only HEP-opened
	 * flows can have their opener leg pinned (egress rather than ingress),
	 * and the field's DNS-snooping consumers read only WEP- or host-opened
	 * flows - see conntrack_types.h.
	 */
	if (ct_leg_flag(&v->a_to_b, CALI_CT_LEG_OPENER)) {
		result.ifindex_created = v->a_to_b.ifindex;
	} else if (ct_leg_flag(&v->b_to_a, CALI_CT_LEG_OPENER)) {
		result.ifindex_created = v->b_to_a.ifindex;
	}

	struct calico_ct_leg *src_to_dst, *dst_to_src;

	/* Connection-level state -- the RST timestamp and the connlimit flags --
	 * lives on the tracking entry. For a NAT_FWD hit that is the reverse
	 * entry, picked up by the secondary lookup below, same as the legs
	 * src_to_dst/dst_to_src point into; for every other type the entry we
	 * looked up is itself the tracking entry.
	 */
	struct calico_ct_value *tracking_v = v;

	switch (v->type) {
	case CALI_CT_TYPE_NAT_FWD:
		// This is a forward NAT entry; since we do the bookkeeping on the
		// reverse entry, we need to do a second lookup.
		CALI_CT_DEBUG("Hit! NAT FWD entry, doing secondary lookup.");
		tracking_v = ct_fwd_tracking(&k, v);
		if (!tracking_v) {
			// The reverse entry is gone or its key now belongs to another flow.
			cali_ct_delete_elem(&k);
			CALI_CT_DEBUG("No reverse entry for forward entry.");
			if (related) {
				goto out_related_miss;
			}
			goto out_lookup_fail;
		}
		if (tcp_recycled(syn, tracking_v)) {
			CALI_CT_DEBUG("TCP SYN recycles entry, NEW flow.");
			ct_recycle(tracking_v, &v->nat_rev_key);
			cali_ct_delete_elem(&k);
			goto out_lookup_fail;
		}

		// Record timestamp.
		tracking_v->last_seen = now;

		if (!(ct_value_get_flags(tracking_v) & CALI_CT_FLAG_BA)) {
			CALI_VERB("CT-ALL FWD-REV src_to_dst A->B");
			src_to_dst = &tracking_v->a_to_b;
			dst_to_src = &tracking_v->b_to_a;
			result.nat_ip = v->nat_rev_key.addr_b;
			result.nat_port = v->nat_rev_key.port_b;
			result.nat_sip = v->nat_rev_key.addr_a;
			result.nat_sport = v->nat_rev_key.port_a;
		} else {
			CALI_VERB("CT-ALL FWD-REV src_to_dst B->A");
			src_to_dst = &tracking_v->b_to_a;
			dst_to_src = &tracking_v->a_to_b;
			result.nat_ip = v->nat_rev_key.addr_a;
			result.nat_port = v->nat_rev_key.port_a;
			result.nat_sip = v->nat_rev_key.addr_b;
			result.nat_sport = v->nat_rev_key.port_b;
		}

		if (v->nat_sport) {
			/* This would override the host SNAT, but those two features are
			 * mutually exclusive. One happens for nodeport only (psnat) the
			 * other for host -> service only (full SNAT)
			 */
			result.nat_sport = v->nat_sport;
		}

		result.tun_ip = tracking_v->tun_ip;
		CALI_CT_DEBUG("fwd tun_ip:" IP_FMT "", debug_ip(tracking_v->tun_ip));
		// flags are in the tracking entry
		result.flags = ct_value_get_flags(tracking_v);
		CALI_CT_DEBUG("result.flags 0x%x", result.flags);

		if (ct_ctx->proto == IPPROTO_ICMP_46) {
			result.rc =	CALI_CT_ESTABLISHED_DNAT;
			result.nat_ip = tracking_v->orig_ip;
		} else if (CALI_F_TO_HOST ||
				(CALI_F_TO_HEP && result.flags & (CALI_CT_FLAG_VIA_NAT_IF |
								  CALI_CT_FLAG_NP_LOOP |
								  CALI_CT_FLAG_NP_REMOTE))) {
			// Since we found a forward NAT entry, we know that it's the destination
			// that needs to be NATted.
			result.rc =	CALI_CT_ESTABLISHED_DNAT;
		} else {
			result.rc =	CALI_CT_ESTABLISHED;
		}

		/* If we are on a HEP - where encap/decap can happen - and if the packet
		 * arrived through a tunnel, check if the src IP of the packet is expected.
		 */
		if (CALI_F_FROM_HEP && !ip_void(ctx->state->tun_ip) && !ip_void(result.tun_ip) &&
				!ip_equal(result.tun_ip, ctx->state->tun_ip)) {
			CALI_CT_DEBUG("tunnel src changed from " IP_FMT " to " IP_FMT "",
					debug_ip(result.tun_ip), debug_ip(ctx->state->tun_ip));

			ct_result_set_flag(result.rc, CT_RES_TUN_SRC_CHANGED);

			/* An ICMP error can be ECMP-hashed to any node, which then
			 * forwards it here, so its tunnel source says nothing about
			 * where the flow now ingresses. */
			if ((result.flags & CALI_CT_FLAG_MAGLEV) && !related) {
				CALI_DEBUG("overwriting tunnel src for Maglev packet");
				tracking_v->tun_ip = ctx->state->tun_ip;
			}
		}

		if (ct_leg_flag(&tracking_v->a_to_b, CALI_CT_LEG_APPROVED) &&
				ct_leg_flag(&tracking_v->b_to_a, CALI_CT_LEG_APPROVED)) {
			ct_result_set_flag(result.rc, CT_RES_CONFIRMED);
		}

		break;
	case CALI_CT_TYPE_NAT_REV:
		// A SYN that never passed the forward entry, e.g. straight to the backend,
		// can hit a closed reverse entry.
		if (tcp_recycled(syn, v)) {
			CALI_CT_DEBUG("TCP SYN recycles NAT REV entry, NEW flow.");
			ct_recycle(v, &k);
			goto out_lookup_fail;
		}
		if (srcLTDest) {
			CALI_VERB("CT-ALL REV src_to_dst A->B");
			src_to_dst = &v->a_to_b;
			dst_to_src = &v->b_to_a;
		} else {
			CALI_VERB("CT-ALL REV src_to_dst B->A");
			src_to_dst = &v->b_to_a;
			dst_to_src = &v->a_to_b;
		}

		result.tun_ip = v->tun_ip;
		CALI_CT_DEBUG("tun_ip:" IP_FMT "", debug_ip(v->tun_ip));

		result.flags = ct_value_get_flags(v);

		if (ct_ctx->proto == IPPROTO_ICMP_46 || (related && proto_orig == IPPROTO_ICMP_46)) {
			result.rc =	CALI_CT_ESTABLISHED_SNAT;
			result.nat_ip = v->orig_ip;
			result.nat_port = v->orig_port;
			result.nat_sip = v->orig_sip;
			result.nat_sport = v->orig_sport;
			break;
		}

		/* A reverse NAT entry; this means that the conntrack entry was
		 * keyed on the post-NAT IPs.  We _want_ to hit this entry where
		 * we need to do SNAT, however, we also hit this for request
		 * packets that traverse more than one endpoint on the same host
		 * so we need to distinguish those cases.
		 */
		int snat;

		/* Packet is heading away from the host namespace; either
		 * entering a workload or leaving via a host endpoint, actually
		 * reverse the NAT.
		 */
		snat = CALI_F_FROM_HOST;
		/* if returning packet into a tunnel */
		snat |= (dnat_return_should_encap() && !ip_void(v->tun_ip));
		snat |= result.flags & CALI_CT_FLAG_VIA_NAT_IF;
		snat |= result.flags & CALI_CT_FLAG_HOST_PSNAT;
		snat |= result.flags & CALI_CT_FLAG_NP_LOOP;
		snat |= result.flags & CALI_CT_FLAG_NP_REMOTE;
		snat = snat && ct_leg_flag(dst_to_src, CALI_CT_LEG_OPENER);

		if (snat) {
			CALI_CT_DEBUG("Hit! NAT REV entry at ingress to connection opener: SNAT.");
			result.rc =	CALI_CT_ESTABLISHED_SNAT;
			result.nat_ip = v->orig_ip;
			result.nat_sip = v->orig_sip;
			result.nat_port = v->orig_port;
			result.nat_sport = v->orig_sport;
		} else {
			CALI_CT_DEBUG("Hit! NAT REV entry but not connection opener: ESTABLISHED.");
			result.rc =	CALI_CT_ESTABLISHED;
		}

		if (ct_leg_flag(&v->a_to_b, CALI_CT_LEG_APPROVED) &&
				ct_leg_flag(&v->b_to_a, CALI_CT_LEG_APPROVED)) {
			ct_result_set_flag(result.rc, CT_RES_CONFIRMED);
		}

		break;

	case CALI_CT_TYPE_NORMAL:
		CALI_CT_DEBUG("Hit! NORMAL entry.");
		if (tcp_recycled(syn, v)) {
			CALI_CT_DEBUG("TCP SYN recycles entry, NEW flow.");
			ct_recycle(v, &k);
			goto out_lookup_fail;
		}
		if (tcp_header) {
			CALI_CT_VERB("Last seen: %llu.", v->last_seen);
			CALI_CT_VERB("A-to-B: seqno %u.", bpf_ntohl(v->a_to_b.seqno));
			CALI_CT_VERB("B-to-A: seqno %u.", bpf_ntohl(v->b_to_a.seqno));
		}
		CALI_CT_VERB("A-to-B: flags 0x%x.", v->a_to_b.bits_word);
		CALI_CT_VERB("B-to-A: flags 0x%x.", v->b_to_a.bits_word);

		if (ct_leg_flag(&v->a_to_b, CALI_CT_LEG_APPROVED) &&
				ct_leg_flag(&v->b_to_a, CALI_CT_LEG_APPROVED)) {
			result.rc = CALI_CT_ESTABLISHED_BYPASS;
			ct_result_set_flag(result.rc, CT_RES_CONFIRMED);
		} else {
			result.rc = CALI_CT_ESTABLISHED;
		}

		if (srcLTDest) {
			src_to_dst = &v->a_to_b;
			dst_to_src = &v->b_to_a;
		} else {
			src_to_dst = &v->b_to_a;
			dst_to_src = &v->a_to_b;
		}

		break;
	default:
		CALI_CT_DEBUG("Hit! UNKNOWN entry type.");
		goto out_lookup_fail;
	}

	int ret_from_tun = CALI_F_FROM_HEP &&
				!ip_void(ctx->state->tun_ip) &&
				ct_result_rc(result.rc) == CALI_CT_ESTABLISHED_DNAT &&
				ct_leg_flag(src_to_dst, CALI_CT_LEG_APPROVED) &&
				result.flags & CALI_CT_FLAG_NP_FWD;

	if (related) {
		if (proto_orig == IPPROTO_ICMP_46 && v->type != CALI_CT_TYPE_NAT_FWD) {
			/* flip src/dst as ICMP related carries the original ip/l4 headers in
			 * opposite direction - it is a reaction on the original packet.
			 *
			 * CALI_CT_TYPE_NAT_FWD matches in opposite direction so
			 * all is ok already.
			 */
			struct calico_ct_leg *tmp;

			tmp = src_to_dst;
			src_to_dst = dst_to_src;
			dst_to_src = tmp;
		}
	}

	if (ret_from_tun) {
		CALI_DEBUG("Packet returned from tunnel " IP_FMT "", debug_ip(ctx->state->tun_ip));
	} else if (CALI_F_TO_HOST || (skb_from_host(ctx->skb) && result.flags & CALI_CT_FLAG_HOST_PSNAT)) {
		/* Source of the packet is the endpoint, so check the src approval flag. */
		if (CALI_F_LO || ct_leg_flag(src_to_dst, CALI_CT_LEG_APPROVED) ||
				(related && ct_leg_flag(dst_to_src, CALI_CT_LEG_APPROVED))) {
			CALI_CT_VERB("Packet approved by this workload's policy.");
		} else {
			/* Only approved by the other side (so far)?  Unlike
			 * TCP we have no way to distinguish packets that open a
			 * new connection so we have to return NEW here in order
			 * to invoke policy.
			 */
			CALI_CT_DEBUG("Packet not allowed by ingress/egress approval flags (TH).");
			result.rc = (tcp_header && !syn) ? CALI_CT_INVALID : CALI_CT_NEW;
		}
	} else if (CALI_F_FROM_HOST) {
		/* Dest of the packet is the endpoint, so check the dest approval flag. */
		if (CALI_F_LO || ct_leg_flag(dst_to_src, CALI_CT_LEG_APPROVED) ||
				(related && ct_leg_flag(src_to_dst, CALI_CT_LEG_APPROVED))) {
			// Packet was approved by the policy attached to this endpoint.
			CALI_CT_VERB("Packet approved by this workload's policy.");
		} else {
			/* Only approved by the other side (so far)?  Unlike
			 * TCP we have no way to distinguish packets that open a
			 * new connection so we have to return NEW here in order
			 * to invoke policy.
			 */
			CALI_CT_DEBUG("Packet not allowed by ingress/egress approval flags (FH).");
			result.rc = (tcp_header && !syn) ? CALI_CT_INVALID : CALI_CT_NEW;
		}
	}

	/* host_ifindex fallback for netkit: skb->ifindex is the peer there;
	 * we want to compare against the host-side primary that src_to_dst
	 * stores.
	 */
	__u32 ifindex = CALI_F_TO_HOST
		? (ctx->globals->data.host_ifindex ? ctx->globals->data.host_ifindex : ctx->skb->ifindex)
		: skb_ingress_ifindex(ctx->skb);

	if (tcp_header && !related) {
		if (ret_from_tun) {
			/* we returned from tunnel, we are after SNAT, unlike
			 * with NAT on workload, we hit FWD entry in both
			 * directions, so we need to swap the direction.
			 */
			struct calico_ct_leg *tmp = dst_to_src;

			dst_to_src = src_to_dst;
			src_to_dst = tmp;
		}
		if (tcp_header->rst && !ct_leg_flag(src_to_dst, CALI_CT_LEG_SYN_SEEN) &&
				ct_leg_flag(dst_to_src, CALI_CT_LEG_SYN_SEEN) &&
				!(tcp_header->ack && seqno_add(dst_to_src->seqno, 1) == tcp_header->ack_seq)) {
			/* The endpoint drops an RST to its SYN that does not ACK the SYN (RFC 793), so we ignore it too. */
			CALI_CT_DEBUG("RST does not ACK the SYN, not marking CT entry.");
		} else if (tcp_header->rst) {
			CALI_CT_DEBUG("RST seen, marking CT entry.");
			ct_leg_set_flags(src_to_dst, CALI_CT_LEG_RST_SEEN);
			tracking_v->rst_seen = now;
		} else if (tracking_v->rst_seen) {
			if (now - tracking_v->rst_seen > 2 * 60 * 1000000000ull || now - tracking_v->rst_seen > (1ull << 63)) {
				/* It's been a looong time (2m) since we saw the RST, we still see
				 * traffic, we must have seen traffic between now and rst_seen,
				 * otherwise the entry would have been GCed, the connection is
				 * likely established and the RST was spurious.
				 */
				tracking_v->rst_seen = 0;

				/* The RST also decremented the connlimit counter and
				 * claimed CONNLIMIT_DEC below. The recount has since
				 * restored the slot, so that claim is stale: release it,
				 * or this connection's real close finds the latch taken
				 * and frees its slot only at recount speed. Atomic AND to
				 * match the atomic OR that claims it -- a byte-wide RMW
				 * on flags3 would race with a claim on another CPU.
				 */
				__sync_fetch_and_and(&v->type_flags_word, ~(__u32)CALI_CT_FLAG_CONNLIMIT_DEC);
			}
		}
		ct_tcp_entry_update(ctx, tcp_header, src_to_dst, dst_to_src, ifindex);

		/* Decrement connlimit counter when a TCP connection closes. Both
		 * FINs means both endpoints agreed, which one party cannot forge;
		 * an RST is one packet from either side, so it releases nothing
		 * here and the slot comes back when the entry is purged or the
		 * recount rebases. The helper sets CONNLIMIT_DEC before
		 * decrementing so concurrent paths bail.
		 */
		if (ct_leg_flag(src_to_dst, CALI_CT_LEG_FIN_SEEN) &&
				ct_leg_flag(dst_to_src, CALI_CT_LEG_FIN_SEEN)) {
			qos_connlimit_decrement_for_ct(tracking_v);
		}
	}

	if (src_to_dst->ifindex != ifindex) {
		// Conntrack entry records a different ingress interface than the one the
		// packet arrived on (or it has no record yet).
		if (CALI_F_TO_HOST) {
			bool same_if = false;
			// Packet is towards the host so this program is the first to see the packet.
			if (src_to_dst->ifindex == CT_INVALID_IFINDEX) {
				// Conntrack entry has no record of the ingress interface, this should
				// be a response packet but we can't be 100% sure.
				CALI_CT_DEBUG("First response packet? ifindex=%d", ifindex);
				/* Check if the return packet follow the same path as the request. */
				same_if = dst_to_src->ifindex == ifindex;
			} else {
				// The interface has changed; either a change to routing or someone's doing
				// something nasty.
				CALI_CT_DEBUG("CT RPF failed ifindex %d != %d",
						src_to_dst->ifindex, ifindex);
			}

			int rpf_passed = RPF_RES_FAIL;
			__u32 rev_ifindex = CT_INVALID_IFINDEX;
			if (same_if || ret_from_tun || CALI_F_NAT_IF || CALI_F_LO) {
				/* Do not worry about packets returning from the same direction as
				 * the outgoing packets.
				 *
				 * Do not check if packets are returning from the NP vxlan tunnel.
				 */
				rpf_passed = RPF_RES_STRICT;
			} else if (CALI_F_HEP) {
				rpf_passed = hep_rpf_check(ctx, &rev_ifindex);
			} else {
				rpf_passed = wep_rpf_check(ctx, cali_rt_lookup(&ctx->state->ip_src));
			}

			switch (rpf_passed) {
			case RPF_RES_FAIL:
				ct_result_set_flag(result.rc, CT_RES_RPF_FAILED);
				ct_leg_repoint(src_to_dst, CT_INVALID_IFINDEX, 0);
				CALI_CT_DEBUG("CT RPF failed invalidating ifindex");
				break;
			case RPF_RES_STRICT:
				if (!related) {
					CALI_CT_DEBUG("Updating ifindex from %d to %d",
							src_to_dst->ifindex, ifindex);
					/* An honest ingress record again: the pin and its
					 * validation are void, and the kind claim is this
					 * program's own.
					 */
					ct_leg_repoint(src_to_dst, ifindex,
							IFACE_ENCAPS ? CALI_CT_LEG_TUNNEL : 0);
				}
				break;
			case RPF_RES_DISABLED:
			case RPF_RES_LOOSE:
				if (!related) {
					/* rev_ifindex is the device that reaches the
					 * packet's source - exactly the egress hint this
					 * leg owes the opposite direction. Record it
					 * rather than discard it; PINNED, because it is
					 * no longer an ingress record.
					 *
					 * Not pinned for a tun_ip flow: the ifindex is
					 * half the {tun_ip, ifindex} ARP-map key. Such a
					 * leg still discards.
					 *
					 * No kind claim: the new device's kind is the
					 * reply side's to stamp.
					 */
					if (rev_ifindex != CT_INVALID_IFINDEX &&
							ip_void(result.tun_ip)) {
						if (src_to_dst->ifindex != rev_ifindex) {
							CALI_CT_DEBUG("Packet from unexpected ingress dev %d "
									"- pinning egress %d", ifindex, rev_ifindex);
						}
						ct_leg_repoint(src_to_dst, rev_ifindex, CALI_CT_LEG_PINNED);
					} else {
						CALI_CT_DEBUG("Packet from unexpected ingress dev - rpf loose or disabled "
								"- reset ifindex", src_to_dst->ifindex, ifindex);
						ct_leg_repoint(src_to_dst, CT_INVALID_IFINDEX, 0);
					}
				}
				break;
			}
		}
	}

	if (CALI_F_TO_HOST) {
		/* The conntrack map outlives upgrades: a leg written by a version
		 * without the tunnel bit may lack it. A packet confirming the
		 * recorded ingress refreshes the claims from this program's
		 * provenance.
		 */
		if (!related && src_to_dst->ifindex == ifindex) {
			ct_leg_refresh_kind(ctx, src_to_dst);
		}
		/* The opposite leg's ifindex is that direction's ingress record,
		 * handed to this direction as an egress hint. That only holds
		 * while the flow is symmetric: if this destination needs encap but
		 * the opposite direction arrives natively, the hint is a physical
		 * device and redirecting there would emit the raw inner frame.
		 * Resolve the real egress once and record it in the leg.
		 */
		if (CALI_F_FROM_WEP && !related &&
				ct_result_rc(result.rc) >= CALI_CT_ESTABLISHED &&
				ct_result_rc(result.rc) <= CALI_CT_ESTABLISHED_DNAT &&
				!ct_result_rpf_failed(result.rc) &&
				!ct_leg_flag(dst_to_src, CALI_CT_LEG_CHECKED) &&
				dst_to_src->ifindex != CT_INVALID_IFINDEX &&
				ip_void(result.tun_ip)) {
			/* Only a packet whose verdict stands may spend the
			 * once-per-leg validation: an RPF-failed packet is dropped
			 * later but this code still runs, and a verdict downgraded
			 * by the approval check (NEW/INVALID, see CORE-13223) no
			 * longer identifies a DNAT flow, so validation would
			 * target the un-routed service VIP and stamp CHECKED for
			 * good.
			 *
			 * tun_ip flows are excluded: the hint is the {tun_ip,
			 * ifindex} ARP-map egress record of the return-encap path,
			 * not a routing hint.
			 *
			 * The CT lookup runs before NAT, so for a DNAT flow ip_dst
			 * still holds the service address; validate against the
			 * backend, the address the packet is routed by.
			 */
			ipv46_addr_t *fwd_dst = &ctx->state->ip_dst;
			__u16 fwd_dport = ctx->state->dport;

			if (ct_result_rc(result.rc) == CALI_CT_ESTABLISHED_DNAT) {
				fwd_dst = &result.nat_ip;
				fwd_dport = result.nat_port;
			}
			ct_leg_validate_fwd(ctx, dst_to_src, fwd_dst, fwd_dport);
		}

		/* Fill in the ifindex we recorded in the opposite direction. The caller
		 * may use it to directly forward the packet to the same interface where
		 * packets in the opposite direction are coming from.
		 *
		 * Advisory: a writer dropping a claim can be straddled here,
		 * pairing TUNNEL with the device that replaced it for one packet.
		 */
		result.fwd_flags = ((*(volatile __u32 *)&dst_to_src->bits_word) &
				CALI_CT_LEG_TUNNEL) ? CT_FWD_FLAG_TUNNEL : 0;
		result.ifindex_fwd = *(volatile __u32 *)&dst_to_src->ifindex;
		if (ct_leg_flag(dst_to_src, CALI_CT_LEG_WORKLOAD)) {
			ct_result_set_flag(result.rc, CT_RES_TO_WORKLOAD);
		}
	}

	/* Only WEPs count a NAT-outgoing entry; a HEP finds it only when no SNAT happened. */
	bool count = (result.flags & CALI_CT_FLAG_NAT_OUT) ? CALI_F_WEP :
			((CALI_F_INGRESS && IFACE_ENCAPS) || !skb_seen(ctx->skb));
	if (count) {
		/* Account for the src->dst leg if we haven't seen the packet yet.
		 * Since when the traffic is tunneled, BPF program on the host
		 * iface sees it first and marks it as seen before another
		 * program sees the packet as decaped. Only then we can account
		 * for the bytes and packets. Unfortunately, we need to mark the
		 * packets as seen otherwise they would get dropped as something
		 * we missed.
		 *
		 * Needs to be done for tunnels that preserve the packet, like
		 * IPIP and unlike wireguard.
		 */
		src_to_dst->packets++;
		src_to_dst->bytes += ctx->skb->len;
	}

	if (syn) {
		CALI_CT_DEBUG("packet is SYN");
		ct_result_set_flag(result.rc, CT_RES_SYN);

		/* For ingress connection limit, propagate the CT entry's
		 * CONNLIMIT_INGRESS / CONNLIMIT_INGRESS_REJECTED flags to the result
		 * so accepted_entrypoint can decide what to do without an
		 * extra CT lookup. The flags themselves are written by
		 * accepted_entrypoint after the limit check resolves —
		 * INGRESS on success, REJECTED on failure, never both
		 */
		if (CALI_F_TO_WEP && INGRESS_CONN_LIMIT_CONFIGURED) {
			__u32 cl = ct_value_get_flags(tracking_v);
			if (cl & CALI_CT_FLAG_CONNLIMIT_INGRESS) {
				result.flags |= CALI_CT_FLAG_CONNLIMIT_INGRESS;
			}
			if (cl & CALI_CT_FLAG_CONNLIMIT_INGRESS_REJECTED) {
				result.flags |= CALI_CT_FLAG_CONNLIMIT_INGRESS_REJECTED;
			}
		}
	}

	CALI_CT_DEBUG("result: 0x%x", result.rc);

	if (related) {
		ct_result_set_flag(result.rc, CT_RES_RELATED);
		CALI_CT_DEBUG("result: related");
	}

	return result;

out_lookup_fail:
	/* The result may hold state of an entry we just recycled or discarded. */
	result.rc = CALI_CT_NEW;
	result.flags = 0;
	result.ifindex_created = CT_INVALID_IFINDEX;
	CALI_CT_DEBUG("result: NEW.");
	return result;
out_related_miss:
	result.rc = CALI_CT_RELATED_MISS;
	result.flags = 0;
	CALI_CT_DEBUG("result: RELATED_MISS.");
	return result;
out_invalid:
	result.rc = CALI_CT_INVALID;
	CALI_CT_DEBUG("result: INVALID.");
	return result;
}

/* creates connection tracking for tracked protocols */
static CALI_BPF_INLINE int conntrack_create(struct cali_tc_ctx *ctx, struct ct_create_ctx *ct_ctx)
{
	struct calico_ct_key *k = &ctx->scratch->ct_key;
	int err;

	if (ctx->state->flags & CALI_ST_SUPPRESS_CT_STATE) {
		// CT state creation is suppressed.
		return 0;
	}

	err = calico_ct_v4_create_tracking(ctx, ct_ctx, k);
	if (err) {
		CALI_DEBUG("calico_ct_v4_create_tracking err %d", err);
		return err;
	}

	if (ct_ctx->type == CALI_CT_TYPE_NAT_REV) {
		err = calico_ct_create_nat_fwd(ctx, ct_ctx, k);
		if (err) {
			/* XXX we should clean up the tracking entry */
		}
	}

	return err;
}

#endif /* __CALI_CONNTRACK_H__ */
