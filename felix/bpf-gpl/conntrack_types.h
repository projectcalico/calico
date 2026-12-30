// Project Calico BPF dataplane programs.
// Copyright (c) 2020-2025 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

#ifndef __CALI_CONNTRACK_TYPES_H__
#define __CALI_CONNTRACK_TYPES_H__

#include <linux/tcp.h>

#include "cali_bpf.h"
#include "ip_addr.h"

// Connection tracking.

struct calico_ct_key {
	__u32 protocol;
	ipv46_addr_t addr_a; // NBO
	ipv46_addr_t addr_b; // NBO
	__u16 port_a, port_b; // HBO
};

enum cali_ct_type {
	CALI_CT_TYPE_NORMAL	= 0x00, /* Non-NATted entry. */
	CALI_CT_TYPE_NAT_FWD	= 0x01, /* Forward entry for a DNATted flow, keyed on orig src/dst.
					 * Points to the reverse entry.
					 */
	CALI_CT_TYPE_NAT_REV	= 0x02, /* "Reverse" entry for a NATted flow, contains NAT +
					 * tracking information.
					 */
};

#define CALI_CT_FLAG_NAT_OUT	0x01
#define CALI_CT_FLAG_DSR_FWD	0x02 /* marks entry into the tunnel on the fwd node when dsr */
#define CALI_CT_FLAG_NP_FWD	0x04 /* marks entry into the tunnel on the fwd node */
#define CALI_CT_FLAG_SKIP_FIB	0x08 /* marks traffic that should pass through host IP stack */
#define CALI_CT_FLAG_RES_0x10	0x10 /* reserved */
#define CALI_CT_FLAG_RES_0x20	0x20 /* reserved */
#define CALI_CT_FLAG_EXT_LOCAL	0x40 /* marks traffic from external client to a local service */
#define CALI_CT_FLAG_VIA_NAT_IF	0x80 /* marks connection first seen on the service veth */
#define CALI_CT_FLAG_BA		0x100 /* marks that src->dst is the B->A leg */
#define CALI_CT_FLAG_HOST_PSNAT 0x200 /* marks that this is from host port collision resolution */
#define CALI_CT_FLAG_SVC_SELF	0x400 /* marks connections from a pod via service to self */
#define CALI_CT_FLAG_NP_LOOP	0x800 /* marks connections that were turned around when accessing nodeport on a local IP */
#define CALI_CT_FLAG_NP_REMOTE	0x1000 /* marks connections from local host to remote backend of a nodeport */
#define CALI_CT_FLAG_NP_NO_DSR	0x2000 /* marks connections from a client which is excluded from DSR */
#define CALI_CT_FLAG_SKIP_REDIR_PEER	0x4000 /* marks connections from a client which is excluded from redir */
#define CALI_CT_FLAG_SET_DSCP	0x8000 /* marks connections that needs to set DSCP */
#define CALI_CT_FLAG_MAGLEV	0X10000 /* marks Maglev connections. Allows packets of an existing to arrive via a different tunnel after failover. */
#define CALI_CT_FLAG_SEND_RESET	0x20000 /* marks connections where we should send a TCP RST on behalf of the workload */
#define CALI_CT_FLAG_CONNLIMIT_INGRESS	0x40000 /* marks connections counted against an ingress connection limit */
#define CALI_CT_FLAG_CONNLIMIT_INGRESS_REJECTED	0x80000 /* marks connections rejected by the ingress connection limit */
#define CALI_CT_FLAG_CONNLIMIT_EGRESS	0x100000 /* marks connections counted against an egress connection limit */
#define CALI_CT_FLAG_CONNLIMIT_DEC	0x200000 /* marks connections already decremented from connlimit counter */
/* Set at to-wep when policy was skipped because the source is a local host
 * route. The ingress connlimit check is skipped for the same reason. */
#define CALI_CT_FLAG_HOST_ORIGIN	0x400000
#define CALI_CT_FLAG_OVERLAY_REPLY	0x800000 /* reply of a host-originated overlay flow must be re-encapsulated (BPFOverlayHostSourceIP=HostAddress) */

/* Flags kept in calico_ct_leg's bits_word. felix/bpf/conntrack/v4 map.go and
 * map6.go mirror these bit positions.
 */
#define CALI_CT_LEG_SYN_SEEN	(1U << 0)
#define CALI_CT_LEG_ACK_SEEN	(1U << 1)
#define CALI_CT_LEG_FIN_SEEN	(1U << 2)
#define CALI_CT_LEG_RST_SEEN	(1U << 3)
#define CALI_CT_LEG_APPROVED	(1U << 4)
#define CALI_CT_LEG_OPENER	(1U << 5)
#define CALI_CT_LEG_WORKLOAD	(1U << 6) /* This leg was created from workload */
#define CALI_CT_LEG_TUNNEL	(1U << 7) /* ifindex is a validated egress for this
					   * flow's encap-flagged destinations, a device
					   * that encapsulates. Written only by whoever
					   * has authority over the device: the program
					   * attached to it for an ingress record, or
					   * the validator for a leg it pinned. Cleared
					   * before the ifindex store and re-set only
					   * after, so a writer adding it is never seen
					   * ahead of its device; one dropping it can be
					   * straddled.
					   */
#define CALI_CT_LEG_PINNED	(1U << 8) /* ifindex is a resolved egress for the
					   * opposite direction, not this direction's
					   * ingress record. Bookkeeping for userspace
					   * cleanup; the dataplane still reconciles the
					   * leg against routing like any other mismatch.
					   */
#define CALI_CT_LEG_CHECKED	(1U << 9) /* ifindex has been validated against the
					   * route to this leg's source, no need to
					   * resolve it again
					   */

/* What the leg claims about the device in its ifindex. */
#define CALI_CT_LEG_CLAIMS	(CALI_CT_LEG_TUNNEL | CALI_CT_LEG_PINNED | \
				 CALI_CT_LEG_CHECKED)

struct calico_ct_leg {
	__u64 bytes;
	__u32 packets;
	__u32 seqno;

	__u32 bits_word; /* CALI_CT_LEG_* flags; see the helpers below. */

	__u32 ifindex; /* For a CT leg where packets ingress through an interface towards
			* the host, this is the ingress interface index.  For a CT leg
			* where packets originate _from_ the host, it's CT_INVALID_IFINDEX
			* (0).  While CALI_CT_LEG_PINNED is set it is instead a resolved
			* egress for the opposite direction.
			*/
};

#define ct_leg_flag(leg, f)	(!!((leg)->bits_word & (f)))

/* Both directions, and parallel packets on other CPUs, write each leg word; a
 * plain |= can lose an update.
 */
static CALI_BPF_INLINE void ct_leg_set_flags(struct calico_ct_leg *leg, __u32 f)
{
	__sync_fetch_and_or(&leg->bits_word, f);
}

static CALI_BPF_INLINE void ct_leg_clear_flags(struct calico_ct_leg *leg, __u32 f)
{
	__sync_fetch_and_and(&leg->bits_word, ~f);
}

#define CT_INVALID_IFINDEX	0

/* ct_leg_repoint points a leg at ifindex and leaves it claiming exactly
 * claims, which must describe that device.
 *
 * Claims the new device does not carry are cleared before the ifindex store
 * and the new ones set only after, so a reader never sees a claim this call
 * is adding ahead of its device. A claim being dropped can still be read
 * beside the device that replaced it.
 *
 * Reaffirming the device the leg already names only adds claims: clearing
 * there would void the other direction's kind stamp on every packet.
 *
 * Each write is guarded by a read, so a leg that already holds the wanted
 * state costs no atomic.
 */
static CALI_BPF_INLINE void ct_leg_repoint(struct calico_ct_leg *leg, __u32 ifindex,
					   __u32 claims)
{
	__u32 bits = leg->bits_word;

	if (leg->ifindex != ifindex) {
		__u32 stale = bits & CALI_CT_LEG_CLAIMS & ~claims;

		if (stale) {
			ct_leg_clear_flags(leg, stale);
			bits &= ~stale;
		}
		leg->ifindex = ifindex;
	}

	if (claims & ~bits) {
		ct_leg_set_flags(leg, claims & ~bits);
	}
}
struct calico_ct_value {
	union {
		__u64 rst_seen;
		__u64 udp_tunneled_since; /* UDP only, see ct_udp_node_knows() */
	};
	__u64 last_seen;	// 8
	// type/flags/flags3/flags4 are overlaid with type_flags_word so the
	// close-path connlimit decrement can claim CONNLIMIT_DEC with a single
	// atomic (__sync_fetch_and_or) on a properly-typed 4-byte-aligned word
	// rather than a __u8-to-__u32 pointer cast. See
	// qos_connlimit_decrement_for_ct.
	union {
		struct {
			__u8 type;	// 16
			__u8 flags;

			__u8 flags3;
			__u8 flags4;
		};
		__u32 type_flags_word;
	};
	// Important to use explicit padding, otherwise the compiler can decide
	// not to zero the padding bytes, which upsets the verifier.  Worse than
	// that, debug logging often prevents such optimisation resulting in
	// failures when debug logging is compiled out only :-).
	__u8 pad0[3];
	__u8 flags2;
	union {
		// CALI_CT_TYPE_NORMAL and CALI_CT_TYPE_NAT_REV.
		struct {
			struct calico_ct_leg a_to_b;	// 24
			struct calico_ct_leg b_to_a;	// 48

			// CALI_CT_TYPE_NAT_REV
			// tun_ip is set only when a NodePort connection is forwarded to a
			// backend on another node; it holds that node's IP so the reply can
			// be tunneled back via the forwarding node (dnat_return_should_encap).
			ipv46_addr_t tun_ip;	// 72
			ipv46_addr_t orig_ip;	// 76
			__u16 orig_port;	// 80
			__u16 orig_sport;	// 82
			ipv46_addr_t orig_sip;	// 84
		};

		// CALI_CT_TYPE_NAT_FWD; key for the CALI_CT_TYPE_NAT_REV entry.
		struct {
			struct calico_ct_key nat_rev_key;  // 24
			__u16 nat_sport;
#ifdef IPVER6
			__u8 pad2[60];
#else
			__u8 pad2[46];
#endif
		};
	};

	/* 64bit aligned by here */
};

static CALI_BPF_INLINE void __xxx_compile_asserts(void) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-local-typedef"
#ifdef IPVER6
	COMPILE_TIME_ASSERT((sizeof(struct calico_ct_value) == 128))
#else
	COMPILE_TIME_ASSERT((sizeof(struct calico_ct_value) == 88))
#endif
	COMPILE_TIME_ASSERT((sizeof(struct calico_ct_leg) == 24))
	// qos_connlimit_decrement_for_ct claims CONNLIMIT_DEC with an atomic OR on
	// type_flags_word; on little-endian (amd64/arm64, the BPF dataplane arches)
	// flags3 must be byte 2 of the word for the bit to land there. Guard the
	// offset so a struct reshuffle fails the build rather than corrupting a
	// neighbouring field.
	COMPILE_TIME_ASSERT(__builtin_offsetof(struct calico_ct_value, flags3) -
			__builtin_offsetof(struct calico_ct_value, type_flags_word) == 2)
#pragma clang diagnostic pop
}

#define ct_value_set_flags(v, f) do {		\
	(v)->flags |= ((f) & 0xff);		\
	(v)->flags2 |= (((f) >> 8) & 0xff);	\
	(v)->flags3 |= (((f) >> 16) & 0xff);	\
	(v)->flags4 |= (((f) >> 24) & 0xff);	\
} while(0)

#define ct_value_clear_flags(v, f) do {		\
	(v)->flags &= ~((f) & 0xff);		\
	(v)->flags2 &= ~(((f) >> 8) & 0xff);	\
	(v)->flags3 &= ~(((f) >> 16) & 0xff);	\
	(v)->flags4 &= ~(((f) >> 24) & 0xff);	\
} while(0)

#define ct_value_get_flags(v) ({									\
	__u32 ret = (v)->flags | ((v)->flags2 << 8) | ((v)->flags3 << 16) | ((v)->flags4 << 24);	\
													\
	ret;												\
})

struct ct_lookup_ctx {
	__u8 proto;
	DECLARE_IP_ADDR(src);
	DECLARE_IP_ADDR(dst);
	__u16 sport;
	__u16 dport;
	struct tcphdr *tcp;
};

struct ct_create_ctx {
	ipv46_addr_t orig_src;
	ipv46_addr_t src;
	ipv46_addr_t orig_dst;
	ipv46_addr_t dst;
	__u16 sport;
	__u16 dport;
	__u16 orig_dport;
	__u16 orig_sport;
	struct tcphdr *tcp;
	ipv46_addr_t tun_ip; /* is set when the packet arrive through the NP tunnel.
			* It is also set on the first node when we create the
			* initial CT entry for the tunneled traffic. */
	__u32 flags;
	__u8 proto;
	__u8 __pad[3];
	enum cali_ct_type type;
	bool allow_return;
};

#ifdef IPVER6
CALI_MAP_NAMED(cali_v6_ct, cali_ct, 4,
#else
CALI_MAP_NAMED(cali_v4_ct, cali_ct, 4,
#endif
		BPF_MAP_TYPE_LRU_HASH,
		struct calico_ct_key, struct calico_ct_value,
		512000, 0)

enum calico_ct_result_type {
	/* CALI_CT_NEW means that the packet is not part of a known conntrack flow.
	 * TCP SYN packets are always treated as NEW so they always go through policy. */
	CALI_CT_NEW = 0,
	/* CALI_CT_MID_FLOW_MISS indicates that the packet is known to be of a type that
	 * cannot be the start of a flow but it also has no matching conntrack entry.  For
	 * example, a TCP packet without SYN set. */
	CALI_CT_MID_FLOW_MISS = 1,
	/* CALI_CT_ESTABLISHED indicates the packet is part of a known flow, approved at "this"
	 * side.  I.e. it's safe to let this packet through _this_ program.  If a packet is
	 * ESTABLISHED but not ESTABLISHED_BYPASS then it has only been approved by _this_
	 * program, but downstream programs still need to have their say. For example, if this
	 * is a workload egress program then it implements egress policy for one workload. If
	 * that workload communicates with another workload on the same host then the packet
	 * needs to be approved by the ingress policy program attached to the other workload. */
	CALI_CT_ESTABLISHED = 2,
	/* CALI_CT_ESTABLISHED_BYPASS indicates the packet is part of a known flow and *both*
	 * legs of the conntrack entry have been approved.  Hence it is safe to set the bypass
	 * mark bit on the traffic so that any downstream BPF programs let the packet through
	 * automatically. */
	CALI_CT_ESTABLISHED_BYPASS = 3,
	/* CALI_CT_ESTABLISHED_SNAT means the packet is a response packet on a NATted flow;
	 * hence the packet needs to be SNATted. The new src IP and port are returned in
	 * result.nat_ip and result.nat_port. */
	CALI_CT_ESTABLISHED_SNAT = 4,
	/* CALI_CT_ESTABLISHED_DNAT means the packet is a request packet on a NATted flow;
	 * hence the packet needs to be DNATted. The new dst IP and port are returned in
	 * result.nat_ip and result.nat_port. */
	CALI_CT_ESTABLISHED_DNAT = 5,
	/* CALI_CT_INVALID is returned for packets that cannot be parsed (e.g. invalid ICMP response)
	 * or for packet that have a conntrack entry that is only approved by the other leg
	 * (indicating that policy on this leg failed to allow the packet). */
	CALI_CT_INVALID = 6,
	/* CALI_CT_MAGLEV_MID_FLOW_MISS is set (in the Maglev program) for packets which were
	 * originally CALI_CT_MID_FLOW_MISS, but where the maglev-lookup returned a backend.
	 * It indicates that a midflow Maglev packet should be treated as a failed-over connection.
	 * This is similar to handling CALI_CT_NEW. */
	CALI_CT_MAGLEV_MID_FLOW_MISS = 7,
	/* CALI_CT_RELATED_MISS is returned for an ICMP error whose inner packet has no
	 * conntrack entry.  Like CALI_CT_MID_FLOW_MISS, it is a miss that the Maglev
	 * program may resolve: an error for a Maglev VIP is relayed to the backend's
	 * node.  Otherwise, on host ingress it falls through to *tables, which accepts it
 * only if Linux conntrack knows the flow; elsewhere it is dropped. */
	CALI_CT_RELATED_MISS = 8,
};

#define CT_RES_RELATED         0x100
#define CT_RES_RPF_FAILED      0x200
#define CT_RES_TUN_SRC_CHANGED 0x400
#define CT_RES_RESERVED_800	0x800
#define CT_RES_SYN		0x1000
#define CT_RES_CONFIRMED	0x2000
#define CT_RES_TO_WORKLOAD	0x4000

#define ct_result_rc(rc)			((rc) & 0xff)
#define ct_result_flags(rc)			((rc) & ~0xff)
#define ct_result_set_rc(val, rc)		((val) = ct_result_flags(val) | (rc))
#define ct_result_set_flag(val, flags)		((val) |= (flags))
#define ct_result_clear_flag(val, flags)	((val) &= ~(flags))

#define ct_result_is_related(rc)	((rc) & CT_RES_RELATED)
#define ct_result_rpf_failed(rc)	((rc) & CT_RES_RPF_FAILED)
#define ct_result_tun_src_changed(rc)	((rc) & CT_RES_TUN_SRC_CHANGED)
#define ct_result_is_syn(rc)		((rc) & CT_RES_SYN)
#define ct_result_is_confirmed(rc)	((rc) & CT_RES_CONFIRMED)
#define ct_result_is_to_workload(rc)	((rc) & CT_RES_TO_WORKLOAD)

#define CT_FWD_FLAG_TUNNEL	0x1 /* ifindex_fwd is a tunnel device */

struct calico_ct_result {
	__s16 rc;
	__u16 fwd_flags; /* CT_FWD_FLAG_* properties of ifindex_fwd */
	__u32 flags;
	ipv46_addr_t nat_ip;
	ipv46_addr_t nat_sip;
	__u16 nat_port;
	__u16 nat_sport;
	ipv46_addr_t tun_ip;   /* NodePort-forwarding node IP from the NAT_REV entry;
				* a reply with tun_ip set must encap back to that node. */
	__u32 ifindex_fwd; /* if set, the ifindex where the packet should be forwarded */
	__u32 ifindex_created; /* For a CT state that was created by a packet ingressing
				* through an interface towards the host, this is the
				* ingress interface index.  For a CT state created by a
				* packet _from_ the host, it's CT_INVALID_IFINDEX (0).
				*
				* Meaningful only for WEP- or host-opened flows - what
				* DNS snooping keys on. A HEP-opened flow's opener leg
				* can be pinned (an egress record), but no consumer
				* reads those flows.
				*/
};

#endif /* __CALI_CONNTRAC_TYPESK_H__ */
