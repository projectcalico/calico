// Project Calico BPF dataplane programs.
// Copyright (c) 2020-2022 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

#ifndef __CALI_FIB_CO_RE_H__
#define __CALI_FIB_CO_RE_H__

#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>

#include "arp.h"
#include "cali_bpf.h"
#include "conntrack.h"
#include "conntrack_types.h"
#include "counters.h"
#include "fib_common.h"
#include "globals.h"
#include "ip_addr.h"
#include "log.h"
#include "profiling.h"
#include "reasons.h"
#include "routes.h"
#include "skb.h"
#include "types.h"
#ifndef IPVER6
#include "ip_v4_fragment.h"
#endif

/* Inserts an Ethernet header ahead of an L3 program's IP header.  Call once a
 * redirect is armed; it takes effect only after the program returns. */
static CALI_BPF_INLINE int make_room_for_l2_header(struct cali_tc_ctx *ctx)
{
	int rc = bpf_skb_change_head(ctx->skb, ETH_HLEN, 0);
	if (rc < 0) {
		CALI_DEBUG("bpf_skb_change_head failed %d.", rc);
		return rc;
	}

	skb_refresh_start_end(ctx);
	if (ctx->data_start + ETH_SIZE + IP_SIZE > ctx->data_end) {
		CALI_DEBUG("Too short");
		return -1;
	}

	/* skb_iphdr_offset() assumes the L3 packet layout, and it does not know
	  * about the header just inserted. Calculate header offset by hand. */
	ctx->ip_header = ctx->data_start + ETH_SIZE;

#ifdef IPVER6
	eth_hdr(ctx)->h_proto = bpf_htons(ETH_P_IPV6);
#else
	eth_hdr(ctx)->h_proto = bpf_htons(ETH_P_IP);
#endif
	return 0;
}

static CALI_BPF_INLINE int try_redirect_to_peer(struct cali_tc_ctx *ctx)
{
	struct cali_tc_state *state = ctx->state;
	int rc = 0;
	bool redirect_peer = GLOBAL_FLAGS & CALI_GLOBALS_REDIRECT_PEER;
	/* Redirecting a SYN skips the destination's program, and with it the
	 * policy that tc.c deliberately forces on every SYN. */
	if (redirect_peer && ct_result_rc(state->ct_result.rc) == CALI_CT_ESTABLISHED_BYPASS &&
			state->ct_result.ifindex_fwd != CT_INVALID_IFINDEX  &&
			!(ctx->state->ct_result.flags & CALI_CT_FLAG_SKIP_REDIR_PEER) &&
			!is_tcp_syn(ctx)) {
		rc = bpf_redirect_peer(state->ct_result.ifindex_fwd, 0);
		if (rc == TC_ACT_REDIRECT) {
			if (CALI_F_L3 && make_room_for_l2_header(ctx) < 0) {
				return TC_ACT_UNSPEC;
			}
			counter_inc(ctx, CALI_REDIRECT_PEER);
			CALI_DEBUG("Redirect to peer interface (%d) succeeded.", state->ct_result.ifindex_fwd);
			return rc;
		}
	}
	return TC_ACT_UNSPEC;
}

static CALI_BPF_INLINE void fib_error_log(struct cali_tc_ctx *ctx,int rc)
{
	if (rc < 0) {
		CALI_DEBUG("FIB lookup failed (bad input): %d.", rc);
		rc = TC_ACT_UNSPEC;
	} else {
		CALI_DEBUG("FIB lookup failed (FIB problem): %d.", rc);
		rc = TC_ACT_UNSPEC;
	}
}

static CALI_BPF_INLINE int forward_or_drop(struct cali_tc_ctx *ctx)
{
	int rc = ctx->state->fwd.res;
	struct cali_tc_state *state = ctx->state;
	__u32 fib_flags = 0;
#if CALI_FIB_ENABLED
	/* Set by whichever redirect needs an Ethernet header; see no_fib_redirect. */
	bool add_l2 = false;
#endif

	if (rc == TC_ACT_SHOT) {
		goto deny;
	}

	CALI_DEBUG("forward_or_drop fib %d", fwd_fib(&ctx->state->fwd));
	CALI_DEBUG("forward_or_drop mark 0x%x", ctx->state->fwd.mark);
	CALI_DEBUG("forward_or_drop state flags 0x%llx", state->flags);

#ifndef IPVER6
	if (ctx->state->flags & CALI_ST_FIRST_FRAG) {
		/* Revalidate the access to the packet */
		if (skb_refresh_validate_ptrs(ctx, UDP_SIZE)) {
			deny_reason(ctx, CALI_REASON_SHORT);
			CALI_DEBUG("Too short");
			goto deny;
		}
		frags4_record_ct(ctx);
	}
#endif

	if (!bpf_core_field_exists(((struct bpf_fib_lookup *)0)->mark)) {
		if (CALI_F_FROM_WEP && EXT_TO_SVC_MARK && ctx->state->ct_result.flags & CALI_CT_FLAG_EXT_LOCAL) {
			/* needs to go via routing in netfilter unless we have access
			 * to BPF_FIB_LOOKUP_MARK in kernel 6.10+
			 */
			goto skip_fib;
		}
	} else {
		fib_flags = BPF_FIB_LOOKUP_MARK;
	}

	if (ctx->state->flags & CALI_ST_SKIP_REDIR_ONCE) {
		goto skip_fib;
	}

	if (CALI_F_FROM_WEP && (GLOBAL_FLAGS & CALI_GLOBALS_SKIP_EGRESS_REDIRECT)) {
		goto skip_fib;
	}

	if (rc == CALI_RES_REDIR_BACK) {
		int redir_flags = 0;
		/* On netkit a to-workload program runs with skb->dev already swapped
		 * to the pod-side peer, so skb->ifindex is the peer's and
		 * BPF_F_INGRESS would deliver into the pod; transmitting out of it is
		 * what sends the packet back towards the host. On veth skb->ifindex
		 * is the host-side device and BPF_F_INGRESS is the way back. */
		if (CALI_F_FROM_HOST && !ctx->globals->data.host_ifindex) {
			redir_flags = BPF_F_INGRESS;
		}

		/* Revalidate the access to the packet */
		if (skb_refresh_validate_ptrs_l4(ctx)) {
			deny_reason(ctx, CALI_REASON_SHORT);
			CALI_DEBUG("Too short");
			goto deny;
		}

		/* Swap the MACs as we are turning it back */
		struct ethhdr *eth_hdr = ctx->data_start;
		unsigned char mac[ETH_ALEN];
		__builtin_memcpy(mac, &eth_hdr->h_dest, ETH_ALEN);
		__builtin_memcpy(&eth_hdr->h_dest, &eth_hdr->h_source, ETH_ALEN);
		__builtin_memcpy(&eth_hdr->h_source, mac, ETH_ALEN);

		rc = bpf_redirect(ctx->skb->ifindex, redir_flags);
		if (rc == TC_ACT_REDIRECT) {
			counter_inc(ctx, CALI_REDIRECT);
			CALI_DEBUG("Redirect to the same interface (%d) succeeded.", ctx->skb->ifindex);
			goto skip_fib;
		}

		CALI_DEBUG("Redirect to the same interface (%d) failed.", ctx->skb->ifindex);
		goto deny;
	} else if (rc == CALI_RES_REDIR_IFINDEX) {
		__u32 iface = state->ct_result.ifindex_fwd;

		struct arp_value *arpv;

		struct arp_key arpk = {
			.ip = iface != NATIN_IFACE ? state->ip_dst : VOID_IP,
			.ifindex = iface,
		};

		arpv = cali_arp_lookup_elem(&arpk);
		if (!arpv) {
			CALI_DEBUG("ARP lookup failed for " IP_FMT " dev %d",
					debug_ip(state->ip_dst), iface);
			goto skip_redir_ifindex;
		}

		/* Revalidate the access to the packet */
		skb_refresh_start_end(ctx);
		if (ctx->data_start + sizeof(struct ethhdr) > ctx->data_end) {
			deny_reason(ctx, CALI_REASON_SHORT);
			CALI_DEBUG("Too short");
			goto deny;
		}

		/* Patch in the MAC addresses that should be set on the next hop. */
		struct ethhdr *eth_hdr = ctx->data_start;
		__builtin_memcpy(&eth_hdr->h_dest, arpv->mac_dst, ETH_ALEN);
		__builtin_memcpy(&eth_hdr->h_source, arpv->mac_src, ETH_ALEN);

		rc = bpf_redirect(iface, 0);
		if (rc == TC_ACT_REDIRECT) {
			counter_inc(ctx, CALI_REDIRECT);
			CALI_DEBUG("Redirect directly to interface (%d) succeeded.", iface);
			goto skip_fib;
		}

skip_redir_ifindex:
		CALI_DEBUG("Redirect directly to interface (%d) failed.", iface);
		/* fall through to FIB if enabled or the IP stack, don't give up yet. */
		rc = TC_ACT_UNSPEC;
	} else if (CALI_F_FROM_HEP && CALI_F_DSR && rc == CALI_RES_REDIR_NODE) {
		struct bpf_redir_neigh nh_params = {};

#ifdef IPVER6
		nh_params.nh_family = 10 /* AF_INET6 */;
		__builtin_memcpy(nh_params.ipv6_nh, &state->ip_dst, sizeof(nh_params.ipv6_nh));
#else
		nh_params.nh_family = 2 /* AF_INET */;
		nh_params.ipv4_nh = state->ip_dst;
#endif

		if (skb_refresh_validate_ptrs_l4(ctx)) {
			deny_reason(ctx, CALI_REASON_SHORT);
			CALI_DEBUG("Too short");
			goto deny;
		}

		rc = bpf_redirect_neigh(state->ct_result.ifindex_fwd, &nh_params, sizeof(nh_params), 0);
		if (rc != TC_ACT_REDIRECT) {
			/* The host stack would route it by the service address. */
			CALI_DEBUG("Redirect to node " IP_FMT " failed.", debug_ip(state->ip_dst));
			goto deny;
		}
		counter_inc(ctx, CALI_REDIRECT_NEIGH);
#ifndef UNITTEST
#ifdef IPVER6
		ip_hdr(ctx)->hop_limit--;
#else
		ip_dec_ttl(ip_hdr(ctx));
#endif
#endif /* UNITTEST - see the FIB path */
		goto skip_fib;
	} else if (CALI_F_FROM_HEP && bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_redirect_peer)) {
		if ((rc = try_redirect_to_peer(ctx)) == TC_ACT_REDIRECT) {
			goto skip_fib;
		}
	} else if (CALI_F_FROM_WEP && fwd_fib(&ctx->state->fwd)) {
		struct cali_rt *dest_rt = cali_rt_lookup(&ctx->state->ip_dst);
		if (dest_rt == NULL) {
			CALI_DEBUG("No route for " IP_FMT " to forward from WEP", &ctx->state->ip_dst);
			goto try_fib_external;
		}

		if (cali_rt_flags_local_host(dest_rt->flags)) {
			goto skip_fib;
		}

		if (state->ct_result.ifindex_fwd != CT_INVALID_IFINDEX &&
				!(state->ct_result.fwd_flags & CT_FWD_FLAG_TUNNEL) &&
				cali_rt_needs_tunnel_egress(dest_rt)) {
			/* The hint is the opposite direction's ingress device - a
			 * valid egress for an encap destination only if it is the
			 * tunnel itself; redirecting to a physical device would emit
			 * the raw inner frame there. Conntrack normally replaces such
			 * a hint on the flow's first reply; reaching here means it
			 * could not (no route yet, failed lookup, entry predating the
			 * tunnel bit). Resolve the slow way for this packet.
			 */
			CALI_DEBUG("Tunneled dest " IP_FMT " but fwd hint dev %d is not a tunnel,"
					" resolving by FIB",
					debug_ip(state->ip_dst), state->ct_result.ifindex_fwd);
			state->ct_result.ifindex_fwd = CT_INVALID_IFINDEX;
		}

		if (state->ct_result.ifindex_fwd == CT_INVALID_IFINDEX) {
			CALI_DEBUG("ifindex_fwd is CT_INVALID_IFINDEX, doing FIB lookup");
			__u32 __fib_ifindex = ctx->skb->ifindex;
			if (CALI_F_FROM_WEP && ctx->globals->data.host_ifindex) {
				__fib_ifindex = ctx->globals->data.host_ifindex;
			}
			*fib_params(ctx) = (struct bpf_fib_lookup) {
#ifdef IPVER6
				.family = 10, /* AF_INET6 */
#else
				.family = 2, /* AF_INET */
#endif
				.tot_len = 0,
				.ifindex = __fib_ifindex,
				.l4_protocol = state->ip_proto,
			};

			/* Only reply traffic of an external client hitting a local
			 * service must carry EXT_TO_SVC_MARK into the FIB lookup so
			 * the RPDB routes it back the way the request arrived. For
			 * ordinary pod-originated egress the mark must stay 0 so a
			 * host source-based routing rule (e.g. AWS VPC CNI's per-pod
			 * rule) selects the pod's own interface. */
			if (bpf_core_field_exists(((struct bpf_fib_lookup *)0)->mark)) {
				if (CALI_F_FROM_WEP && EXT_TO_SVC_MARK &&
						(state->ct_result.flags & CALI_CT_FLAG_EXT_LOCAL)) {
					fib_params(ctx)->mark = EXT_TO_SVC_MARK;
				}
			}

#ifdef IPVER6
			ipv6_addr_t_to_be32_4_ip(fib_params(ctx)->ipv6_src, &state->ip_src);
			ipv6_addr_t_to_be32_4_ip(fib_params(ctx)->ipv6_dst, &state->ip_dst);
#else
			fib_params(ctx)->ipv4_src = state->ip_src;
			fib_params(ctx)->ipv4_dst = state->ip_dst;
#endif

			rc = bpf_fib_lookup(ctx->skb, fib_params(ctx), sizeof(struct bpf_fib_lookup), fib_flags);
			switch (rc) {
			case 0:
			case BPF_FIB_LKUP_RET_NO_NEIGH:
				state->ct_result.ifindex_fwd = fib_params(ctx)->ifindex;
				break;
			default:
				goto try_fib_external;
			}
		}

		if (cali_rt_flags_local_workload(dest_rt->flags)) {
			if ((rc = try_redirect_to_peer(ctx)) == TC_ACT_REDIRECT) {
				goto skip_fib;
			}
		} else if (cali_rt_needs_tunnel_egress(dest_rt) ||
				(state->ct_result.flags & CALI_CT_FLAG_OVERLAY_REPLY)) {
			/* A remote tunneled workload, or the reply of a host-originated overlay
			 * flow (BPFOverlayHostSourceIP=HostAddress) - tagged at ingress because
			 * its destination node carries the node IP as its route next_hop. */
			struct bpf_tunnel_key key = {
				.tunnel_id = OVERLAY_TUNNEL_ID,
			};
			__u64 flags = 0;
			__u32 size = 0;
			/* Leave the tunnel key's local (outer/underlay source) address unset by
			 * truncating the key before the local address.  bpf_skb_set_tunnel_key then
			 * omits it and the kernel selects the source by routing to the remote VTEP,
			 * i.e. the node's real underlay IP.  The overlay tunnel-device IP is not
			 * underlay-routable and must never be the outer source: some fabrics (e.g.
			 * GCP anti-spoof) drop packets sourced from it. */
#ifdef IPVER6
			ipv6_addr_t_to_be32_4_ip(key.remote_ipv6, &dest_rt->next_hop);
			flags |= BPF_F_TUNINFO_IPV6;
			size = offsetof(struct bpf_tunnel_key, local_ipv6);
#else
			key.remote_ipv4 = bpf_htonl(dest_rt->next_hop);
			flags |= BPF_F_ZERO_CSUM_TX;
			size = offsetof(struct bpf_tunnel_key, local_ipv4);
#endif

			int err = bpf_skb_set_tunnel_key(ctx->skb, &key, size, flags);
			CALI_DEBUG("bpf_skb_set_tunnel_key %d nh " IP_FMT, err, &dest_rt->next_hop);
			ctx->state->fwd.mark |= CALI_SKB_MARK_TUNNEL_KEY_SET;

			if (cali_rt_is_vxlan(dest_rt) ||
					(state->ct_result.flags & CALI_CT_FLAG_OVERLAY_REPLY)) {
				/* The receiver's IP stack drops an inner frame that is
				 * not addressed to its VXLAN device. The tunnel device
				 * has a neighbour for each remote node IP, so the
				 * kernel writes the VTEP MACs. Passing a next hop keeps
				 * the kernel from replacing the dst that holds the
				 * tunnel key.
				 *
				 * IPIP and WireGuard carry no inner frame. A host route
				 * does not name its tunnel, so a reply to a host may
				 * take this path on IPIP too, where the kernel adds no
				 * MACs.
				 */
				struct bpf_redir_neigh nh_params = {};
#ifdef IPVER6
				nh_params.nh_family = 10 /* AF_INET6 */;
				__builtin_memcpy(nh_params.ipv6_nh, &dest_rt->next_hop, sizeof(nh_params.ipv6_nh));
#else
				nh_params.nh_family = 2 /* AF_INET */;
				nh_params.ipv4_nh = dest_rt->next_hop;
#endif
				rc = bpf_redirect_neigh(state->ct_result.ifindex_fwd, &nh_params, sizeof(nh_params), 0);
				if (rc == TC_ACT_REDIRECT) {
					counter_inc(ctx, CALI_REDIRECT_NEIGH);
					CALI_DEBUG("Redirect to dev %d via neighbour " IP_FMT,
							state->ct_result.ifindex_fwd, &dest_rt->next_hop);
					goto skip_fib;
				}
			}

			rc = bpf_redirect(state->ct_result.ifindex_fwd, 0);
			if (rc == TC_ACT_REDIRECT) {
				counter_inc(ctx, CALI_REDIRECT);
				CALI_DEBUG("Redirect to dev %d without fib lookup",
						state->ct_result.ifindex_fwd);
				goto skip_fib;
			}
		}
	} else if (IFACE_ENCAPS && CALI_F_TO_HEP) {
		if (!(ctx->skb->mark & CALI_SKB_MARK_SEEN) ||
			!skb_mark_equals(ctx->skb, CALI_SKB_MARK_TUNNEL_KEY_SET, CALI_SKB_MARK_TUNNEL_KEY_SET)) {
			/* packet to vxlan from the host, needs to set tunnel key. Either
			 * it wasn't seen or it was routed via the bpfnat device because
			 * its destination was a service and CTLB is disabled
			 */
			struct cali_rt *dest_rt = cali_rt_lookup(&ctx->state->ip_dst);
			if (dest_rt == NULL) {
				CALI_DEBUG("No route for " IP_FMT " at tunnel device", &ctx->state->ip_dst);
				goto deny;
			}
			if (!cali_rt_is_tunneled(dest_rt)) {
				CALI_DEBUG("Not a tunnel route for " IP_FMT " at tunnel device", &ctx->state->ip_dst);
				// We dont have a tunnel route, so nothing to do here.
				// Better to leave it to the tunnel device to handle it.
				goto skip_fib;
			}

			struct bpf_tunnel_key key = {
				.tunnel_id = OVERLAY_TUNNEL_ID,
			};

			__u64 flags = 0;
			__u32 size = 0;
			/* Leave the tunnel key's local (outer/underlay source) address unset by
			 * truncating the key before the local address.  bpf_skb_set_tunnel_key then
			 * omits it and the kernel selects the source by routing to the remote VTEP,
			 * i.e. the node's real underlay IP.  The overlay tunnel-device IP is not
			 * underlay-routable and must never be the outer source: some fabrics (e.g.
			 * GCP anti-spoof) drop packets sourced from it. */
#ifdef IPVER6
			ipv6_addr_t_to_be32_4_ip(key.remote_ipv6, &dest_rt->next_hop);
			flags |= BPF_F_TUNINFO_IPV6;
			size = offsetof(struct bpf_tunnel_key, local_ipv6);
#else
			key.remote_ipv4 = bpf_htonl(dest_rt->next_hop);
			flags |= BPF_F_ZERO_CSUM_TX;
			size = offsetof(struct bpf_tunnel_key, local_ipv4);
#endif

			int err = bpf_skb_set_tunnel_key(ctx->skb, &key, size, flags);
			CALI_DEBUG("bpf_skb_set_tunnel_key %d nh " IP_FMT, err, &dest_rt->next_hop);
			ctx->state->fwd.mark |= CALI_SKB_MARK_TUNNEL_KEY_SET;
		}
	}

try_fib_external:
#if CALI_FIB_ENABLED
	/* Only do FIB for packets to be turned around at a HEP on HEP egress. */
	if (CALI_F_TO_HEP && !(ctx->state->flags & CALI_ST_CT_NP_LOOP)) {
		goto skip_fib;
	}

	// Try a short-circuit FIB lookup.
	if (fwd_fib(&ctx->state->fwd)) {
		/* Revalidate the access to the packet */
		if (skb_refresh_validate_ptrs_l4(ctx)) {
			deny_reason(ctx, CALI_REASON_SHORT);
			CALI_DEBUG("Too short");
			goto deny;
		}

		/* Since we are going to short circuit the IP stack on
		 * forward, check if TTL is still alive. If not, let the
		 * IP stack handle it. It was approved by policy, so it
		 * is safe.
		 */
		if ip_ttl_exceeded(ip_hdr(ctx)) {
			rc = TC_ACT_UNSPEC;
			goto cancel_fib;
		}

		if (CALI_F_TO_HOST && ct_result_is_confirmed(state->ct_result.rc) &&
				state->ct_result.ifindex_fwd != CT_INVALID_IFINDEX &&
				!(state->ct_result.flags & CALI_CT_FLAG_VIA_NAT_IF)) {
			if (ct_result_is_to_workload(state->ct_result.rc)) {
				struct bpf_redir_neigh nh_params = {};

#ifdef IPVER6
				nh_params.nh_family = 10 /* AF_INET6 */;
				__builtin_memcpy(nh_params.ipv6_nh, &state->ip_dst, sizeof(nh_params.ipv6_nh));
#else
				nh_params.nh_family = 2 /* AF_INET */;
				nh_params.ipv4_nh = state->ip_dst;
#endif
				rc = bpf_redirect_neigh(state->ct_result.ifindex_fwd, &nh_params, sizeof(nh_params), 0);
				if (rc == TC_ACT_REDIRECT) {
					add_l2 = CALI_F_L3;
					counter_inc(ctx, CALI_REDIRECT_NEIGH);
					CALI_DEBUG("Redirect to workload dev %d without fib lookup",
							state->ct_result.ifindex_fwd);
					goto no_fib_redirect;
				}
			}
		}

		*fib_params(ctx) = (struct bpf_fib_lookup) {
#ifdef IPVER6
			.family = 10, /* AF_INET6 */
#else
			.family = 2, /* AF_INET */
#endif
			.tot_len = 0,
			.ifindex = ctx->skb->ifindex,
			.l4_protocol = state->ip_proto,
		};

		/* See the note above the matching guard in the local-dest path:
		 * only external-client-to-local-service reply traffic gets the
		 * mark; ordinary pod egress leaves it 0 for host source routing. */
		if (bpf_core_field_exists(((struct bpf_fib_lookup *)0)->mark)) {
			if (CALI_F_FROM_WEP && EXT_TO_SVC_MARK &&
					(state->ct_result.flags & CALI_CT_FLAG_EXT_LOCAL)) {
				fib_params(ctx)->mark = EXT_TO_SVC_MARK;
				CALI_DEBUG("FIB mark=0x%x", fib_params(ctx)->mark);
			}
		}

		if (state->ip_proto != IPPROTO_ICMP_46) {
			fib_params(ctx)->sport = bpf_htons(state->sport);
			fib_params(ctx)->dport = bpf_htons(state->dport);
		}

		/* set the ipv4 here, otherwise the ipv4/6 unions do not get
		 * zeroed properly
		 */

#ifdef IPVER6
		ipv6_addr_t_to_be32_4_ip(fib_params(ctx)->ipv6_src, &state->ip_src);
		ipv6_addr_t_to_be32_4_ip(fib_params(ctx)->ipv6_dst, &state->ip_dst);
#else
		fib_params(ctx)->ipv4_src = state->ip_src;
		fib_params(ctx)->ipv4_dst = state->ip_dst;
#endif

		CALI_DEBUG("FIB family=%d", fib_params(ctx)->family);
		CALI_DEBUG("FIB ifindex=%d", fib_params(ctx)->ifindex);
		CALI_DEBUG("FIB l4_protocol=%d", fib_params(ctx)->l4_protocol);
		CALI_DEBUG("FIB sport=%d", bpf_ntohs(fib_params(ctx)->sport));
		CALI_DEBUG("FIB dport=%d", bpf_ntohs(fib_params(ctx)->dport));
#ifdef IPVER6
		CALI_DEBUG("FIB ipv6_src=" IP_FMT, &fib_params(ctx)->ipv6_src);
		CALI_DEBUG("FIB ipv6_dst="IP_FMT, &fib_params(ctx)->ipv6_dst);
#else
		CALI_DEBUG("FIB ipv4_src=" IP_FMT, &fib_params(ctx)->ipv4_src);
		CALI_DEBUG("FIB ipv4_dst="IP_FMT, &fib_params(ctx)->ipv4_dst);
#endif

		CALI_DEBUG("Traffic is towards the host namespace, doing Linux FIB lookup");
		rc = bpf_fib_lookup(ctx->skb, fib_params(ctx), sizeof(struct bpf_fib_lookup),
				ctx->state->fwd.fib_flags | BPF_FIB_LOOKUP_SKIP_NEIGH | fib_flags);
		switch (rc) {
		case BPF_FIB_LKUP_RET_FRAG_NEEDED:
			/* We are not asking for an MTU check, but we may still get
			 * BPF_FIB_LKUP_RET_FRAG_NEEDED if the device is not yet UP
			 * despite the mtu being larger than the packet
			 * https://github.com/torvalds/linux/blob/3349ada3cffdbe4579872a004360daa31938f683/include/linux/netdevice.h#L4242
			 * This happens on wireguard device in FV test, but the device accepts
			 * forwarded packets. It should be just a start up issue and not a
			 * real issue in production.
			 *
			 * The irony is that if we did ask for MTU check, we would not get
			 * BPF_FIB_LKUP_RET_NO_NEIGH and all would proceed as expected.
			 * But we do not want to ask for an MTU check for various reason
			 * related to us growing the packets ourselves.
			 * https://github.com/projectcalico/calico/commit/78c85f96b2aa4ae76acfaa04bb8823c2ad76f9bd
			 */
			CALI_DEBUG("mtu_result %d dev %d", fib_params(ctx)->mtu_result, fib_params(ctx)->ifindex);
			if (!skb_is_gso(ctx->skb) && fib_params(ctx)->mtu_result < bpf_htons(ctx->state->ip_size)) {
				fib_error_log(ctx, rc);
				rc = TC_ACT_UNSPEC;
				break;
			}
		case 0:
		case BPF_FIB_LKUP_RET_NO_NEIGH:
#ifdef IPVER6
			CALI_DEBUG("FIB lookup succeeded - gw " IP_FMT, &fib_params(ctx)->ipv6_dst);
#else
			CALI_DEBUG("FIB lookup succeeded - gw " IP_FMT, &fib_params(ctx)->ipv4_dst);
#endif

			if (!fib_approve(ctx, fib_params(ctx)->ifindex)) {
				ctx->state->fwd.reason = CALI_REASON_WEP_NOT_READY;
				goto deny;
			}

			struct bpf_redir_neigh nh_params = {};

			nh_params.nh_family = fib_params(ctx)->family;
#ifdef IPVER6
			__builtin_memcpy(nh_params.ipv6_nh, fib_params(ctx)->ipv6_dst, sizeof(nh_params.ipv6_nh));
#else
			nh_params.ipv4_nh = fib_params(ctx)->ipv4_dst;
#endif

			CALI_DEBUG("Got Linux FIB hit, redirecting to iface %d.", fib_params(ctx)->ifindex);

			rc = bpf_redirect_neigh(fib_params(ctx)->ifindex, &nh_params, sizeof(nh_params), 0);
			if (rc == TC_ACT_REDIRECT) {
				add_l2 = CALI_F_L3;
			}
			break;
		default:
			fib_error_log(ctx, rc);
			rc = TC_ACT_UNSPEC;
		}

no_fib_redirect:
		/* The switch above falls through to here when it did not redirect. */
		if (rc == TC_ACT_REDIRECT) {
			/* now we know we will bypass IP stack and ip->ttl > 1, decrement it! */
#ifndef UNITTEST
#ifdef IPVER6
			ip_hdr(ctx)->hop_limit--;
#else
			ip_dec_ttl(ip_hdr(ctx));
#endif
#endif /* UNITTEST - makes comparing equivalency on packets difficult as TTL and csum change */
			/* Last, it moves the IP header out from under ip_hdr(ctx). */
			if (add_l2 && make_room_for_l2_header(ctx) < 0) {
				rc = TC_ACT_UNSPEC;
				goto cancel_fib;
			}
		}
	}

cancel_fib:
#endif /* CALI_FIB_ENABLED */
	if (ctx->state->flags & CALI_ST_CT_NP_LOOP) {
		__u32 mark = CALI_SKB_MARK_SEEN;

		if (rc != TC_ACT_REDIRECT /* no FIB or failed */ ) {
			CALI_DEBUG("No FIB or failed, redirect to NATIF.");
			__u32 iface = NATIN_IFACE;

			struct arp_key arpk = {
				.ifindex = iface,
			};

			ip_set_void(arpk.ip);

			struct arp_value *arpv = cali_arp_lookup_elem(&arpk);
			if (!arpv) {
				ctx->state->fwd.reason = CALI_REASON_NATIFACE;
				CALI_DEBUG("ARP lookup failed for " IP_FMT " dev %d",
						debug_ip(state->ip_dst), iface);
				goto deny;
			}

			/* Revalidate the access to the packet */
			skb_refresh_start_end(ctx);
			if (ctx->data_start + sizeof(struct ethhdr) > ctx->data_end) {
				ctx->state->fwd.reason = CALI_REASON_SHORT;
				CALI_DEBUG("Too short");
				goto deny;
			}

			/* Patch in the MAC addresses that should be set on the next hop. */
			struct ethhdr *eth_hdr = ctx->data_start;
			__builtin_memcpy(&eth_hdr->h_dest, arpv->mac_dst, ETH_ALEN);
			__builtin_memcpy(&eth_hdr->h_source, arpv->mac_src, ETH_ALEN);

			rc = bpf_redirect(iface, 0);
			if (rc != TC_ACT_REDIRECT) {
				ctx->state->fwd.reason = CALI_REASON_NATIFACE;
				CALI_DEBUG("Redirect directly to bpfnatin failed.");
				goto deny;
			}

			CALI_DEBUG("Redirect directly to interface bpfnatin succeeded.");

			mark = CALI_SKB_MARK_BYPASS;

			if (ctx->state->flags & CALI_ST_CT_NP_REMOTE) {
				mark = CALI_SKB_MARK_BYPASS_FWD;
			}
		}

		CALI_DEBUG("Setting mark to 0x%x", mark);
		skb_set_mark(ctx->skb, mark);
	}

skip_fib:

	if (CALI_F_TO_HOST) {
		/* Packet is towards host namespace, mark it so that downstream
		 * programs know that they're not the first to see the packet.
		 */
		ctx->state->fwd.mark |=  CALI_SKB_MARK_SEEN;
		if (ctx->state->ct_result.flags & CALI_CT_FLAG_EXT_LOCAL) {
			CALI_DEBUG("To host marked with FLAG_EXT_LOCAL");
			ctx->state->fwd.mark |= EXT_TO_SVC_MARK;
		}

		if (CALI_F_NAT_IF) {
			/* We mark the packet so that next iface knows, it went through
			 * bpfnatout - if it gets (S)NATed, a new connection is created
			 * and we know that returning packets must go via bpfnatout again.
			 */
			ctx->state->fwd.mark |= CALI_SKB_MARK_FROM_NAT_IFACE_OUT;
			CALI_DEBUG("marking CALI_SKB_MARK_FROM_NAT_IFACE_OUT");
		}

		if (ct_result_is_related(state->ct_result.rc)) {
			CALI_DEBUG("Related traffic, marking with CALI_SKB_MARK_RELATED_RESOLVED");
			ctx->state->fwd.mark |= CALI_SKB_MARK_RELATED_RESOLVED;
		}

		CALI_DEBUG("Traffic is towards host namespace, marking with 0x%x.", ctx->state->fwd.mark);

		/* FIXME: this ignores the mask that we should be using.
		 * However, if we mask off the bits, then clang spots that it
		 * can do a 16-bit store instead of a 32-bit load/modify/store,
		 * which trips up the validator.
		 */
		skb_set_mark(ctx->skb, ctx->state->fwd.mark); /* make sure that each pkt has SEEN mark */
	}

	goto allow;

deny:
	rc = TC_ACT_SHOT;

allow:
	/* In-kernel decap can deliver an inner frame addressed to the sender's
	 * choice of MAC, which local delivery would drop. */
	if (IFACE_ENCAPS && CALI_F_TO_HOST && rc != TC_ACT_SHOT &&
			ctx->skb->pkt_type == PACKET_OTHERHOST) {
		bpf_skb_change_type(ctx->skb, PACKET_HOST);
	}

	if (CALI_LOG_LEVEL >= CALI_LOG_LEVEL_INFO || PROFILING) {
		__u64 prog_end_time = bpf_ktime_get_ns();

		if (PROFILING) {
			prof_record_sample(ctx->skb->ifindex,
				(CALI_F_FROM_HEP || CALI_F_TO_WEP ? 0 : 2) +
					(ct_result_rc(ctx->state->ct_result.rc) == CALI_CT_NEW ? 0 : 1),
				state->prog_start_time, prog_end_time);
		}

		if (rc ==  TC_ACT_SHOT) {
			CALI_INFO("Final result=DENY (%d). Program execution time: %lluns",
					ctx->state->fwd.reason, prog_end_time-state->prog_start_time);
		} else {
			CALI_INFO("Final result=ALLOW rc %d. Program execution time: %lluns",
					rc, prog_end_time-state->prog_start_time);
		}
	}

	return rc;
}

#endif /* __CALI_FIB_CO_RE_H__ */
