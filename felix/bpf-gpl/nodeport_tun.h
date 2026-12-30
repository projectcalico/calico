// Project Calico BPF dataplane programs.
// Copyright (c) 2026 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

#ifndef __CALI_NODEPORT_TUN_H__
#define __CALI_NODEPORT_TUN_H__

#include <linux/if_ether.h>
#include <linux/in.h>

#include "cali_bpf.h"
#include "conntrack_types.h"
#include "fib_common.h"
#include "globals.h"
#include "ifstate.h"
#include "ip_addr.h"
#include "log.h"
#include "routes.h"
#include "skb.h"
#include "types.h"

/* Outer addresses for the VXLAN tunnel that carries nodeport traffic to a
 * backend on another node, and the way past it.
 */

/* np_tun_src sets *src to the tunnel's outer source.  Returns false, leaving
 * *src untouched, if this node has no address to use.
 */
static CALI_BPF_INLINE bool np_tun_src(struct cali_tc_ctx *ctx, ipv46_addr_t *src)
{
	if (ip_void(HOST_IP)) {
		CALI_DEBUG("VXLAN encap needed but host IP unknown; dropping");
		return false;
	}
	*src = HOST_IP;
	return true;
}

/* np_tun_dst sets *dst to the tunnel's outer destination for the node whose
 * primary IP is *node_ip.  Returns false, leaving *dst untouched, if that node
 * is unreachable.  Called for new flows only; conntrack keeps *dst as tun_ip.
 */
static CALI_BPF_INLINE bool np_tun_dst(struct cali_tc_ctx *ctx, const ipv46_addr_t *node_ip,
				       ipv46_addr_t *dst)
{
	*dst = *node_ip;
	return true;
}

/* np_direct_ifindex returns the device on which to send this packet, as it is,
 * to the backend's node *node_ip, or CT_INVALID_IFINDEX if it must take the
 * tunnel.
 *
 * The packet still carries the service address, so nothing in it tells that
 * node which backend to use, or that a backend was picked at all. Without a
 * conntrack entry it could pick a backend on yet another node. Hence only the
 * tunnel may introduce a flow.
 */
static CALI_BPF_INLINE __u32 np_direct_ifindex(struct cali_tc_ctx *ctx, ipv46_addr_t *node_ip)
{
	if (!NP_CROSS_SUBNET_ENCAP) {
		return CT_INVALID_IFINDEX;
	}

	switch (ctx->state->ip_proto) {
	case IPPROTO_TCP:
		/* A client gets to send anything but a SYN only once the backend
		 * has answered, so the backend's node must have seen the flow.
		 */
		if (ct_result_is_syn(ctx->state->ct_result.rc)) {
			return CT_INVALID_IFINDEX;
		}
		break;
	case IPPROTO_UDP:
		if (!(ctx->state->flags & CALI_ST_UDP_NODE_KNOWS)) {
			return CT_INVALID_IFINDEX;
		}
		break;
	default:
		return CT_INVALID_IFINDEX;
	}

	/* Fragments, for one, need the host stack. It would route by the service address. */
	if (!fwd_fib(&ctx->state->fwd)) {
		return CT_INVALID_IFINDEX;
	}

	struct cali_rt *rt = cali_rt_lookup(node_ip);

	if (!rt || !cali_rt_is_host(rt) || !cali_rt_is_same_subnet(rt)) {
		return CT_INVALID_IFINDEX;
	}

	/* The replies to these clients return through this node, in the tunnel. */
	if ((GLOBAL_FLAGS & CALI_GLOBALS_NO_DSR_CIDRS) &&
			(cali_rt_lookup_flags(&ctx->state->ip_src) & CALI_RT_NO_DSR)) {
		return CT_INVALID_IFINDEX;
	}

	struct bpf_fib_lookup fib_params = {
#ifdef IPVER6
		.family = 10, /* AF_INET6 */
#else
		.family = 2, /* AF_INET */
#endif
		.tot_len = skb_is_gso(ctx->skb) ? 0 : ctx->skb->len - sizeof(struct ethhdr),
		.ifindex = ctx->skb->ifindex,
		.l4_protocol = IPPROTO_UDP,
	};

	ipv46_addr_t host_ip = HOST_IP;

#ifdef IPVER6
	ipv6_addr_t_to_be32_4_ip(fib_params.ipv6_src, &host_ip);
	ipv6_addr_t_to_be32_4_ip(fib_params.ipv6_dst, node_ip);
#else
	fib_params.ipv4_src = host_ip;
	fib_params.ipv4_dst = *node_ip;
#endif

	int rc = bpf_fib_lookup(ctx->skb, &fib_params, sizeof(fib_params), BPF_FIB_LOOKUP_SKIP_NEIGH);

	/* Includes a packet that is too big for the device. The tunnel path
	 * fragments it or reports the MTU to the client.
	 */
	if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH) {
		CALI_DEBUG("No direct path to node " IP_FMT ": %d", debug_ip(*node_ip), rc);
		return CT_INVALID_IFINDEX;
	}

	/* A next hop other than the node would route the packet by the service address. */
#ifdef IPVER6
	ipv6_addr_t next_hop;

	be32_4_ip_to_ipv6_addr_t(&next_hop, fib_params.ipv6_dst);
#else
	ipv46_addr_t next_hop = fib_params.ipv4_dst;
#endif
	if (!ip_equal(next_hop, *node_ip)) {
		return CT_INVALID_IFINDEX;
	}

	/* WireGuard can carry traffic between hosts, but not for a service address. */
	if (iface_can_encap(fib_params.ifindex)) {
		return CT_INVALID_IFINDEX;
	}

	return fib_params.ifindex;
}

#endif /* __CALI_NODEPORT_TUN_H__ */
