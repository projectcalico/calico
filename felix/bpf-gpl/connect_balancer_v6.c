// Project Calico BPF dataplane programs.
// Copyright (c) 2020-2026 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

/* Log prefix for this program.  log.h only defines CALI_LOG if it is not
 * already set, so this must come before any include. */
#define CALI_LOG(fmt, ...) bpf_log("CTLB-V6---------: " fmt, ## __VA_ARGS__)

#include <linux/bpf.h>

#include "cali_bpf.h"
#include "connect.h"
#include "ctlb.h"
#include "globals.h"
#include "log.h"
#include "sendrecv.h"
#include "sock_type.h"

#undef debug_ip

#define IP_FMT "[%pI6]"
#define debug_ip(ip) (&(ip))

SEC("cgroup/connect6")
int calico_connect_v6(struct bpf_sock_addr *ctx)
{
	CALI_DEBUG("calico_connect_v6");

	ipv46_addr_t dst = {};
	be32_4_ip_to_ipv6_addr_t(&dst, ctx->user_ip6);

	int ret = do_connect(ctx, &dst);
	ipv6_addr_t_to_be32_4_ip(ctx->user_ip6, &dst);

	return ret;
}

SEC("cgroup/sendmsg6")
int calico_sendmsg_v6(struct bpf_sock_addr *ctx)
{
	if (!(ctlb_protos(ctx) & CTLB_PROTO_UDP)) {
		goto out;
	}

	CALI_DEBUG("sendmsg_v6 " IP_FMT ":%d",
			debug_ip(ctx->user_ip6), bpf_ntohl(ctx->user_port)>>16);

	if (ctx->type != SOCK_DGRAM) {
		CALI_INFO("unexpected sock type %d", ctx->type);
		goto out;
	}

	ipv46_addr_t dst = {};
	be32_4_ip_to_ipv6_addr_t(&dst, ctx->user_ip6);

	do_nat_common(ctx, IPPROTO_UDP, &dst, false);
	ipv6_addr_t_to_be32_4_ip(ctx->user_ip6, &dst);

out:
	return 1;
}

SEC("cgroup/recvmsg6")
int calico_recvmsg_v6(struct bpf_sock_addr *ctx)
{
	if (!(ctlb_protos(ctx) & CTLB_PROTO_UDP)) {
		goto out;
	}

	CALI_DEBUG("recvmsg_v6 " IP_FMT ":%d", debug_ip(ctx->user_ip6), ctx_port_to_host(ctx->user_port));

	if (ctx->type != SOCK_DGRAM) {
		CALI_INFO("unexpected sock type %d", ctx->type);
		goto out;
	}

	__u64 cookie = bpf_get_socket_cookie(ctx);
	CALI_DEBUG("Lookup: ip=" IP_FMT " port=%d(BE) cookie=%x", debug_ip(ctx->user_ip6), ctx->user_port, cookie);
	struct sendrec_key key = {
		.port	= ctx->user_port,
		.cookie	= cookie,
	};
	be32_4_ip_to_ipv6_addr_t(&key.ip, ctx->user_ip6);

	struct sendrec_val *revnat = cali_srmsg_lookup_elem(&key);

	if (revnat == NULL) {
		CALI_DEBUG("revnat miss for " IP_FMT ":%d",
				debug_ip(ctx->user_ip6), ctx_port_to_host(ctx->user_port));
		/* we are past policy and the packet was allowed. Either the
		 * mapping does not exist anymore and if the app cares, it
		 * should check the addresses. It is more likely a packet sent
		 * to server from outside and no mapping is expected.
		 */
		goto out;
	}

	ipv6_addr_t_to_be32_4_ip(ctx->user_ip6, &revnat->ip);
	ctx->user_port = revnat->port;
	CALI_DEBUG("recvmsg_v6 rev nat to " IP_FMT ":%d",
			debug_ip(ctx->user_ip6), ctx_port_to_host(ctx->user_port));

out:
	return 1;
}
