// Project Calico BPF dataplane programs.
// Copyright (c) 2022-2026 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

#ifndef __CALI_CTLB_H__
#define __CALI_CTLB_H__

#include <linux/bpf.h>

#include "cali_bpf.h"
#include "globals.h"

const volatile struct cali_ctlb_globals __globals;
#define CTLB_UDP_NOT_SEEN_TIMEO __globals.udp_not_seen_timeo

/* A zero host cookie classifies every socket as pod scope. */
static CALI_BPF_INLINE __u8 ctlb_protos(struct bpf_sock_addr *ctx)
{
	__u64 host = __globals.host_netns_cookie;

	if (host && bpf_get_netns_cookie(ctx) == host) {
		return __globals.host_protos;
	}
	return __globals.pod_protos;
}

#endif /* __CALI_CTLB_H__ */
