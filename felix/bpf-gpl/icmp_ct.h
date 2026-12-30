// Project Calico BPF dataplane programs.
// Copyright (c) 2026 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

#ifndef __CALI_ICMP_CT_H__
#define __CALI_ICMP_CT_H__

#include <linux/icmp.h>
#include <linux/icmpv6.h>

#include "cali_bpf.h"

#ifdef IPVER6

static CALI_BPF_INLINE bool icmp_type_has_id(__u8 type)
{
	return type == ICMPV6_ECHO_REQUEST || type == ICMPV6_ECHO_REPLY;
}

/* icmp_request_type returns the request type that an echo reply answers and
 * sets *reply. Any other type comes back unchanged.
 */
static CALI_BPF_INLINE __u8 icmp_request_type(__u8 type, bool *reply)
{
	*reply = type == ICMPV6_ECHO_REPLY;

	return *reply ? ICMPV6_ECHO_REQUEST : type;
}

static CALI_BPF_INLINE __u16 icmp_hdr_id(struct icmp6hdr *icmp)
{
	return icmp_type_has_id(icmp->icmp6_type) ? bpf_ntohs(icmp->icmp6_identifier) : 0;
}

#else

/* icmp_type_has_id is true for the query types and their replies, whose
 * header carries an identifier.
 */
static CALI_BPF_INLINE bool icmp_type_has_id(__u8 type)
{
	switch (type) {
	case ICMP_ECHO:
	case ICMP_ECHOREPLY:
	case ICMP_TIMESTAMP:
	case ICMP_TIMESTAMPREPLY:
	case ICMP_INFO_REQUEST:
	case ICMP_INFO_REPLY:
	case ICMP_ADDRESS:
	case ICMP_ADDRESSREPLY:
		return true;
	}

	return false;
}

/* icmp_request_type returns the request type that a query reply answers and
 * sets *reply. Any other type comes back unchanged.
 */
static CALI_BPF_INLINE __u8 icmp_request_type(__u8 type, bool *reply)
{
	*reply = true;

	switch (type) {
	case ICMP_ECHOREPLY:
		return ICMP_ECHO;
	case ICMP_TIMESTAMPREPLY:
		return ICMP_TIMESTAMP;
	case ICMP_INFO_REPLY:
		return ICMP_INFO_REQUEST;
	case ICMP_ADDRESSREPLY:
		return ICMP_ADDRESS;
	}

	*reply = false;

	return type;
}

static CALI_BPF_INLINE __u16 icmp_hdr_id(struct icmphdr *icmp)
{
	return icmp_type_has_id(icmp->type) ? bpf_ntohs(icmp->un.echo.id) : 0;
}

#endif

/* icmp_ct_ports gives the ports of an ICMP conntrack key, laid out as Linux
 * conntrack reports them: the identifier on the requester's side, the request's
 * type and code on the other. A reply maps onto its request's entry, so another
 * type, or a new request from the peer, gets an entry of its own and goes
 * through policy.
 */
static CALI_BPF_INLINE void icmp_ct_ports(__u8 type, __u8 code, __u16 id, __u16 *sport, __u16 *dport)
{
	bool reply;
	__u16 type_code = ((__u16)icmp_request_type(type, &reply) << 8) | code;

	if (reply) {
		*sport = type_code;
		*dport = id;
	} else {
		*sport = id;
		*dport = type_code;
	}
}

#endif /* __CALI_ICMP_CT_H__ */
