/*
 *  icmp.h -- ICMP / ICMPv6 types and codes
 *
 *  part of TAYGA <https://github.com/apalrd/tayga>
 *  Copyright (C) 2025  Andrew Palardy <andrew@apalrd.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 */

#ifndef __ICMP_H__
#define __ICMP_H__

/* ICMP (v4) Types */
#define ICMP_TYPE_ECHO_REPLY        0
#define ICMP_TYPE_DEST_UNREACH      3
#define ICMP_TYPE_SRC_QUENCH        4
#define ICMP_TYPE_REDIRECT          5
#define ICMP_TYPE_ECHO_REQUEST      8
#define ICMP_TYPE_RTR_ADV           9
#define ICMP_TYPE_RTR_SOL           10
#define ICMP_TYPE_TIME_EXCEED       11
#define ICMP_TYPE_PARAM_PROB        12

/* ICMP (v4) codes for Destination Unreachable (type 3) */
#define ICMP_CODE_UNREACH_NET        0
#define ICMP_CODE_UNREACH_HOST       1
#define ICMP_CODE_UNREACH_PROTO      2
#define ICMP_CODE_UNREACH_PORT       3
#define ICMP_CODE_UNREACH_FRAG_REQ   4
#define ICMP_CODE_UNREACH_SRC_RT     5
#define ICMP_CODE_UNREACH_DEST_NET   6
#define ICMP_CODE_UNREACH_DEST_HOST  7
#define ICMP_CODE_UNREACH_SRC_HOST_ISO 8
#define ICMP_CODE_UNREACH_ADMIN_NET  9
#define ICMP_CODE_UNREACH_ADMIN_HOST 10
#define ICMP_CODE_UNREACH_TOS_NET    11
#define ICMP_CODE_UNREACH_TOS_HOST   12
#define ICMP_CODE_UNREACH_ADMIN      13
#define ICMP_CODE_UNREACH_HOST_PRES  14
#define ICMP_CODE_UNREACH_CUTOFF     15

/* ICMP (v4) codes for Time Exceeded (type 11) */
#define ICMP_CODE_EXCEED_TTL        0
#define ICMP_CODE_EXCEED_FRAG       1

/* ICMP (v4) codes for Parameter Problem (type 12) */
#define ICMP_CODE_PARAM_PTR         0
#define ICMP_CODE_PARAM_OPT         1
#define ICMP_CODE_PARAM_BAD_LEN     2

/* ICMPv6 Types */
#define ICMPV6_TYPE_DEST_UNREACH    1
#define ICMPV6_TYPE_TOO_BIG         2
#define ICMPV6_TYPE_TIME_EXCEED     3
#define ICMPV6_TYPE_PARAM_PROB      4
#define ICMPV6_TYPE_ECHO_REQUEST    128
#define ICMPV6_TYPE_ECHO_REPLY      129

/* ICMPv6 codes for Destination Unreachable (type 1) */
#define ICMPV6_CODE_UNREACH_NO_ROUTE        0
#define ICMPV6_CODE_UNREACH_ADMIN_PROHIBIT  1
#define ICMPV6_CODE_UNREACH_BEYOND_SCOPE    2
#define ICMPV6_CODE_UNREACH_ADDR            3
#define ICMPV6_CODE_UNREACH_PORT            4
#define ICMPV6_CODE_UNREACH_SRC_ADDR_POLICY 5

/* ICMPv6  codes for Time Exceeded (type 3) */
#define ICMPV6_CODE_EXCEED_TTL      0
#define ICMPV6_CODE_EXCEED_FRAG     1

/* ICMPv6 codes for Parameter Problem (type 4) */
#define ICMPV6_CODE_PARAM_HDR       0
#define ICMPV6_CODE_PARAM_NH        1
#define ICMPV6_CODE_PARAM_OPT       2

#endif /* __ICMP_H__ */