
# RFC Compliance

TAYGA aims to be fully compliant with all relevant RFCs. The following errata / noncompliances are documented:

## RFC7915 and draft-ietf-v6ops-rfc7915-bis

[Reference Document (RFC7915)](https://datatracker.ietf.org/doc/html/rfc7915)

[Reference Document (draft-ietf-v6ops-rfc7915-bis)](https://datatracker.ietf.org/doc/draft-ietf-v6ops-rfc7915-bis/)

RFC7915 describes the fundamental IP/ICMP Translation Algorithm used by TAYGA. This obsoletes the previous guidance (RFC6791, RFC6145, RFC2765). draft-ietf-v6ops-rfc7915-bis (reviewed at revision -03) will obsolete RFC7915. Its requirements are nearly identical; the differences that affect TAYGA are the Flow Label and the handling of ICMPv6 errors with an unmappable source (see below).

Section numbers below refer to the draft. The draft's section 3.x corresponds to RFC7915 section 4.x, and 4.x to 5.x.

### Fragment Header followed by another extension header

Section 4.1.1 says that if the Next Header of an IPv6 Fragment Header is an extension header (other than ESP, but including AH), the packet SHOULD be dropped and logged. TAYGA ontinues to walk extension headers after the Fragment Header.

### DF bit on IPv4 fragments

Section 3.1 says that if DF is set and the packet exceeds the next-hop MTU, the translator MUST send an ICMPv4 "Fragmentation Needed". TAYGA follows this only for unfragmented packets. If the IPv4 packet is already a fragment (MF set or non-zero offset), TAYGA ignores DF and fragments it again on the IPv6 side. The IPv6 Fragment Header takes an extra eight bytes that the IPv4 source does not know about, because it thinks the MTU is only 20 bytes smaller than the IPv6 MTU. For example, if the IPv6 MTU is 1492, the IPv4 source thinks the path MTU is 1472 and sends fragments with 1452 bytes of payload. Translating these needs 40 bytes of IPv6 header + 8 bytes of Fragment Header + 1452 bytes of payload = 1500 bytes.

### ICMP error codes for discarded packets

Sections 3.4 and 4.4 say that if the translator discards a packet, the ICMP error it sends is ICMPv4 Type 3 Code 13 (Communication Administratively Prohibited) or ICMPv6 Type 1 Code 1 (Administratively Prohibited), unless otherwise specified. TAYGA uses different codes when an address cannot be mapped:

| Direction | Cause | Code sent | Code in RFC |
|---|---|---|---|
| IPv4 to IPv6 | Destination cannot be mapped | Type 3 Code 1 (Host Unreachable) | Type 3 Code 13 |
| IPv4 to IPv6 | Source cannot be mapped | Type 3 Code 10 (Host Administratively Prohibited) | Type 3 Code 13 |
| IPv6 to IPv4 | Destination cannot be mapped | Type 1 Code 0 (No Route) | Type 1 Code 1 |
| IPv6 to IPv4 | Source cannot be mapped | Type 1 Code 5 (Source Address Failed Policy) | Type 1 Code 1 |

### Sending ICMP errors

There is no option to disable or rate-limit ICMP errors, ref issue #215

### Protocol numbers that exist only in the other IP version

Sections 3.5 and 4.5 say translators MUST forward all transport protocols, copying the protocol number. TAYGA drops IPv4 packets whose Protocol is an IPv6 extension header or ICMPv6 (0, 43, 44, 58, 60), and IPv6 packets whose Next Header is ICMPv4 (1). Translating these would put an IPv6 extension header number in an IPv4 Protocol field, or ICMPv4 in IPv6, where it does not belong. This could lead to an attacker using the translator to inject IPv6 extension headers at a point in the network where they are trusted. 

### Illegal source addresses on ICMPv4 errors

Section 3.1 says packets with an illegal IPv4 source (such as 0.0.0.0 or 127.0.0.1) SHOULD be silently dropped, but notes that the source of ICMPv4 errors will still be translated. TAYGA drops ICMPv4 errors with an illegal source like any other packet.

### ICMP Extensions

RFC7915 implies that we should translate IPv6 addresses in ICMP extensions. TAYGA does not do this. See [Issue #20](https://github.com/apalrd/tayga/issues/20)

Sections 3.2 and 4.2 also say the RFC4884 extension length MUST be adjusted when translation changes the length of the message. TAYGA instead removes RFC4884 extensions from ICMP errors in both directions, so the translated message has no extensions.

## RFC7757

[Reference Document](https://datatracker.ietf.org/doc/html/rfc7757)

RFC7757 describes 'Explicit Address Mapping' for stateless IP/ICMP Translation. TAYGA supports EAM mappings using the `map` configuration directive.

### Hairpin

RFC7757 specifies cases where a packet may 'hairpin' (IPv6->IPv4->IPv6), and an algorithm to correct this. TAYGA does not implement this. See [Issue #9](https://github.com/apalrd/tayga/issues/9). TAYGA does detect packets which will hairpin and *WILL DROP THESE PACKETS*.

### Unequal Suffix Lenghts

Per RFC7757, the translator should support cases where the number of suffix bits in the MAP6 entry is equal to or greater than the MAP4 entry. TAYGA requires that these be exactly equal (i.e. IPv4/24 corresponds to IPv6/120, not IPv6/64). TAYGA will fail to start if such maps are configured. See [Issue #37](https://github.com/apalrd/tayga/issues/37)

### Overlapping EAM Regions

RFC7757 specifies that a packet should follow the EAM region according to a longest prefix match, but notest that overlapping regions are likely to cause asymmetric or broken return path routing. TAYGA will correctly handle overlapping IPV4 regions but not IPv6 regions. See [Issue #38](https://github.com/apalrd/tayga/issues/38)

## RFC6791

[Reference Document](https://datatracker.ietf.org/doc/html/rfc6791)

This document specifies how to translate ICMPv6 packets where the source address cannot be translated to IPv4.

TAYGA partially implements this RFC. The source address for these translated ICMPv4 errors is set by the `icmp-unmapped-src` directive. It accepts a single IPv4 address (RFC 6791 also allows a pool of addresses, which TAYGA does not support), or `self` to use TAYGA's own `ipv4-addr`. The default is `192.0.0.8`, per [draft-ietf-v6ops-icmpext-xlat-v6only-source](https://datatracker.ietf.org/doc/draft-ietf-v6ops-icmpext-xlat-v6only-source/) (see below).

TAYGA does not generate an ICMP extension indicating the original IPv6 address. TAYGA also currently removes any existing RFC 4884 ICMP extensions when translating ICMP errors in either direction. See [Issue #21](https://github.com/apalrd/tayga/issues/21) and [Issue #47](https://github.com/apalrd/tayga/issues/47).

## draft-ietf-v6ops-icmpext-xlat-v6only-source

[Reference Document](https://datatracker.ietf.org/doc/draft-ietf-v6ops-icmpext-xlat-v6only-source/)

This draft (referenced as a SHOULD by [draft-ietf-v6ops-rfc7915-bis](https://datatracker.ietf.org/doc/draft-ietf-v6ops-rfc7915-bis/)) updates RFC 6791 and RFC 7915. When an ICMPv6 error's source address cannot be mapped to IPv4, the translator should use a public IPv4 address if one is available, and otherwise must use the dummy address `192.0.0.8`. It should also add a Node Identification ICMP extension carrying the original IPv6 source address.

TAYGA partially implements this draft. TAYGA uses `192.0.0.8` by default, or the address configured with `icmp-unmapped-src`. TAYGA does not add the Node Identification extension. See [Issue #21](https://github.com/apalrd/tayga/issues/21) and [Issue #47](https://github.com/apalrd/tayga/issues/47).

## RFC6052

[Reference Document](https://datatracker.ietf.org/doc/html/rfc6052)

RFC6052 describes methods of encoding IPv4 addresses into IPv6 prefixes.

### Support for non/96 prefixes

RFC6052 specifies several prefix lengths and mapping formats. While TAYGA supports all of these, for prefixes other than /96, there are unused suffix bits in the translated addresses. RFC6052 specifies that we `SHOULD` ignore these bits, as future extensions may utilize them. TAYGA will drop packets if these bits are not zero. See [Issue #10](https://github.com/apalrd/tayga/issues/10).

### Strict RFC6052 Well-Known Prefix Compliance

TAYGA by default will drop packets containing non-global IPv4 addresses when using the well-known prefix (`64:ff9b::/96`) as required by RFC6052. This restriction may be disabled by using the `wkpf-strict no` option in the configuration file, as may be required in testing environments or if your network will ensure RFC6052 compliance on your own. This restriction does not apply to the well-known local-use space (`64:ff9b:1::/48`) per RFC8215.

### Private Addressing (RFC5735)

RFC6052 calls out RFC5735 as a list of non-global IPv4 prefixes which must not be translated. This reference has been obsoleted by RFC6890, and this list has been [migrated to IANA](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml). TAYGA follows the IANA registry last updated 2021-02-04. Additionally, as the Class E space is not prohibited by TAYGA, and may be translated.
