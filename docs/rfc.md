
# RFC Compliance

TAYGA aims to be fully compliant with all relevant RFCs. The following errata / noncompliances are documented:

## RFC7915

[Reference Document](https://datatracker.ietf.org/doc/html/rfc7915)

RFC7915 describes the fundamental IP/ICMP Translation Algorithm used by TAYGA. This obsoletes the previous guidance (RFC6791, RFC6145, RFC2765).

### ICMP Extensions

RFC7915 implies that we should translate IPv6 addresses in ICMP extensions. TAYGA does not do this. See [Issue #20](https://github.com/apalrd/tayga/issues/20)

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
