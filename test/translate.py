#
#   part of TAYGA <https://github.com/apalrd/tayga> test suite
#   Copyright (C) 2025  Andrew Palardy <andrew@apalrd.net>
# 
#   test/translate.py - IP/ICMP Packet Translation Tests
#   ref. RFC 7915 (obsoletes RFC 6145, 2765), RFC 6791
#

from test_env import (
    test_env,
    test_result,
    router,
    route_dest,
)
from random import randbytes
from scapy.all import IP, ICMP, UDP, IPv6, Raw, TCP, Padding
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6PacketTooBig,
    ICMPv6TimeExceeded,
    ICMPv6EchoRequest,
    ICMPv6EchoReply,
    ICMPv6Unknown,
    ICMPv6ParamProblem,
    ICMPv6TimeExceeded,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrRouting,
    IPv6ExtHdrFragment,
    IPerror6
)
from scapy.layers.inet import (
    IPOption_Stream_Id,
    IPOption_SSRR,
    IPOption_LSRR,
    IPerror,
    ICMPerror,
    UDPerror
)
import time

## Test Environment global
test = test_env("test/translate")

####
#  Generic ICMPv4 Validator
####
expect_type = 0
expect_code = 0
expect_id = -1
expect_seq = -1
expect_mtu = -1
expect_sa = ""
expect_da = ""
expect_csum = -1
# Expected outer TOS / Traffic Class of ICMP messages, -1 to skip the check
expect_tc = -1
# Configured DSCP (diffserv-4to6 / diffserv-6to4) of the direction under test,
# -1 for copy
expect_dscp = -1
def xlate_tc(tc):
    if expect_dscp < 0:
        return tc
    return (expect_dscp << 2) | (tc & 0x03)

def icmp4_val(pkt):
    res = test_result()
    res.check("Contains IP",pkt.haslayer(IP))
    res.check("Contains ICMP",pkt.haslayer(ICMP))
    #Bail early so we don't get derefrence errors
    if (not IP in pkt) or (not ICMP in pkt):
        return res
    #Validate packet stuff
    res.compare("Src IP",pkt[IP].src,str(expect_sa))
    res.compare("Dst IP",pkt[IP].dst,str(expect_da))
    res.compare("Type",pkt[ICMP].type,expect_type)
    res.compare("Code",pkt[ICMP].code,expect_code)
    if expect_tc >= 0:
        res.compare("TOS",pkt[IP].tos,expect_tc)
    if expect_id >= 0:
        res.compare("ID",pkt[ICMP].id,expect_id)
    if expect_seq >= 0:
        res.compare("Seq",pkt[ICMP].seq,expect_seq)
    if expect_mtu >= 0:
        res.compare("MTU",pkt[ICMP].nexthopmtu,expect_mtu)
    if expect_ptr >= 0:
        res.compare("PTR",pkt[ICMP].ptr,expect_ptr)
    if expect_csum >= 0:
        res.compare("Checksum",pkt[ICMP].chksum,expect_csum)
    return res

####
#  Generic ICMPv6 Validator
####
expect_class = None
expect_ptr = -1
def icmp6_val(pkt):
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv6",isinstance(pkt.getlayer(1),IPv6))
    res.compare("Expected Class",type(pkt.getlayer(2)),type(expect_class))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    #Validate packet stuff
    res.compare("Src IP",pkt[IPv6].src,str(expect_sa))
    res.compare("Dst IP",pkt[IPv6].dst,str(expect_da))
    res.compare("Type",pkt.getlayer(2).type,expect_type)
    res.compare("Code",pkt.getlayer(2).code,expect_code)
    if expect_tc >= 0:
        res.compare("TC",pkt[IPv6].tc,expect_tc)
    if expect_mtu >= 0:
        res.compare("MTU",pkt.getlayer(2).mtu,expect_mtu)
    if expect_ptr >= 0:
        res.compare("PTR",pkt.getlayer(2).ptr,expect_ptr)
    if expect_id >= 0:
        res.compare("ID",pkt.getlayer(2).id,expect_id)
    if expect_seq >= 0:
        res.compare("SEQ",pkt.getlayer(2).seq,expect_seq)
    return res
####
#  Generic IPv6 Validator
####
expect_fl = 0
expect_frag = False
expect_len = -1
def ip6_val(pkt):
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv6",isinstance(pkt.getlayer(1),IPv6))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    #Field Comparison
    res.compare("Src",pkt[IPv6].src,str(expect_sa))
    res.compare("Dest",pkt[IPv6].dst,str(expect_da))
    res.compare("Version",pkt[IPv6].version,6)
    if expect_data is not None:
        if expect_frag:
            # Only compare first expect_len bytes
            res.compare("Payload",pkt[Raw].load,expect_data[0:expect_len],print=False)
        else:
            res.compare("Payload",pkt[Raw].load,expect_data,print=False)
    if expect_csum < 0:
        pass
    elif pkt.haslayer(TCP):
        res.compare("Checksum TCP",pkt[TCP].chksum,expect_csum)
    elif pkt.haslayer(UDP):
        res.compare("Checksum UDP",pkt[UDP].chksum,expect_csum)
    elif pkt.haslayer(ICMPv6EchoRequest):
        res.compare("Checksum ICMPv6",pkt[ICMPv6EchoRequest].cksum,expect_csum)
    elif pkt.haslayer(ICMPv6EchoReply):
        res.compare("Checksum ICMPv6",pkt[ICMPv6EchoReply].cksum,expect_csum)
    else:
        res.expect("Checksum Non-TCP/UDP/ICMPv6",False,"Cannot check checksum on non-TCP/UDP/ICMPv6 packet")

    if expect_ref is not None:
        res.compare("TC",pkt[IPv6].tc,xlate_tc(expect_ref.tos))
        res.compare("FL",pkt[IPv6].fl,expect_fl)
        if expect_frag:
            #Length is total fragment, not including frag hdr
            res.compare("Length",pkt[IPv6].plen,expect_len+8)
        elif expect_len >= 0:
            res.compare("Length",pkt[IPv6].plen,expect_len)
        else:
            res.compare("Length",pkt[IPv6].plen,expect_ref.len - 20)
        if expect_frag:
            res.compare("NH",pkt[IPv6].nh,44)
            res.check("Contains Frag Hdr",isinstance(pkt.getlayer(2),IPv6ExtHdrFragment))
            #Validate frag header
            res.compare("[frag]NH",pkt[IPv6ExtHdrFragment].nh,expect_ref.proto)
            res.compare("[frag]Offset",pkt[IPv6ExtHdrFragment].offset,0)
            res.compare("[frag]M",pkt[IPv6ExtHdrFragment].m,1)
            res.compare("[frag]id",pkt[IPv6ExtHdrFragment].id,expect_id)
        else:
            if expect_ref.proto == 1:
                res.compare("NH",pkt[IPv6].nh,58)
            else:
                res.compare("NH",pkt[IPv6].nh,expect_ref.proto)
        res.compare("HLIM",pkt[IPv6].hlim,expect_ref.ttl-3)
    return res

####
#  IPv6 Second Fragment Validator
####
def ip6_frag_val(pkt):
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv6",isinstance(pkt.getlayer(1),IPv6))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    #Field Comparison
    res.compare("Src",pkt[IPv6].src,str(expect_sa))
    res.compare("Dest",pkt[IPv6].dst,str(expect_da))
    res.compare("Version",pkt[IPv6].version,6)
    if expect_frag:
        # Only compare after expect_len
        res.compare("Payload",pkt[Raw].load,expect_data[expect_len:])
    else:
        res.compare("Payload",pkt[Raw].load,expect_data)
    if expect_ref is not None:
        res.compare("TC",pkt[IPv6].tc,xlate_tc(expect_ref.tos))
        res.compare("FL",pkt[IPv6].fl,expect_fl)
        if expect_frag:
            res.compare("Length",pkt[IPv6].plen,expect_ref.len - 20 + 8 - expect_len)
        elif expect_len >= 0:
            res.compare("Length",pkt[IPv6].plen,expect_len)
        else:
            res.compare("Length",pkt[IPv6].plen,expect_ref.len - 20)
        if expect_frag:
            res.compare("NH",pkt[IPv6].nh,44)
            res.check("Contains Frag Hdr",isinstance(pkt.getlayer(2),IPv6ExtHdrFragment))
            #Validate frag header
            res.compare("[frag]NH",pkt[IPv6ExtHdrFragment].nh,expect_ref.proto)
            res.compare("[frag]Offset",pkt[IPv6ExtHdrFragment].offset,int(expect_len/8))
            res.compare("[frag]M",pkt[IPv6ExtHdrFragment].m,0)
            res.compare("[frag]id",pkt[IPv6ExtHdrFragment].id,expect_id)
        else:
            res.compare("NH",pkt[IPv6].nh,expect_ref.proto)
        res.compare("HLIM",pkt[IPv6].hlim,expect_ref.ttl-3)
    return res

####
#  Flow Label Validator
#  The flow label is a keyed hash with a random key per tayga process, so
#  labels cannot be compared to fixed values. This validator checks that the
#  label is set and the traffic class is intact, and records the outer label
#  (and inner label, for ICMP errors) so tests can compare packets.
####
fl_outer = None
fl_inner = None
def fl_val(pkt):
    global fl_outer
    global fl_inner
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv6",isinstance(pkt.getlayer(1),IPv6))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    res.compare("Src",pkt[IPv6].src,str(test.public_ipv4_xlate))
    res.compare("Dest",pkt[IPv6].dst,str(test.public_ipv6))
    res.compare("TC",pkt[IPv6].tc,0xb8)
    res.check("FL nonzero",pkt[IPv6].fl != 0)
    fl_outer = pkt[IPv6].fl
    if pkt.haslayer(IPerror6):
        res.check("Inner FL nonzero",pkt[IPerror6].fl != 0)
        fl_inner = pkt[IPerror6].fl
    return res

def fl_compare(name, a, b, same):
    """Record a pass/fail comparing two flow labels (same or different)"""
    if a is None or b is None:
        test.tfail(name, "missing flow label")
    elif (a == b) == same:
        test.tpass(name)
    else:
        test.tfail(name, "labels "+hex(a)+" and "+hex(b)+(" differ" if same else " are equal"))

####
#  Generic IPv4 Validator
####
expect_ref = None
expect_da = test.public_ipv6_xlate
expect_proto = None
def ip_val(pkt):
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv4",isinstance(pkt.getlayer(1),IP))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    #Field Comparison
    res.compare("Version",pkt[IP].version,4)
    res.compare("IHL",pkt[IP].ihl,5)
    res.compare("TC",pkt[IP].tos,xlate_tc(expect_ref[IPv6].tc))
    #Expected next-header and packet lengths
    expect_len = expect_ref[IPv6].plen+20
    expect_nh = expect_ref[IPv6].nh
    # Validator assumes extension headers are in this order
    expect_frag = False
    # If it has a hop-by-hop header, adjust length / nexthop
    if expect_ref.haslayer(IPv6ExtHdrHopByHop):
        #Length subtracts 8 bytes for extension header
        expect_len -= 8
        #next-hop comes from extension header
        expect_nh = expect_ref[IPv6ExtHdrHopByHop].nh
    # If it has Destination Options, again adjust
    if expect_ref.haslayer(IPv6ExtHdrDestOpt):
        #Length subtracts 8 bytes for extension header
        expect_len -= 8
        #next-hop comes from extension header
        expect_nh = expect_ref[IPv6ExtHdrDestOpt].nh
    # If it has Routing Options, again adjust
    if expect_ref.haslayer(IPv6ExtHdrRouting):
        #Length subtracts 8 bytes for extension header
        expect_len -= 8
        #next-hop comes from extension header
        expect_nh = expect_ref[IPv6ExtHdrRouting].nh
    # If it has a Fragment header, again
    if expect_ref.haslayer(IPv6ExtHdrFragment):
        expect_len -= 8
        expect_nh = expect_ref[IPv6ExtHdrFragment].nh
        expect_frag = True
        if expect_ref[IPv6ExtHdrFragment].m:
            res.compare("Flags",pkt[IP].flags,"MF")
        else:
            res.compare("Flags",pkt[IP].flags,0)
        res.compare("Frag Offset",pkt[IP].frag,expect_ref[IPv6ExtHdrFragment].offset)
        #ID must match v6 frag header
        res.compare("ID",pkt[IP].id,expect_ref[IPv6ExtHdrFragment].id)
    # If expect proto has beens et, override expect nh
    if expect_proto is not None:
        expect_nh = expect_proto
    res.compare("Length",pkt[IP].len,expect_len)
    res.compare("Proto",pkt[IP].proto,expect_nh)
    #Flags are either DF or None depending on packet size
    if expect_frag:
        pass # Already checked these flags
    elif expect_len > 1260:
        res.compare("Flags",pkt[IP].flags,"DF")
        res.compare("ID",pkt[IP].id,0)
    else:
        res.compare("Flags",pkt[IP].flags,0)
        #ID is psuedo-randomly generated, but must not be zero
        res.check("ID Nonzero",(pkt[IP].id != 0))
    if not expect_frag:
        res.compare("Frag",pkt[IP].frag,0)
    res.compare("TTL",pkt[IP].ttl,expect_ref[IPv6].hlim-3) #test setup has 3 trips
    res.compare("Src",pkt[IP].src,str(expect_sa))
    res.compare("Dest",pkt[IP].dst,str(expect_da))
    # Data beyond the transport length (e.g. UDP length) is dissected as Padding
    pload = pkt[Raw].load
    if pkt.haslayer(Padding):
        pload += pkt[Padding].load
    res.compare("Payload",pload,expect_ref[Raw].load)
    # If checksum expected, check it
    if expect_csum < 0:
        pass
    elif pkt.haslayer(TCP):
        res.compare("Checksum TCP",pkt[TCP].chksum,expect_csum)
    elif pkt.haslayer(UDP):
        res.compare("Checksum UDP",pkt[UDP].chksum,expect_csum)
    else:
        res.expect("Checksum Non-TCP/UDP/ICMP",False,"Cannot check checksum on non-TCP/UDP/ICMP packet")
    return res


####
#  IPv4 fragment validator
####
def ip_frag_val(pkt):
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv4",isinstance(pkt.getlayer(1),IP))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    #Field Comparison
    res.compare("Version",pkt[IP].version,4)
    res.compare("IHL",pkt[IP].ihl,5)
    res.compare("TC",pkt[IP].tos,xlate_tc(expect_ref[IPv6].tc))
    res.compare("Src",pkt[IP].src,str(expect_sa))
    res.compare("Dest",pkt[IP].dst,str(expect_da))
    res.compare("Proto",pkt[IP].proto,expect_ref[IPv6].nh)
    res.compare("Frag",pkt[IP].frag,0)
    res.compare("TTL",pkt[IP].ttl,expect_ref[IPv6].hlim-3) #test setup has 3 trips
    #Flags are either DF or None depending on packet size
    if expect_len > 1260:
        res.compare("Flags",pkt[IP].flags,"DF")
        res.compare("ID",pkt[IP].id,0)
    else:
        res.compare("Flags",pkt[IP].flags,0)
        #ID is psuedo-randomly generated, but must not be zero
        res.check("ID Nonzero",(pkt[IP].id != 0))
    # Expected fragment
    if expect_frag:
        # Expected length subtracts first fragment
        res.compare("Length",pkt[IP].len,expect_ref[IPv6].plen - expect_len)
        res.compare("Payload",pkt[Raw].load,expect_ref[Raw].load[expect_len:])
    return res

####
#  IPv6 Nested Validator
####
expect_sa2 = ""
expect_da2 = ""
expect_len2 = -1
def ip6_nest_val(pkt):
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv6 Outer",isinstance(pkt.getlayer(1),IPv6))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    #Outer Field Comparison
    res.compare("Src Outer",pkt[IPv6].src,str(expect_sa))
    res.compare("Dest Outer",pkt[IPv6].dst,str(expect_da))
    if expect_len >= 0:
        res.compare("Length Outer",pkt[IPv6].plen,expect_len)
    res.compare("Expected Class Outer",type(pkt.getlayer(2)),type(expect_class))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    # Compare type/code in ICMP
    res.compare("Type Outer",pkt.getlayer(2).type,expect_type)
    res.compare("Code Outer",pkt.getlayer(2).code,expect_code)
    if expect_tc >= 0:
        res.compare("TC Outer",pkt[IPv6].tc,expect_tc)
    #Check that the * next * layer is IPv6
    res.check("Contains IPv6 Inner",pkt.haslayer(IPerror6))
    #Bail so we don't get derefrence errors
    if res.has_fail:
        return res
    #Inner Field Comparison
    res.compare("Src Inner",pkt[IPerror6].src,str(expect_sa2))
    res.compare("Dest Inner",pkt[IPerror6].dst,str(expect_da2))
    # Use expect ref for comparison of inner packet
    if expect_ref is not None: 
        res.compare("TC",pkt[IPerror6].tc,xlate_tc(expect_ref.tos))
        res.compare("FL",pkt[IPerror6].fl,expect_fl)
        res.compare("Length",pkt[IPerror6].plen,expect_ref.len - 20)
        if expect_ref.proto != 1:
            res.compare("NH",pkt[IPerror6].nh,expect_ref.proto)
        else:
            res.compare("NH",pkt[IPerror6].nh,58)
        res.compare("HLIM",pkt[IPerror6].hlim,expect_ref.ttl)
        #Ref may contain a data payload
        if expect_ref.haslayer(UDP):
            res.check("Contains UDP Inner",pkt.haslayer(UDPerror))
            #Bail so we don't get derefrence errors
            if res.has_fail:
                return res
            res.compare("Inner Sport",pkt[UDPerror].sport,expect_ref[UDP].sport)
            res.compare("Inner Dport",pkt[UDPerror].dport,expect_ref[UDP].dport)
            # Payload will be truncated even more with UDP header
            pload_len = len(pkt[IPerror6].load)
            res.check("Payload Length >= 128",((pload_len + 40 + 8) >= 128))
            res.compare("Payload",pkt[IPerror6].load,expect_ref[Raw].load[0:pload_len])
        elif expect_ref.haslayer(Raw):
            #Payload may be truncated, as long as total length is at least 128 bytes
            #(or the whole reference payload, if the reference is shorter than that)
            pload_len = len(pkt[IPerror6].load)
            res.check("Payload Length >= 128",((pload_len + 40) >= min(128, 40 + len(expect_ref[Raw].load))))
            res.compare("Payload",pkt[IPerror6].load,expect_ref[Raw].load[0:pload_len])
        elif expect_ref.haslayer(ICMP):
            #Check that we got an echo request back
            res.check("Contains ICMP Echo Request",pkt.haslayer(ICMPv6EchoRequest))
            #Bail so we don't get derefrence errors
            if res.has_fail:
                return res
            res.compare("ID",pkt[ICMPv6EchoRequest].id,expect_ref[ICMP].id)
            res.compare("Seq",pkt[ICMPv6EchoRequest].seq,expect_ref[ICMP].seq)
    return res

####
#  Nested IPv4 Validator
####
def ip_nest_val(pkt):
    res = test_result()
    # layer 0 is LinuxTunInfo
    res.check("Contains IPv4",isinstance(pkt.getlayer(1),IP))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    #Field Comparison
    res.compare("Version",pkt[IP].version,4)
    if expect_len >= 0:
        res.compare("Length Outer",pkt[IP].len,expect_len)
    #Version must be ICMP for this to be nested
    res.compare("Proto Outer",pkt[IP].proto,1)
    res.compare("Src Outer",pkt[IP].src,str(expect_sa))
    res.compare("Dest Outer",pkt[IP].dst,str(expect_da))
    #Bail early so we don't get derefrence errors
    if res.has_fail:
        return res
    # Compare type/code in ICMP
    res.compare("Type Outer",pkt.getlayer(2).type,expect_type)
    res.compare("Code Outer",pkt.getlayer(2).code,expect_code)
    if expect_tc >= 0:
        res.compare("TOS Outer",pkt[IP].tos,expect_tc)
    #Check that the * next * layer is IPv4
    res.check("Contains IPv4 Inner",pkt.haslayer(IPerror))
    #Bail so we don't get derefrence errors
    if res.has_fail:
        return res
    #Inner Field Comparison
    res.compare("Src Inner",pkt[IPerror].src,str(expect_sa2))
    res.compare("Dest Inner",pkt[IPerror].dst,str(expect_da2))
    # Use expect ref for comparison of inner packet
    if expect_ref is not None: 
        res.compare("TOS",pkt[IPerror].tos,xlate_tc(expect_ref.tc))
        res.compare("Length",pkt[IPerror].len,expect_ref.plen + 20)
        if expect_ref.nh != 58:
            res.compare("Proto",pkt[IPerror].proto,expect_ref.nh)
        else:
            res.compare("Proto",pkt[IPerror].proto,1)
        res.compare("TTL",pkt[IPerror].ttl,expect_ref.hlim)
        #Ref may contain a data payload
        if expect_ref.haslayer(UDP):
            res.check("Contains UDP Inner",pkt.haslayer(UDPerror))
            #Bail so we don't get derefrence errors
            if res.has_fail:
                return res
            res.compare("Inner Sport",pkt[UDPerror].sport,expect_ref[UDP].sport)
            res.compare("Inner Dport",pkt[UDPerror].dport,expect_ref[UDP].dport)
            # Payload will be truncated even more with UDP header
            pload_len = len(pkt[IPerror].load)
            res.check("Payload Length >= 128",((pload_len + 20 + 8) >= 128))
            res.compare("Payload",pkt[IPerror].load,expect_ref[Raw].load[0:pload_len])
        elif expect_ref.haslayer(Raw):
            #Payload may be truncated, as long as total length is at least 128 bytes
            #(or the whole reference payload, if the reference is shorter than that)
            pload_len = len(pkt[IPerror].load)
            res.check("Payload Length >= 128",((pload_len + 20) >= min(128, 20 + len(expect_ref[Raw].load))))
            res.compare("Payload",pkt[IPerror].load,expect_ref[Raw].load[0:pload_len])
        elif expect_ref.haslayer(ICMP):
            #Check that we got an echo request back
            res.check("Contains ICMP in Error packet",pkt.haslayer(ICMPerror))
            #Bail so we don't get derefrence errors
            if res.has_fail:
                return res
            res.compare("ID",pkt[ICMPerror].id,expect_ref[ICMP].id)
            res.compare("Seq",pkt[ICMPerror].seq,expect_ref[ICMP].seq)
    return res

#############################################
# IPv4 -> IPv6 (RFC 7915 4.1)
#############################################
def sec_4_1():
    global test
    global expect_sa
    global expect_da
    global expect_data
    global expect_ref
    global expect_len
    global expect_frag
    global expect_id
    # Setup config for this section
    test.tayga_conf.default()
    test.reload()
    expect_len = -1
    # Normal Translation Fields
    expect_data = randbytes(64)
    expect_sa = test.public_ipv4_xlate
    expect_da = test.public_ipv6
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=64+20) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Basic Translation Small Packet")
    expect_data = randbytes(1024)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=1024+20) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Basic Translation Medium Packet")
    expect_data = randbytes(1240)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=1240+20) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Basic Translation Large Packet")

    # Traffic Class
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,tos=240) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Traffic Class DS Field")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,tos=2) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Traffic Class ECN Field")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,tos=163) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Traffic Class Both Fields")

    # Hop Lim variety
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,ttl=4) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Hop Lim Low")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,ttl=127) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Hop Lim Mid")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,ttl=255) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Hop Lim Max")
    # Hop Limit Exceeded is handled by ICMP Generation test cases

    # Flow Label 0 is checked by all test cases in this section

    # Payload length is checked by all cases in this section

    # Next Header variety   
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=2,len=128+20,ttl=4) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "NH Low")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=69,len=128+20,ttl=127) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "NH High")
    expect_data = randbytes(128)

    # This case is a nh which is not valid for IPv4
    # However, the translator is not required to check this
    # Despite that, we will check for it anyway, since it is a * bad idea * 
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=0,len=128+20,ttl=255) / Raw(expect_data)
    test.send_and_none(expect_ref, "NH v6-only Hop By Hop")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=43,len=128+20,ttl=255) / Raw(expect_data)
    test.send_and_none(expect_ref, "NH v6-only Routing")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=44,len=128+20,ttl=255) / Raw(expect_data)
    test.send_and_none(expect_ref, "NH v6-only Fragment")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=58,len=128+20,ttl=255) / Raw(expect_data)
    test.send_and_none(expect_ref, "NH v6-only ICMPv6")
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=60,len=128+20,ttl=255) / Raw(expect_data)
    test.send_and_none(expect_ref, "NH v6-only Dest Options")


    # IPv4 invalid checksum should be silently dropped
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,chksum=1) / Raw(expect_data)
    test.send_and_none(expect_ref, "Invalid Checksum")

    # IPv4 Other Options, should be parsed with option discarded
    expect_data = randbytes(128)
    expect_len = 128
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20+4,options=IPOption_Stream_Id(security=1)) /Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Option Stream ID")
    expect_len = -1

    # IPv4 unexpired Source Route Headers are tested in ICMP Generation cases (4.4)

    # IPv4 Requires Fragmentation - DF Bit Set is tested in ICMP Generation cases (4.4)

    # IPv4 Requires Frag + DF Bit Clear
    expect_data = randbytes(1480)
    expect_frag = True
    expect_id = 1 #increments each time
    expect_len = 1240-8 # Length of first fragment, second is calculated from this
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=1480+20,ttl=4) / Raw(expect_data)
    test.send_and_check_two(expect_ref,ip6_val,ip6_frag_val, "Requires Fragmentation")

    # IPv4 Already Fragmented
    expect_data = randbytes(128)
    expect_id = 6
    expect_len = 128
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,ttl=4,flags="MF",id=6) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "More Fragments")

    # IPv4 with higher Offlink MTU than 1280
    # Send a packet which translates to 1500 bytes
    test.tayga_conf.offlink_mtu = 1500
    test.reload()
    expect_frag = False
    expect_data = randbytes(1460)
    expect_len = 1460
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=1460+20,ttl=4) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Higher Offlink MTU")

    #Clear expected
    expect_id = -1
    expect_len = -1
    expect_ref = None


    test.section("IPv4 -> IPv6 (RFC 7915 4.1)")

    # Flow Label (RFC 7915-bis 3.1), for each non-default mode
    # (Flow Label 0 in the default mode is checked by all cases above)
    for mode in ["3tuple", "5tuple"]:
        sec_4_1_flow_label(mode)

    # DiffServ (RFC 7915 4.1), for fixed DSCP values
    # (copy in the default config is checked by all cases above)
    for dscp in [0, 46]:
        sec_4_1_diffserv(dscp)

#############################################
# IPv4 -> IPv6 Flow Label (RFC 7915-bis 3.1)
#
# Each case is sent twice, differing only in ports / ICMP identifier, and
# the resulting labels compared: the 3-tuple ignores them, the 5-tuple
# hashes them. Protocols without ports are the same in both modes. A
# 'differ' comparison fails by chance with probability 2^-20.
#############################################
def sec_4_1_flow_label(mode):
    test.tayga_conf.default()
    test.tayga_conf.flow_label = mode
    test.reload()
    ports_hashed = (mode == "5tuple")
    v4_src = str(test.public_ipv4)
    v4_dst = str(test.public_ipv6_xlate)

    def send_pair(name, pkt_a, pkt_b):
        global fl_outer
        global fl_inner
        fl_outer = fl_inner = None
        test.send_and_check(pkt_a, fl_val, name+" A")
        a = (fl_outer, fl_inner)
        fl_outer = fl_inner = None
        test.send_and_check(pkt_b, fl_val, name+" B")
        return a, (fl_outer, fl_inner)

    def outer(inner):
        """ICMPv4 port unreachable from the IPv4 host, quoting inner"""
        return IP(dst=v4_dst,src=v4_src,tos=0xb8) / ICMP(type=3,code=3) / inner

    # Unknown protocol (16), no ports: same label
    a, b = send_pair("Unknown Protocol",
        IP(dst=v4_dst,src=v4_src,tos=0xb8,proto=16) / Raw(randbytes(64)),
        IP(dst=v4_dst,src=v4_src,tos=0xb8,proto=16) / Raw(randbytes(64)))
    fl_compare("Unknown Protocol label", a[0], b[0], True)

    # TCP
    a, b = send_pair("TCP",
        IP(dst=v4_dst,src=v4_src,tos=0xb8) / TCP(sport=1000,dport=80) / Raw(randbytes(64)),
        IP(dst=v4_dst,src=v4_src,tos=0xb8) / TCP(sport=2000,dport=80) / Raw(randbytes(64)))
    fl_compare("TCP label", a[0], b[0], not ports_hashed)

    # UDP
    a, b = send_pair("UDP",
        IP(dst=v4_dst,src=v4_src,tos=0xb8) / UDP(sport=1000,dport=53) / Raw(randbytes(64)),
        IP(dst=v4_dst,src=v4_src,tos=0xb8) / UDP(sport=2000,dport=53) / Raw(randbytes(64)))
    fl_compare("UDP label", a[0], b[0], not ports_hashed)

    # ICMP Echo
    a, b = send_pair("ICMP Echo",
        IP(dst=v4_dst,src=v4_src,tos=0xb8) / ICMP(type=8,code=0,id=1,seq=1),
        IP(dst=v4_dst,src=v4_src,tos=0xb8) / ICMP(type=8,code=0,id=2,seq=1))
    fl_compare("ICMP Echo label", a[0], b[0], not ports_hashed)

    # ICMP errors: the outer label hashes the ICMP identifier field (zero for
    # port unreachable), so it does not depend on the quoted packet. The inner
    # label is computed from the quoted packet like any other packet.
    in_src = v4_dst
    in_dst = v4_src

    a, b = send_pair("ICMP Error Unknown Protocol",
        outer(IP(dst=in_dst,src=in_src,proto=16) / Raw(randbytes(64))),
        outer(IP(dst=in_dst,src=in_src,proto=16) / Raw(randbytes(64))))
    fl_compare("ICMP Error Unknown Protocol outer label", a[0], b[0], True)
    fl_compare("ICMP Error Unknown Protocol inner label", a[1], b[1], True)

    a, b = send_pair("ICMP Error TCP 8 byte header",
        outer(IP(dst=in_dst,src=in_src,proto=6,len=20+20) / Raw(bytes(TCP(sport=1000,dport=80))[:8])),
        outer(IP(dst=in_dst,src=in_src,proto=6,len=20+20) / Raw(bytes(TCP(sport=2000,dport=80))[:8])))
    fl_compare("ICMP Error TCP 8 byte header outer label", a[0], b[0], True)
    fl_compare("ICMP Error TCP 8 byte header inner label", a[1], b[1], not ports_hashed)

    a, b = send_pair("ICMP Error TCP 20 byte header",
        outer(IP(dst=in_dst,src=in_src) / TCP(sport=1000,dport=80)),
        outer(IP(dst=in_dst,src=in_src) / TCP(sport=2000,dport=80)))
    fl_compare("ICMP Error TCP 20 byte header outer label", a[0], b[0], True)
    fl_compare("ICMP Error TCP 20 byte header inner label", a[1], b[1], not ports_hashed)

    a, b = send_pair("ICMP Error UDP",
        outer(IP(dst=in_dst,src=in_src) / UDP(sport=1000,dport=53) / Raw(randbytes(32))),
        outer(IP(dst=in_dst,src=in_src) / UDP(sport=2000,dport=53) / Raw(randbytes(32))))
    fl_compare("ICMP Error UDP outer label", a[0], b[0], True)
    fl_compare("ICMP Error UDP inner label", a[1], b[1], not ports_hashed)

    test.section("IPv4 -> IPv6 Flow Label "+mode+" (RFC 7915-bis 3.1)")

#############################################
# IPv4 -> IPv6 DiffServ (RFC 7915 4.1, RFC 7915-bis 3.1)
#
# With diffserv-4to6 set to a value, the DSCP of translated packets is set
# to that value and the ECN bits are copied. This applies to the outer and
# inner headers of ICMP errors as well.
#############################################
def sec_4_1_diffserv(dscp):
    global expect_sa
    global expect_da
    global expect_sa2
    global expect_da2
    global expect_data
    global expect_ref
    global expect_len
    global expect_frag
    global expect_class
    global expect_type
    global expect_code
    global expect_id
    global expect_seq
    global expect_tc
    global expect_dscp
    test.tayga_conf.default()
    test.tayga_conf.diffserv_4to6 = dscp
    test.reload()
    expect_dscp = dscp
    expect_len = -1
    expect_frag = False
    expect_sa = test.public_ipv4_xlate
    expect_da = test.public_ipv6

    # Data packets: DSCP only, ECN only (CE), both (AF11 + ECT(1))
    for tos, name in [(0xb8, "DSCP"), (0x03, "ECN"), (0x29, "DSCP and ECN")]:
        expect_data = randbytes(128)
        expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=128+20,tos=tos) / Raw(expect_data)
        test.send_and_check(expect_ref,ip6_val, "DiffServ "+name)
    expect_ref = None

    # ICMP Echo Request passing through tayga
    expect_class = ICMPv6EchoRequest()
    expect_type = 128
    expect_code = 0
    expect_id = 31
    expect_seq = 7
    expect_tc = xlate_tc(0xbb)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),tos=0xbb) / ICMP(type=8,code=0,id=31,seq=7)
    test.send_and_check(send_pkt,icmp6_val, "DiffServ ICMP Echo")
    expect_id = -1
    expect_seq = -1

    # ICMP error: outer and inner headers both use the configured DSCP
    expect_class = ICMPv6DestUnreach()
    expect_type = 1
    expect_code = 0
    expect_sa2 = test.public_ipv6
    expect_da2 = test.public_ipv4_xlate
    expect_tc = xlate_tc(0xb9)
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=16,len=128+20,ttl=64,tos=0x2a) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),tos=0xb9) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "DiffServ ICMP Error")

    expect_tc = -1
    expect_dscp = -1
    expect_ref = None
    test.section("IPv4 -> IPv6 DiffServ "+str(dscp)+" (RFC 7915 4.1)")
#############################################
# ICMPv4 -> ICMPv6 (RFC 7915 4.2)
#############################################
def sec_4_2():
    global test
    global expect_class
    global expect_sa
    global expect_type
    global expect_code
    global expect_id
    global expect_seq
    global expect_mtu
    global expect_ptr
    # Setup config for this section
    test.tayga_conf.default()
    test.reload()
    # Flow Label generation for ICMP (echo and errors, outer and inner
    # headers) is tested in sec_4_1_flow_label(), called from sec_4_1()
    ####
    #  ICMP PING TYPES (Type 0 / Type 8)
    ####

    # ICMPv4 Echo Request (type 8)
    expect_class = ICMPv6EchoRequest()
    expect_sa = test.public_ipv4_xlate
    expect_type = 128
    expect_code = 0
    expect_id = 22
    expect_seq = 9
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=8,code=0,id=22,seq=9)
    test.send_and_check(send_pkt,icmp6_val, "Echo Request")

    # ICMPv4 Echo Request (type 8)
    expect_class = ICMPv6EchoReply()
    expect_type = 129
    expect_code = 0
    expect_id = 221
    expect_seq = 19
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=0,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Echo Reply")

    #cleanup expects
    expect_id = -1
    expect_seq = -1


    ####
    #  ICMP UNUSUAL TYPES
    ####

    # ICMPv4 Source Quench (Type 4)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=4,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Source Quench")

    # ICMPv4 Redirect (Type 5)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=5,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Redirect")

    # ICMPv4 Alternative Host Address (Type 6)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=6,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Alternative Host Address")

    # ICMPv4 unassigned type 7
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=7,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Unassigned7")

    # ICMPv4 Router Advertisement (Type 9)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=9,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Router Advertisement")

    # ICMPv4 Router Solicitation (Type 10)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=10,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Router Solicitation")

    # ICMPv4 Timestamp (Type 13)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=13,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Timestamp")

    # ICMPv4 Timestamp Reply (Type 14)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=14,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Timestamp Reply")

    # ICMPv4 Information Request (Type 15)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=15,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Information Request")

    # ICMPv4 Information Reply (Type 16)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=16,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Information Reply")

    # ICMPv4 Addr Mask Request (Type 17)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=17,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Addr Mask Request")

    # ICMPv4 Addr Mask Reply (Type 18)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=18,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Addr Mask Reply")

    # ICMPv4 Extended Echo Request (Type 42)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=42,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Extended Echo Request")

    # ICMPv4 Ectended Echo Reply (Type 43)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=43,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Extended Echo Reply")

    ####
    # ICMP Error Messages (Type 3)
    ####

    # ICMPv4 Destination Unreachable - Host Unreachable
    expect_class = ICMPv6DestUnreach()
    expect_sa = test.public_ipv4_xlate
    expect_type = 1
    expect_code = 0
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Destination Unreachable Host Unreachable")

    # ICMPv4 Destination Unreachable - Network Unreachable
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Destination Unreachable Network Unreachable")

    # ICMPv4 Destination Unreachable - Port Unreachable
    expect_code = 4
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=3) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Destination Unreachable Port Unreachable")

    # ICMPv4 Destination Unreachable - Protocol Unreachable
    expect_class = ICMPv6ParamProblem()
    expect_type = 4
    expect_code = 1
    expect_ptr = 6
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=2) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Destination Unreachable Protocol Unreachable")

    # ICMPv4 Fragmentation Needed (and MTU is lower on tayga)
    expect_class = ICMPv6PacketTooBig()
    expect_type = 2
    expect_code = 0
    expect_mtu = 1460
    expect_ptr = -1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=4,nexthopmtu=1440) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Fragmentation Needed (Normal MTU)")

    # ICMPv4 Fragmentation Needed (and MTU is lower, but would be higher once +20, like PPPoE)
    expect_mtu = 1500
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=4,nexthopmtu=1496) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Fragmentation Needed (Slightly Large MTU)")

    # ICMPv4 Fragmentation Needed (and MTU is less than 1280)
    expect_mtu = 1280
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=4,nexthopmtu=1024) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Fragmentation Needed (Small MTU)")

    # ICMPv4 Fragmentation Needed (and MTU is higher on tayga)
    expect_mtu = 1500
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=4,nexthopmtu=1600) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Fragmentation Needed (Large MTU)")

    # ICMPv4 Source Route Failed
    expect_class = ICMPv6DestUnreach()
    expect_type = 1
    expect_code = 0
    expect_mtu = -1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=5) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Source Route Failed")

    # ICMPv4 Dest Network Unknown
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=6) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Dest Network Unknown")

    # ICMPv4 Dest Host Unknown
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=7) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Dest Host Unknown")

    # ICMPv4 Source Host Isolated
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=8) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Source Host Isolated")

    # ICMPv4 Network Administratively Prohibited
    expect_code = 1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=9) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Newtork Admin Prohibited")

    # ICMPv4 Host Administratively Prohibited
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=10) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Host Admin Prohibited")

    # ICMPv4 Network Unreachable For ToS
    expect_code = 0
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=11) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Network Unreachable for ToS")

    # ICMPv4 Host Unreachable For ToS
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=12) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Host Unreachable for ToS")

    # ICMPv4 Communication Administratively Prohibited
    expect_code = 1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=13) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Communication Administratively Prohibited")

    # ICMPv4 Host Precedence Violation
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=14) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Host Presence Violation")

    # ICMPv4 Precedence Cutoff In Effect
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=15) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Precedence Cutoff In Effect")

    ####
    # ICMP Parameter Problem (Type 12)
    ####

    # ICMPv4 Pointer Indicates Error pointer 0
    expect_class = ICMPv6ParamProblem()
    expect_type = 4
    expect_code = 0
    expect_ptr = 0
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error 0 Version/IHL")


    # ICMPv4 Pointer Indicates Error pointer 1
    expect_ptr = 1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=1) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error 1 Type Of Service")


    # ICMPv4 Pointer Indicates Error pointer 2
    expect_ptr = 4
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=2) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error 2 Total Length")


    # ICMPv4 Pointer Indicates Error pointer 3
    expect_ptr = 4
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=3) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error 3 Total Length")

    # ICMPv4 Pointer Indicates Error 4, 5, 6,7 all should not be returned
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=4) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 4")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=5) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 5")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=6) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 6")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=6) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 7")

    # ICMPv4 Pointer Indicates Error pointer 8, 9
    expect_ptr = 7
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=8) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error 8 Time To Live")
    expect_ptr = 6
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=9) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error 9 Protocol")

    # ICMPv4 Pointer Indicates Error 10,11 should not be returned
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=10) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 10")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=11) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 11")

    # ICMPv4 Pointer Indicates Error 12-15 are all Source Address
    expect_ptr = 8
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=12) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 12")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=13) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 13")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=14) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 14")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=15) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 15")

    # ICMPv4 Pointer Indicates Error 16-19 are all Dest Address
    expect_ptr = 24
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=16) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 16")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=17) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 17")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=18) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 18")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=19) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Pointer Indicates Error Src Address 19")

    # Pointer Indicates Error 20 (too large)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=20) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 20")

    # Pointer Indicates Error large enough to cause integer rollover
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=0,ptr=255) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Pointer Indicates Error 255")

    # ICMPv4 Missing Required Option
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=1) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt, "Missing Required Option")

    # ICMPv4 Bad Length
    expect_ptr = 0
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length 0 Version/IHL")


    # ICMPv4 Bad Length pointer 1
    expect_ptr = 1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=1) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length 1 Type Of Service")


    # ICMPv4 Bad Length pointer 2
    expect_ptr = 4
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=2) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length 2 Total Length")


    # ICMPv4 Bad Length pointer 3
    expect_ptr = 4
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=3) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length 3 Total Length")

    # ICMPv4 Bad Length 4, 5, 6,7 all should not be returned
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=4) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Bad Length 4")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=5) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Bad Length 5")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=6) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Bad Length 6")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=6) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Bad Length 7")

    # ICMPv4 Bad Length pointer 8, 9
    expect_ptr = 7
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=8) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length 8 Time To Live")
    expect_ptr = 6
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=9) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length 9 Protocol")

    # ICMPv4 Bad Length 10,11 should not be returned
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=10) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Bad Length 10")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=11) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Bad Length 11")

    # ICMPv4 Bad Length 12-15 are all Source Address
    expect_ptr = 8
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=12) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 12")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=13) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 13")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=14) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 14")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=15) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 15")

    # ICMPv4 Bad Length 16-19 are all Dest Address
    expect_ptr = 24
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=16) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 16")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=17) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 17")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=18) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 18")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=19) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Bad Length Src Address 19")

    # Bad Length 20 (invalid)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=2,ptr=20) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Bad Length 20")

    # ICMPv4 Other Param Problem
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=3) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Other Parameter Problem 3")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=12,code=6) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_none(send_pkt,"Other Parameter Problem 4")

    ####
    # ICMPv4 Time Exceeded (Type 11)
    ####

    # ICMPv4 Time Exceeded - Hop Limit
    expect_class = ICMPv6TimeExceeded()
    expect_type = 3
    expect_code = 0
    expect_ptr = -1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=11,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Time Exceeded Hop Limit")

    # ICMPv4 Time Exceeded - Fragment Reassembly
    expect_code = 1
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=11,code=1) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    test.send_and_check(send_pkt,icmp6_val, "Time Exceeded Fragment Reassembly Time")


    test.section("ICMPv4 -> ICMPv6 (RFC 7915 4.2)")

#############################################
# ICMPv4 Packets with Extensions (RFC 7915 4.2 + RFC4884)
#############################################
def sec_4_2_rfc4884():
    global test
    # Setup config for this section
    test.tayga_conf.default()
    test.reload()
    test.tfail("ICMPv4 Packets with Extensions (RFC4884)","Not Implemented")
    test.section("ICMPv4 Packets with Extensions (RFC 7915 4.2 + RFC4884)")

#############################################
# ICMP Inner Translation (RFC 7915 4.3)
#############################################
def sec_4_3():
    global test
    global expect_class
    global expect_sa
    global expect_da
    global expect_sa2
    global expect_da2
    global expect_ref
    global expect_type
    global expect_code
    global expect_data 

    # Setup config for this section
    test.tayga_conf.default()
    test.reload()
    
    # Nested header is arbitrary
    expect_class = ICMPv6DestUnreach()
    expect_sa = test.public_ipv4_xlate
    expect_da = test.public_ipv6
    expect_sa2 = test.public_ipv6
    expect_da2 = test.public_ipv4_xlate
    expect_type = 1
    expect_code = 0
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=16,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "Nested Header Data")

    # Invalid SA
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str("127.0.0.1"),proto=16,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header Invalid SA")

    # Invalid DA
    expect_data = randbytes(128)
    expect_ref = IP(dst=str("127.0.0.1"),src=str(test.public_ipv6_xlate),proto=16,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header Invalid DA")

    # Zero Plen
    expect_data = None
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=16,len=20,ttl=64)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "Nested Header Zero Plen")

    # Zero Next Header (Hop By Hop)
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=0,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header NH Hop By Hop")
    
    # Routing header
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=43,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header NH Routing")

    # Fragment header
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=44,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header NH Fragment")

    # ICMPv6
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=58,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header NH ICMPv6")

    # Dest Opts header
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),proto=60,len=128+20,ttl=64) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header NH Dest Opts")

    # Nested header is a protocol that needs a checksum adjustment
    expect_data = randbytes(128)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),len=128+20+8,ttl=64) / UDP(sport=6969,dport=9696) / Raw(expect_data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "Nested Header UDP")

    # Nested header is ICMP Echo Request
    expect_data = None
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),ttl=64,len=28) / ICMP(type=8,code=0,id=22,seq=9)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "Nested Header ICMP Echo")

    # Nested header is ICMP Error (itself nested)
    expect_ref = IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate),ttl=64,len=28) / ICMP(type=11,code=0) / IP(dst=str(test.public_ipv4),src=str(test.public_ipv6_xlate)) / ICMP(type=8,code=0,id=221,seq=19)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_none(send_pkt, "Nested Header ICMP Error (multiple nesting)")


    test.section("ICMPv4 Inner Translation (RFC 7915 4.3)")

#############################################
# ICMPv4 Generation Cases (RFC 7915 4.4)
#############################################
def sec_4_4():
    global test
    global expect_class
    global expect_sa
    global expect_da
    global expect_sa2
    global expect_da2
    global expect_ref
    global expect_len
    global expect_type
    global expect_code
    global expect_id
    global expect_seq
    global expect_tc
    # Setup config for this section
    test.tayga_conf.default()
    test.reload()

    # ICMP errors generated by tayga always have a TOS of zero, even when the
    # packet in error is marked (tos=0xbb, EF + CE)
    expect_tc = 0

    # Hop Limit Exceeded in tayga (Data payload)
    expect_sa = str(test.tayga_ipv4)
    expect_da = str(test.public_ipv4)
    expect_type = 11
    expect_code = 0
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),ttl=2,tos=0xbb) / UDP(sport=6969,dport=69,len=72) / Raw(randbytes(64))
    test.send_and_check(send_pkt,icmp4_val, "Hop Limit Exceeded in tayga (UDP)")

    # Hop Limit Exceeded in tayga (ICMP payload)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),ttl=2,tos=0xbb) / ICMP(type=8,code=0,id=24,seq=71)
    test.send_and_check(send_pkt,icmp4_val, "Hop Limit Exceeded in tayga (ICMP Echo)")

    # Hop Limit Exceeded in tayga (ICMP error)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),ttl=2) / ICMP(type=3,code=0,id=24,seq=71)
    test.send_and_none(send_pkt, "Hop Limit Exceeded in tayga (ICMP Error)")

    # Hop Limit Exceeded on fragments: only the first fragment may elicit
    # an ICMP error (RFC 1812 4.3.2.7)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),ttl=2,proto=17,flags="MF",id=71,tos=0xbb) / Raw(randbytes(64))
    test.send_and_check(send_pkt,icmp4_val, "Hop Limit Exceeded in tayga (first fragment)")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),ttl=2,proto=17,flags="MF",frag=8,id=71) / Raw(randbytes(64))
    test.send_and_none(send_pkt, "Hop Limit Exceeded in tayga (middle fragment)")
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),ttl=2,proto=17,frag=16,id=71) / Raw(randbytes(64))
    test.send_and_none(send_pkt, "Hop Limit Exceeded in tayga (last fragment)")

    
    # IPv4 Requires Fragmentation - DF Bit Set
    # TODO validate MTU
    expect_data = randbytes(1480)
    expect_type = 3
    expect_code = 4
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),flags="DF",len=1480+20,proto=16,tos=0xbb) / Raw(expect_data)
    test.send_and_check(send_pkt,icmp4_val, "Frag Required and DF Bit Set")

    # An unexpired source route must be discarded with ICMPv4
    # Destination Unreachable, Source Route Failed (type 3, code 5)
    expect_type = 3
    expect_code = 5
    # LSRR: the kernel forwards this to Tayga unmodified,
    # with the whole route (pointer=4) still remaining
    expect_data = randbytes(128)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,tos=0xbb,options=IPOption_LSRR(routers=[str(test.icmp_router_ipv4)])) / Raw(expect_data)
    test.send_and_check(send_pkt,icmp4_val, "Option Loose Source Route")

    # SSRR: the kernel rejects a strict route if the destination is not itself,
    # so address it to the kernel (tun0) with Tayga's destination as next hop.
    # The kernel consumes that hop, leaving one hop unexpired at Tayga
    expect_data = randbytes(128)
    send_pkt = IP(dst=str(test.test_sys_ipv4),src=str(test.public_ipv4),proto=16,tos=0xbb,options=IPOption_SSRR(routers=[str(test.public_ipv6_xlate),str(test.icmp_router_ipv4)])) / Raw(expect_data)
    test.send_and_check(send_pkt,icmp4_val, "Option Strict Source Route")

    # Echo Request to tayga: the Echo Reply reflects the DSCP of the request,
    # with the ECN bits zero
    expect_type = 0
    expect_code = 0
    expect_id = 24
    expect_seq = 72
    expect_tc = 0xb8
    send_pkt = IP(dst=str(test.tayga_ipv4),src=str(test.public_ipv4),tos=0xbb) / ICMP(type=8,code=0,id=24,seq=72)
    test.send_and_check(send_pkt,icmp4_val, "Echo Request to tayga")
    expect_id = -1
    expect_seq = -1

    # Translated (not generated) below: the outer TOS follows the copy rule
    expect_tc = -1

    # Packets embedded in an ICMPv4 error. The outer message is a valid error which
    # translates normally (see sec_4_3), so translation proceeds to the inner packet.
    # Inner packets are context only: they are never forwarded, so they never cause
    # tayga to originate an ICMP error of its own.
    #
    # If tayga wrongly answers the inner packet, the reply is sent to the inner source.
    # That must route to the test interface (tun0) so the test sees it. It must
    # never be inside the NAT64 pool / prefix, or it routes straight back into tayga
    # and loops without ever being seen. So the inner source is the IPv4 test host
    # (on tun0) and the inner destination is the translated address.
    in4_dst = str(test.public_ipv6_xlate)
    in4_src = str(test.public_ipv4)

    # Inner packets which would be an error at the top level, but are simply
    # translated when embedded: the outer error and the inner packet are both
    # translated normally. TTL is neither checked nor decremented for the inner
    # packet, and the IPv4 options (Strict Source Route) are dropped.
    saved = (expect_sa, expect_da, expect_class, expect_type, expect_code)
    expect_len = -1
    expect_class = ICMPv6DestUnreach()
    expect_sa = test.public_ipv4_xlate
    expect_da = test.public_ipv6
    expect_sa2 = test.public_ipv4_xlate
    expect_da2 = test.public_ipv6
    expect_type = 1
    expect_code = 0

    # Embedded Hop Limit Exceeded (TTL 1 and 0)
    data = randbytes(128)
    expect_ref = IP(dst=in4_dst,src=in4_src,proto=16,len=128+20,ttl=1) / Raw(data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "Embedded Hop Limit Exceeded (TTL 1)")
    data = randbytes(128)
    expect_ref = IP(dst=in4_dst,src=in4_src,proto=16,len=128+20,ttl=0) / Raw(data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "Embedded Hop Limit Exceeded (TTL 0)")

    # Embedded Strict Source Route option (would be Source Route Failed)
    # The expected inner packet is the same packet without the option
    data = randbytes(128)
    expect_ref = IP(dst=in4_dst,src=in4_src,proto=16,len=128+20,ttl=64) / Raw(data)
    inner = IP(dst=in4_dst,src=in4_src,proto=16,ttl=64,options=IPOption_SSRR(routers=["1.2.3.4","4.5.6.7"])) / Raw(data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / inner
    test.send_and_check(send_pkt,ip6_nest_val, "Embedded Strict Source Route (option dropped)")

    # Embedded first fragment, quoted to a length which is not a multiple of 8.
    # Fragment alignment only applies to packets tayga forwards, not to a quote
    data = randbytes(128)
    expect_ref = IP(dst=in4_dst,src=in4_src,proto=16,len=128+20,ttl=64,flags="MF",id=72) / Raw(data)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / Raw(bytes(expect_ref)[:20+116])
    test.send_and_check(send_pkt,ip6_nest_val, "Embedded first fragment, quote not a multiple of 8")

    # Embedded TCP header truncated by the quote: translated as-is, without
    # adjusting the TCP checksum (which is not present in the quote)
    tcp = bytes(TCP(sport=666,dport=667,flags="S",seq=420))[:12]
    expect_ref = IP(dst=in4_dst,src=in4_src,proto=6,len=20+20,ttl=64) / Raw(tcp)
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=3,code=1) / expect_ref
    test.send_and_check(send_pkt,ip6_nest_val, "Embedded truncated TCP header")

    (expect_sa, expect_da, expect_class, expect_type, expect_code) = saved

    # Inner packets which tayga cannot translate are dropped, with no error generated

    # Host Unrech - within tayga pool4 but not allocated

    # Proto Unrech - addressed to tayga itself but not ICMP

    # Invalid Addressing must be done with wkpf-strict
    test.tayga_conf.default()
    test.tayga_conf.prefix = "64:ff9b::/96"
    test.tayga_conf.ipv6_addr = "3fff:6464::1"
    test.tayga_conf.wkpf_strict = True
    rt = router(test.tayga_conf.prefix)
    rt.apply()
    test.reload()

    # Invalid Source Address (is private)
    expect_tc = 0
    expect_data = randbytes(128)
    expect_type = 3
    expect_code = 10
    rt_d = router("42.69.0.1")
    rt_d.apply()
    send_pkt = IP(dst="42.69.0.1",src=str(test.public_ipv4),len=128,proto=16,tos=0xbb) / Raw(expect_data)
    test.send_and_check(send_pkt,icmp4_val, "Invalid SA")
    rt_d.remove()

    # Embedded invalid addressing. The outer message must have valid (non-private)
    # addresses so it is not rejected itself; only the inner packet is invalid.
    inner = IP(dst="42.69.0.2",src=str(test.public_ipv4),proto=16,len=128+20,ttl=64) / Raw(randbytes(128))
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src="42.69.0.2") / ICMP(type=3,code=1) / inner
    test.send_and_none(send_pkt, "Embedded Invalid SA")
    inner = IP(dst="192.168.88.1",src="42.69.0.2",proto=16,len=128+20,ttl=64) / Raw(randbytes(128))
    send_pkt = IP(dst=str(test.public_ipv6_xlate),src="42.69.0.2") / ICMP(type=3,code=1) / inner
    test.send_and_none(send_pkt, "Embedded Invalid DA")

    rt.remove()

    expect_tc = -1
    test.section("ICMPv4 Generation Cases (RFC 7915 4.4)")
#############################################
# Transport-Layer Header (RFC 7915 4.5)
#############################################
def sec_4_5():
    global test
    global expect_sa
    global expect_da
    global expect_data
    global expect_ref
    global expect_len
    global expect_frag
    global expect_id
    global expect_csum
    # Setup config for this section
    test.tayga_conf.default()
    test.tayga_conf.udp_cksum_mode = "drop"
    test.reload()

    # TCP Header
    # Using well-known TCP packet payloads and manually calculated checksums
    expect_data = bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    expect_sa = test.public_ipv4_xlate
    expect_da = test.public_ipv6
    expect_len = 20+16
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) \
        / TCP(sport=666,dport=667,flags="S",seq=420) \
        / Raw(expect_data)
    expect_csum = 48368 #manually calculated
    test.send_and_check(expect_ref,ip6_val, "TCP Header")

    # UDP Header w/ checksum
    expect_len = 8+16
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) \
        / UDP(sport=666,dport=667) \
        / Raw(expect_data)
    expect_csum = 11904 #manually calculated
    test.send_and_check(expect_ref,ip6_val, "UDP Header w/ checksum")
    
    # For this payload the IPv6 UDP checksum is zero before wire encoding.
    ip4 = IP(src=str(test.public_ipv4), dst=str(test.public_ipv6_xlate))
    ip6 = IPv6(src=str(expect_sa), dst=str(expect_da))
    udp = UDP(sport=666, dport=667)
    missing = UDP(sport=666, dport=667, chksum=0)
    balance = IPv6(bytes(ip6 / udp / Raw(bytes(2))))[UDP].chksum
    data = Raw(balance.to_bytes(2, "big"))
    checked = IP(bytes(ip4 / udp / data))
    first = ip4.copy()
    first.flags = "MF"

    def check_payload(packet, expected, name):
        # Compare the translated payload including transport checksums.
        expected_bytes = bytes(ip6 / expected)[40:]

        def validate(pkt):
            res = test_result()
            res.check("Contains IPv6", pkt.haslayer(IPv6))
            if not res.has_fail:
                res.compare("IPv6 payload", bytes(pkt[IPv6].payload), expected_bytes)
            return res

        test.send_and_check(packet, validate, name)

    def check_adjustment(mode):
        translated = UDP(sport=666, dport=667, chksum=0xFFFF)
        check_payload(checked, translated / data, f"UDP adjusted zero checksum, {mode}")

        # The first fragment carries the checksum of the whole datagram.
        header = checked[UDP].copy()
        header.remove_payload()
        translated.len = header.len
        frag = IPv6ExtHdrFragment(id=first.id, m=1)
        check_payload(first / header, frag / translated, f"UDP first fragment with checksum, {mode}")

    # UDP Header w/o checksum w/ drop behavior
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) \
        / UDP(sport=666,dport=667,chksum=0) \
        / Raw(expect_data)
    test.send_and_none(expect_ref, "UDP Header w/o checksum, drop")
    check_adjustment("drop")

    # UDP Header w/o checksum w/ forward behavior
    test.tayga_conf.default()
    test.tayga_conf.udp_cksum_mode = "fwd"
    test.reload()
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) \
        / UDP(sport=666,dport=667,chksum=0) \
        / Raw(expect_data)
    expect_csum = 0
    test.send_and_check(expect_ref, ip6_val,"UDP Header w/o checksum, forward")
    check_adjustment("fwd")

    # UDP Header w/o checksum w/ calculate behavior
    test.tayga_conf.default()
    test.tayga_conf.udp_cksum_mode = "calc"
    test.reload()
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) \
        / UDP(sport=666,dport=667,chksum=0) \
        / Raw(expect_data)
    expect_csum = 11904
    test.send_and_check(expect_ref, ip6_val,"UDP Header w/o checksum, calculate")
    check_adjustment("calc")

    check_payload(ip4 / missing / data, udp / data, "UDP calculated zero checksum")
    check_payload(ip4 / missing, udp, "UDP header without payload")

    # A is the last octet of the UDP datagram. B is trailing IP data.
    padded = UDP(sport=666, dport=667, len=9, chksum=0) / Raw(b"AB")
    expected = IPv6(bytes(ip6 / udp / Raw(b"A")))[UDP]
    check_payload(ip4 / padded, expected / Raw(b"B"), "UDP odd length with trailing data")

    test.send_and_none(ip4 / UDP(len=7, chksum=0), "UDP length shorter than header")
    test.send_and_none(ip4 / UDP(len=10, chksum=0), "UDP length exceeds available data")
    test.send_and_none(first / UDP(len=10, chksum=0), "UDP first fragment without checksum")
    test.send_and_none(first / UDP(len=8, chksum=0), "UDP length fits but more fragments follow")

    # Only a complete ICMP quote permits calculation of a missing checksum.
    inner4 = IP(src=ip4.dst, dst=ip4.src) / missing / data
    inner6 = IPv6(src=ip6.dst, dst=ip6.src)
    for size, header, name in ((8, missing, "partial"), (10, udp, "complete")):
        quote4 = bytes(inner4)[:20 + size]
        quote6 = bytes(inner6 / header / data)[:40 + size]
        error4 = ip4 / ICMP(type=3, code=3) / Raw(quote4)
        error6 = ICMPv6DestUnreach(code=4) / Raw(quote6)
        check_payload(error4, error6, f"ICMP error with {name} UDP quote")

    # ICMP Headers
    expect_data = None
    expect_len = 8
    expect_proto = 58
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=8,code=0,id=22,seq=9)
    expect_csum = 60372
    test.send_and_check(expect_ref, ip6_val,"ICMP Echo Request")
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4)) / ICMP(type=0,code=0,id=23,seq=19)
    expect_csum = 60105
    test.send_and_check(expect_ref, ip6_val,"ICMP Echo Reply")

    #Scapy was used with show2() which generates expected checksums, such as this:
    #expect_equiv = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) /ICMPv6EchoRequest(id=22,seq=9)
    #expect_equiv.show2()

    #clear expected
    expect_csum = -1
    expect_len = -1

    test.section("Transport-Layer Header (RFC 7915 4.5)")
#############################################
# IPv6 to IPv4 Translation (RFC 7915 5.1)
#############################################
def sec_5_1():
    global test
    global expect_ref
    global expect_sa
    global expect_da
    global expect_class
    global expect_type
    global expect_code
    global expect_ptr
    global expect_proto
    
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4

    # Setup config for this section
    test.tayga_conf.default()
    test.reload()


    # Normal Translation
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,plen=64) / Raw(randbytes(64))
    test.send_and_check(expect_ref,ip_val, "Basic Translation Small Packet")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,plen=512) / Raw(randbytes(512))
    test.send_and_check(expect_ref,ip_val, "Basic Translation Medium Packet")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "Basic Translation Larger Packet")

    # TOS value tests
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,tc=24,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "Type Of Service 1")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,tc=48,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "Type Of Service 2")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,tc=96,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "Type Of Service 3")

    # Explicit Congestion Notification
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,tc=1,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "ECN")

    # TOS + ECN
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,tc=25,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "TOS+ECN")

    # TTL Varying
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,hlim=172,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "TTL Big")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,hlim=5,plen=1420) / Raw(randbytes(1420))
    test.send_and_check(expect_ref,ip_val, "TTL Small")

    # ICMP translation (proto 58) is handled section 5.2 tests

    # ICMPv4 is not valid in IPv6, so it is dropped 
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=1,plen=72) / Raw(randbytes(72))
    test.send_and_none(expect_ref, "ICMPv4 Next Header")

    # IPv6 Hop By Hop Options
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8) / IPv6ExtHdrHopByHop(nh=16) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Hop-By-Hop Option")

    # IPv6 Destination Options
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8) / IPv6ExtHdrDestOpt(nh=16) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Destination Option")

    # IPv6 Route w/ segments left
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8) / IPv6ExtHdrRouting(nh=16,segleft=0,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Routing w/o segments left")

    # IPv6 Route w/o segments left (expect ICMP kickback)
    expect_class = ICMPv6ParamProblem()
    expect_type = 4
    expect_code = 0
    expect_ptr = 43
    expect_sa = test.tayga_ipv6
    expect_da = test.public_ipv6
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8) / IPv6ExtHdrRouting(nh=16,segleft=4,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,icmp6_val, "Routing w/ segments left")

    # Multiple IPv6 Option Headers
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt(nh=16) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Hop-By-Hop + Dest Option")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8+8) / IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt() / IPv6ExtHdrRouting(nh=16,segleft=0,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Hop-By-Hop + Dest + Routing Option")
 
    # Multiple IPv6 Option Headers w/ routing segments remaining
    expect_ptr = 51
    expect_sa = test.tayga_ipv6
    expect_da = test.public_ipv6
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrHopByHop() / IPv6ExtHdrRouting(nh=16,segleft=4,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,icmp6_val, "Hop-By-Hop + Routing Segments Left Option")

    # Multiple Routing headers: one with segments left must not be masked by
    # a later one with no segments left. Pointer is to the first one's Segments Left
    expect_ptr = 43
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrRouting(segleft=4,type=253) / IPv6ExtHdrRouting(nh=16,segleft=0,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,icmp6_val, "Routing w/ segments left + Routing w/o segments left")
    expect_ptr = 51
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrRouting(segleft=0,type=253) / IPv6ExtHdrRouting(nh=16,segleft=4,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,icmp6_val, "Routing w/o segments left + Routing w/ segments left")

    # Since IPv6 is 20 bytes larger than IPv4, it's not possible to fragment packets in the translator
    # Our MTU is the same on v4 and v6, Linux must deal with cases where it is not. 

    # IPv6 Fragment Header    
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=1448) / IPv6ExtHdrFragment(nh=16,offset=0,id=69,m=1) / Raw(randbytes(1440))
    test.send_and_check(expect_ref,ip_val, "First Framgnet, More Remaining")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=1448) / IPv6ExtHdrFragment(nh=16,offset=0,id=69,m=0) / Raw(randbytes(1440))
    test.send_and_check(expect_ref,ip_val, "First Framgnet, No More (atomic)")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=1448) / IPv6ExtHdrFragment(nh=16,offset=1440,id=69,m=0) / Raw(randbytes(1440))
    test.send_and_check(expect_ref,ip_val, "Last Fragment")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=1448) / IPv6ExtHdrFragment(nh=16,offset=1440,id=69,m=1) / Raw(randbytes(1440))
    test.send_and_check(expect_ref,ip_val, "Middle Fragment")

    # Option headers after fragment headers (should be handled the same as without fragment header)
    # Need to force expected proto to 16 since validator assumes correct ordering
    expect_proto = 16
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrFragment(offset=0,id=69,m=1) / IPv6ExtHdrHopByHop(nh=16) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Fragment + Hop-By-Hop Option")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrFragment(offset=0,id=69,m=1) / IPv6ExtHdrDestOpt(nh=16) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Fragment + Destination Option")
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrFragment(offset=0,id=69,m=1) / IPv6ExtHdrRouting(nh=16,segleft=0,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,ip_val, "Fragment + Routing Option")
    expect_proto = None

    # Packets with multiple fragments are silently dropped
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrFragment(offset=0,id=69,m=1) /IPv6ExtHdrFragment(nh=16,offset=0,id=67,m=1) / Raw(randbytes(72))
    test.send_and_none(expect_ref,"Fragment + Fragment")

    # Routing Header w/ Segments Left should kick back even after the fragment
    # Pointer counts the fragment header: 40 (IPv6) + 8 (Fragment) + 3 (Segments Left)
    expect_class = ICMPv6ParamProblem()
    expect_type = 4
    expect_code = 0
    expect_ptr = 51
    expect_sa = test.tayga_ipv6
    expect_da = test.public_ipv6
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=72+8+8) / IPv6ExtHdrFragment(offset=0,id=69,m=1) / IPv6ExtHdrRouting(nh=16,segleft=4,type=253) / Raw(randbytes(72))
    test.send_and_check(expect_ref,icmp6_val, "Fragment + Routing w/ segments left")

    # Illegal Addresses are covered by addressing test suite

    test.section("IPv6 to IPv4 Translation (RFC 7915 5.1)")

    # DiffServ (RFC 7915 5.1), for fixed DSCP values
    # (copy in the default config is checked by all cases above)
    for dscp in [0, 46]:
        sec_5_1_diffserv(dscp)

#############################################
# IPv6 -> IPv4 DiffServ (RFC 7915 5.1)
#
# With diffserv-6to4 set to a value, the DSCP of translated packets is set
# to that value and the ECN bits are copied. This applies to the outer and
# inner headers of ICMP errors as well.
#############################################
def sec_5_1_diffserv(dscp):
    global expect_sa
    global expect_da
    global expect_sa2
    global expect_da2
    global expect_data
    global expect_ref
    global expect_len
    global expect_proto
    global expect_class
    global expect_type
    global expect_code
    global expect_id
    global expect_seq
    global expect_ptr
    global expect_mtu
    global expect_tc
    global expect_dscp
    test.tayga_conf.default()
    test.tayga_conf.diffserv_6to4 = dscp
    test.reload()
    expect_dscp = dscp
    expect_len = -1
    expect_proto = None
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4

    # Data packets: DSCP only, ECN only (CE), both (AF11 + ECT(1))
    for tc, name in [(0xb8, "DSCP"), (0x03, "ECN"), (0x29, "DSCP and ECN")]:
        expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,plen=128,tc=tc) / Raw(randbytes(128))
        test.send_and_check(expect_ref,ip_val, "DiffServ "+name)
    expect_ref = None

    # ICMPv6 Echo Request passing through tayga
    expect_type = 8
    expect_code = 0
    expect_id = 31
    expect_seq = 7
    expect_ptr = -1
    expect_mtu = -1
    expect_tc = xlate_tc(0xbb)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),tc=0xbb) / ICMPv6EchoRequest(id=31,seq=7)
    test.send_and_check(send_pkt,icmp4_val, "DiffServ ICMP Echo")
    expect_id = -1
    expect_seq = -1

    # ICMPv6 error: outer and inner headers both use the configured DSCP
    expect_type = 3
    expect_code = 1
    expect_sa2 = test.public_ipv4
    expect_da2 = test.public_ipv6_xlate
    expect_tc = xlate_tc(0xb9)
    expect_data = randbytes(128)
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate),nh=16,plen=128,tc=0x2a) / Raw(expect_data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),tc=0xb9) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "DiffServ ICMP Error")

    expect_tc = -1
    expect_dscp = -1
    expect_ref = None
    test.section("IPv6 -> IPv4 DiffServ "+str(dscp)+" (RFC 7915 5.1)")

#############################################
# ICMPv6 to ICMPv4 Translation (RFC 7915 5.2)
#############################################
def sec_5_2():
    global test
    global expect_sa
    global expect_da
    global expect_id
    global expect_type
    global expect_seq
    global expect_code
    global expect_class
    global expect_ptr

    # Setup config for this section
    test.tayga_conf.default()
    test.reload()

    #Expected address is same for all tests
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4
    expect_ptr = -1
    
    ####
    #  ICMPv6 PING TYPES (Type 128 / Type 129)
    ####

    # ICMPv4 Echo Request
    expect_id = 15
    expect_seq = 21
    expect_type = 8
    expect_code = 0
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6EchoRequest(id=expect_id,seq=expect_seq)
    test.send_and_check(send_pkt,icmp4_val, "Echo Request")

    # ICMPv4 Echo Reply
    expect_id  = 69
    expect_seq = 42
    expect_type = 0
    expect_code = 0
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6EchoReply(id=expect_id,seq=expect_seq)
    test.send_and_check(send_pkt,icmp4_val, "Echo Reply")

    # Clear expected
    expect_id = -1
    expect_seq = -1

    ####
    # MLD (Type 130 / Type 131 / Type 132)
    ####

    # MLD Query
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=130,code=0)
    test.send_and_none(send_pkt,"MLD Query")
    # MLD Report
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=131,code=0)
    test.send_and_none(send_pkt,"MLD Report")
    # MLD Done
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=132,code=0)
    test.send_and_none(send_pkt,"MLD Done")

    ####
    # ND (Type 135 / Type 136 / Type 137))
    ####

    # Neighbor Solicitation
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=135,code=0)
    test.send_and_none(send_pkt,"Neighbor Solicitation")
    # Neighbor Advertisement
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=136,code=0)
    test.send_and_none(send_pkt,"Neighbor Advertisement")
    # Redirect Message
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=137,code=0)
    test.send_and_none(send_pkt,"Redirect")

    # Unknown Informational
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=200,code=0)
    test.send_and_none(send_pkt,"Unknown Informational")

    ####
    # Unreachable (Type 1)
    ####


    # No Route to Destination
    expect_type = 3
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=0) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "No Route to Destination")

    # Communication Administratively Prohibited
    expect_type = 3
    expect_code = 10
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=1) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Administratively Prohibited")

    # Beyond Scope of Source Address
    expect_type = 3
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=2) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Beyond Scope of Source Address")

    # Address Unreachable
    expect_type = 3
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Address Unreachable")

    # Port Unreachable
    expect_type = 3
    expect_code = 3
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=4) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Port Unreachable")

    # Invalid type 1 code
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=8) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_none(send_pkt, "Invalid Code")

    ####
    # Other Errors (Type 2 / Type 3 / Type 4)
    ####
    
    # Packet Too Big (w/ MTU below 1280)
    expect_type = 3
    expect_code = 4
    expect_mtu = 1280
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6PacketTooBig(mtu=expect_mtu+20) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Packet Too Big, but too smol")

    # Packet Too Big (w/ MTU in reasonable size)
    expect_type = 3
    expect_code = 4
    expect_mtu = 1340
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6PacketTooBig(mtu=expect_mtu+20) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Packet Too Big")


    # Packet Too Big (w/ MTU above tayga's MTU)
    expect_type = 3
    expect_code = 4
    expect_mtu = 1480 # clamped from 1500 mtu on tayga tun adapter
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6PacketTooBig(mtu=1600) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Packet Really Too Big")
    expect_mtu = -1

    # Time Exceeded In Transit
    expect_type = 11
    expect_code = 0
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6TimeExceeded(code=0) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Time Exceeded In Transit")

    # Time Exceeded / Fragment Reassembly
    expect_type = 11
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6TimeExceeded(code=1) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Time Exceeded Fragment Reassembly")


    # Parameter Problem Erroneous Header
    expect_type = 12
    expect_code = 0
    for i in range(0,41):
        if i > 39: expect_ptr = -1
        elif i > 23: expect_ptr = 16
        elif i > 7: expect_ptr = 12
        elif i > 6: expect_ptr = 8
        elif i > 5 : expect_ptr = 9
        elif i > 3: expect_ptr = 2
        elif i > 1: expect_ptr = -1
        elif i > 0: expect_ptr = 1
        else: expect_ptr = 0
        send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6ParamProblem(code=0,ptr=i) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
        if expect_ptr >= 0: test.send_and_check(send_pkt,icmp4_val, "Parameter Problem Erroneous Header "+str(i))
        else: test.send_and_none(send_pkt, "Parameter Problem Erroneous Header "+str(i))

    # Unreasonably big header number
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6ParamProblem(code=0,ptr=4000000000) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_none(send_pkt, "Parameter Problem Erroneous Header 4 billion")

    # Parameter Proboem Unrecognized Next Header    
    expect_type = 3
    expect_code = 2
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6ParamProblem(code=1) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Parameter Problem Unrecognized Header")
    

    # Other Error Types
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6ParamProblem(code=2) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_none(send_pkt, "Parameter Problem Other")

    
    # Unknown Error Type
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6Unknown(type=100,code=0)
    test.send_and_none(send_pkt,"Unknown Error")

    test.section("ICMPv6 to ICMPv4 Translation (RFC 7915 5.2)")

#############################################
#  ICMPv6 Errors without a mapping address (RFC 7915 5.2)
#  This scenario happens in 464xlat to the CLAT
#  if the ICMPv6 error is from an IPv6 router on path
#  Source is selected by icmp-unmapped-src
#  (draft-ietf-v6ops-icmpext-xlat-v6only-source, RFC 6791)
#############################################
def sec_5_2_unmapped(conf_value, expect_src, name):
    global test
    global expect_sa
    global expect_da
    global expect_id
    global expect_type
    global expect_seq
    global expect_code
    global expect_mtu
    global expect_ptr

    # Setup config for this section
    test.tayga_conf.default()
    test.tayga_conf.icmp_unmapped_src = conf_value
    test.reload()

    expect_sa = expect_src
    expect_da = test.public_ipv4
    expect_ptr = -1
    expect_id = -1
    expect_seq = -1
    expect_mtu = -1

    # No Route to Destination
    expect_type = 3
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6DestUnreach(code=0) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "No Route to Destination")

    # Communication Administratively Prohibited
    expect_type = 3
    expect_code = 10
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6DestUnreach(code=1) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Administratively Prohibited")

    # Beyond Scope of Source Address
    expect_type = 3
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6DestUnreach(code=2) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Beyond Scope of Source Address")

    # Address Unreachable
    expect_type = 3
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6DestUnreach(code=3) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Address Unreachable")

    # Port Unreachable
    # Expect nothing, since this particular message can only come
    # from the destination system?
    expect_type = 3
    expect_code = 3
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6DestUnreach(code=4) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Port Unreachable")

    
    # Packet Too Big (w/ MTU below 1280)
    expect_type = 3
    expect_code = 4
    expect_mtu = 1280
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6PacketTooBig(mtu=expect_mtu+20) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Packet Too Big, but too smol")

    # Packet Too Big (w/ MTU in reasonable size)
    expect_type = 3
    expect_code = 4
    expect_mtu = 1340
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6PacketTooBig(mtu=expect_mtu+20) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Packet Too Big")

    # Packet Too Big (w/ MTU above tayga's MTU)
    expect_type = 3
    expect_code = 4
    expect_mtu = 1480 # clamped from 1500 mtu on tayga tun adapter
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6PacketTooBig(mtu=1600) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Packet Really Too Big")
    expect_mtu = -1

    # Time Exceeded In Transit
    expect_type = 11
    expect_code = 0
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6TimeExceeded(code=0) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Time Exceeded In Transit")

    # Time Exceeded / Fragment Reassembly
    expect_type = 11
    expect_code = 1
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.icmp_router_ipv6)) / ICMPv6TimeExceeded(code=1) / IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate)) / ICMPv6EchoRequest()
    test.send_and_check(send_pkt,icmp4_val, "Time Exceeded Fragment Reassembly")

    # reset expected
    expect_id = -1
    expect_seq = -1
    expect_mtu = -1

    test.section("ICMPv6 to ICMPv4 Translation (RFC 7915 5.2) without mapping address, "+name)
#############################################
# ICMP Inner Translation (RFC 7915 5.3)
#############################################
def sec_5_3():
    global test
    global expect_class
    global expect_sa
    global expect_da
    global expect_sa2
    global expect_da2
    global expect_ref
    global expect_type
    global expect_code
    global expect_data 
    global expect_id
    global expect_seq

    # Setup config for this section
    test.tayga_conf.default()
    test.reload()
    
    # Nested header is arbitrary
    expect_class = ICMPv6DestUnreach()
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4
    expect_sa2 = test.public_ipv4
    expect_da2 = test.public_ipv6_xlate
    expect_id = 15
    expect_seq = 21
    expect_type = 3
    expect_code = 1
    expect_data = randbytes(128)
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate),nh=16,plen=128) / Raw(expect_data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "Normal Translation")

    # Invalid SA
    expect_data = randbytes(128)
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str("2001:db8::6969"),nh=16,plen=128) / Raw(expect_data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_none(send_pkt, "Invalid SA")

    # Invalid DA
    expect_data = randbytes(128)
    expect_ref = IPv6(dst="2001:db8::6969",src=str(test.public_ipv4_xlate),nh=16,plen=128) / Raw(expect_data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_none(send_pkt, "Invalid DA")

    # Zero Plen
    expect_data = None
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate),nh=16,plen=0)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "Zero Plen")

    # Invalid Next Header (ICMPv4)
    expect_data = randbytes(128)
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate),nh=1,plen=128) / Raw(expect_data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_none(send_pkt, "Invalid Proto (ICMP)")
    
    # Nested header is a protocol that needs a checksum adjustment
    expect_data = randbytes(128)
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate),plen=128+8) / UDP(sport=6969,dport=9696) / Raw(expect_data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "Normal UDP")

    # Nested header is ICMP Echo Request
    expect_data = None
    expect_id = 69
    expect_seq = 111
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate),plen=128+8) / ICMPv6EchoRequest(seq=expect_seq,id=expect_id)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "Normal ICMP Echo Request")

    # Nested header is ICMP Error (itself nested)
    expect_data = None
    expect_id = -1
    expect_seq = -1
    expect_ref = IPv6(dst=str(test.public_ipv6),src=str(test.public_ipv4_xlate),plen=8) / ICMPv6DestUnreach(code=4)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_none(send_pkt, "Nested ICMP Error")

    test.section("ICMPv6 Inner Translation (RFC 7915 5.3)")
#############################################
# ICMPv6 Generation (RFC 7915 5.4)
#############################################
def sec_5_4():
    global expect_sa
    global expect_da
    global expect_sa2
    global expect_da2
    global expect_ref
    global expect_len
    global expect_id
    global expect_seq
    global expect_type
    global expect_code
    global expect_class
    global expect_tc
    global test
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv6

    
    # Setup config for this section
    test.tayga_conf.default()
    test.reload()
    
    # Setup config for this section
    test.tayga_conf.default()
    test.reload()

    # ICMPv6 errors generated by tayga always have a Traffic Class of zero,
    # even when the packet in error is marked (tc=0xbb, EF + CE)
    expect_tc = 0

    # Hop Limit Exceeded In tayga (UDP)
    expect_class = ICMPv6TimeExceeded()
    expect_sa = test.tayga_ipv6
    expect_type = 3
    expect_code = 0
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),hlim=2,tc=0xbb) / UDP(sport=6969,dport=69,len=72) / Raw(randbytes(64))
    test.send_and_check(send_pkt,icmp6_val, "Hop Limit Exceeded in tayga (UDP)")
   
    # Hop Limit Exceeded In tayga (ICMP)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),hlim=2,tc=0xbb) / ICMPv6EchoRequest(id=42,seq=89)
    test.send_and_check(send_pkt,icmp6_val, "Hop Limit Exceeded in tayga (ICMP)")
   
    # Hop Limit Exceeded In tayga (ICMP Error)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),hlim=2) / ICMPv6EchoReply(id=43,seq=88)
    test.send_and_none(send_pkt, "Hop Limit Exceeded in tayga (ICMP Error)")
    
    # Packet Too Big (Linux masks this one)
    #expect_class = ICMPv6PacketTooBig()
    #send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,plen=1600) / Raw(randbytes(1600))
    #test.send_and_check(send_pkt,icmp6_val, "Packet Too Big")


    # Protocol addressed to tayga
    expect_class = ICMPv6ParamProblem()
    expect_type = 4
    expect_code = 1
    send_pkt = IPv6(dst=str(test.tayga_ipv6),src=str(test.public_ipv6),nh=16,plen=128,tc=0xbb) / Raw(randbytes(128))
    test.send_and_check(send_pkt,icmp6_val, "Proto Unreach")

    # Echo Request to tayga: the Echo Reply reflects the DSCP of the request,
    # with the ECN bits zero
    expect_class = ICMPv6EchoReply()
    expect_type = 129
    expect_code = 0
    expect_id = 42
    expect_seq = 90
    expect_tc = 0xb8
    send_pkt = IPv6(dst=str(test.tayga_ipv6),src=str(test.public_ipv6),tc=0xbb) / ICMPv6EchoRequest(id=42,seq=90)
    test.send_and_check(send_pkt,icmp6_val, "Echo Request to tayga")
    expect_id = -1
    expect_seq = -1

    # Translated (not generated) below: the outer Traffic Class follows the copy rule
    expect_tc = -1


    # Packets embedded in an ICMPv6 error. The outer message is a valid error which
    # translates normally (see sec_5_3), so translation proceeds to the inner packet.
    # Inner packets are context only: they are never forwarded, so they never cause
    # tayga to originate an ICMP error of its own.
    #
    # If tayga wrongly answers the inner packet, the reply is sent to the inner source.
    # That must route to the test interface (tun0) so the test sees it. It must
    # never be inside the NAT64 prefix, or it routes straight back into tayga and
    # loops without ever being seen. So the inner source is the IPv6 test host
    # (on tun0) and the inner destination is the translated address.
    in6_dst = str(test.public_ipv4_xlate)
    in6_src = str(test.public_ipv6)

    # Inner packets which would be an error at the top level, but are simply
    # translated when embedded: the outer error and the inner packet are both
    # translated normally. Hop limit is neither checked nor decremented for the inner
    # packet, and the Routing and Hop-By-Hop headers are dropped.
    expect_len = -1
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4
    expect_sa2 = test.public_ipv6_xlate
    expect_da2 = test.public_ipv4
    expect_type = 3
    expect_code = 1

    # Embedded Routing header w/ segments left (would be Parameter Problem)
    # The expected inner packet is the same packet without the extension header
    data = randbytes(128)
    expect_ref = IPv6(dst=in6_dst,src=in6_src,nh=16,plen=128) / Raw(data)
    inner = IPv6(dst=in6_dst,src=in6_src,plen=128+8) / IPv6ExtHdrRouting(nh=16,segleft=4,type=253) / Raw(data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / inner
    test.send_and_check(send_pkt,ip_nest_val, "Embedded Routing w/ segments left (header dropped)")

    # Embedded Hop-By-Hop + Routing w/ segments left
    data = randbytes(128)
    expect_ref = IPv6(dst=in6_dst,src=in6_src,nh=16,plen=128) / Raw(data)
    inner = IPv6(dst=in6_dst,src=in6_src,plen=128+8+8) / IPv6ExtHdrHopByHop() / IPv6ExtHdrRouting(nh=16,segleft=4,type=253) / Raw(data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / inner
    test.send_and_check(send_pkt,ip_nest_val, "Embedded Hop-By-Hop + Routing w/ segments left (headers dropped)")

    # Embedded Hop Limit Exceeded (hlim 1 and 0)
    data = randbytes(128)
    expect_ref = IPv6(dst=in6_dst,src=in6_src,nh=16,plen=128,hlim=1) / Raw(data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "Embedded Hop Limit Exceeded (hlim 1)")
    data = randbytes(128)
    expect_ref = IPv6(dst=in6_dst,src=in6_src,nh=16,plen=128,hlim=0) / Raw(data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "Embedded Hop Limit Exceeded (hlim 0)")

    # Embedded first fragment, quoted to a length which is not a multiple of 8.
    # Fragment alignment only applies to packets tayga forwards, not to a quote
    data = randbytes(128)
    expect_ref = IPv6(dst=in6_dst,src=in6_src,nh=16,plen=128) / Raw(data)
    inner = IPv6(dst=in6_dst,src=in6_src,plen=8+128) / IPv6ExtHdrFragment(nh=16,offset=0,m=1,id=73) / Raw(data)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / Raw(bytes(inner)[:40+8+116])
    test.send_and_check(send_pkt,ip_nest_val, "Embedded first fragment, quote not a multiple of 8")

    # Embedded TCP header truncated by the quote: translated as-is, without
    # adjusting the TCP checksum (which is not present in the quote)
    tcp = bytes(TCP(sport=666,dport=667,flags="S",seq=420))[:12]
    expect_ref = IPv6(dst=in6_dst,src=in6_src,nh=6,plen=20) / Raw(tcp)
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / expect_ref
    test.send_and_check(send_pkt,ip_nest_val, "Embedded truncated TCP header")

    # Inner packets which tayga cannot translate are dropped, with no error generated

    # Embedded Proto Unreach - addressed to tayga itself
    inner = IPv6(dst=str(test.tayga_ipv6),src=in6_src,nh=16,plen=128) / Raw(randbytes(128))
    send_pkt = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / inner
    test.send_and_none(send_pkt, "Embedded Proto Unreach (addressed to tayga)")

    # Invalid Addressing must be done with wkpf-strict
    test.tayga_conf.default()
    test.tayga_conf.prefix = "64:ff9b::/96"
    test.tayga_conf.ipv6_addr = str(test.tayga_ipv6)
    test.tayga_conf.wkpf_strict = True
    test.reload()

    # Embedded invalid addressing. The outer message must have valid (non-private)
    # addresses so it is not rejected itself; only the inner packet is invalid.
    rt = router(test.tayga_conf.prefix)
    rt.apply()
    wk_outer_dst = test.xlate("42.69.0.1","64:ff9b::")
    wk_private = test.xlate("192.168.88.1","64:ff9b::")
    # The invalid inner source is inside the prefix, so a reply to it would loop back
    # into tayga. A more specific route sends anything addressed to it to tun0 instead.
    rt_priv = router(wk_private + "/128", route_dest.ROUTE_TEST)
    rt_priv.apply()
    inner = IPv6(dst=str(test.public_ipv6),src=wk_private,nh=16,plen=128) / Raw(randbytes(128))
    send_pkt = IPv6(dst=wk_outer_dst,src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / inner
    test.send_and_none(send_pkt, "Embedded Invalid SA")
    inner = IPv6(dst=wk_private,src=str(test.public_ipv6),nh=16,plen=128) / Raw(randbytes(128))
    send_pkt = IPv6(dst=wk_outer_dst,src=str(test.public_ipv6)) / ICMPv6DestUnreach(code=3) / inner
    test.send_and_none(send_pkt, "Embedded Invalid DA")
    rt_priv.remove()
    rt.remove()

    # reset expected
    expect_id = -1
    expect_seq = -1

    expect_tc = -1
    test.section("ICMPv6 Generation (RFC 7915 5.4)")
#############################################
# Transport-Layer Header (RFC 7915 5.5)
#############################################
def sec_5_5():
    global test
    global expect_sa
    global expect_da
    global expect_data
    global expect_ref
    global expect_len
    global expect_frag
    global expect_id
    global expect_csum
    global expect_type
    global expect_code

    # Setup config for this section
    test.tayga_conf.default()
    test.tayga_conf.udp_cksum_mode = "drop"
    test.reload()

    # TCP Header
    # Using well-known TCP packet payloads and manually calculated checksums
    expect_data = bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=20+16) \
        / TCP(sport=666,dport=667,flags="S",seq=420) \
        / Raw(expect_data)
    expect_csum = 58108 #manually calculated
    test.send_and_check(expect_ref,ip_val, "TCP Header")

    # UDP Header w/ checksum
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=8+16) \
        / UDP(sport=666,dport=667) \
        / Raw(expect_data)
    expect_csum = 21644 #manually calculated
    test.send_and_check(expect_ref,ip_val, "UDP Header w/ checksum")

    # For this payload the adjusted IPv4 UDP checksum is zero, which must be
    # sent as all ones, since zero would mean no checksum in IPv4
    ip4 = IP(src=str(expect_sa),dst=str(expect_da))
    udp = UDP(sport=666,dport=667)
    balance = IP(bytes(ip4 / udp / Raw(bytes(2))))[UDP].chksum
    data = Raw(balance.to_bytes(2, "big"))
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=8+2) / udp / data
    expect_csum = 0xFFFF
    test.send_and_check(expect_ref,ip_val, "UDP adjusted zero checksum")

    # UDP Header w/o checksum w/ drop behavior
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=8+16) \
        / UDP(sport=666,dport=667,chksum=0) \
        / Raw(expect_data)
    expect_csum = 21644 #manually calculated
    test.send_and_none(expect_ref, "UDP Header w/o checksum, drop")
    
    # UDP Header w/o checksum w/ forward behavior
    test.tayga_conf.default()
    test.tayga_conf.udp_cksum_mode = "fwd"
    test.reload()
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=8+16) \
        / UDP(sport=666,dport=667,chksum=0) \
        / Raw(expect_data)
    expect_csum = 0 #manually calculated
    test.send_and_check(expect_ref,ip_val, "UDP Header w/o checksum, forward")
    
    # UDP Header w/o checksum w/ calculate behavior
    test.tayga_conf.default()
    test.tayga_conf.udp_cksum_mode = "calc"
    test.reload()
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=8+16) \
        / UDP(sport=666,dport=667,chksum=0) \
        / Raw(expect_data)
    expect_csum = 21644 #manually calculated
    test.send_and_check(expect_ref,ip_val, "UDP Header w/o checksum, calculate")

    # The checksum covers the whole datagram, so it cannot be calculated
    # from a first fragment, or when the UDP length exceeds the data present
    ip6 = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6))
    test.send_and_none(ip6 / IPv6ExtHdrFragment(id=70,m=1) / UDP(sport=666,dport=667,len=8+32,chksum=0) / Raw(randbytes(16)),
                       "UDP first fragment without checksum, calculate")
    test.send_and_none(ip6 / UDP(sport=666,dport=667,len=8+17,chksum=0) / Raw(expect_data),
                       "UDP length exceeds available data, calculate")

    # The checksum covers only the UDP length: A is the last octet of the
    # datagram, B is trailing IP data which must be carried but not summed
    expect_csum = IP(bytes(IP(src=str(expect_sa),dst=str(expect_da)) / UDP(sport=666,dport=667,len=9) / Raw(b"A")))[UDP].chksum
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),plen=8+2) / UDP(sport=666,dport=667,len=9,chksum=0) / Raw(b"AB")
    test.send_and_check(expect_ref,ip_val, "UDP odd length with trailing data, calculate")

    # ICMP Header
    expect_type = 8
    expect_code = 0
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6EchoRequest(id=15,seq=21)
    expect_csum = 63451 #manually calculated
    test.send_and_check(expect_ref,icmp4_val, "ICMP Header Echo Request")

    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6)) / ICMPv6EchoReply(id=16,seq=22)
    expect_csum = 65497 #manually calculated
    expect_type = 0
    test.send_and_check(expect_ref,icmp4_val, "ICMP Header Echo Reply")

    #equiv packet used to generate checksums
    #expect_equiv = IP(dst=expect_da,src=expect_sa) / ICMP(type=0,id=16,seq=22)
    #expect_equiv.show2()

    #reset expecteds
    expect_type = -1
    expect_code = -1
    expect_csum = -1

    # No other protocols are required, but we may want to test them   
    test.section("Transport-Layer Header (RFC 7915 5.5)")

    
#############################################
# Jumbo Frames Test
#############################################
def jumbograms():
    global test
    global expect_data
    global expect_da
    global expect_sa
    global expect_ref
    global expect_len
    # Setup config for this section
    test.tayga_conf.default()
    test.mtu = 32768 #absurdly large
    test.reload()

    # 4->6 jumbo frame
    expect_data = randbytes(32000)
    expect_sa = test.public_ipv4_xlate
    expect_da = test.public_ipv6
    expect_len = 32020
    expect_ref = IP(dst=str(test.public_ipv6_xlate),src=str(test.public_ipv4),proto=16,len=32000+20) / Raw(expect_data)
    test.send_and_check(expect_ref,ip6_val, "Jumbo Frame 4->6")

    # 6->4 jumbo frame
    expect_sa = test.public_ipv6_xlate
    expect_da = test.public_ipv4
    expect_ref = IPv6(dst=str(test.public_ipv4_xlate),src=str(test.public_ipv6),nh=16,plen=32000) / Raw(randbytes(32000))
    #test.send_and_check(expect_ref,ip_val, "Jumbo Frame 6->4")

    test.section("Jumbo Frames Test")


# Test was created at top of file
# Setup, call tests, etc.

#test.debug = True
test.timeout = 0.1
test.setup()

# Call all tests
sec_4_1()
sec_4_2()
sec_4_2_rfc4884()
sec_4_3()
sec_4_4()
sec_4_5()
sec_5_1()
sec_5_2()
# Section 5.2 with unmappable source address
sec_5_2_unmapped("self", test.tayga_ipv4, "icmp-unmapped-src self")
sec_5_2_unmapped(None, "192.0.0.8", "icmp-unmapped-src default")
sec_5_2_unmapped("203.0.113.64", "203.0.113.64", "icmp-unmapped-src rfc6791")
sec_5_3()
sec_5_4()
sec_5_5()
#jumbograms()

time.sleep(1)

test.cleanup()
#Print test report (expected pass/fail count)
test.report(390,1)
