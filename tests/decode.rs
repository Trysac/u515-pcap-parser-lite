//! Tests of `decode`, from outside the crate.

use std::net::{Ipv4Addr, Ipv6Addr};

use pcap_parser_lite::{
    Ip, Ipv4Header, Ipv6Header, LinkType, TcpHeader, Transport, UdpHeader, decode,
};
use proptest::prelude::*;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ROUTING: u8 = 43;
const PROTO_FRAGMENT: u8 = 44;
const PROTO_DESTINATION: u8 = 60;
const ETH_HEADER: usize = 14;
const IPV4_HEADER: usize = 20;
const TCP_HEADER: usize = 20;

fn src4() -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, 1)
}

fn dst4() -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, 2)
}

fn src6() -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)
}

fn dst6() -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)
}

// A simple encoder: the oracle for the decoder.

fn sum16(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in bytes.chunks(2) {
        let high = u32::from(pair[0]) << 8;
        let low = u32::from(pair.get(1).copied().unwrap_or(0));
        sum += high + low;
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    !u16::try_from(sum).unwrap()
}

fn ethernet(ethertype: u16, tags: &[u16], inner: &[u8]) -> Vec<u8> {
    let mut frame = vec![1, 2, 3, 4, 5, 6]; // destination MAC
    frame.extend_from_slice(&[10, 11, 12, 13, 14, 15]); // source MAC
    for tag in tags {
        frame.extend_from_slice(&0x8100u16.to_be_bytes()); // tag protocol id
        frame.extend_from_slice(&tag.to_be_bytes()); // priority 0, drop 0, id
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(inner);
    frame
}

fn ipv4(protocol: u8, extra_words: usize, fragment: u16, l4: &[u8]) -> Vec<u8> {
    let words = u8::try_from(5 + extra_words).unwrap();
    let total = u16::try_from(20 + extra_words * 4 + l4.len()).unwrap();
    let mut header = vec![0x40 | words, 0]; // version and header length, DSCP
    header.extend_from_slice(&total.to_be_bytes()); // total length
    header.extend_from_slice(&[0x12, 0x34]); // identification
    header.extend_from_slice(&fragment.to_be_bytes()); // flags and fragment offset
    header.extend_from_slice(&[64, protocol, 0, 0]); // ttl, protocol, checksum
    header.extend_from_slice(&src4().octets());
    header.extend_from_slice(&dst4().octets());
    header.extend(std::iter::repeat_n(1u8, extra_words * 4)); // NOP options
    let sum = sum16(&header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    header.extend_from_slice(l4);
    header
}

fn ipv6(next: u8, l4: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0]; // version 6, traffic class, flow label
    packet.extend_from_slice(&u16::try_from(l4.len()).unwrap().to_be_bytes());
    packet.push(next); // next header
    packet.push(64); // hop limit
    packet.extend_from_slice(&src6().octets());
    packet.extend_from_slice(&dst6().octets());
    packet.extend_from_slice(l4);
    packet
}

fn pseudo(v6: bool, protocol: u8, length: usize) -> Vec<u8> {
    let length = u16::try_from(length).unwrap();
    let mut out = Vec::new();
    if v6 {
        out.extend_from_slice(&src6().octets());
        out.extend_from_slice(&dst6().octets());
        out.extend_from_slice(&u32::from(length).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, protocol]);
    } else {
        out.extend_from_slice(&src4().octets());
        out.extend_from_slice(&dst4().octets());
        out.extend_from_slice(&[0, protocol]);
        out.extend_from_slice(&length.to_be_bytes());
    }
    out
}

fn finish(mut segment: Vec<u8>, at: usize, v6: bool, protocol: u8) -> Vec<u8> {
    let mut input = pseudo(v6, protocol, segment.len());
    input.extend_from_slice(&segment);
    let sum = sum16(&input);
    let value = if sum == 0 { 0xffff } else { sum };
    segment[at..at + 2].copy_from_slice(&value.to_be_bytes());
    segment
}

fn tcp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 1]); // sequence number 1
    segment.extend_from_slice(&[0, 0, 0, 2]); // acknowledgment number 2
    segment.extend_from_slice(&[0x50, 0x18]); // data offset 5 words, flags PSH and ACK
    segment.extend_from_slice(&[0x01, 0x00]); // window 256
    segment.extend_from_slice(&[0, 0]); // checksum placeholder
    segment.extend_from_slice(&[0, 0]); // urgent pointer
    segment.extend_from_slice(payload);
    segment
}

fn udp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(8 + payload.len()).unwrap();
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&length.to_be_bytes());
    segment.extend_from_slice(&[0, 0]); // checksum placeholder
    segment.extend_from_slice(payload);
    segment
}

fn wrap(v6: bool, tags: &[u16], protocol: u8, l4: &[u8]) -> Vec<u8> {
    if v6 {
        ethernet(0x86dd, tags, &ipv6(protocol, l4))
    } else {
        ethernet(0x0800, tags, &ipv4(protocol, 0, 0, l4))
    }
}

fn frame(v6: bool, use_tcp: bool, tags: &[u16], ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    if use_tcp {
        let segment = finish(tcp_segment(ports.0, ports.1, payload), 16, v6, PROTO_TCP);
        wrap(v6, tags, PROTO_TCP, &segment)
    } else {
        let segment = finish(udp_segment(ports.0, ports.1, payload), 6, v6, PROTO_UDP);
        wrap(v6, tags, PROTO_UDP, &segment)
    }
}

fn ipv4_of(ip: Option<Ip>) -> Ipv4Header {
    match ip {
        Some(Ip::V4(header)) => header,
        other => panic!("not IPv4: {other:?}"),
    }
}

fn ipv6_of(ip: Option<Ip>) -> Ipv6Header {
    match ip {
        Some(Ip::V6(header)) => header,
        other => panic!("not IPv6: {other:?}"),
    }
}

fn tcp_of(transport: Option<Transport>) -> TcpHeader {
    match transport {
        Some(Transport::Tcp(header)) => header,
        other => panic!("not TCP: {other:?}"),
    }
}

fn udp_of(transport: Option<Transport>) -> UdpHeader {
    match transport {
        Some(Transport::Udp(header)) => header,
        other => panic!("not UDP: {other:?}"),
    }
}

fn fragment_header(next: u8, field: u16) -> Vec<u8> {
    let mut header = vec![next, 0];
    header.extend_from_slice(&field.to_be_bytes()); // offset and more-fragments flag
    header.extend_from_slice(&[0, 0, 0, 1]); // identification
    header
}

#[test]
fn the_known_ipv4_header_checksum_is_accepted() {
    let mut header = Vec::new();
    header.extend_from_slice(&[0x45, 0x00]); // version 4, 5 words, DSCP and ECN 0
    header.extend_from_slice(&[0x00, 0x73]); // total length 115
    header.extend_from_slice(&[0x00, 0x00]); // identification
    header.extend_from_slice(&[0x40, 0x00]); // don't fragment, offset 0
    header.extend_from_slice(&[0x40, 0x11]); // ttl 64, protocol UDP
    header.extend_from_slice(&[0xb8, 0x61]); // header checksum
    header.extend_from_slice(&[0xc0, 0xa8, 0x00, 0x01]); // source 192.168.0.1
    header.extend_from_slice(&[0xc0, 0xa8, 0x00, 0xc7]); // destination 192.168.0.199
    let decoded = decode(LinkType::RawIp, &header);
    let ip = ipv4_of(decoded.ip);
    assert_eq!(ip.checksum, 0xb861);
    assert_eq!(ip.ttl, 64);
    assert_eq!(ip.total_len, 115);
    assert_eq!(ip.source, Ipv4Addr::new(192, 168, 0, 1));
    assert_eq!(ip.destination, Ipv4Addr::new(192, 168, 0, 199));
    assert_eq!(decoded.ipv4_checksum_ok(), Some(true));
    assert_eq!(decoded.tcp_checksum_ok(), None);
    assert_eq!(decoded.udp_checksum_ok(), None);
    header[19] = 0xc8;
    let damaged = decode(LinkType::RawIp, &header);
    assert_eq!(damaged.ipv4_checksum_ok(), Some(false));
}

#[test]
fn tcp_over_ipv4_decodes_every_field() {
    let data = frame(false, true, &[], (1234, 80), b"hello");
    let decoded = decode(LinkType::Ethernet, &data);
    let eth = decoded.ethernet.unwrap();
    assert_eq!(eth.destination, [1, 2, 3, 4, 5, 6]);
    assert_eq!(eth.source, [10, 11, 12, 13, 14, 15]);
    assert_eq!(eth.ethertype, 0x0800);
    assert_eq!(decoded.vlan.len(), 0);
    let ip = ipv4_of(decoded.ip);
    assert_eq!((ip.protocol, ip.ttl, ip.header_len), (6, 64, 20));
    assert_eq!(ip.total_len, 45);
    assert_eq!(ip.identification, 0x1234);
    assert!(!ip.more_fragments);
    assert_eq!(ip.fragment_offset, 0);
    let tcp = tcp_of(decoded.transport);
    assert_eq!((tcp.source_port, tcp.destination_port), (1234, 80));
    assert_eq!((tcp.sequence, tcp.acknowledgment), (1, 2));
    assert_eq!((tcp.header_len, tcp.flags, tcp.window), (20, 0x18, 256));
    assert_eq!(decoded.payload, b"hello");
    let offset = ETH_HEADER + IPV4_HEADER + TCP_HEADER;
    assert!(std::ptr::eq(
        decoded.payload.as_ptr(),
        data[offset..].as_ptr()
    ));
    assert_eq!(decoded.ipv4_checksum_ok(), Some(true));
    assert_eq!(decoded.tcp_checksum_ok(), Some(true));
    assert_eq!(decoded.udp_checksum_ok(), None);
    let mut damaged = data.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    assert_eq!(
        decode(LinkType::Ethernet, &damaged).tcp_checksum_ok(),
        Some(false)
    );
}

#[test]
fn udp_over_ipv4_and_zero_checksum() {
    let data = frame(false, false, &[], (5353, 53), b"query");
    let decoded = decode(LinkType::Ethernet, &data);
    let udp = udp_of(decoded.transport);
    assert_eq!((udp.source_port, udp.destination_port), (5353, 53));
    assert_eq!(udp.length, 13);
    assert_eq!(decoded.payload, b"query");
    assert_eq!(decoded.udp_checksum_ok(), Some(true));
    assert_eq!(decoded.tcp_checksum_ok(), None);
    let unchecked = wrap(false, &[], PROTO_UDP, &udp_segment(1, 2, b"zz"));
    let decoded = decode(LinkType::Ethernet, &unchecked);
    assert_eq!(decoded.udp_checksum_ok(), None);
}

#[test]
fn tcp_and_udp_over_ipv6() {
    let tcp_data = frame(true, true, &[], (443, 50000), b"secure");
    let decoded = decode(LinkType::Ethernet, &tcp_data);
    let ip = ipv6_of(decoded.ip);
    assert_eq!((ip.next_header, ip.hop_limit, ip.payload_len), (6, 64, 26));
    assert_eq!((ip.traffic_class, ip.flow_label), (0, 0));
    assert_eq!((ip.source, ip.destination), (src6(), dst6()));
    assert_eq!(tcp_of(decoded.transport).destination_port, 50000);
    assert_eq!(decoded.tcp_checksum_ok(), Some(true));
    assert_eq!(decoded.ipv4_checksum_ok(), None);
    let udp_data = frame(true, false, &[], (1, 2), b"abc");
    let decoded = decode(LinkType::Ethernet, &udp_data);
    assert_eq!(decoded.payload, b"abc");
    assert_eq!(decoded.udp_checksum_ok(), Some(true));
    let unchecked = wrap(true, &[], PROTO_UDP, &udp_segment(1, 2, b"abc"));
    let decoded = decode(LinkType::Ethernet, &unchecked);
    assert_eq!(decoded.udp_checksum_ok(), Some(false));
}

#[test]
fn vlan_tags_are_read_up_to_two() {
    let one = frame(false, true, &[100], (1, 2), b"x");
    let decoded = decode(LinkType::Ethernet, &one);
    assert_eq!(decoded.vlan.len(), 1);
    assert_eq!(decoded.vlan[0].tpid, 0x8100);
    assert_eq!(decoded.vlan[0].id, 100);
    assert_eq!(decoded.ethernet.unwrap().ethertype, 0x0800);
    assert_eq!(decoded.tcp_checksum_ok(), Some(true));

    let mut qinq = frame(false, true, &[7, 0x2abc], (1, 2), b"x");
    qinq[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
    qinq[14] |= 0xb0; // priority 5, drop eligible
    let decoded = decode(LinkType::Ethernet, &qinq);
    assert_eq!(decoded.vlan.len(), 2);
    assert_eq!(decoded.vlan[0].tpid, 0x88a8);
    assert_eq!(decoded.vlan[0].priority, 5);
    assert!(decoded.vlan[0].drop_eligible);
    assert_eq!(decoded.vlan[1].id, 0x0abc);
    assert!(decoded.ip.is_some());

    let three = frame(false, true, &[1, 2, 3], (1, 2), b"x");
    let decoded = decode(LinkType::Ethernet, &three);
    assert_eq!(decoded.vlan.len(), 2);
    assert_eq!(decoded.ethernet.unwrap().ethertype, 0x8100);
    assert!(decoded.ip.is_none());
    assert_eq!(decoded.payload.len(), three.len() - ETH_HEADER - 8);

    let cut = &one[..ETH_HEADER + 2];
    let decoded = decode(LinkType::Ethernet, cut);
    assert_eq!(decoded.vlan.len(), 0);
    assert_eq!(decoded.payload.len(), 2);
}

#[test]
fn ipv4_options_are_skipped() {
    let segment = finish(tcp_segment(9, 10, b"opt"), 16, false, PROTO_TCP);
    let data = ethernet(0x0800, &[], &ipv4(PROTO_TCP, 2, 0, &segment));
    let decoded = decode(LinkType::Ethernet, &data);
    assert_eq!(ipv4_of(decoded.ip).header_len, 28);
    assert_eq!(tcp_of(decoded.transport).source_port, 9);
    assert_eq!(decoded.payload, b"opt");
    assert_eq!(decoded.ipv4_checksum_ok(), Some(true));
    assert_eq!(decoded.tcp_checksum_ok(), Some(true));
}

#[test]
fn ipv6_extension_headers_are_skipped() {
    let segment = finish(tcp_segment(5, 6, b"x"), 16, true, PROTO_TCP);
    let mut l4 = vec![PROTO_ROUTING, 0, 0, 0, 0, 0, 0, 0]; // hop-by-hop, 8 bytes
    let mut routing = vec![PROTO_DESTINATION, 1]; // routing, 16 bytes
    routing.resize(16, 0);
    l4.extend_from_slice(&routing);
    l4.extend_from_slice(&[PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]); // destination, 8 bytes
    l4.extend_from_slice(&segment);
    let data = ethernet(0x86dd, &[], &ipv6(0, &l4));
    let decoded = decode(LinkType::Ethernet, &data);
    assert_eq!(ipv6_of(decoded.ip).next_header, 6);
    assert_eq!(tcp_of(decoded.transport).destination_port, 6);
    assert_eq!(decoded.payload, b"x");
    assert_eq!(decoded.tcp_checksum_ok(), Some(true));
}

#[test]
fn ipv6_fragments() {
    let segment = finish(udp_segment(1, 2, b"abcd"), 6, true, PROTO_UDP);
    let mut atomic = fragment_header(PROTO_UDP, 0);
    atomic.extend_from_slice(&segment);
    let data = ethernet(0x86dd, &[], &ipv6(PROTO_FRAGMENT, &atomic));
    let decoded = decode(LinkType::Ethernet, &data);
    assert_eq!(decoded.udp_checksum_ok(), Some(true));

    let mut first = fragment_header(PROTO_UDP, 1); // offset 0, more fragments
    first.extend_from_slice(&segment);
    let data = ethernet(0x86dd, &[], &ipv6(PROTO_FRAGMENT, &first));
    let decoded = decode(LinkType::Ethernet, &data);
    assert_eq!(udp_of(decoded.transport).source_port, 1);
    assert_eq!(decoded.udp_checksum_ok(), None);

    let mut later = fragment_header(PROTO_UDP, 64); // offset 8 units, last fragment
    later.extend_from_slice(b"datadata");
    let data = ethernet(0x86dd, &[], &ipv6(PROTO_FRAGMENT, &later));
    let decoded = decode(LinkType::Ethernet, &data);
    assert_eq!(decoded.transport, Some(Transport::Fragment));
    assert_eq!(decoded.payload, b"datadata");
    assert_eq!(decoded.udp_checksum_ok(), None);
    assert_eq!(decoded.tcp_checksum_ok(), None);
}

#[test]
fn ipv4_fragments() {
    let segment = finish(udp_segment(1, 2, b"abcd"), 6, false, PROTO_UDP);
    let first = ethernet(0x0800, &[], &ipv4(PROTO_UDP, 0, 0x2000, &segment));
    let decoded = decode(LinkType::Ethernet, &first);
    assert!(ipv4_of(decoded.ip).more_fragments);
    assert_eq!(udp_of(decoded.transport).destination_port, 2);
    assert_eq!(decoded.udp_checksum_ok(), None);
    assert_eq!(decoded.ipv4_checksum_ok(), Some(true));

    let later = ethernet(0x0800, &[], &ipv4(PROTO_UDP, 0, 0x00b9, b"datadata"));
    let decoded = decode(LinkType::Ethernet, &later);
    assert_eq!(ipv4_of(decoded.ip).fragment_offset, 185);
    assert_eq!(decoded.transport, Some(Transport::Fragment));
    assert_eq!(decoded.payload, b"datadata");
}

#[test]
fn partial_captures_give_none() {
    let data = frame(false, true, &[], (1, 2), b"hello world");
    let partial = &data[..ETH_HEADER + IPV4_HEADER + TCP_HEADER + 3];
    let decoded = decode(LinkType::Ethernet, partial);
    assert_eq!(decoded.payload, b"hel");
    assert_eq!(decoded.tcp_checksum_ok(), None);
    assert_eq!(decoded.ipv4_checksum_ok(), Some(true));

    let in_tcp = decode(LinkType::Ethernet, &data[..ETH_HEADER + IPV4_HEADER + 10]);
    assert!(in_tcp.transport.is_none());
    assert_eq!(in_tcp.payload.len(), 10);

    let in_ip = decode(LinkType::Ethernet, &data[..ETH_HEADER + 10]);
    assert!(in_ip.ip.is_none() && in_ip.ethernet.is_some());
    assert_eq!(in_ip.ipv4_checksum_ok(), None);

    let in_eth = decode(LinkType::Ethernet, &data[..10]);
    assert!(in_eth.ethernet.is_none());
    assert_eq!(in_eth.payload.len(), 10);

    let udp = frame(false, false, &[], (1, 2), b"hello world");
    let decoded = decode(LinkType::Ethernet, &udp[..udp.len() - 1]);
    assert_eq!(decoded.udp_checksum_ok(), None);
}

#[test]
fn decoded_struct_exposes_layers() {
    let data = frame(false, true, &[], (1, 2), b"hi");
    let decoded: pcap_parser_lite::Decoded<'_> = decode(LinkType::Ethernet, &data);
    assert!(decoded.ethernet.is_some() && decoded.ip.is_some());
    assert!(decoded.transport.is_some());
}

#[test]
fn ethernet_padding_is_ignored() {
    let mut data = frame(false, true, &[], (1, 2), b"hello");
    data.extend_from_slice(&[0; 10]);
    let decoded = decode(LinkType::Ethernet, &data);
    assert_eq!(decoded.payload, b"hello");
    assert_eq!(decoded.tcp_checksum_ok(), Some(true));
}

#[test]
fn inconsistent_headers_decode_to_fewer_layers() {
    let raw_cases = [
        vec![0x4f; 20],
        vec![0x44; 20],
        vec![0x55; 20],
        vec![0x45; 5],
    ];
    for data in raw_cases {
        let decoded = decode(LinkType::RawIp, &data);
        assert!(decoded.ip.is_none(), "input {data:?}");
        assert_eq!(decoded.payload, data.as_slice());
    }
    let mut short_total = ipv4(PROTO_TCP, 0, 0, &[0; 20]);
    short_total[2..4].copy_from_slice(&10u16.to_be_bytes());
    assert!(decode(LinkType::RawIp, &short_total).ip.is_none());

    let not_v6 = ethernet(0x86dd, &[], &[0x40; 40]);
    assert!(decode(LinkType::Ethernet, &not_v6).ip.is_none());
    let short_v6 = ethernet(0x86dd, &[], &[0x60; 39]);
    assert!(decode(LinkType::Ethernet, &short_v6).ip.is_none());

    let mut small_offset = tcp_segment(1, 2, b"");
    small_offset[12] = 0x40;
    let data = wrap(false, &[], PROTO_TCP, &small_offset);
    let decoded = decode(LinkType::Ethernet, &data);
    assert!(decoded.transport.is_none() && decoded.ip.is_some());
    assert_eq!(decoded.tcp_checksum_ok(), None);
    let mut big_offset = tcp_segment(1, 2, b"");
    big_offset[12] = 0xf0;
    let data = wrap(false, &[], PROTO_TCP, &big_offset);
    assert!(decode(LinkType::Ethernet, &data).transport.is_none());
    let data = wrap(false, &[], PROTO_TCP, &[0; 10]);
    assert!(decode(LinkType::Ethernet, &data).transport.is_none());

    for length in [200u16, 4] {
        let mut udp = finish(udp_segment(1, 2, b"abcd"), 6, false, PROTO_UDP);
        udp[4..6].copy_from_slice(&length.to_be_bytes());
        let data = wrap(false, &[], PROTO_UDP, &udp);
        assert_eq!(decode(LinkType::Ethernet, &data).udp_checksum_ok(), None);
    }
    let data = wrap(false, &[], 1, b"icmp");
    let decoded = decode(LinkType::Ethernet, &data);
    assert!(decoded.transport.is_none());
    assert_eq!(decoded.payload, b"icmp");
}

#[test]
fn broken_ipv6_extension_chains_stop_decoding() {
    for (next, l4) in [(0u8, vec![17u8, 5]), (0, vec![17]), (44, vec![17, 0, 0])] {
        let data = ethernet(0x86dd, &[], &ipv6(next, &l4));
        let decoded = decode(LinkType::Ethernet, &data);
        assert_eq!(ipv6_of(decoded.ip).next_header, next);
        assert!(decoded.transport.is_none());
        assert_eq!(decoded.payload, l4.as_slice());
    }
    let endless = ipv6(0, &[0u8; 8 * 17]);
    let decoded = decode(LinkType::RawIp, &endless);
    assert!(decoded.transport.is_none());
    assert_eq!(decoded.payload.len(), 8);
}

#[test]
fn other_link_types_and_raw_packets() {
    let data = [1u8, 2, 3];
    let decoded = decode(LinkType::Other(147), &data);
    assert!(decoded.ethernet.is_none() && decoded.ip.is_none());
    assert_eq!(decoded.payload, data.as_slice());

    let segment = finish(udp_segment(1, 2, b"raw"), 6, false, PROTO_UDP);
    let packet = ipv4(PROTO_UDP, 0, 0, &segment);
    let decoded = decode(LinkType::RawIp, &packet);
    assert!(decoded.ethernet.is_none());
    assert_eq!(decoded.payload, b"raw");
    assert_eq!(decoded.udp_checksum_ok(), Some(true));

    let segment = finish(udp_segment(1, 2, b"raw"), 6, true, PROTO_UDP);
    let packet = ipv6(PROTO_UDP, &segment);
    let decoded = decode(LinkType::RawIp, &packet);
    assert_eq!(decoded.udp_checksum_ok(), Some(true));

    assert!(decode(LinkType::RawIp, &[]).ip.is_none());
    let unknown = ethernet(0x0806, &[], b"arp");
    let decoded = decode(LinkType::Ethernet, &unknown);
    assert!(decoded.ethernet.is_some() && decoded.ip.is_none());
    assert_eq!(decoded.payload, b"arp");
    assert!(decode(LinkType::Ethernet, &[0; 13]).ethernet.is_none());
}

#[test]
fn truncation_sweep_never_panics_and_reports_partial_checksums() {
    for v6 in [false, true] {
        for use_tcp in [false, true] {
            let data = frame(v6, use_tcp, &[5], (7, 8), b"sweep-payload");
            for cut in 0..data.len() {
                let decoded = decode(LinkType::Ethernet, &data[..cut]);
                assert_eq!(decoded.tcp_checksum_ok(), None, "cut {cut}");
                assert_eq!(decoded.udp_checksum_ok(), None, "cut {cut}");
            }
            let decoded = decode(LinkType::Ethernet, &data);
            let checked = decoded.tcp_checksum_ok().or(decoded.udp_checksum_ok());
            assert_eq!(checked, Some(true));
        }
    }
}

proptest! {
    #[test]
    fn random_frames_decode_back(
        v6 in any::<bool>(),
        use_tcp in any::<bool>(),
        tags in proptest::collection::vec(0u16..4096, 0..=2),
        src_port in any::<u16>(),
        dst_port in any::<u16>(),
        payload in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let data = frame(v6, use_tcp, &tags, (src_port, dst_port), &payload);
        let decoded = decode(LinkType::Ethernet, &data);
        let ethertype = if v6 { 0x86dd } else { 0x0800 };
        prop_assert_eq!(decoded.ethernet.unwrap().ethertype, ethertype);
        let ids: Vec<u16> = decoded.vlan.iter().map(|tag| tag.id).collect();
        prop_assert_eq!(ids, tags);
        prop_assert_eq!(decoded.payload, payload.as_slice());
        if use_tcp {
            let tcp = tcp_of(decoded.transport);
            prop_assert_eq!(tcp.source_port, src_port);
            prop_assert_eq!(tcp.destination_port, dst_port);
            prop_assert_eq!(decoded.tcp_checksum_ok(), Some(true));
        } else {
            let udp = udp_of(decoded.transport);
            prop_assert_eq!(udp.source_port, src_port);
            prop_assert_eq!(udp.destination_port, dst_port);
            prop_assert_eq!(decoded.udp_checksum_ok(), Some(true));
        }
        let expected = if v6 { None } else { Some(true) };
        prop_assert_eq!(decoded.ipv4_checksum_ok(), expected);
    }

    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..300)) {
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::Other(9)] {
            let decoded = decode(link, &data);
            prop_assert!(decoded.payload.len() <= data.len());
            let tcp_ok = decoded.tcp_checksum_ok().is_none()
                || matches!(decoded.transport, Some(Transport::Tcp(_)));
            prop_assert!(tcp_ok);
            let udp_ok = decoded.udp_checksum_ok().is_none()
                || matches!(decoded.transport, Some(Transport::Udp(_)));
            prop_assert!(udp_ok);
            let v4_ok = decoded.ipv4_checksum_ok().is_none()
                || matches!(decoded.ip, Some(Ip::V4(_)));
            prop_assert!(v4_ok);
        }
    }

    #[test]
    fn damaged_frames_never_panic(
        v6 in any::<bool>(),
        use_tcp in any::<bool>(),
        cut in 0usize..160,
        index in 0usize..160,
        value in any::<u8>(),
    ) {
        let mut data = frame(v6, use_tcp, &[], (1000, 2000), b"payload");
        let at = index % data.len();
        data[at] = value;
        data.truncate(cut);
        let decoded = decode(LinkType::Ethernet, &data);
        prop_assert!(decoded.payload.len() <= data.len());
    }
}
