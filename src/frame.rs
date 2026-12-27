//! Header decoding from borrowed bytes.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::reader::LinkType;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
const MAX_VLAN_TAGS: usize = 2;
const MAX_EXTENSION_HEADERS: usize = 16;
const PROTO_HOP_BY_HOP: u8 = 0;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ROUTING: u8 = 43;
const PROTO_FRAGMENT: u8 = 44;
const PROTO_DESTINATION: u8 = 60;

/// An Ethernet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ethernet {
    /// Destination MAC address.
    pub destination: [u8; 6],
    /// Source MAC address.
    pub source: [u8; 6],
    /// The type of the payload, after any VLAN tags.
    pub ethertype: u16,
}

/// A VLAN tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vlan {
    /// The tag protocol identifier that introduced the tag.
    pub tpid: u16,
    /// The priority code point (0 to 7).
    pub priority: u8,
    /// The drop eligible indicator.
    pub drop_eligible: bool,
    /// The VLAN identifier (0 to 4095).
    pub id: u16,
}

/// An `IPv4` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Source address.
    pub source: Ipv4Addr,
    /// Destination address.
    pub destination: Ipv4Addr,
    /// The protocol number of the payload.
    pub protocol: u8,
    /// Time to live.
    pub ttl: u8,
    /// Header length in bytes, options included.
    pub header_len: usize,
    /// Total packet length declared by the header.
    pub total_len: u16,
    /// The identification field.
    pub identification: u16,
    /// The more-fragments flag.
    pub more_fragments: bool,
    /// Fragment offset in units of 8 bytes.
    pub fragment_offset: u16,
    /// The header checksum as captured.
    pub checksum: u16,
}

/// An `IPv6` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Header {
    /// Source address.
    pub source: Ipv6Addr,
    /// Destination address.
    pub destination: Ipv6Addr,
    /// The protocol number after all skipped extension headers.
    pub next_header: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Payload length declared by the header.
    pub payload_len: u16,
    /// Traffic class.
    pub traffic_class: u8,
    /// Flow label (20 bits).
    pub flow_label: u32,
}

/// The network-layer header of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ip {
    /// An `IPv4` header.
    V4(Ipv4Header),
    /// An `IPv6` header.
    V6(Ipv6Header),
}

/// A TCP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    /// Source port.
    pub source_port: u16,
    /// Destination port.
    pub destination_port: u16,
    /// Sequence number.
    pub sequence: u32,
    /// Acknowledgment number.
    pub acknowledgment: u32,
    /// Header length in bytes, options included.
    pub header_len: usize,
    /// The nine flag bits.
    pub flags: u16,
    /// Window size.
    pub window: u16,
    /// The checksum as captured.
    pub checksum: u16,
}

/// A UDP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader {
    /// Source port.
    pub source_port: u16,
    /// Destination port.
    pub destination_port: u16,
    /// Datagram length declared by the header.
    pub length: u16,
    /// The checksum as captured.
    pub checksum: u16,
}

/// The transport-layer header of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A TCP header.
    Tcp(TcpHeader),
    /// A UDP header.
    Udp(UdpHeader),
    /// A later fragment: it carries no transport header, hence no ports.
    Fragment,
}

/// The headers found in one packet; `payload` borrows from the decoded bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded<'a> {
    /// The Ethernet header, when the link type is Ethernet and it was captured.
    pub ethernet: Option<Ethernet>,
    /// VLAN tags, at most 2.
    pub vlan: Vec<Vlan>,
    /// The network-layer header.
    pub ip: Option<Ip>,
    /// The transport-layer header.
    pub transport: Option<Transport>,
    /// The bytes after the last decoded header (up to the end of the IP packet).
    pub payload: &'a [u8],
    ip_header: &'a [u8],
    segment: &'a [u8],
    segment_len: Option<usize>,
}

fn empty_decoded(data: &[u8]) -> Decoded<'_> {
    Decoded {
        ethernet: None,
        vlan: Vec::new(),
        ip: None,
        transport: None,
        payload: data,
        ip_header: &[],
        segment: &[],
        segment_len: None,
    }
}

/// Decodes the headers of one packet without copying.
///
/// Never panics: input that is too short or inconsistent simply yields fewer decoded layers.
#[must_use]
pub fn decode(link_type: LinkType, data: &[u8]) -> Decoded<'_> {
    let mut out = empty_decoded(data);
    match link_type {
        LinkType::Ethernet => decode_ethernet(&mut out, data),
        LinkType::RawIp => decode_raw(&mut out, data),
        LinkType::Other(_) => {}
    }
    out
}

fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn be32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn addr4(data: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(data[at], data[at + 1], data[at + 2], data[at + 3])
}

fn addr6(data: &[u8], at: usize) -> Ipv6Addr {
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&data[at..at + 16]);
    Ipv6Addr::from(raw)
}

fn mac(data: &[u8], at: usize) -> [u8; 6] {
    let mut raw = [0u8; 6];
    raw.copy_from_slice(&data[at..at + 6]);
    raw
}

const fn is_vlan(ethertype: u16) -> bool {
    ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ
}

fn decode_ethernet<'a>(out: &mut Decoded<'a>, data: &'a [u8]) {
    if data.len() < 14 {
        return;
    }
    let mut ethertype = be16(data, 12);
    let mut rest = &data[14..];
    while is_vlan(ethertype) && out.vlan.len() < MAX_VLAN_TAGS && rest.len() >= 4 {
        let tci = be16(rest, 0);
        out.vlan.push(Vlan {
            tpid: ethertype,
            priority: rest[0] >> 5,
            drop_eligible: rest[0] & 0x10 != 0,
            id: tci & 0x0fff,
        });
        ethertype = be16(rest, 2);
        rest = &rest[4..];
    }
    out.ethernet = Some(Ethernet {
        destination: mac(data, 0),
        source: mac(data, 6),
        ethertype,
    });
    out.payload = rest;
    match ethertype {
        ETHERTYPE_IPV4 => decode_ipv4(out, rest),
        ETHERTYPE_IPV6 => decode_ipv6(out, rest),
        _ => {}
    }
}

fn decode_raw<'a>(out: &mut Decoded<'a>, data: &'a [u8]) {
    match data.first().map(|byte| byte >> 4) {
        Some(4) => decode_ipv4(out, data),
        Some(6) => decode_ipv6(out, data),
        _ => {}
    }
}

fn decode_ipv4<'a>(out: &mut Decoded<'a>, data: &'a [u8]) {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return;
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    let total = usize::from(be16(data, 2));
    if header_len < 20 || total < header_len || data.len() < header_len {
        return;
    }
    let fragment = be16(data, 6);
    let header = Ipv4Header {
        source: addr4(data, 12),
        destination: addr4(data, 16),
        protocol: data[9],
        ttl: data[8],
        header_len,
        total_len: be16(data, 2),
        identification: be16(data, 4),
        more_fragments: fragment & 0x2000 != 0,
        fragment_offset: fragment & 0x1fff,
        checksum: be16(data, 10),
    };
    let protocol = header.protocol;
    let later = header.fragment_offset > 0;
    let more = header.more_fragments;
    let l4 = &data[header_len..total.min(data.len())];
    out.ip = Some(Ip::V4(header));
    out.ip_header = &data[..header_len];
    out.payload = l4;
    if later {
        out.transport = Some(Transport::Fragment);
        return;
    }
    out.segment = l4;
    out.segment_len = (!more).then_some(total - header_len);
    parse_transport(out, protocol, l4);
}

struct Walk {
    next: u8,
    pos: usize,
    complete: bool,
    later: bool,
    more: bool,
}

fn walk_extensions(data: &[u8], end: usize) -> Walk {
    let mut walk = Walk {
        next: data[6],
        pos: 40,
        complete: true,
        later: false,
        more: false,
    };
    for _ in 0..MAX_EXTENSION_HEADERS {
        let at = walk.pos;
        match walk.next {
            PROTO_HOP_BY_HOP | PROTO_ROUTING | PROTO_DESTINATION => {
                if at + 2 > end {
                    walk.complete = false;
                    break;
                }
                let size = (usize::from(data[at + 1]) + 1) * 8;
                if at + size > end {
                    walk.complete = false;
                    break;
                }
                walk.next = data[at];
                walk.pos = at + size;
            }
            PROTO_FRAGMENT => {
                if at + 8 > end {
                    walk.complete = false;
                    break;
                }
                let field = be16(data, at + 2);
                walk.next = data[at];
                walk.pos = at + 8;
                if field >> 3 > 0 {
                    walk.later = true;
                    break;
                }
                walk.more = field & 1 != 0;
            }
            _ => break,
        }
    }
    walk
}

fn decode_ipv6<'a>(out: &mut Decoded<'a>, data: &'a [u8]) {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return;
    }
    let payload_len = be16(data, 4);
    let declared_end = 40 + usize::from(payload_len);
    let end = declared_end.min(data.len());
    let walk = walk_extensions(data, end);
    out.ip = Some(Ip::V6(Ipv6Header {
        source: addr6(data, 8),
        destination: addr6(data, 24),
        next_header: walk.next,
        hop_limit: data[7],
        payload_len,
        traffic_class: ((data[0] & 0x0f) << 4) | (data[1] >> 4),
        flow_label: be32(data, 0) & 0x000f_ffff,
    }));
    out.payload = &data[40..end];
    if !walk.complete {
        return;
    }
    let l4 = &data[walk.pos..end];
    out.payload = l4;
    if walk.later {
        out.transport = Some(Transport::Fragment);
        return;
    }
    out.segment = l4;
    out.segment_len = (!walk.more).then_some(declared_end - walk.pos);
    parse_transport(out, walk.next, l4);
}

fn parse_transport<'a>(out: &mut Decoded<'a>, protocol: u8, l4: &'a [u8]) {
    if protocol == PROTO_TCP {
        if let Some(header) = parse_tcp(l4) {
            out.payload = &l4[header.header_len..];
            out.transport = Some(Transport::Tcp(header));
        }
    } else if protocol == PROTO_UDP
        && let Some(header) = parse_udp(l4)
    {
        out.payload = &l4[8..];
        out.transport = Some(Transport::Udp(header));
    }
}

fn parse_tcp(l4: &[u8]) -> Option<TcpHeader> {
    if l4.len() < 20 {
        return None;
    }
    let header_len = usize::from(l4[12] >> 4) * 4;
    if header_len < 20 || l4.len() < header_len {
        return None;
    }
    Some(TcpHeader {
        source_port: be16(l4, 0),
        destination_port: be16(l4, 2),
        sequence: be32(l4, 4),
        acknowledgment: be32(l4, 8),
        header_len,
        flags: (u16::from(l4[12] & 1) << 8) | u16::from(l4[13]),
        window: be16(l4, 14),
        checksum: be16(l4, 16),
    })
}

fn parse_udp(l4: &[u8]) -> Option<UdpHeader> {
    if l4.len() < 8 {
        return None;
    }
    Some(UdpHeader {
        source_port: be16(l4, 0),
        destination_port: be16(l4, 2),
        length: be16(l4, 4),
        checksum: be16(l4, 6),
    })
}

fn sum_words(data: &[u8]) -> u64 {
    let mut sum = 0u64;
    for chunk in data.chunks(2) {
        let high = u64::from(chunk[0]) << 8;
        let low = chunk.get(1).copied().map_or(0, u64::from);
        sum += high | low;
    }
    sum
}

const fn fold(mut sum: u64) -> u64 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

impl Decoded<'_> {
    /// Checks the `IPv4` header checksum.
    ///
    /// Returns `None` when the packet has no `IPv4` header.
    #[must_use]
    pub fn ipv4_checksum_ok(&self) -> Option<bool> {
        match self.ip {
            Some(Ip::V4(_)) => Some(fold(sum_words(self.ip_header)) == 0xffff),
            _ => None,
        }
    }

    /// Checks the TCP checksum.
    ///
    /// Returns `None` when there is no TCP header, when the segment was captured only in part,
    /// or when it is a fragment.
    #[must_use]
    pub fn tcp_checksum_ok(&self) -> Option<bool> {
        if !matches!(self.transport, Some(Transport::Tcp(_))) {
            return None;
        }
        let expected = self.segment_len?;
        if self.segment.len() != expected {
            return None;
        }
        self.verify(PROTO_TCP, self.segment)
    }

    /// Checks the UDP checksum.
    ///
    /// Returns `None` when there is no UDP header, when the datagram was captured only in part,
    /// when it is a fragment, or when an `IPv4` datagram carries no checksum (zero).
    #[must_use]
    pub fn udp_checksum_ok(&self) -> Option<bool> {
        let Some(Transport::Udp(header)) = self.transport else {
            return None;
        };
        let declared = usize::from(header.length);
        if self.segment_len.is_none() || declared < 8 || self.segment.len() < declared {
            return None;
        }
        let is_v4 = matches!(self.ip, Some(Ip::V4(_)));
        if header.checksum == 0 && is_v4 {
            return None;
        }
        self.verify(PROTO_UDP, &self.segment[..declared])
    }

    fn verify(&self, protocol: u8, segment: &[u8]) -> Option<bool> {
        let mut sum = sum_words(segment);
        match self.ip? {
            Ip::V4(header) => {
                let length = u16::try_from(segment.len()).ok()?;
                sum += sum_words(&header.source.octets());
                sum += sum_words(&header.destination.octets());
                sum += u64::from(protocol) + u64::from(length);
            }
            Ip::V6(header) => {
                let length = u32::try_from(segment.len()).ok()?;
                sum += sum_words(&header.source.octets());
                sum += sum_words(&header.destination.octets());
                sum += u64::from(length >> 16) + u64::from(length & 0xffff);
                sum += u64::from(protocol);
            }
        }
        Some(fold(sum) == 0xffff)
    }
}
