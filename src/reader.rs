//! Readers for the pcap and pcapng container formats.

use std::io::{ErrorKind, Read};

use crate::error::CaptureError;

/// The default limit for the captured size of one packet, in bytes.
pub const DEFAULT_MAX_PACKET_BYTES: usize = 262_144;

const BLOCK_OVERHEAD: usize = 65_536;
const MAX_INTERFACES: usize = 4096;
const BLOCK_SHB: u32 = 0x0a0d_0d0a;
const BLOCK_IDB: u32 = 1;
const BLOCK_SPB: u32 = 3;
const BLOCK_EPB: u32 = 6;
const OPT_TSRESOL: u16 = 9;

/// The link-layer type of the packets of a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkType {
    /// Ethernet frames (code 1).
    Ethernet,
    /// Raw `IPv4` or `IPv6` packets (codes 101, 228 and 229).
    RawIp,
    /// Any other link-layer code; such packets are not decoded.
    Other(u32),
}

impl LinkType {
    /// Maps a numeric link-layer code to a `LinkType`.
    #[must_use]
    pub const fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Ethernet,
            101 | 228 | 229 => Self::RawIp,
            other => Self::Other(other),
        }
    }

    /// Returns a numeric code for the link type.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Ethernet => 1,
            Self::RawIp => 101,
            Self::Other(code) => code,
        }
    }
}

/// One captured packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Capture time in nanoseconds since the Unix epoch (0 for a pcapng simple packet).
    pub timestamp_ns: u64,
    /// The length of the packet on the wire.
    pub original_len: u32,
    /// The link-layer type of `data`.
    pub link_type: LinkType,
    /// The captured bytes.
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(slice) = bytes.get(at..at.saturating_add(N)) {
        out.copy_from_slice(slice);
    }
    out
}

impl Endian {
    fn read_u16(self, bytes: &[u8], at: usize) -> u16 {
        let raw = array::<2>(bytes, at);
        match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        }
    }

    fn read_u32(self, bytes: &[u8], at: usize) -> u32 {
        let raw = array::<4>(bytes, at);
        match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        }
    }
}

fn usz(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

enum Container {
    Pcap(Endian, bool),
    Ng,
}

const fn detect(magic: [u8; 4]) -> Option<Container> {
    match magic {
        [0xa1, 0xb2, 0xc3, 0xd4] => Some(Container::Pcap(Endian::Big, false)),
        [0xd4, 0xc3, 0xb2, 0xa1] => Some(Container::Pcap(Endian::Little, false)),
        [0xa1, 0xb2, 0x3c, 0x4d] => Some(Container::Pcap(Endian::Big, true)),
        [0x4d, 0x3c, 0xb2, 0xa1] => Some(Container::Pcap(Endian::Little, true)),
        [0x0a, 0x0d, 0x0d, 0x0a] => Some(Container::Ng),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
enum Resolution {
    Pow10(u8),
    Pow2(u8),
}

impl Resolution {
    const fn from_byte(byte: u8) -> Self {
        if byte & 0x80 == 0 {
            Self::Pow10(byte)
        } else {
            Self::Pow2(byte & 0x7f)
        }
    }

    fn to_ns(self, ticks: u64) -> u64 {
        let wide = u128::from(ticks) * 1_000_000_000;
        let nanos = match self {
            Self::Pow10(exp) => {
                let divisor = 10u128.checked_pow(u32::from(exp));
                divisor.map_or(0, |value| wide / value)
            }
            Self::Pow2(exp) => wide.checked_shr(u32::from(exp)).unwrap_or(0),
        };
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }
}

fn parse_resolution(endian: Endian, options: &[u8]) -> Resolution {
    let mut resolution = Resolution::Pow10(6);
    let mut rest = options;
    while rest.len() >= 4 {
        let code = endian.read_u16(rest, 0);
        let length = usize::from(endian.read_u16(rest, 2));
        if code == 0 {
            break;
        }
        let Some(value) = rest.get(4..4 + length) else {
            break;
        };
        if code == OPT_TSRESOL && length == 1 {
            resolution = Resolution::from_byte(value[0]);
        }
        let step = 4 + length.div_ceil(4) * 4;
        rest = rest.get(step..).unwrap_or_default();
    }
    resolution
}

#[derive(Debug, Clone, Copy)]
struct Interface {
    link_type: LinkType,
    resolution: Resolution,
}

struct Block {
    kind: u32,
    start: u64,
    body: Vec<u8>,
}

fn fill(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, CaptureError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(filled)
}

/// A streaming reader of pcap and pcapng captures.
///
/// The format is detected from the first four bytes. Records are read one at a time, so memory
/// use is bounded by `max_packet_bytes` (plus 64 KiB of block overhead for pcapng).
pub struct CaptureReader<R> {
    inner: R,
    offset: u64,
    max_packet_bytes: usize,
    endian: Endian,
    nanos: bool,
    link_type: LinkType,
    pcapng: bool,
    at_start: bool,
    interfaces: Vec<Interface>,
}

impl<R: Read> CaptureReader<R> {
    /// Opens a capture and reads its file header.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::UnknownFormat`] when the first four bytes are not a pcap or pcapng
    /// magic number (or fewer than four bytes exist), [`CaptureError::Truncated`] when the pcap
    /// file header is cut, and [`CaptureError::Io`] when the reader fails.
    pub fn new(mut reader: R) -> Result<Self, CaptureError> {
        let mut magic = [0u8; 4];
        if fill(&mut reader, &mut magic)? < 4 {
            return Err(CaptureError::UnknownFormat);
        }
        let container = detect(magic).ok_or(CaptureError::UnknownFormat)?;
        let (endian, nanos, pcapng) = match container {
            Container::Pcap(endian, nanos) => (endian, nanos, false),
            Container::Ng => (Endian::Little, false, true),
        };
        let mut link_type = LinkType::Other(0);
        let mut offset = 4;
        if !pcapng {
            let mut rest = [0u8; 20];
            if fill(&mut reader, &mut rest)? < 20 {
                return Err(CaptureError::truncated(0));
            }
            let network = endian.read_u32(&rest, 16) & 0xffff;
            link_type = LinkType::from_code(network);
            offset = 24;
        }
        Ok(Self {
            inner: reader,
            offset,
            max_packet_bytes: DEFAULT_MAX_PACKET_BYTES,
            endian,
            nanos,
            link_type,
            pcapng,
            at_start: pcapng,
            interfaces: Vec::new(),
        })
    }

    /// Sets the largest captured packet size accepted, 262144 bytes by default.
    #[must_use]
    pub const fn with_max_packet_bytes(mut self, max: usize) -> Self {
        self.max_packet_bytes = max;
        self
    }

    /// Reads the next packet, or `None` at a clean end of the capture.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::Truncated`] when the input ends inside a record,
    /// [`CaptureError::PacketTooLarge`] when a record declares more than `max_packet_bytes`,
    /// [`CaptureError::Malformed`] for an invalid structure and [`CaptureError::Io`] when the
    /// reader fails.
    pub fn next_packet(&mut self) -> Result<Option<Packet>, CaptureError> {
        if self.pcapng {
            self.next_ng()
        } else {
            self.next_pcap()
        }
    }

    fn read_full(&mut self, buf: &mut [u8]) -> Result<usize, CaptureError> {
        let filled = fill(&mut self.inner, buf)?;
        self.offset += filled as u64;
        Ok(filled)
    }

    fn read_exact_at(&mut self, buf: &mut [u8], start: u64) -> Result<(), CaptureError> {
        if self.read_full(buf)? < buf.len() {
            return Err(CaptureError::truncated(start));
        }
        Ok(())
    }

    fn next_pcap(&mut self) -> Result<Option<Packet>, CaptureError> {
        let start = self.offset;
        let mut header = [0u8; 16];
        let filled = self.read_full(&mut header)?;
        if filled == 0 {
            return Ok(None);
        }
        if filled < 16 {
            return Err(CaptureError::truncated(start));
        }
        let endian = self.endian;
        let included = endian.read_u32(&header, 8);
        let length = usz(included);
        if length > self.max_packet_bytes {
            return Err(CaptureError::too_large(
                u64::from(included),
                self.max_packet_bytes,
            ));
        }
        let mut data = vec![0u8; length];
        self.read_exact_at(&mut data, start)?;
        let unit = if self.nanos { 1 } else { 1000 };
        let seconds = u64::from(endian.read_u32(&header, 0));
        let fraction = u64::from(endian.read_u32(&header, 4));
        Ok(Some(Packet {
            timestamp_ns: seconds * 1_000_000_000 + fraction * unit,
            original_len: endian.read_u32(&header, 12),
            link_type: self.link_type,
            data,
        }))
    }

    fn next_ng(&mut self) -> Result<Option<Packet>, CaptureError> {
        while let Some(block) = self.read_block()? {
            let packet = match block.kind {
                BLOCK_SHB => {
                    self.interfaces.clear();
                    None
                }
                BLOCK_IDB => {
                    self.add_interface(&block)?;
                    None
                }
                BLOCK_EPB => Some(self.enhanced_packet(&block)?),
                BLOCK_SPB => Some(self.simple_packet(&block)?),
                _ => None,
            };
            if packet.is_some() {
                return Ok(packet);
            }
        }
        Ok(None)
    }

    fn read_block(&mut self) -> Result<Option<Block>, CaptureError> {
        let start = if self.at_start { 0 } else { self.offset };
        let mut kind = BLOCK_SHB;
        if !self.at_start {
            let mut raw = [0u8; 4];
            let filled = self.read_full(&mut raw)?;
            if filled == 0 {
                return Ok(None);
            }
            if filled < 4 {
                return Err(CaptureError::truncated(start));
            }
            kind = self.endian.read_u32(&raw, 0);
        }
        let mut length = [0u8; 4];
        self.read_exact_at(&mut length, start)?;
        let mut bom = [0u8; 4];
        let mut skip = 0;
        if kind == BLOCK_SHB {
            self.read_exact_at(&mut bom, start)?;
            self.endian = match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
                [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
                _ => return Err(CaptureError::malformed(start, "bad byte-order magic")),
            };
            skip = 4;
        }
        let total = self.endian.read_u32(&length, 0);
        let total_len = usz(total);
        if total_len < 12 + skip || total_len & 3 != 0 {
            return Err(CaptureError::malformed(start, "invalid block length"));
        }
        let body_len = total_len - 12;
        let limit = self.max_packet_bytes.saturating_add(BLOCK_OVERHEAD);
        if body_len > limit {
            return Err(CaptureError::too_large(
                u64::from(total),
                self.max_packet_bytes,
            ));
        }
        let mut body = vec![0u8; body_len];
        body[..skip].copy_from_slice(&bom[..skip]);
        self.read_exact_at(&mut body[skip..], start)?;
        let mut tail = [0u8; 4];
        self.read_exact_at(&mut tail, start)?;
        if self.endian.read_u32(&tail, 0) != total {
            return Err(CaptureError::malformed(start, "block length mismatch"));
        }
        self.at_start = false;
        Ok(Some(Block { kind, start, body }))
    }

    fn add_interface(&mut self, block: &Block) -> Result<(), CaptureError> {
        let body = &block.body;
        if body.len() < 8 {
            return Err(CaptureError::malformed(
                block.start,
                "short interface block",
            ));
        }
        if self.interfaces.len() >= MAX_INTERFACES {
            return Err(CaptureError::malformed(block.start, "too many interfaces"));
        }
        let code = u32::from(self.endian.read_u16(body, 0));
        let options = body.get(8..).unwrap_or_default();
        self.interfaces.push(Interface {
            link_type: LinkType::from_code(code),
            resolution: parse_resolution(self.endian, options),
        });
        Ok(())
    }

    fn enhanced_packet(&self, block: &Block) -> Result<Packet, CaptureError> {
        let body = &block.body;
        let at = block.start;
        if body.len() < 20 {
            return Err(CaptureError::malformed(at, "short packet block"));
        }
        let endian = self.endian;
        let id = usz(endian.read_u32(body, 0));
        let found = self.interfaces.get(id);
        let interface = found.ok_or(CaptureError::malformed(at, "unknown interface"))?;
        let high = u64::from(endian.read_u32(body, 4));
        let low = u64::from(endian.read_u32(body, 8));
        let captured = endian.read_u32(body, 12);
        if usz(captured) > self.max_packet_bytes {
            return Err(CaptureError::too_large(
                u64::from(captured),
                self.max_packet_bytes,
            ));
        }
        let end = usz(captured).saturating_add(20);
        let data = body.get(20..end);
        let data = data.ok_or(CaptureError::malformed(at, "length exceeds block"))?;
        let ticks = (high << 32) | low;
        Ok(Packet {
            timestamp_ns: interface.resolution.to_ns(ticks),
            original_len: endian.read_u32(body, 16),
            link_type: interface.link_type,
            data: data.to_vec(),
        })
    }

    fn simple_packet(&self, block: &Block) -> Result<Packet, CaptureError> {
        let body = &block.body;
        let at = block.start;
        let first = self.interfaces.first();
        let interface = first.ok_or(CaptureError::malformed(at, "no interface"))?;
        if body.len() < 4 {
            return Err(CaptureError::malformed(at, "short packet block"));
        }
        let original = self.endian.read_u32(body, 0);
        let length = usz(original).min(body.len() - 4);
        if length > self.max_packet_bytes {
            return Err(CaptureError::too_large(
                u64::from(original),
                self.max_packet_bytes,
            ));
        }
        Ok(Packet {
            timestamp_ns: 0,
            original_len: original,
            link_type: interface.link_type,
            data: body[4..4 + length].to_vec(),
        })
    }
}
