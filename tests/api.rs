//! Tests of the capture readers, from outside the crate.

use std::io::{self, Read};

use pcap_parser_lite::{CaptureError, CaptureReader, DEFAULT_MAX_PACKET_BYTES, LinkType};

// Acceptance literals: the magic numbers 0xa1b2c3d4, 0xa1b23c4d and 0x0a0d0d0a, the swapped
// forms, and the default limit max_packet_bytes of 262144 bytes.

fn put16(big: bool, value: u16) -> [u8; 2] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn put32(big: bool, value: u32) -> [u8; 4] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn pcap_file(big: bool, nano: bool, network: u32, records: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let magic: [u8; 4] = match (big, nano) {
        (false, false) => [0xd4, 0xc3, 0xb2, 0xa1],
        (true, false) => [0xa1, 0xb2, 0xc3, 0xd4],
        (false, true) => [0x4d, 0x3c, 0xb2, 0xa1],
        (true, true) => [0xa1, 0xb2, 0x3c, 0x4d],
    };
    let mut file = magic.to_vec();
    file.extend_from_slice(&put16(big, 2)); // major version
    file.extend_from_slice(&put16(big, 4)); // minor version
    file.extend_from_slice(&[0; 8]); // thiszone and sigfigs
    file.extend_from_slice(&put32(big, 65_535)); // snaplen
    file.extend_from_slice(&put32(big, network)); // link-layer type
    for (seconds, fraction, data) in records {
        let length = u32::try_from(data.len()).unwrap();
        file.extend_from_slice(&put32(big, *seconds)); // timestamp seconds
        file.extend_from_slice(&put32(big, *fraction)); // timestamp fraction
        file.extend_from_slice(&put32(big, length)); // captured length
        file.extend_from_slice(&put32(big, length)); // original length
        file.extend_from_slice(data);
    }
    file
}

fn block(big: bool, kind: u32, body: &[u8]) -> Vec<u8> {
    let padded = body.len().div_ceil(4) * 4;
    let total = u32::try_from(padded + 12).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&put32(big, kind)); // block type
    out.extend_from_slice(&put32(big, total)); // block total length
    out.extend_from_slice(body);
    out.resize(8 + padded, 0); // padding to 32 bits
    out.extend_from_slice(&put32(big, total)); // trailing total length
    out
}

fn shb(big: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&put32(big, 0x1a2b_3c4d)); // byte-order magic
    body.extend_from_slice(&put16(big, 1)); // major version
    body.extend_from_slice(&put16(big, 0)); // minor version
    body.extend_from_slice(&[0xff; 8]); // section length: unspecified
    block(big, 0x0a0d_0d0a, &body)
}

fn idb_with_options(big: bool, link: u16, options: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&put16(big, link)); // link type
    body.extend_from_slice(&[0, 0]); // reserved
    body.extend_from_slice(&put32(big, 65_535)); // snaplen
    body.extend_from_slice(options);
    block(big, 1, &body)
}

fn idb(big: bool, link: u16, tsresol: Option<u8>) -> Vec<u8> {
    let mut options = Vec::new();
    if let Some(value) = tsresol {
        options.extend_from_slice(&put16(big, 9)); // if_tsresol
        options.extend_from_slice(&put16(big, 1)); // option length
        options.extend_from_slice(&[value, 0, 0, 0]); // value and padding
    }
    options.extend_from_slice(&[0, 0, 0, 0]); // end of options
    idb_with_options(big, link, &options)
}

fn epb_raw(big: bool, interface: u32, ticks: u64, lengths: (u32, u32), data: &[u8]) -> Vec<u8> {
    let high = u32::try_from(ticks >> 32).unwrap();
    let low = u32::try_from(ticks & 0xffff_ffff).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&put32(big, interface)); // interface id
    body.extend_from_slice(&put32(big, high)); // timestamp high
    body.extend_from_slice(&put32(big, low)); // timestamp low
    body.extend_from_slice(&put32(big, lengths.0)); // captured length
    body.extend_from_slice(&put32(big, lengths.1)); // original length
    body.extend_from_slice(data);
    block(big, 6, &body)
}

fn epb(big: bool, interface: u32, ticks: u64, data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap();
    epb_raw(big, interface, ticks, (length, length), data)
}

fn spb(big: bool, original: u32, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&put32(big, original)); // original length
    body.extend_from_slice(data);
    block(big, 3, &body)
}

fn drain(file: &[u8]) -> Result<Vec<Vec<u8>>, CaptureError> {
    let mut reader = CaptureReader::new(file)?;
    let mut all = Vec::new();
    while let Some(packet) = reader.next_packet()? {
        all.push(packet.data);
    }
    Ok(all)
}

fn first_error(file: &[u8]) -> CaptureError {
    let mut reader = CaptureReader::new(file).unwrap();
    reader.next_packet().unwrap_err()
}

struct Failing {
    interrupted: bool,
}

impl Read for Failing {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupted {
            self.interrupted = false;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

struct OneByte<'a>(&'a [u8]);

impl Read for OneByte<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = self.0[0];
        self.0 = &self.0[1..];
        Ok(1)
    }
}

#[test]
fn detects_every_pcap_magic() {
    for (big, nano) in [(false, false), (true, false), (false, true), (true, true)] {
        let file = pcap_file(big, nano, 1, &[(1, 500, b"abc".as_slice())]);
        let mut reader = CaptureReader::new(file.as_slice()).unwrap();
        let packet = reader.next_packet().unwrap().unwrap();
        let fraction = if nano { 500 } else { 500_000 };
        assert_eq!(packet.timestamp_ns, 1_000_000_000 + fraction);
        assert_eq!(packet.original_len, 3);
        assert_eq!(packet.link_type, LinkType::Ethernet);
        assert_eq!(packet.data, b"abc".to_vec());
        assert_eq!(reader.next_packet(), Ok(None));
        assert_eq!(reader.next_packet(), Ok(None));
    }
}

#[test]
fn detects_pcapng_magic() {
    let file = shb(false);
    let mut reader = CaptureReader::new(file.as_slice()).unwrap();
    assert_eq!(reader.next_packet(), Ok(None));
}

#[test]
fn unknown_magic_is_rejected() {
    let cases: [&[u8]; 5] = [
        &[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0],
        &[0, 0, 0, 0],
        &[0xa1, 0xb2, 0xc3],
        &[0x0a, 0x0d],
        &[],
    ];
    for input in cases {
        let result = CaptureReader::new(input).err();
        assert_eq!(result, Some(CaptureError::UnknownFormat), "input {input:?}");
    }
}

#[test]
fn reads_packets_in_order() {
    let records = [(1, 2, b"abcdef".as_slice()), (3, 4, b"xyz".as_slice())];
    let file = pcap_file(false, false, 1, &records);
    let all = drain(&file).unwrap();
    assert_eq!(all, vec![b"abcdef".to_vec(), b"xyz".to_vec()]);
}

#[test]
fn keeps_the_original_length_of_a_snapped_packet() {
    let mut file = pcap_file(false, false, 1, &[]);
    file.extend_from_slice(&put32(false, 0)); // timestamp seconds
    file.extend_from_slice(&put32(false, 0)); // timestamp fraction
    file.extend_from_slice(&put32(false, 3)); // captured length
    file.extend_from_slice(&put32(false, 100)); // original length
    file.extend_from_slice(b"abc");
    let mut reader = CaptureReader::new(file.as_slice()).unwrap();
    let packet = reader.next_packet().unwrap().unwrap();
    assert_eq!(packet.original_len, 100);
    assert_eq!(packet.data.len(), 3);
}

#[test]
fn maps_link_types() {
    let cases = [
        (1, LinkType::Ethernet),
        (101, LinkType::RawIp),
        (228, LinkType::RawIp),
        (229, LinkType::RawIp),
        (147, LinkType::Other(147)),
    ];
    for (network, expected) in cases {
        let file = pcap_file(false, false, network, &[(0, 0, b"x".as_slice())]);
        let mut reader = CaptureReader::new(file.as_slice()).unwrap();
        assert_eq!(reader.next_packet().unwrap().unwrap().link_type, expected);
    }
    assert_eq!(LinkType::Ethernet.code(), 1);
    assert_eq!(LinkType::RawIp.code(), 101);
    assert_eq!(LinkType::Other(147).code(), 147);
}

#[test]
fn a_cut_pcap_file_is_truncated_never_shorter() {
    let records = [(1, 2, b"abcdef".as_slice()), (3, 4, b"xyz".as_slice())];
    let file = pcap_file(false, false, 1, &records);
    assert_eq!(file.len(), 65);
    for cut in 0..4 {
        let err = drain(&file[..cut]).unwrap_err();
        assert_eq!(err, CaptureError::UnknownFormat);
    }
    for cut in 4..24 {
        let err = drain(&file[..cut]).unwrap_err();
        assert_eq!(err, CaptureError::Truncated { offset: 0 });
    }
    for cut in 24..65 {
        match drain(&file[..cut]) {
            Ok(all) => {
                assert!(cut == 24 || cut == 46, "cut {cut}");
                assert_eq!(all.len(), usize::from(cut == 46));
            }
            Err(err) => {
                let offset = if cut < 46 { 24 } else { 46 };
                assert_eq!(err, CaptureError::Truncated { offset }, "cut {cut}");
            }
        }
    }
    assert_eq!(drain(&file).unwrap().len(), 2);
}

#[test]
fn a_record_over_the_limit_fails_before_allocating() {
    assert_eq!(DEFAULT_MAX_PACKET_BYTES, 262_144);
    let mut file = pcap_file(false, false, 1, &[]);
    file.extend_from_slice(&[0; 8]); // timestamp
    file.extend_from_slice(&put32(false, 300_000)); // captured length, no body follows
    file.extend_from_slice(&put32(false, 300_000)); // original length
    let err = first_error(&file);
    let expected = CaptureError::PacketTooLarge {
        declared: 300_000,
        max: DEFAULT_MAX_PACKET_BYTES,
    };
    assert_eq!(err, expected);
}

#[test]
fn the_limit_is_configurable() {
    let file = pcap_file(false, false, 1, &[(0, 0, b"abc".as_slice())]);
    let mut ok = CaptureReader::new(file.as_slice()).unwrap();
    ok = ok.with_max_packet_bytes(3);
    assert!(ok.next_packet().unwrap().is_some());
    let tight = CaptureReader::new(file.as_slice()).unwrap();
    let mut tight = tight.with_max_packet_bytes(2);
    let err = tight.next_packet().unwrap_err();
    assert_eq!(
        err,
        CaptureError::PacketTooLarge {
            declared: 3,
            max: 2
        }
    );
}

#[test]
fn short_reads_are_reassembled() {
    let file = pcap_file(true, true, 1, &[(1, 2, b"abcdef".as_slice())]);
    let mut reader = CaptureReader::new(OneByte(&file)).unwrap();
    let packet = reader.next_packet().unwrap().unwrap();
    assert_eq!(packet.data, b"abcdef".to_vec());
    assert_eq!(reader.next_packet(), Ok(None));
    let ng = [shb(false), idb(false, 1, None), epb(false, 0, 1, b"xy")].concat();
    let mut reader = CaptureReader::new(OneByte(&ng)).unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().data, b"xy".to_vec());
}

#[test]
fn io_errors_are_reported() {
    let failing = Failing { interrupted: true };
    let err = CaptureReader::new(failing).err();
    let kind = io::ErrorKind::BrokenPipe;
    assert_eq!(err, Some(CaptureError::Io { kind }));
    let file = pcap_file(false, false, 1, &[]);
    let chained = file.as_slice().chain(Failing { interrupted: false });
    let mut reader = CaptureReader::new(chained).unwrap();
    assert_eq!(reader.next_packet(), Err(CaptureError::Io { kind }));
}

#[test]
fn errors_have_codes_and_messages() {
    let cases = [
        (CaptureError::UnknownFormat, "unknown_format"),
        (CaptureError::Truncated { offset: 7 }, "truncated"),
        (
            CaptureError::PacketTooLarge {
                declared: 9,
                max: 2,
            },
            "packet_too_large",
        ),
        (
            CaptureError::Malformed {
                offset: 1,
                reason: "why",
            },
            "malformed",
        ),
        (
            CaptureError::Io {
                kind: io::ErrorKind::Other,
            },
            "io",
        ),
    ];
    for (err, code) in cases {
        assert_eq!(err.code(), code);
        let text = err.to_string();
        assert!(!text.is_empty() && text.len() < 200, "{text}");
        let boxed: Box<dyn std::error::Error> = Box::new(err);
        assert_eq!(boxed.to_string(), text);
    }
}

#[test]
fn pcapng_applies_if_tsresol_per_interface() {
    fn timestamp(big: bool, tsresol: Option<u8>, ticks: u64) -> u64 {
        let mut file = shb(big);
        file.extend(idb(big, 1, tsresol));
        file.extend(epb(big, 0, ticks, b"data"));
        let mut reader = CaptureReader::new(file.as_slice()).unwrap();
        reader.next_packet().unwrap().unwrap().timestamp_ns
    }
    assert_eq!(timestamp(false, Some(9), 1_500_000_123), 1_500_000_123);
    assert_eq!(timestamp(false, None, 2_000_001), 2_000_001_000);
    assert_eq!(timestamp(true, Some(0), 3), 3_000_000_000);
    assert_eq!(timestamp(false, Some(12), 1_500_000_000_000), 1_500_000_000);
    assert_eq!(timestamp(true, Some(0x83), 8), 1_000_000_000);
    assert_eq!(timestamp(false, Some(100), 5), 0);
    assert_eq!(timestamp(false, Some(0xff), 5), 0);
    assert_eq!(timestamp(false, Some(9), (1 << 32) + 5), 4_294_967_301);
}

#[test]
fn pcapng_keeps_interfaces_apart() {
    for big in [false, true] {
        let mut file = shb(big);
        file.extend(idb(big, 1, Some(9)));
        file.extend(idb(big, 101, None));
        file.extend(epb(big, 1, 7, b"raw!"));
        file.extend(epb(big, 0, 8, b"eth!"));
        let mut reader = CaptureReader::new(file.as_slice()).unwrap();
        let first = reader.next_packet().unwrap().unwrap();
        assert_eq!(first.link_type, LinkType::RawIp);
        assert_eq!(first.timestamp_ns, 7000);
        assert_eq!(first.original_len, 4);
        let second = reader.next_packet().unwrap().unwrap();
        assert_eq!(second.link_type, LinkType::Ethernet);
        assert_eq!(second.timestamp_ns, 8);
        assert_eq!(reader.next_packet(), Ok(None));
    }
}

#[test]
fn pcapng_simple_packets_and_unknown_blocks() {
    let mut file = shb(false);
    file.extend(idb(false, 1, None));
    file.extend(block(false, 5, &[0; 8])); // interface statistics: skipped
    file.extend(spb(false, 6, b"abcdef"));
    let mut reader = CaptureReader::new(file.as_slice()).unwrap();
    let packet = reader.next_packet().unwrap().unwrap();
    assert_eq!(packet.data, b"abcdef".to_vec());
    assert_eq!(packet.original_len, 6);
    assert_eq!(packet.timestamp_ns, 0);
    assert_eq!(reader.next_packet(), Ok(None));
}

#[test]
fn pcapng_options_are_parsed_defensively() {
    let mut options = Vec::new();
    options.extend_from_slice(&[1, 0, 3, 0, b'a', b'b', b'c', 0]); // comment, padded
    options.extend_from_slice(&[9, 0, 1, 0, 9, 0, 0, 0]); // if_tsresol = 9
    let mut file = shb(false);
    file.extend(idb_with_options(false, 1, &options));
    file.extend(epb(false, 0, 42, b"data"));
    let mut reader = CaptureReader::new(file.as_slice()).unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().timestamp_ns, 42);
    let mut broken = shb(false);
    broken.extend(idb_with_options(false, 1, &[9, 0, 200, 0, 1, 2, 3, 4]));
    broken.extend(epb(false, 0, 42, b"data"));
    let mut reader = CaptureReader::new(broken.as_slice()).unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().timestamp_ns, 42_000);
    let mut odd = shb(false);
    odd.extend(idb_with_options(false, 1, &[9, 0, 2, 0, 9, 9, 0, 0]));
    odd.extend(epb(false, 0, 42, b"data"));
    let mut reader = CaptureReader::new(odd.as_slice()).unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().timestamp_ns, 42_000);
}

#[test]
fn a_new_section_forgets_its_interfaces() {
    let mut file = shb(false);
    file.extend(idb(false, 1, None));
    file.extend(epb(false, 0, 1, b"data"));
    file.extend(shb(true));
    file.extend(epb(true, 0, 1, b"data"));
    let mut reader = CaptureReader::new(file.as_slice()).unwrap();
    assert!(reader.next_packet().unwrap().is_some());
    assert_eq!(reader.next_packet().unwrap_err().code(), "malformed");
}

#[test]
fn a_cut_pcapng_file_is_truncated_never_shorter() {
    let file = [shb(false), idb(false, 1, None), epb(false, 0, 1, b"abcde")].concat();
    assert_eq!(file.len(), 92);
    for cut in 4..92 {
        match drain(&file[..cut]) {
            Ok(all) => {
                assert!(cut == 28 || cut == 52, "cut {cut}");
                assert_eq!(all.len(), 0);
            }
            Err(err) => assert_eq!(err.code(), "truncated", "cut {cut}"),
        }
    }
    assert_eq!(drain(&file).unwrap(), vec![b"abcde".to_vec()]);
}

#[test]
fn pcapng_structure_errors() {
    let mut bad_bom = shb(false);
    bad_bom[8..12].copy_from_slice(&[1, 2, 3, 4]);
    assert_eq!(first_error(&bad_bom).code(), "malformed");

    let mut bad_tail = shb(false);
    let last = bad_tail.len() - 4;
    bad_tail[last] = 99;
    assert_eq!(first_error(&bad_tail).code(), "malformed");

    let mut odd_length = shb(false);
    odd_length.extend_from_slice(&[1, 0, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(first_error(&odd_length).code(), "malformed");

    let mut short_idb = shb(false);
    short_idb.extend(block(false, 1, &[0; 4]));
    assert_eq!(first_error(&short_idb).code(), "malformed");

    let mut no_interface = shb(false);
    no_interface.extend(epb(false, 3, 0, b"abcd"));
    assert_eq!(first_error(&no_interface).code(), "malformed");

    let mut short_epb = shb(false);
    short_epb.extend(idb(false, 1, None));
    short_epb.extend(block(false, 6, &[0; 8]));
    assert_eq!(first_error(&short_epb).code(), "malformed");

    let mut overrun = shb(false);
    overrun.extend(idb(false, 1, None));
    overrun.extend(epb_raw(false, 0, 0, (100, 100), b"abcd"));
    assert_eq!(first_error(&overrun).code(), "malformed");

    let mut spb_without_idb = shb(false);
    spb_without_idb.extend(spb(false, 4, b"abcd"));
    assert_eq!(first_error(&spb_without_idb).code(), "malformed");

    let mut tiny_simple = shb(false);
    tiny_simple.extend(idb(false, 1, None));
    tiny_simple.extend(block(false, 3, &[]));
    assert_eq!(first_error(&tiny_simple).code(), "malformed");
}

#[test]
fn pcapng_size_limits() {
    let mut big_epb = shb(false);
    big_epb.extend(idb(false, 1, None));
    big_epb.extend(epb(false, 0, 0, &[0u8; 11]));
    let reader = CaptureReader::new(big_epb.as_slice()).unwrap();
    let mut reader = reader.with_max_packet_bytes(10);
    let err = reader.next_packet().unwrap_err();
    assert_eq!(
        err,
        CaptureError::PacketTooLarge {
            declared: 11,
            max: 10
        }
    );

    let mut large_simple = shb(false);
    large_simple.extend(idb(false, 1, None));
    large_simple.extend(spb(false, 11, &[0u8; 11]));
    let reader = CaptureReader::new(large_simple.as_slice()).unwrap();
    let mut reader = reader.with_max_packet_bytes(10);
    assert_eq!(reader.next_packet().unwrap_err().code(), "packet_too_large");

    let mut huge = shb(false);
    huge.extend_from_slice(&put32(false, 0x99)); // unknown block type
    huge.extend_from_slice(&put32(false, 4_000_000)); // declared length, no body
    assert_eq!(first_error(&huge).code(), "packet_too_large");
}

#[test]
fn pcapng_interface_count_is_capped() {
    let mut file = shb(false);
    for _ in 0..4097 {
        file.extend(idb(false, 1, None));
    }
    assert_eq!(first_error(&file).code(), "malformed");
}
