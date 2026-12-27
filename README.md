# pcap-parser-lite

Reads pcap and pcapng captures without libpcap and decodes Ethernet, VLAN, IPv4, IPv6, TCP and UDP headers from borrowed bytes. It has no dependencies and no unsafe code.

Inspecting a capture inside a test or a small service should not need libpcap or a full protocol analyser.

## Install

The crate is not published to crates.io yet; install it from the repository:

```sh
cargo add --git https://github.com/Trysac/u515-pcap-parser-lite trysac-pcap-parser-lite
```

## Usage

```rust
use pcap_parser_lite::{CaptureReader, decode};

let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0];
file.extend_from_slice(&[1, 0, 0, 0, 2, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0]);
file.extend_from_slice(&[0xff; 6]);
file.extend_from_slice(&[2; 6]);
file.extend_from_slice(&[0x08, 0x06]);
let packet = CaptureReader::new(file.as_slice()).unwrap().next_packet().unwrap().unwrap();
assert_eq!(decode(packet.link_type, &packet.data).ethernet.unwrap().ethertype, 0x0806);
```

## Public API

- `CaptureReader::new(reader)` detects pcap or pcapng from the first four bytes and reads the file header.
- `CaptureReader::with_max_packet_bytes(max)` sets the largest accepted packet size (262144 bytes by default, also exported as `DEFAULT_MAX_PACKET_BYTES`).
- `CaptureReader::next_packet()` returns `Ok(Some(Packet))`, or `Ok(None)` at a clean end of the capture.
- `Packet` has `timestamp_ns`, `original_len`, `link_type` and `data`.
- `LinkType` has `Ethernet`, `RawIp` and `Other(u32)`, with `from_code` and `code`.
- `decode(link_type, data)` returns `Decoded`, with `ethernet`, `vlan`, `ip`, `transport` and `payload`, and the checks `ipv4_checksum_ok`, `tcp_checksum_ok` and `udp_checksum_ok`.
- `CaptureError` has the variants `UnknownFormat`, `Truncated`, `PacketTooLarge`, `Malformed` and `Io`, each with a stable `code()`.

## What it supports

- pcap files in all four byte orders and in microsecond or nanosecond units. pcapng section header, interface description, enhanced packet and simple packet blocks are read; other blocks are skipped, and `if_tsresol` is applied per interface.
- `decode` for Ethernet (up to 2 VLAN tags) and raw IP packets. IPv4 options, and IPv6 hop-by-hop, routing, destination and fragment headers, are skipped. A later fragment gives `Transport::Fragment` and no ports.
- The checksum checks return `None` when the packet was captured only in part, and `udp_checksum_ok` returns `None` for an IPv4 datagram whose checksum is zero.
- A record larger than `max_packet_bytes` returns `CaptureError::PacketTooLarge` before the packet is allocated. A pcapng block body is capped at the limit plus 64 KiB, and a pcapng file may declare at most 4096 interfaces per section.
- A pcapng simple packet block has no timestamp, so its `timestamp_ns` is 0.
- `decode` never panics on malformed input; it returns fewer decoded layers instead.

Out of scope: live capture, writing files, TCP reassembly and application protocols.

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model and its limits.

## How to verify

```sh
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
```

The usage example runs as a doc test with `cargo test`.

## License

MIT.
