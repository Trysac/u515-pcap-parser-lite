# Architecture

`pcap-parser-lite` has three modules and no runtime dependencies. The standard library is the only runtime dependency; `proptest` is a dev-dependency.

- `error`: `CaptureError`, the single error type, with a stable `code()` per variant. Messages are short fixed text for most variants and never contain input bytes.
- `reader`: `CaptureReader` streams records from any `std::io::Read`. It detects pcap or pcapng from the first four bytes, tracks the byte offset for `Truncated`, and reads each record into memory only after checking its declared size against `max_packet_bytes`. pcapng keeps a per-section list of interfaces (capped at 4096) holding the link type and the timestamp resolution parsed from `if_tsresol`.
- `frame`: `decode` is a function over a borrowed slice. It builds `Decoded`, whose `payload` borrows from the input. Lengths are checked before indexing, so arbitrary bytes yield fewer layers instead of a panic. Checksums are verified on demand with a ones-complement sum over the captured bytes and a pseudo header.

## Limits

- Packet size: `max_packet_bytes`, 262144 bytes by default.
- pcapng block body: `max_packet_bytes` plus 64 KiB, checked before allocation.
- VLAN tags: 2. IPv6 extension headers walked: 16. pcapng interfaces per section: 4096.

## Decisions

A pcapng simple packet block has no timestamp, so `timestamp_ns` is 0 for it. UDP over IPv4 with a zero checksum has no checksum to verify, so `udp_checksum_ok` returns `None`.
