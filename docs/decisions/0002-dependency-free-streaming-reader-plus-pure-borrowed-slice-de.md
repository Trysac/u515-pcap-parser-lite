# Dependency-free streaming reader plus pure borrowed-slice decoder

Status: accepted (generated, pending human review)

## Context

Tests and small services need to read pcap and pcapng captures and inspect headers without libpcap or a full protocol analyser, and untrusted captures must not cause panics or unbounded allocation.

## Decision

Implement the container readers over std::io::Read with explicit size limits (max_packet_bytes, block overhead, interface count) and a typed CaptureError with stable codes. Implement header decoding as a pure function over a borrowed slice that returns Decoded, whose payload borrows from the input and whose checksums are verified lazily and return None on partial captures. Use only the standard library; proptest is a dev dependency only.

## Consequences

The crate has no runtime dependencies, memory use is bounded per record, and decode never panics on arbitrary bytes. TCP reassembly, application protocols, live capture and writing files are not supported. A pcapng simple packet has no timestamp (0), UDP over IPv4 with a zero checksum reports None, and pcapng block bodies above the limit plus 64 KiB are rejected.
