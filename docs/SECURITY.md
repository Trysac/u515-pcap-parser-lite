# Security notes

## Threat model

`trysac-pcap-parser-lite` is a library without network access, and it reads only from the reader the caller provides.

Defended:

- **Malformed input**: `decode` checks every length before indexing and returns fewer decoded layers on short or inconsistent input; the test suite runs it on arbitrary bytes.
- **Oversized records**: a record that declares more than `max_packet_bytes` (262144 bytes by default) returns `CaptureError::PacketTooLarge` before the packet is allocated. pcapng block bodies are capped at that limit plus 64 KiB.
- **Truncated files**: a file cut inside a record returns `CaptureError::Truncated` rather than a shorter packet.
- **Interface flooding**: a pcapng section may declare at most 4096 interfaces.
- **Unsafe code**: the crate contains no `unsafe` code.

Not defended:

- **Total volume**: the limits apply per record. The number of packets read from one stream is not limited, so a very long capture is read to its end.
- **Denial of service through CPU use**: decoding and checksum verification run on every packet passed in; no time budget is applied.
- **Authenticity**: checksums only detect accidental corruption. They do not prove that a capture is genuine.
- **Interpretation of hostile traffic**: TCP and UDP fields are returned as captured; no reassembly or application-level validation is done.
- **Supply chain**: the crate depends only on the standard library at runtime; `proptest` is used only in tests. Lockfile and advisory checks are the responsibility of the consuming project.
