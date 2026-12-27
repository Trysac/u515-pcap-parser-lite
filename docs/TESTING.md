# Testing

## Running

```sh
cargo test --locked       # integration, property and doc tests
cargo clippy --all-targets --all-features -- -D warnings
```

## Policy

- Integration tests use only the public API and assert returned values, returned errors and their codes.
- Property tests with proptest check that `decode` never panics on arbitrary bytes and that a simple encoder's fields are decoded back.
- The usage example in the README is compiled and run as a doc test, because `src/lib.rs` includes the README as crate documentation.
- Tests use no network and no wall clock, and each test builds its own inputs.

## Tests that exist

- `tests/api.rs`: pcap detection of all four magic numbers and pcapng magic; unknown magic; in-order reading; snapped original length; link type mapping; truncation at every cut point of a pcap and a pcapng file; the 262144-byte limit and its configuration; short reads; I/O error propagation; error codes and messages; `if_tsresol` handling per interface; interface separation; simple packet and unknown blocks; defensive option parsing; section reset; structure errors; the pcapng size and interface-count limits.
- `tests/decode.rs`: the known IPv4 header checksum `0xb861` is accepted and a damaged header is rejected; TCP over IPv4 and IPv6 field decoding; VLAN tags; extension header handling; fragments; checksum verification; and proptest-based round trips with a test-module encoder.
- Doc test: the usage example in `README.md`.

There are no unit tests inside `src/`.

## Layout

Integration tests live in `tests/`, one file per area. Test fixtures are byte arrays written inside the test files.
