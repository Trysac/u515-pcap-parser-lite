# Project record

## Objective

Read pcap and pcapng captures without libpcap, and decode Ethernet, VLAN, IPv4, IPv6, TCP and UDP headers from borrowed bytes, so that inspecting a capture inside a test or a small service needs no libpcap or full protocol analyser.

## Scope

- In scope: the public API documented in [README.md](../README.md): `CaptureReader`, `Packet`, `LinkType`, `decode`, `Decoded`, `Transport`, `CaptureError`.
- Out of scope: live capture, writing files, TCP reassembly and application protocols.

## Timeline

| Date | Event                                                 |
| ---- | ----------------------------------------------------- |
| 2026 | Repository created from the factory utility template. |

## Effort metrics

Measured values only; a value that has not been measured stays 'pending measurement'.

| Metric                  | Value               |
| ----------------------- | ------------------- |
| Tokens (input / output) | 320991 / 131717     |
| Hours (human)           | pending measurement |
| Cost (USD)              | 0.8136              |
