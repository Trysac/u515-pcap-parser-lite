# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add `CaptureReader` for pcap and pcapng captures and `decode` for Ethernet, VLAN, IPv4, IPv6, TCP and UDP headers with checksum verification, without libpcap or runtime dependencies.
- Initial project structure from the factory utility template.
