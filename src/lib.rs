#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

mod error;
mod frame;
mod reader;

pub use error::CaptureError;
pub use frame::{Decoded, Ethernet, Ip, Ipv4Header, Ipv6Header, decode};
pub use frame::{TcpHeader, Transport, UdpHeader, Vlan};
pub use reader::{CaptureReader, DEFAULT_MAX_PACKET_BYTES, LinkType, Packet};
