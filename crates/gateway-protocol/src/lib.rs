#![no_std]
extern crate alloc;

pub const MODEL: &str = "ognivo-puls-g1";
pub const PROTOCOL_VERSION: u8 = 1;
pub mod deadline;
pub mod manifest;
pub mod modbus;
pub mod service_dns;
pub mod time_bootstrap;
pub mod write;
pub mod wss;
