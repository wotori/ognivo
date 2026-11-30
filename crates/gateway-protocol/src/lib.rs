#![no_std]

pub const MODEL: &str = "ognivo-puls-g1";
pub const PROTOCOL_VERSION: u8 = 1;
pub mod modbus;
pub mod write;
pub mod wss;
