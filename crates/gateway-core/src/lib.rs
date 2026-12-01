#![no_std]
extern crate alloc;
pub mod command_journal;
pub mod config;
pub mod connection;
pub mod dry_contacts;
pub mod maintenance;
pub mod mirror;
pub mod modbus_access;

pub use gateway_protocol::MODEL;
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Port {
    Rs232,
    Rs485,
}
pub mod diagnostics;
pub mod ota;
pub mod packetizer;
pub mod serial;
pub mod service;
pub mod settings_schedule;
pub mod telemetry;
pub mod web_access;
