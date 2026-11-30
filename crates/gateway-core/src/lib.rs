#![no_std]
extern crate alloc;
pub mod config;

pub use gateway_protocol::MODEL;
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Port {
    Rs232,
    Rs485,
}
pub mod serial;
