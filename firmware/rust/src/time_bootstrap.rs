use crate::{
    crypto, identity,
    tcp::{self, Socket},
    uplink::Uplink,
};
use core::ffi::{c_char, CStr};
use gateway_protocol::time_bootstrap as wire;

extern "C" {
    fn identity_time_port() -> *const c_char;
    fn identity_time_key() -> *const c_char;
    fn service_random(out: *mut u8, length: usize) -> bool;
}

pub struct Source {
    port: u16,
    key: &'static CStr,
}

impl Source {
    pub fn factory() -> Option<Self> {
        // Both strings live in the provisioned identity, loaded before startup.
        let port = unsafe { CStr::from_ptr(identity_time_port()) }
            .to_str()
            .ok()?
            .parse()
            .ok()?;
        let key = unsafe { CStr::from_ptr(identity_time_key()) };
        (port != 0 && !key.is_empty()).then_some(Self { port, key })
    }

    pub fn synchronize(&self, host: &CStr, server_position: u8, uplink: Uplink) -> Option<()> {
        let socket = Socket::connect_on(host, self.port, uplink)?;
        let mut nonce = [0; wire::NONCE_SIZE];
        if !unsafe { service_random(nonce.as_mut_ptr(), nonce.len()) } {
            return None;
        }
        let request = wire::request(&nonce);
        let mut response = [0; wire::RESPONSE_SIZE];
        let started = tcp::now();
        if !socket.send_all(&request) || !socket.receive_exact(&mut response) {
            return None;
        }
        let utc = wire::verify(
            &request,
            &response,
            tcp::now().saturating_sub(started),
            |data, signature| crypto::verify_p256(self.key, data, signature),
        )?;
        if tcp::now().saturating_sub(started) > wire::MAX_ELAPSED_US {
            return None;
        }
        identity::bootstrap_clock(utc, server_position).then_some(())
    }
}
