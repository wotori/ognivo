use alloc::{ffi::CString, vec::Vec};
use core::{
    ffi::{c_char, c_int, c_void, CStr},
    ptr,
};
use gateway_protocol::wss::{Frame, WireError, SUBPROTOCOL};

use super::now;
use crate::uplink::Uplink;

const CONNECT_WAIT_MS: u32 = 5_000;
const SEND_WAIT_MS: u32 = 3_000;
const OP_CONTINUATION: c_int = 0;
const OP_TEXT: c_int = 1;
const CONNECT_PATH: &CStr = c"/device/v1/connect";

#[repr(C)]
pub(super) struct Transport {
    tls: *mut c_void,
    websocket: *mut c_void,
}

extern "C" {
    fn relay_connect(
        host: *const c_char,
        port: u16,
        path: *const c_char,
        protocol: *const c_char,
        wait: u32,
        credential: *const c_void,
        uplink: Uplink,
        out: &mut Transport,
    ) -> bool;
    fn relay_close(connection: &mut Transport);
    fn relay_probe_start(
        host: *const c_char,
        port: u16,
        path: *const c_char,
        protocol: *const c_char,
        wait: u32,
    ) -> bool;
    fn relay_probe_status() -> c_int;
    fn relay_send_text(ws: *mut c_void, data: *const u8, len: usize, wait_ms: u32) -> bool;
    fn esp_transport_poll_read(ws: *mut c_void, timeout_ms: c_int) -> c_int;
    fn esp_transport_read(ws: *mut c_void, data: *mut u8, len: c_int, wait_ms: c_int) -> c_int;
    fn esp_transport_ws_get_read_opcode(ws: *mut c_void) -> c_int;
    fn esp_transport_ws_get_read_payload_len(ws: *mut c_void) -> c_int;
    fn esp_transport_ws_get_fin_flag(ws: *mut c_void) -> bool;
}

impl Transport {
    pub fn connect(
        host: &CStr,
        port: u16,
        credential: *const c_void,
        uplink: Uplink,
    ) -> Option<Self> {
        let protocol = CString::new(SUBPROTOCOL).ok()?;
        let mut connection = Self {
            tls: ptr::null_mut(),
            websocket: ptr::null_mut(),
        };
        let ok = unsafe {
            relay_connect(
                host.as_ptr(),
                port,
                CONNECT_PATH.as_ptr(),
                protocol.as_ptr(),
                CONNECT_WAIT_MS,
                credential,
                uplink,
                &mut connection,
            )
        };
        if !ok {
            return None;
        }
        Some(connection)
    }

    pub fn poll(&self, wait_ms: c_int) -> c_int {
        unsafe { esp_transport_poll_read(self.websocket, wait_ms) }
    }

    fn read(&self, buffer: &mut [u8], wait_ms: c_int) -> c_int {
        unsafe {
            esp_transport_read(
                self.websocket,
                buffer.as_mut_ptr(),
                buffer.len() as c_int,
                wait_ms,
            )
        }
    }

    fn metadata(&self) -> Fragment {
        unsafe {
            Fragment {
                opcode: esp_transport_ws_get_read_opcode(self.websocket),
                length: esp_transport_ws_get_read_payload_len(self.websocket),
                final_frame: esp_transport_ws_get_fin_flag(self.websocket),
            }
        }
    }

    pub fn send(&self, packet: Result<Vec<u8>, WireError>) -> bool {
        packet.is_ok_and(|packet| unsafe {
            relay_send_text(self.websocket, packet.as_ptr(), packet.len(), SEND_WAIT_MS)
        })
    }

    pub fn receive<'a>(
        &self,
        buffer: &'a mut [u8],
        limit: usize,
        until: i64,
    ) -> Result<Frame<'a>, WireError> {
        let allowed = buffer.get_mut(..limit).ok_or(WireError::Size)?;
        let count = receive_message(
            allowed,
            until,
            now,
            |ms| self.poll(ms),
            |out, ms| self.read(out, ms),
            || self.metadata(),
        )?;
        Frame::decode(&allowed[..count], limit)
    }
}

pub(super) fn probe_ethernet(host: &CStr, port: u16) -> bool {
    CString::new(SUBPROTOCOL).is_ok_and(|protocol| unsafe {
        relay_probe_start(
            host.as_ptr(),
            port,
            CONNECT_PATH.as_ptr(),
            protocol.as_ptr(),
            CONNECT_WAIT_MS,
        )
    })
}

pub(super) fn ethernet_probe_status() -> Option<bool> {
    match unsafe { relay_probe_status() } {
        0 => None,
        1 => Some(true),
        _ => Some(false),
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        unsafe { relay_close(self) }
    }
}

#[derive(Clone, Copy)]
struct Fragment {
    opcode: c_int,
    length: c_int,
    final_frame: bool,
}

fn receive_message(
    buffer: &mut [u8],
    until: i64,
    mut clock: impl FnMut() -> i64,
    mut poll: impl FnMut(c_int) -> c_int,
    mut read: impl FnMut(&mut [u8], c_int) -> c_int,
    mut metadata: impl FnMut() -> Fragment,
) -> Result<usize, WireError> {
    let mut used = 0;
    let mut expected = OP_TEXT;
    while clock() < until && used < buffer.len() {
        match poll(100) {
            n if n < 0 => return Err(WireError::Envelope),
            0 => continue,
            _ => (),
        }
        let received =
            usize::try_from(read(&mut buffer[used..], 1_500)).map_err(|_| WireError::Envelope)?;
        if received == 0 {
            continue;
        }
        let fragment = metadata();
        if fragment.opcode != expected {
            return Err(WireError::Envelope);
        }
        let length = usize::try_from(fragment.length).map_err(|_| WireError::Size)?;
        if length < received || length > buffer.len() - used {
            return Err(WireError::Size);
        }
        let end = used + length;
        used += received;
        while used < end && clock() < until {
            let count = usize::try_from(read(&mut buffer[used..end], 1_000))
                .map_err(|_| WireError::Envelope)?;
            if count == 0 || count > end - used {
                return Err(WireError::Size);
            }
            used += count;
        }
        if used != end {
            return Err(WireError::Envelope);
        }
        if fragment.final_frame {
            return if buffer[..used].contains(&0) {
                Err(WireError::Envelope)
            } else {
                Ok(used)
            };
        }
        expected = OP_CONTINUATION;
    }
    Err(WireError::Envelope)
}

#[cfg(test)]
mod tests {
    use super::{receive_message, Fragment, WireError, OP_CONTINUATION, OP_TEXT};

    #[test]
    fn assembles_fragments_and_partial_sdk_reads() {
        let mut buffer = [0; 4];
        let mut chunks = [b"a".as_slice(), b"b", b"cd"].into_iter();
        let mut fragments = [
            Fragment {
                opcode: OP_TEXT,
                length: 2,
                final_frame: false,
            },
            Fragment {
                opcode: OP_CONTINUATION,
                length: 2,
                final_frame: true,
            },
        ]
        .into_iter();
        let count = receive_message(
            &mut buffer,
            1,
            || 0,
            |_| 1,
            |out, _| {
                let chunk = chunks.next().unwrap();
                out[..chunk.len()].copy_from_slice(chunk);
                chunk.len() as i32
            },
            || fragments.next().unwrap(),
        )
        .unwrap();
        assert_eq!(count, buffer.len());
        assert_eq!(&buffer, b"abcd");
    }

    #[test]
    fn rejects_invalid_opcode_oversize_and_embedded_nul() {
        for (opcode, length, expected) in [
            (OP_CONTINUATION, 1, WireError::Envelope),
            (OP_TEXT, 2, WireError::Size),
            (OP_TEXT, 1, WireError::Envelope),
        ] {
            let result = receive_message(
                &mut [0],
                1,
                || 0,
                |_| 1,
                |_, _| 1,
                || Fragment {
                    opcode,
                    length,
                    final_frame: true,
                },
            );
            assert_eq!(result, Err(expected));
        }
    }
}
