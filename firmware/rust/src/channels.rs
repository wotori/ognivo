use alloc::boxed::Box;
use core::ffi::{c_char, c_int, CStr};
use gateway_core::serial::{Arbiter, Error};

use crate::port_access::port_claim;

extern "C" {
    fn esp_timer_get_time() -> i64;
    fn port_release(port: c_int);
}

const PORTS: [c_int; 2] = [1, 2];
type ChannelId = [u8; 36];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Channel {
    id: ChannelId,
    raw: bool,
}

// Один экземпляр на WSS-сессию. Все вызовы, включая уничтожение, идут из задачи relay.
pub struct Channels {
    ports: [Arbiter<Channel>; 2],
    port_limit: usize,
    chunk_limit: usize,
}

fn now() -> u64 {
    (unsafe { esp_timer_get_time() } / 1000) as u64
}

fn index(port: c_int) -> Option<usize> {
    PORTS.iter().position(|candidate| *candidate == port)
}

impl Channels {
    fn close(&mut self, index: usize) {
        if self.ports[index].release() {
            // Снятие того же FreeRTOS mutex, который захватила эта задача.
            unsafe { port_release(PORTS[index]) }
        }
    }

    fn expire(&mut self) {
        let now = now();
        for (port, lease) in PORTS.into_iter().zip(&mut self.ports) {
            if lease.expire(now) {
                unsafe { port_release(port) }
            }
        }
    }

    fn find(&self, id: ChannelId) -> Option<usize> {
        self.ports
            .iter()
            .position(|port| port.owner().is_some_and(|channel| channel.id == id))
    }
}

impl Drop for Channels {
    fn drop(&mut self) {
        for index in 0..self.ports.len() {
            self.close(index);
        }
    }
}

#[no_mangle]
extern "C" fn ognivo_channels_new(port_limit: usize, chunk_limit: usize) -> *mut Channels {
    Box::into_raw(Box::new(Channels {
        ports: Default::default(),
        port_limit: port_limit.min(PORTS.len()),
        chunk_limit: chunk_limit.min(4096),
    }))
}

// C передаёт действительный указатель, полученный от ognivo_channels_new. Вызовы
// синхронны, строки завершены нулём, а выходные буферы принадлежат вызывающему коду.
#[no_mangle]
unsafe extern "C" fn ognivo_channels_free(channels: *mut Channels) {
    drop(Box::from_raw(channels));
}

#[no_mangle]
unsafe extern "C" fn ognivo_channels_expire(channels: &mut Channels) {
    channels.expire();
}

#[no_mangle]
unsafe extern "C" fn ognivo_channel_find(channels: &mut Channels, id: *const c_char) -> c_int {
    channels.expire();
    let Ok(id) = CStr::from_ptr(id).to_bytes().try_into() else {
        return 0;
    };
    channels.find(id).map_or(0, |index| PORTS[index])
}

#[no_mangle]
unsafe extern "C" fn ognivo_channel_open(
    channels: &mut Channels,
    port: c_int,
    id: *const c_char,
    raw: bool,
    ttl_ms: u32,
) -> bool {
    channels.expire();
    let Some(index) = index(port) else {
        return false;
    };
    let Ok(id) = CStr::from_ptr(id).to_bytes().try_into() else {
        return false;
    };
    let active = channels
        .ports
        .iter()
        .filter(|lease| lease.owner().is_some())
        .count();
    if active >= channels.port_limit
        || channels.find(id).is_some()
        || channels.ports[index].owner().is_some()
        || port_claim(port, 50) == 0
    {
        return false;
    }
    if channels.ports[index]
        .acquire(Channel { id, raw }, now(), ttl_ms)
        .is_err()
    {
        port_release(port);
        return false;
    }
    true
}

#[no_mangle]
unsafe extern "C" fn ognivo_channel_close(channels: &mut Channels, port: c_int) {
    if let Some(index) = index(port) {
        channels.close(index);
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_channel_raw_capacity(channels: &mut Channels, port: c_int) -> usize {
    channels.expire();
    match index(port).and_then(|index| channels.ports[index].owner()) {
        Some(channel) if channel.raw => channels.chunk_limit,
        _ => 0,
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_channel_incoming(
    channels: &mut Channels,
    port: c_int,
    raw: bool,
    sequence: u64,
    size: usize,
) -> c_int {
    let Some(index) = index(port) else { return 1 };
    let arbiter = &mut channels.ports[index];
    let Some(channel) = arbiter.owner() else {
        return 1;
    };
    if channel.raw != raw {
        return 1;
    }
    let size = if size > channels.chunk_limit { 0 } else { size };
    match arbiter.accept(channel, now(), sequence, size) {
        Ok(()) => 0,
        Err(error) => {
            if arbiter.owner().is_none() {
                port_release(port);
            }
            match error {
                Error::Sequence => 2,
                Error::Bounds => 3,
                _ => 1,
            }
        }
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_channel_outgoing(
    channels: &mut Channels,
    port: c_int,
    id: *mut ChannelId,
    sequence: &mut u64,
) -> bool {
    channels.expire();
    let Some(index) = index(port) else {
        return false;
    };
    let lease = &mut channels.ports[index];
    let Some(channel) = lease.owner() else {
        return false;
    };
    let Some(next) = lease.next_outgoing_seq() else {
        return false;
    };
    *id = channel.id;
    *sequence = next;
    true
}
