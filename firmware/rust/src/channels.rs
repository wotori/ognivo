use alloc::{string::String, vec::Vec};
use core::ffi::c_int;
use gateway_core::serial::{Arbiter, Error};
use gateway_protocol::wss::{
    self,
    serial::{self, Channel, Command, Data, ErrorBody, Mode, Open, ResultBody, ResultState},
    Port, WireError,
};

use crate::{modbus, port_access, serial_io, settings::settings_port_mode};

extern "C" {
    fn esp_timer_get_time() -> i64;
    fn port_release(port: c_int);
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    id: [u8; 36],
    mode: Mode,
}

pub enum Reply<'a> {
    Opened(Channel<'a>),
    Closed(Channel<'a>),
    Result {
        channel_id: &'a str,
        status: ResultState,
        data: Option<String>,
    },
    Error(ErrorBody<'static>),
}

impl Reply<'_> {
    pub fn encode(
        &self,
        id: &str,
        session: &str,
        reply_to: &str,
        limit: usize,
    ) -> Result<alloc::vec::Vec<u8>, WireError> {
        let sid = Some(session);
        let reply = Some(reply_to);
        match self {
            Self::Opened(body) => wss::encode("serial.opened", id, sid, reply, body, limit),
            Self::Closed(body) => wss::encode("serial.closed", id, sid, reply, body, limit),
            Self::Result {
                channel_id,
                status,
                data,
            } => wss::encode(
                "serial.result",
                id,
                sid,
                reply,
                ResultBody {
                    channel_id,
                    status: *status,
                    data_b64: data.as_deref(),
                },
                limit,
            ),
            Self::Error(body) => wss::encode("error", id, sid, reply, body, limit),
        }
    }
}

pub enum Sample {
    Data {
        channel: [u8; 36],
        seq: u32,
        data: String,
    },
    Interrupted([u8; 36]),
}

impl Sample {
    pub fn encode(
        &self,
        id: &str,
        session: &str,
        limit: usize,
    ) -> Result<alloc::vec::Vec<u8>, WireError> {
        let channel = match self {
            Self::Data { channel, .. } | Self::Interrupted(channel) => channel,
        };
        let channel_id = core::str::from_utf8(channel).map_err(|_| WireError::Payload)?;
        match self {
            Self::Data { seq, data, .. } => wss::encode(
                "serial.data",
                id,
                Some(session),
                None,
                Data {
                    channel_id,
                    seq: *seq,
                    data_b64: data,
                    profile_id: None,
                },
                limit,
            ),
            Self::Interrupted(_) => wss::encode(
                "serial.interrupted",
                id,
                Some(session),
                None,
                Channel { channel_id },
                limit,
            ),
        }
    }
}

// A session owns the two lease slots and the FreeRTOS mutexes acquired by its task.
pub struct Channels {
    ports: [Arbiter<Owner>; 2],
    port_limit: usize,
    chunk_limit: usize,
}

fn now() -> u64 {
    (unsafe { esp_timer_get_time() } / 1000) as u64
}

fn port(index: usize) -> c_int {
    index as c_int + 1
}

fn write(index: usize, data: &[u8]) -> bool {
    serial_io::write(port(index), data)
}

impl Channels {
    pub fn new(port_limit: usize, chunk_limit: usize) -> Self {
        Self {
            ports: Default::default(),
            port_limit: port_limit.min(2),
            chunk_limit: chunk_limit.min(wss::MAX_CHUNK_BYTES),
        }
    }

    pub fn is_idle(&self) -> bool {
        self.ports.iter().all(|port| port.owner().is_none())
    }

    fn close(&mut self, index: usize) {
        if self.ports[index].release() {
            unsafe { port_release(port(index)) };
        }
    }

    pub fn expire(&mut self) {
        if port_access::maintenance_pending() {
            for index in 0..self.ports.len() {
                self.close(index);
            }
            return;
        }
        let now = now();
        for (index, lease) in self.ports.iter_mut().enumerate() {
            if lease.expire(now) {
                unsafe { port_release(port(index)) };
            }
        }
    }

    fn find(&self, id: &str) -> Option<usize> {
        self.ports
            .iter()
            .position(|lease| lease.owner().is_some_and(|owner| owner.id == id.as_bytes()))
    }

    fn open(&mut self, cmd: &Open<'_>) -> Result<(), &'static str> {
        let index = match cmd.port_id {
            Port::Rs232 => 0,
            Port::Rs485 => 1,
        };
        let id = cmd
            .channel_id
            .as_bytes()
            .try_into()
            .map_err(|_| "invalid_channel")?;
        let active = self
            .ports
            .iter()
            .filter(|lease| lease.owner().is_some())
            .count();
        if active >= self.port_limit
            || self.find(cmd.channel_id).is_some()
            || self.ports[index].owner().is_some()
            || !port_access::claim(port(index), 50)
        {
            return Err("busy");
        }
        let owner = Owner { id, mode: cmd.mode };
        if self.ports[index]
            .acquire(owner, now(), cmd.lease_ms)
            .is_err()
        {
            unsafe { port_release(port(index)) };
            return Err("busy");
        }
        let configured = settings_port_mode(port(index));
        let expected = if cmd.mode == Mode::Raw || index == 0 {
            1
        } else {
            2
        };
        if configured != expected || !serial_io::flush(port(index)) {
            self.close(index);
            return Err("channel_unavailable");
        }
        Ok(())
    }

    fn incoming(
        &mut self,
        index: usize,
        mode: Mode,
        seq: u32,
        size: usize,
    ) -> Result<(), &'static str> {
        let lease = &mut self.ports[index];
        let owner = lease
            .owner()
            .filter(|owner| owner.mode == mode)
            .ok_or("channel_unavailable")?;
        let size = if size > self.chunk_limit { 0 } else { size };
        match lease.accept(owner, now(), seq.into(), size) {
            Ok(()) => Ok(()),
            Err(error) => {
                if lease.owner().is_none() {
                    unsafe { port_release(port(index)) };
                }
                Err(match error {
                    Error::Sequence => "sequence",
                    Error::Bounds => "invalid_data",
                    _ => "channel_unavailable",
                })
            }
        }
    }

    fn send_raw(&mut self, index: usize, data: &Data<'_>) -> Result<(), &'static str> {
        if !self.ports[index]
            .owner()
            .is_some_and(|owner| owner.mode == Mode::Raw)
        {
            return Err("channel_unavailable");
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.chunk_limit)
            .map_err(|_| "busy")?;
        bytes.resize(self.chunk_limit, 0);
        let count = data.decode(&mut bytes).unwrap_or(0);
        self.incoming(index, Mode::Raw, data.seq, count)?;
        if !write(index, &bytes[..count]) {
            self.close(index);
            return Err("unknown_outcome");
        }
        Ok(())
    }

    fn exchange(&mut self, index: usize, data: &Data<'_>) -> Result<Option<String>, &'static str> {
        let mut bytes = [0; 256];
        let count = data.decode(&mut bytes).unwrap_or(0);
        self.incoming(index, Mode::Exchange, data.seq, count)?;
        let bytes = &bytes[..count];
        let mut response = [0; 256];
        let count = match (index, data.profile_id) {
            (1, Some("modbus.read")) => {
                let request = modbus::permitted_read(bytes).ok_or("profile_denied")?;
                match modbus::read_rtu(&request, &mut response) {
                    Ok(count) => count,
                    Err(serial_io::RtuError::Unavailable) => return Err("port_unavailable"),
                    Err(serial_io::RtuError::UnknownOutcome) => 0,
                }
            }
            (0, Some("rs232.idle")) => {
                match serial_io::exchange_idle(port(index), bytes, &mut response) {
                    Some(count) => count,
                    None => {
                        self.close(index);
                        0
                    }
                }
            }
            _ => return Err("profile_denied"),
        };
        Ok(serial::encode_data(&response[..count]))
    }

    fn command<'a>(&mut self, cmd: Command<'a>) -> Result<Reply<'a>, &'static str> {
        match cmd {
            Command::Open(open) => {
                self.open(&open)?;
                Ok(Reply::Opened(Channel {
                    channel_id: open.channel_id,
                }))
            }
            Command::Close(channel) => {
                let index = self.find(channel.channel_id).ok_or("expired")?;
                self.close(index);
                Ok(Reply::Closed(channel))
            }
            Command::Write(data) => {
                let index = self.find(data.channel_id).ok_or("expired")?;
                self.send_raw(index, &data)?;
                Ok(Reply::Result {
                    channel_id: data.channel_id,
                    status: ResultState::Ok,
                    data: None,
                })
            }
            Command::Exchange(data) => {
                let index = self.find(data.channel_id).ok_or("expired")?;
                let response = self.exchange(index, &data)?;
                let status = if response.is_some() {
                    ResultState::Ok
                } else {
                    ResultState::UnknownOutcome
                };
                Ok(Reply::Result {
                    channel_id: data.channel_id,
                    status,
                    data: response,
                })
            }
        }
    }

    pub fn handle<'a>(&mut self, cmd: Command<'a>) -> Reply<'a> {
        self.expire();
        self.command(cmd)
            .unwrap_or_else(|code| Reply::Error(ErrorBody { code }))
    }

    pub fn sample(&mut self, index: usize) -> Option<Sample> {
        self.expire();
        let channel = self.ports[index]
            .owner()
            .filter(|owner| owner.mode == Mode::Raw)?;
        let mut buffer = [0; 512];
        let capacity = self.chunk_limit.min(buffer.len());
        let Some(count) = serial_io::read(port(index), &mut buffer[..capacity], 0) else {
            self.close(index);
            return Some(Sample::Interrupted(channel.id));
        };
        self.expire();
        let data = serial::encode_data(&buffer[..count])?;
        let seq = self.ports[index]
            .next_outgoing_seq()
            .and_then(|seq| u32::try_from(seq).ok());
        match seq {
            Some(seq) if seq != u32::MAX => Some(Sample::Data {
                channel: channel.id,
                seq,
                data,
            }),
            _ => {
                self.close(index);
                None
            }
        }
    }
}

impl Drop for Channels {
    fn drop(&mut self) {
        for index in 0..self.ports.len() {
            self.close(index);
        }
    }
}
