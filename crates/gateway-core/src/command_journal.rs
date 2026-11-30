use alloc::{vec, vec::Vec};

pub const SLOTS: usize = 16;
pub const MAX_RESULT: usize = 3072;
const MAGIC: &[u8; 4] = b"OGJ1";
const HEADER: usize = 4 + 36 + 32 + 8;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    Storage,
    Record,
}

pub trait Store {
    fn read(&mut self, slot: usize, out: &mut [u8]) -> Result<Option<usize>, Error>;
    fn write(&mut self, slot: usize, record: &[u8]) -> Result<(), Error>;
}

#[derive(Clone, Copy)]
pub struct Request {
    id: [u8; 36],
    fingerprint: [u8; 32],
    expires: i64,
}

impl Request {
    pub fn new(id: &str, fingerprint: [u8; 32], expires: i64) -> Option<Self> {
        if !gateway_protocol::wss::uuid(id) {
            return None;
        }
        Some(Self {
            id: id.as_bytes().try_into().ok()?,
            fingerprint,
            expires,
        })
    }

    fn read(record: &[u8]) -> Result<Self, Error> {
        let header = record.get(..HEADER).ok_or(Error::Record)?;
        if &header[..4] != MAGIC {
            return Err(Error::Record);
        }
        let id = core::str::from_utf8(&header[4..40]).map_err(|_| Error::Record)?;
        let fingerprint = header[40..72].try_into().map_err(|_| Error::Record)?;
        let expires = i64::from_le_bytes(header[72..80].try_into().map_err(|_| Error::Record)?);
        Self::new(id, fingerprint, expires).ok_or(Error::Record)
    }

    fn encode(&self, result: &[u8]) -> Vec<u8> {
        let mut record = Vec::with_capacity(HEADER + result.len());
        record.extend_from_slice(MAGIC);
        record.extend_from_slice(&self.id);
        record.extend_from_slice(&self.fingerprint);
        record.extend_from_slice(&self.expires.to_le_bytes());
        record.extend_from_slice(result);
        record
    }
}

pub enum Decision {
    Execute(Reservation),
    Replay(Vec<u8>),
    Interrupted,
    Conflict,
    Busy,
    Expired,
}

pub struct Reservation {
    slot: usize,
    request: Request,
}

impl Reservation {
    pub fn finish(self, store: &mut impl Store, result: &[u8]) -> Result<(), Error> {
        if result.is_empty() || result.len() > MAX_RESULT {
            return Err(Error::Record);
        }
        store.write(self.slot, &self.request.encode(result))
    }
}

pub fn reserve(store: &mut impl Store, request: Request, now: i64) -> Result<Decision, Error> {
    if !gateway_protocol::deadline::is_live(request.expires, now) {
        return Ok(Decision::Expired);
    }
    let mut scratch = vec![0; HEADER + MAX_RESULT];
    let mut free = None;
    for slot in 0..SLOTS {
        let Some(length) = store.read(slot, &mut scratch)? else {
            free.get_or_insert(slot);
            continue;
        };
        let record = scratch.get(..length).ok_or(Error::Record)?;
        let previous = Request::read(record)?;
        if previous.expires <= now {
            free.get_or_insert(slot);
        } else if previous.id == request.id {
            if previous.fingerprint != request.fingerprint || previous.expires != request.expires {
                return Ok(Decision::Conflict);
            }
            let result = &record[HEADER..];
            return Ok(if result.is_empty() {
                Decision::Interrupted
            } else {
                Decision::Replay(result.to_vec())
            });
        }
    }
    let Some(slot) = free else {
        return Ok(Decision::Busy);
    };
    store.write(slot, &request.encode(&[]))?;
    Ok(Decision::Execute(Reservation { slot, request }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[derive(Default)]
    struct Memory {
        slots: [Option<Vec<u8>>; SLOTS],
        fail: bool,
    }

    impl Store for Memory {
        fn read(&mut self, slot: usize, out: &mut [u8]) -> Result<Option<usize>, Error> {
            Ok(self.slots[slot].as_ref().map(|record| {
                out[..record.len()].copy_from_slice(record);
                record.len()
            }))
        }

        fn write(&mut self, slot: usize, record: &[u8]) -> Result<(), Error> {
            if self.fail {
                return Err(Error::Storage);
            }
            self.slots[slot] = Some(record.to_vec());
            Ok(())
        }
    }

    fn request(n: usize, fingerprint: u8, expires: i64) -> Request {
        Request::new(
            &format!("00000000-0000-4000-8000-{n:012x}"),
            [fingerprint; 32],
            expires,
        )
        .unwrap()
    }

    #[test]
    fn survives_restarts_before_and_after_the_result_commit() {
        let mut store = Memory::default();
        let job = request(1, 1, 20);
        let Decision::Execute(reserved) = reserve(&mut store, job, 5).unwrap() else {
            panic!("new command must have a committed reservation");
        };
        assert!(matches!(
            reserve(&mut store, job, 6),
            Ok(Decision::Interrupted)
        ));
        store.fail = true;
        assert_eq!(reserved.finish(&mut store, b"result"), Err(Error::Storage));

        let mut restarted = Memory {
            slots: store.slots,
            fail: false,
        };
        assert!(matches!(
            reserve(&mut restarted, job, 7),
            Ok(Decision::Interrupted)
        ));
        assert!(matches!(
            reserve(&mut restarted, request(1, 2, 20), 7),
            Ok(Decision::Conflict)
        ));
        assert!(matches!(
            reserve(&mut restarted, request(1, 1, 21), 7),
            Ok(Decision::Conflict)
        ));

        let job = request(2, 1, 20);
        let Decision::Execute(reserved) = reserve(&mut restarted, job, 5).unwrap() else {
            panic!("new command expected");
        };
        reserved.finish(&mut restarted, b"result").unwrap();
        let mut restarted = Memory {
            slots: restarted.slots,
            fail: false,
        };
        assert!(
            matches!(reserve(&mut restarted, job, 8), Ok(Decision::Replay(result)) if result == b"result")
        );
    }

    #[test]
    fn protects_all_live_entries_and_fails_closed_on_storage_errors() {
        let mut store = Memory {
            fail: true,
            ..Memory::default()
        };
        assert!(matches!(
            reserve(&mut store, request(1, 1, 20), 5),
            Err(Error::Storage)
        ));
        store.fail = false;
        for n in 0..SLOTS {
            assert!(matches!(
                reserve(&mut store, request(n, 1, 20), 5),
                Ok(Decision::Execute(_))
            ));
        }
        assert!(matches!(
            reserve(&mut store, request(SLOTS, 1, 100), 19),
            Ok(Decision::Busy)
        ));
        assert!(matches!(
            reserve(&mut store, request(1, 1, 20), 20),
            Ok(Decision::Expired)
        ));
        assert!(matches!(
            reserve(&mut store, request(SLOTS, 1, 100), 20),
            Ok(Decision::Execute(_))
        ));
        store.slots[1] = Some(b"damaged".to_vec());
        assert!(matches!(
            reserve(&mut store, request(SLOTS + 1, 1, 100), 20),
            Err(Error::Record)
        ));
    }
}
