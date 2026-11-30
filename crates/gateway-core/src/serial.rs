//! Independent leases. Callers serialize access to each instance.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub session: u64,
    pub channel: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Busy,
    Expired,
    Sequence,
    Bounds,
}

#[derive(Clone, Copy)]
struct Lease {
    owner: Owner,
    end_ms: u64,
    next_seq: u64,
}

#[derive(Default)]
pub struct Arbiter {
    lease: Option<Lease>,
}

impl Arbiter {
    pub fn acquire(&mut self, owner: Owner, now: u64, ttl_ms: u32) -> Result<(), Error> {
        if ttl_ms == 0 || ttl_ms > 60_000 {
            return Err(Error::Bounds);
        }
        if self.lease.is_some_and(|lease| now < lease.end_ms) {
            return Err(Error::Busy);
        }
        self.lease = Some(Lease {
            owner,
            end_ms: now.saturating_add(ttl_ms.into()),
            next_seq: 0,
        });
        Ok(())
    }
    pub fn accept(&mut self, owner: Owner, now: u64, seq: u64, size: usize) -> Result<(), Error> {
        let lease = self.lease.as_mut().ok_or(Error::Expired)?;
        if lease.owner != owner {
            return Err(Error::Busy);
        }
        if now >= lease.end_ms {
            self.lease = None;
            return Err(Error::Expired);
        }
        if size == 0 || size > 4096 {
            self.lease = None;
            return Err(Error::Bounds);
        }
        if seq != lease.next_seq || seq == u64::MAX {
            self.lease = None;
            return Err(Error::Sequence);
        }
        lease.next_seq += 1;
        Ok(())
    }
    pub fn disconnect(&mut self, session: u64) {
        if self
            .lease
            .is_some_and(|lease| lease.owner.session == session)
        {
            self.lease = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Owner = Owner {
        session: 10,
        channel: 1,
    };
    const B: Owner = Owner {
        session: 11,
        channel: 1,
    };
    #[test]
    fn ports_are_independent_and_fenced() {
        let (mut one, mut two) = (Arbiter::default(), Arbiter::default());
        one.acquire(A, 0, 20).unwrap();
        two.acquire(B, 0, 20).unwrap();
        assert_eq!(one.acquire(B, 19, 20), Err(Error::Busy));
        one.accept(A, 1, 0, 10).unwrap();
        assert_eq!(one.accept(A, 2, 0, 10), Err(Error::Sequence));
        one.acquire(B, 3, 20).unwrap();
        one.disconnect(A.session);
        one.accept(B, 4, 0, 1).unwrap();
        assert_eq!(two.accept(B, 20, 0, 1), Err(Error::Expired));
        one.disconnect(B.session);
        assert_eq!(one.accept(B, 5, 1, 1), Err(Error::Expired));
    }
}
