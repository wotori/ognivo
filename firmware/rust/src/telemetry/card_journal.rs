use super::{Record, RECORD_BYTES};

pub(super) const BLOCK_BYTES: usize = 512;
pub(super) const CAPACITY: u32 = 32_768;
const RESERVED_ERRORS: u32 = 128;
const TAG_BYTES: usize = 32;
const TAG_OFFSET: usize = BLOCK_BYTES - TAG_BYTES;
const META: &[u8; 8] = b"OGSDHDR1";
const DATA: &[u8; 8] = b"OGSDSMP1";

pub(super) type Block = [u8; BLOCK_BYTES];

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Io,
    Format,
    Damaged,
    Full,
}

pub(super) trait Medium {
    fn read(&mut self, block: u32, out: &mut Block) -> Result<(), Error>;
    /// Returns success after the data and filesystem metadata are synchronized.
    fn write(&mut self, block: u32, data: &Block) -> Result<(), Error>;
    fn tag(&mut self, bytes: &[u8]) -> Option<[u8; TAG_BYTES]>;
}

#[derive(Clone, Copy)]
pub(super) struct Journal {
    identifier: [u8; 16],
    sequence: u64,
    head: u64,
    tail: u64,
}

impl Journal {
    pub(super) fn open(
        medium: &mut impl Medium,
        size: usize,
        identifier: impl FnOnce() -> [u8; 16],
    ) -> Result<Self, Error> {
        if size == 0 {
            let journal = Self {
                identifier: identifier(),
                sequence: 1,
                head: 0,
                tail: 0,
            };
            journal.write_header(medium)?;
            medium.write(1, &[0; BLOCK_BYTES])?;
            return Ok(journal);
        }
        if !(BLOCK_BYTES..=(CAPACITY as usize + 2) * BLOCK_BYTES).contains(&size) {
            return Err(Error::Format);
        }
        let mut latest: Option<Self> = None;
        for index in 0..(size / BLOCK_BYTES).min(2) {
            let mut block = [0; BLOCK_BYTES];
            medium.read(index as u32, &mut block)?;
            if block.starts_with(META) && verify(medium, &block)? {
                let journal = Self {
                    identifier: block[8..24].try_into().unwrap(),
                    sequence: number(&block[24..32]),
                    head: number(&block[32..40]),
                    tail: number(&block[40..48]),
                };
                if !journal.valid_at(index as u32, size) {
                    continue;
                }
                if let Some(previous) = latest {
                    if previous.identifier != journal.identifier {
                        return Err(Error::Format);
                    }
                    if previous.sequence > journal.sequence {
                        continue;
                    }
                }
                latest = Some(journal);
            }
        }
        let journal = latest.ok_or(Error::Format)?;
        if size < 2 * BLOCK_BYTES {
            // A power cut can leave only the initial empty header.
            medium.write(1, &[0; BLOCK_BYTES])?;
        }
        Ok(journal)
    }

    fn valid_at(&self, index: u32, size: usize) -> bool {
        let Some(used) = self.tail.checked_sub(self.head) else {
            return false;
        };
        if used > u64::from(CAPACITY) || self.sequence == 0 || self.header_index() != index {
            return false;
        }
        let data_blocks = self.tail.min(u64::from(CAPACITY));
        data_blocks == 0 || (data_blocks as usize + 2) * BLOCK_BYTES <= size
    }

    fn header_index(&self) -> u32 {
        ((self.sequence - 1) % 2) as u32
    }

    fn write_header(&self, medium: &mut impl Medium) -> Result<(), Error> {
        let mut block = [0; BLOCK_BYTES];
        block[..8].copy_from_slice(META);
        block[8..24].copy_from_slice(&self.identifier);
        block[24..32].copy_from_slice(&self.sequence.to_le_bytes());
        block[32..40].copy_from_slice(&self.head.to_le_bytes());
        block[40..48].copy_from_slice(&self.tail.to_le_bytes());
        tag(medium, &mut block)?;
        medium.write(self.header_index(), &block)
    }

    pub(super) fn len(&self) -> u32 {
        (self.tail - self.head) as u32
    }

    pub(super) fn front(&self, medium: &mut impl Medium) -> Result<Option<Record>, Error> {
        if self.len() == 0 {
            return Ok(None);
        }
        self.read_record(medium, self.head).map(Some)
    }

    pub(super) fn append(
        &mut self,
        medium: &mut impl Medium,
        record: Record,
        retry: bool,
    ) -> Result<(), Error> {
        // A failed header sync can still have reached the card.
        if retry && self.len() > 0 {
            match self.read_record(medium, self.tail - 1) {
                Ok(last) if last.id == record.id => return Ok(()),
                Ok(_) | Err(Error::Damaged) => (),
                Err(error) => return Err(error),
            }
        }
        let available = CAPACITY - self.len();
        if available == 0 || (record.sample.quality == 0 && available <= RESERVED_ERRORS) {
            return Err(Error::Full);
        }
        let next = Self {
            sequence: successor(self.sequence)?,
            tail: successor(self.tail)?,
            ..*self
        };
        let mut block = [0; BLOCK_BYTES];
        block[..8].copy_from_slice(DATA);
        block[8..24].copy_from_slice(&self.identifier);
        block[24..32].copy_from_slice(&self.tail.to_le_bytes());
        block[32..32 + RECORD_BYTES].copy_from_slice(&record.encode());
        tag(medium, &mut block)?;
        medium.write(data_index(self.tail), &block)?;
        next.write_header(medium)?;
        *self = next;
        Ok(())
    }

    pub(super) fn pop(&mut self, medium: &mut impl Medium) -> Result<(), Error> {
        if self.len() == 0 {
            return Ok(());
        }
        let next = Self {
            sequence: successor(self.sequence)?,
            head: self.head + 1,
            ..*self
        };
        next.write_header(medium)?;
        *self = next;
        Ok(())
    }

    fn read_record(&self, medium: &mut impl Medium, index: u64) -> Result<Record, Error> {
        let mut block = [0; BLOCK_BYTES];
        medium.read(data_index(index), &mut block)?;
        if !block.starts_with(DATA)
            || block[8..24] != self.identifier
            || number(&block[24..32]) != index
            || !verify(medium, &block)?
        {
            return Err(Error::Damaged);
        }
        Record::decode(block[32..32 + RECORD_BYTES].try_into().unwrap()).ok_or(Error::Damaged)
    }
}

fn successor(value: u64) -> Result<u64, Error> {
    value.checked_add(1).ok_or(Error::Format)
}

fn data_index(index: u64) -> u32 {
    2 + (index % u64::from(CAPACITY)) as u32
}

fn number(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn tag(medium: &mut impl Medium, block: &mut Block) -> Result<(), Error> {
    let tag = medium.tag(&block[..TAG_OFFSET]).ok_or(Error::Io)?;
    block[TAG_OFFSET..].copy_from_slice(&tag);
    Ok(())
}

fn verify(medium: &mut impl Medium, block: &Block) -> Result<bool, Error> {
    let expected = medium.tag(&block[..TAG_OFFSET]).ok_or(Error::Io)?;
    Ok(expected
        .iter()
        .zip(&block[TAG_OFFSET..])
        .fold(0, |difference, (a, b)| difference | (a ^ b))
        == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::Sample;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Disk {
        blocks: BTreeMap<u32, Block>,
        owner: u8,
        write_fault: Option<(u32, bool)>,
        disconnected: bool,
    }

    impl Disk {
        fn len(&self) -> usize {
            self.blocks
                .last_key_value()
                .map_or(0, |(&last, _)| (last as usize + 1) * BLOCK_BYTES)
        }

        fn mount(&mut self) -> Result<Journal, Error> {
            Journal::open(self, self.len(), || [12; 16])
        }
    }

    impl Medium for Disk {
        fn read(&mut self, block: u32, out: &mut Block) -> Result<(), Error> {
            if self.disconnected || block as usize * BLOCK_BYTES >= self.len() {
                return Err(Error::Io);
            }
            *out = self.blocks.get(&block).copied().unwrap_or([0; BLOCK_BYTES]);
            Ok(())
        }

        fn write(&mut self, block: u32, data: &Block) -> Result<(), Error> {
            if self.disconnected || block as usize * BLOCK_BYTES > self.len() {
                return Err(Error::Io);
            }
            if self.write_fault.is_some_and(|(index, _)| index == block) {
                let (_, committed) = self.write_fault.take().unwrap();
                let mut partial = *data;
                if !committed {
                    partial[TAG_OFFSET..].fill(0);
                }
                self.blocks.insert(block, partial);
                return Err(Error::Io);
            }
            self.blocks.insert(block, *data);
            Ok(())
        }

        fn tag(&mut self, data: &[u8]) -> Option<[u8; TAG_BYTES]> {
            let crc = gateway_protocol::modbus::crc16(data);
            let mut tag = [self.owner; TAG_BYTES];
            tag[..2].copy_from_slice(&crc.to_le_bytes());
            Some(tag)
        }
    }

    fn measurement(id: [u8; 37]) -> Record {
        Record {
            id,
            boot: *b"b56c6e4e-b0b6-479f-8d27-07aafe94a92f\0",
            sample: Sample {
                monotonic: 314,
                utc: 0,
                temperature: 223,
                humidity: 571,
                quality: 0,
            },
        }
    }

    const FIRST: [u8; 37] = *b"148f6c34-81a3-4763-a57d-f90af42e0da0\0";
    const SECOND: [u8; 37] = *b"a670f2c1-c027-4433-a6f3-05cbe2af55b4\0";

    #[test]
    fn prepares_both_header_sectors_before_appending_to_a_new_file() {
        let mut disk = Disk::default();
        disk.mount().unwrap();
        disk.blocks.remove(&1);
        assert_eq!(disk.len(), BLOCK_BYTES);
        let mut journal = disk.mount().unwrap();
        assert_eq!(disk.len(), 2 * BLOCK_BYTES);
        journal
            .append(&mut disk, measurement(FIRST), false)
            .unwrap();
        assert_eq!(
            disk.mount().unwrap().front(&mut disk),
            Ok(Some(measurement(FIRST)))
        );
    }

    #[test]
    fn torn_data_or_header_recovers_and_an_ambiguous_append_is_idempotent() {
        let mut disk = Disk::default();
        let mut journal = disk.mount().unwrap();
        journal
            .append(&mut disk, measurement(FIRST), false)
            .unwrap();
        let pending = measurement(SECOND);
        disk.write_fault = Some((data_index(1), false));
        assert_eq!(journal.append(&mut disk, pending, false), Err(Error::Io));
        let mut journal = disk.mount().unwrap();
        assert_eq!(journal.front(&mut disk), Ok(Some(measurement(FIRST))));
        assert_eq!(journal.len(), 1);

        disk.write_fault = Some((0, false));
        assert_eq!(journal.append(&mut disk, pending, true), Err(Error::Io));
        let mut journal = disk.mount().unwrap();
        assert_eq!(journal.len(), 1);
        assert_eq!(journal.front(&mut disk), Ok(Some(measurement(FIRST))));

        disk.write_fault = Some((0, true));
        assert_eq!(journal.append(&mut disk, pending, true), Err(Error::Io));
        let mut journal = disk.mount().unwrap();
        assert_eq!(journal.len(), 2);
        journal.append(&mut disk, pending, true).unwrap();
        assert_eq!(journal.len(), 2);
        journal.pop(&mut disk).unwrap();
        let journal = disk.mount().unwrap();
        assert_eq!(journal.front(&mut disk), Ok(Some(pending)));
    }

    #[test]
    fn card_removal_during_retirement_keeps_the_durable_sample_for_retry() {
        let mut disk = Disk::default();
        let mut journal = disk.mount().unwrap();
        journal
            .append(&mut disk, measurement(FIRST), false)
            .unwrap();
        disk.disconnected = true;
        assert_eq!(journal.pop(&mut disk), Err(Error::Io));
        assert!(matches!(disk.mount(), Err(Error::Io)));
        disk.disconnected = false;
        let mut journal = disk.mount().unwrap();
        assert_eq!(journal.front(&mut disk), Ok(Some(measurement(FIRST))));
        journal.pop(&mut disk).unwrap();
        assert_eq!(disk.mount().unwrap().front(&mut disk), Ok(None));
    }

    #[test]
    fn rejects_foreign_journals_and_detects_modified_samples() {
        let mut disk = Disk::default();
        let mut journal = disk.mount().unwrap();
        journal
            .append(&mut disk, measurement(FIRST), false)
            .unwrap();
        let original = disk.blocks.clone();
        disk.owner = 7;
        assert!(matches!(disk.mount(), Err(Error::Format)));
        assert_eq!(disk.blocks, original);
        disk.owner = 0;
        disk.blocks.get_mut(&data_index(0)).unwrap()[38] ^= 1;
        assert_eq!(disk.mount().unwrap().front(&mut disk), Err(Error::Damaged));
    }

    #[test]
    fn wraps_at_the_limit_and_reserves_space_for_read_errors() {
        let mut disk = Disk::default();
        let mut journal = disk.mount().unwrap();
        journal.head = u64::from(CAPACITY - 1);
        journal.tail = journal.head;
        disk.blocks
            .insert(data_index(journal.head - 1), [0; BLOCK_BYTES]);
        journal
            .append(&mut disk, measurement(FIRST), false)
            .unwrap();
        journal
            .append(&mut disk, measurement(SECOND), false)
            .unwrap();
        let mut journal = disk.mount().unwrap();
        assert_eq!(journal.front(&mut disk), Ok(Some(measurement(FIRST))));
        journal.pop(&mut disk).unwrap();
        assert_eq!(journal.front(&mut disk), Ok(Some(measurement(SECOND))));
        assert_eq!(disk.len(), (CAPACITY as usize + 2) * BLOCK_BYTES);

        journal.head = 0;
        journal.tail = u64::from(CAPACITY - RESERVED_ERRORS);
        assert_eq!(
            journal.append(&mut disk, measurement(FIRST), false),
            Err(Error::Full)
        );
        let mut failure = measurement(FIRST);
        failure.sample.quality = 1;
        journal.append(&mut disk, failure, false).unwrap();
        journal.tail = u64::from(CAPACITY);
        assert_eq!(journal.append(&mut disk, failure, false), Err(Error::Full));
    }
}
