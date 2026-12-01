//! Bounded IPv4 DNS for sockets that select an uplink.
use alloc::vec::Vec;
use core::ffi::{c_char, c_void, CStr};

const HEADER: usize = 12;
const MAX_NAME: usize = 255;
const QUESTION_TAIL: [u8; 4] = [0, 1, 0, 1];
const MAX_QUESTION: usize = HEADER + MAX_NAME + QUESTION_TAIL.len();
const UDP_REPLY: usize = 512;
const MAX_REPLY: usize = 4096;
const MAX_ALIAS_HOPS: usize = 8;
const MAX_POINTERS: u8 = 16;

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Address([u8; 4]),
    Truncated,
    Empty,
}

fn question(output: &mut [u8; MAX_QUESTION], host: &[u8], id: u16) -> Option<usize> {
    output[..2].copy_from_slice(&id.to_be_bytes());
    output[2..HEADER].copy_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut cursor = HEADER;
    for label in host
        .strip_suffix(b".")
        .unwrap_or(host)
        .split(|byte| *byte == b'.')
    {
        if !(1..=63).contains(&label.len())
            || !label
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        let end = cursor + 1 + label.len();
        output.get_mut(cursor + 1..end)?.copy_from_slice(label);
        output[cursor] = label.len() as u8;
        cursor = end;
    }
    let end = cursor + 1 + QUESTION_TAIL.len();
    output
        .get_mut(cursor..end)?
        .copy_from_slice(b"\0\0\x01\0\x01");
    Some(end)
}

struct Name {
    wire: [u8; MAX_NAME],
    len: usize,
}

fn read_name(packet: &[u8], mut cursor: usize) -> Option<(Name, usize)> {
    let mut name = Name {
        wire: [0; MAX_NAME],
        len: 0,
    };
    let mut resume = None;
    let mut pointers = 0;
    loop {
        let tag = *packet.get(cursor)?;
        match tag {
            0 => {
                *name.wire.get_mut(name.len)? = 0;
                name.len += 1;
                return Some((name, resume.unwrap_or(cursor + 1)));
            }
            1..=63 => {
                let end = cursor + 1 + usize::from(tag);
                let label = packet.get(cursor..end)?;
                let next = name.len + label.len();
                name.wire.get_mut(name.len..next)?.copy_from_slice(label);
                name.len = next;
                cursor = end;
            }
            0xc0..=0xff => {
                let pointer =
                    (usize::from(tag & 0x3f) << 8) | usize::from(*packet.get(cursor + 1)?);
                pointers += 1;
                if pointers > MAX_POINTERS || !(HEADER..cursor).contains(&pointer) {
                    return None;
                }
                resume.get_or_insert(cursor + 2);
                cursor = pointer;
            }
            _ => return None,
        }
    }
}

fn answer(packet: &[u8], query: &[u8]) -> Option<Answer> {
    let header = packet.get(..HEADER)?;
    let question = query.get(HEADER..)?;
    if header[..2] != query[..2]
        || header[2] & 0xf8 != 0x80
        || header[4..6] != [0, 1]
        || !packet
            .get(HEADER..query.len())?
            .eq_ignore_ascii_case(question)
    {
        return None;
    }
    if header[2] & 0x02 != 0 {
        return Some(Answer::Truncated);
    }
    if header[3] & 0x0f != 0 {
        return Some(Answer::Empty);
    }
    let count = u16::from_be_bytes([header[6], header[7]]);
    let (mut expected, _) = read_name(query, HEADER)?;
    for _ in 0..=MAX_ALIAS_HOPS {
        let mut cursor = query.len();
        let mut alias = None;
        for _ in 0..count {
            let (owner, metadata_at) = read_name(packet, cursor)?;
            let metadata = packet.get(metadata_at..metadata_at + 10)?;
            let data_at = metadata_at + 10;
            let length = usize::from(u16::from_be_bytes([metadata[8], metadata[9]]));
            cursor = data_at + length;
            let data = packet.get(data_at..cursor)?;
            if !owner.wire[..owner.len].eq_ignore_ascii_case(&expected.wire[..expected.len]) {
                continue;
            }
            match metadata[..4] {
                [0, 1, 0, 1] if length == 4 => {
                    let ip: [u8; 4] = data.try_into().ok()?;
                    if ip != [0; 4] {
                        return Some(Answer::Address(ip));
                    }
                }
                [0, 5, 0, 1] => {
                    let (name, end) = read_name(packet, data_at)?;
                    if end != cursor {
                        return None;
                    }
                    alias = Some(name);
                }
                _ => {}
            }
        }
        let Some(next) = alias else {
            return Some(Answer::Empty);
        };
        expected = next;
    }
    None
}

fn resolve(
    host: &[u8],
    servers: [u32; 2],
    id: u16,
    mut exchange: impl FnMut(u32, bool, &[u8], &mut [u8]) -> usize,
) -> Option<[u8; 4]> {
    if servers == [0; 2] {
        return None;
    }
    let mut encoded = [0; MAX_QUESTION];
    let size = question(&mut encoded, host, id)?;
    let query = &encoded[..size];
    let mut reply = Vec::new();
    reply.try_reserve_exact(MAX_REPLY).ok()?;
    reply.resize(MAX_REPLY, 0);
    for (index, server) in servers.into_iter().enumerate() {
        if server == 0 || index == 1 && server == servers[0] {
            continue;
        }
        let size = exchange(server, false, query, &mut reply[..UDP_REPLY]);
        let mut result = reply[..UDP_REPLY]
            .get(..size)
            .and_then(|packet| answer(packet, query));
        if result == Some(Answer::Truncated) {
            let size = exchange(server, true, query, &mut reply);
            result = reply.get(..size).and_then(|packet| answer(packet, query));
        }
        if let Some(Answer::Address(ip)) = result {
            return Some(ip);
        }
    }
    None
}

extern "C" {
    fn ognivo_dns_exchange(
        route: *const c_void,
        server: u32,
        tcp: bool,
        query: *const u8,
        length: usize,
        output: *mut u8,
        capacity: usize,
    ) -> usize;
}

#[no_mangle]
extern "C" fn ognivo_dns_resolve(
    name: *const c_char,
    route: *const c_void,
    servers: &[u32; 2],
    id: u16,
) -> u32 {
    let host = unsafe { CStr::from_ptr(name) }.to_bytes();
    resolve(host, *servers, id, |server, tcp, query, reply| unsafe {
        ognivo_dns_exchange(
            route,
            server,
            tcp,
            query.as_ptr(),
            query.len(),
            reply.as_mut_ptr(),
            reply.len(),
        )
    })
    .map_or(0, u32::from_ne_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(query: &[u8], records: &[u8], answers: u8) -> Vec<u8> {
        let mut message = query.to_vec();
        message[2] = 0x81;
        message[3] = 0x80;
        message[7] = answers;
        message.extend(records);
        message
    }

    #[test]
    fn follows_compressed_cname_and_ignores_unrelated_addresses() {
        let mut bytes = [0; MAX_QUESTION];
        let size = question(&mut bytes, b"Meter.Example.", 0x1357).unwrap();
        let query = &bytes[..size];
        assert_eq!(&query[12..], b"\x05Meter\x07Example\0\0\x01\0\x01");
        let packet = response(query, b"\x07ignored\xc0\x12\0\x01\0\x01\0\0\0\x1e\0\x04\xc0\0\x02\x04\xc0\x0c\0\x05\0\x01\0\0\0\x1e\0\x06\x03srv\xc0\x12\x03srv\xc0\x12\0\x01\0\x01\0\0\0\x1e\0\x04\xc0\0\x02\x2a", 3);
        assert_eq!(
            answer(&packet, query),
            Some(Answer::Address([192, 0, 2, 42]))
        );
        assert_eq!(answer(&packet[..packet.len() - 1], query), None);
    }

    #[test]
    fn rejects_wrong_question_transaction_and_invalid_compression() {
        let mut bytes = [0; MAX_QUESTION];
        let size = question(&mut bytes, b"meter.example", 0x1357).unwrap();
        let query = &bytes[..size];
        let record = b"\xc0\x0c\0\x01\0\x01\0\0\0\x1e\0\x04\xc0\0\x02\x03";
        let mut packet = response(query, record, 1);
        packet[1] ^= 1;
        assert_eq!(answer(&packet, query), None);
        packet[1] ^= 1;
        packet[13] = b'x';
        assert_eq!(answer(&packet, query), None);
        packet[13] = query[13];
        packet[size + 1] = size as u8;
        assert_eq!(answer(&packet, query), None);
        assert!(question(&mut bytes, b"meter..example", 1).is_none());
        assert!(question(&mut bytes, &[b'x'; 64], 1).is_none());
    }

    #[test]
    fn retries_truncated_udp_over_tcp_then_uses_the_backup_resolver() {
        let mut calls = Vec::new();
        let address = resolve(b"meter.example", [1, 2], 7, |server, tcp, query, output| {
            calls.push((server, tcp));
            let reply = if server == 2 {
                response(
                    query,
                    b"\xc0\x0c\0\x01\0\x01\0\0\0\x1e\0\x04\xc0\0\x02\x03",
                    1,
                )
            } else if !tcp {
                let mut header = response(query, &[], 0);
                header[2] |= 2;
                header
            } else {
                return 0;
            };
            output[..reply.len()].copy_from_slice(&reply);
            reply.len()
        });
        assert_eq!(address, Some([192, 0, 2, 3]));
        assert_eq!(calls, [(1, false), (1, true), (2, false)]);
    }
}
