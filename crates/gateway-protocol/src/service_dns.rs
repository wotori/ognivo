const HEADER_LEN: usize = 12;
const A_IN: [u8; 4] = [0, 1, 0, 1];
const ADDRESS: [u8; 4] = [192, 168, 4, 1];

/// Answer an uncompressed question for the gateway's service name.
pub fn answer(buffer: &mut [u8], received: usize, hostname: &[u8]) -> Option<usize> {
    let query = buffer.get(..received)?;
    let header = query.get(..HEADER_LEN)?;
    if header[2] & 0xf8 != 0 || header[4..6] != [0, 1] {
        return None;
    }

    let mut name_end = HEADER_LEN;
    for label in hostname.split(|byte| *byte == b'.') {
        if label.is_empty() || label.len() > 63 || *query.get(name_end)? as usize != label.len() {
            return None;
        }
        let end = name_end + 1 + label.len();
        if !query.get(name_end + 1..end)?.eq_ignore_ascii_case(label) {
            return None;
        }
        name_end = end;
    }
    if *query.get(name_end)? != 0 {
        return None;
    }

    let question_end = name_end + 5;
    let question_type = query.get(name_end + 1..question_end)?;
    let answers_a = question_type == A_IN;
    let response_size = question_end + if answers_a { 16 } else { 0 };
    let response = buffer.get_mut(..response_size)?;
    response[2] = 0x84 | (response[2] & 1);
    response[3] = 0;
    response[6..12].fill(0);
    if answers_a {
        response[7] = 1;
        response[question_end..question_end + 12]
            .copy_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        response[question_end + 12..response_size].copy_from_slice(&ADDRESS);
    }
    Some(response_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_only_complete_questions_for_the_service_hostname() {
        let request = b"\0\x14\x01\0\0\x01\0\0\0\0\0\0\x07Gateway\x05local\0\0\x01\0\x01";
        let mut buffer = [0; 64];
        buffer[..request.len()].copy_from_slice(request);
        assert_eq!(
            answer(&mut buffer, request.len() - 1, b"gateway.local"),
            None
        );
        assert_eq!(answer(&mut buffer, request.len(), b"elsewhere.local"), None);
        let size = answer(&mut buffer, request.len(), b"gateway.local").unwrap();
        assert_eq!(&buffer[size - 4..size], &ADDRESS);
        assert_eq!(&buffer[2..8], &[0x85, 0, 0, 1, 0, 1]);
        assert_eq!(answer(&mut buffer, size, b"gateway.local"), None);

        buffer[..request.len()].copy_from_slice(request);
        buffer[request.len() - 3] = 28; // AAAA
        assert_eq!(
            answer(&mut buffer, request.len(), b"gateway.local"),
            Some(request.len())
        );
        assert_eq!(buffer[7], 0);
    }
}
