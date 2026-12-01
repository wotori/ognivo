//! Versioned, fixed-size messages for establishing UTC before TLS is available.

const CONTEXT: &[u8; 8] = b"OGTIME01";
pub const NONCE_SIZE: usize = 32;
pub const REQUEST_SIZE: usize = CONTEXT.len() + NONCE_SIZE;
pub const SIGNED_SIZE: usize = REQUEST_SIZE + 8;
pub const SIGNATURE_SIZE: usize = 64;
pub const RESPONSE_SIZE: usize = SIGNED_SIZE + SIGNATURE_SIZE;
pub const MAX_ELAPSED_US: i64 = 3_000_000;
pub const VALID_EPOCH: core::ops::RangeInclusive<i64> = 1_704_067_200..=4_102_444_799;

pub fn request(nonce: &[u8; NONCE_SIZE]) -> [u8; REQUEST_SIZE] {
    let mut data = [0; REQUEST_SIZE];
    data[..CONTEXT.len()].copy_from_slice(CONTEXT);
    data[CONTEXT.len()..].copy_from_slice(nonce);
    data
}

pub fn signed(request: &[u8; REQUEST_SIZE], utc: i64) -> Option<[u8; SIGNED_SIZE]> {
    if !request.starts_with(CONTEXT) || !VALID_EPOCH.contains(&utc) {
        return None;
    }
    let mut data = [0; SIGNED_SIZE];
    data[..REQUEST_SIZE].copy_from_slice(request);
    data[REQUEST_SIZE..].copy_from_slice(&utc.to_be_bytes());
    Some(data)
}

pub fn verify(
    request: &[u8; REQUEST_SIZE],
    response: &[u8; RESPONSE_SIZE],
    elapsed_us: i64,
    verify_signature: impl FnOnce(&[u8], &[u8; SIGNATURE_SIZE]) -> bool,
) -> Option<i64> {
    if !(0..=MAX_ELAPSED_US).contains(&elapsed_us) || !request.starts_with(CONTEXT) {
        return None;
    }
    let (data, signature) = response.split_at(SIGNED_SIZE);
    if &data[..REQUEST_SIZE] != request {
        return None;
    }
    let utc = i64::from_be_bytes(data[REQUEST_SIZE..].try_into().ok()?);
    (VALID_EPOCH.contains(&utc) && verify_signature(data, signature.try_into().ok()?))
        .then_some(utc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_time_and_context_are_covered_and_delayed_responses_are_rejected() {
        let challenge = request(&[23; NONCE_SIZE]);
        let utc = 1_800_000_000;
        let data = signed(&challenge, utc).unwrap();
        let mut response = [7; RESPONSE_SIZE];
        response[..SIGNED_SIZE].copy_from_slice(&data);
        let check = |message: &[u8], signature: &[u8; SIGNATURE_SIZE]| {
            message == data && *signature == [7; SIGNATURE_SIZE]
        };
        assert_eq!(
            verify(&challenge, &response, MAX_ELAPSED_US, check),
            Some(utc)
        );
        assert_eq!(
            verify(&challenge, &response, MAX_ELAPSED_US + 1, check),
            None
        );
        let newer = request(&[24; NONCE_SIZE]);
        assert_eq!(verify(&newer, &response, 1, check), None);

        response[REQUEST_SIZE + 7] ^= 1;
        assert_eq!(verify(&challenge, &response, 1, check), None);
        response[REQUEST_SIZE + 7] ^= 1;
        response[SIGNED_SIZE] ^= 1;
        assert_eq!(verify(&challenge, &response, 1, check), None);
        assert_eq!(signed(&challenge, 0), None);
        let mut wrong_context = challenge;
        wrong_context[0] ^= 1;
        assert_eq!(signed(&wrong_context, utc), None);
    }
}
