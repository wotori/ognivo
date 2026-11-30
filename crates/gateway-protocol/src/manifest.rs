//! Политика подписанного манифеста. Проверку подписи выполняет криптографический адаптер.
use alloc::vec::Vec;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;

const MAX_JWS: usize = 8192;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageManifest {
    pub size: u32,
    pub epoch: u32,
    pub sha: [u8; 32],
    pub version: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header<'a> {
    alg: &'a str,
    kid: &'a str,
}

#[derive(Deserialize)]
struct Payload<'a> {
    release_id: &'a str,
    model: &'a str,
    #[serde(borrow)]
    hw_revisions: Vec<&'a str>,
    version: &'a str,
    channel: &'a str,
    image_size: u32,
    sha256: &'a str,
    secure_version: u32,
}

pub fn release_id_valid(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !matches!(id, "." | "..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn verify(
    jws: &str,
    expected_release: Option<&str>,
    verify_es256: impl FnOnce(&[u8], &[u8; 64]) -> bool,
) -> Option<ImageManifest> {
    if jws.len() > MAX_JWS {
        return None;
    }
    let (signed, signature) = jws.rsplit_once('.')?;
    let (header, payload) = signed.split_once('.')?;
    let mut decoded_header = [0; 128];
    let mut raw_sig = [0; 64];
    let n = URL_SAFE_NO_PAD
        .decode_slice(header, &mut decoded_header)
        .ok()?;
    let header: Header<'_> = serde_json::from_slice(&decoded_header[..n]).ok()?;
    if header.alg != "ES256"
        || header.kid != "bench-release"
        || URL_SAFE_NO_PAD.decode_slice(signature, &mut raw_sig).ok()? != raw_sig.len()
        || !verify_es256(signed.as_bytes(), &raw_sig)
    {
        return None;
    }
    let mut decoded_payload = [0; 1024];
    let n = URL_SAFE_NO_PAD
        .decode_slice(payload, &mut decoded_payload)
        .ok()?;
    let payload: Payload<'_> = serde_json::from_slice(&decoded_payload[..n]).ok()?;
    if payload.model != crate::MODEL
        || payload.channel != "development"
        || !payload.hw_revisions.contains(&"bench-1")
        || !release_id_valid(payload.release_id)
        || expected_release.is_some_and(|r| payload.release_id != r)
        || !(1..32).contains(&payload.version.len())
        || !payload
            .version
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'.' | b'-' | b'+'))
        || !(1..=4_194_304).contains(&payload.image_size)
        || payload.secure_version > 32
        || payload.sha256.len() != 64
    {
        return None;
    }
    let mut sha = [0; 32];
    let nibble = |x| match x {
        b'0'..=b'9' => Some(x - b'0'),
        b'a'..=b'f' => Some(x - b'a' + 10),
        _ => None,
    };
    for (out, pair) in sha
        .iter_mut()
        .zip(payload.sha256.as_bytes().chunks_exact(2))
    {
        *out = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    let mut version = [0; 32];
    version[..payload.version.len()].copy_from_slice(payload.version.as_bytes());
    Some(ImageManifest {
        size: payload.image_size,
        epoch: payload.secure_version,
        sha,
        version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use base64::Engine;

    #[test]
    fn manifest_binds_release_and_rejects_invalid_verification() {
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"bench-release"}"#);
        let p=URL_SAFE_NO_PAD.encode(br#"{"release_id":"g1-1","model":"ognivo-puls-g1","hw_revisions":["bench-1"],"version":"1.0.0","channel":"development","image_size":4096,"sha256":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","secure_version":0}"#);
        let sig = URL_SAFE_NO_PAD.encode([1; 64]);
        let jws = format!("{h}.{p}.{sig}");
        assert_eq!(
            verify(&jws, Some("g1-1"), |signed, signature| {
                assert_eq!(signed, format!("{h}.{p}").as_bytes());
                assert_eq!(signature, &[1; 64]);
                true
            })
            .unwrap()
            .sha[31],
            31
        );
        assert!(verify(&jws, Some("g1-2"), |_, _| true).is_none());
        assert!(verify(&jws, None, |_, _| false).is_none());
    }
}
