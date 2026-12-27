//! Panic-free entry points used by the cargo-fuzz targets.
//!
//! Hidden from SQL and from normal builds; compiled only with the `fuzzing`
//! feature.

pub fn verify_message(message: &[u8], key: &[u8]) {
    let _ = crate::pgp::verify_message(message, key);
}

pub fn verify_detached(data: &[u8], signature: &[u8], key: &[u8]) {
    let _ = crate::pgp::verify_detached(data, signature, key);
}

pub fn verify_message_unified_at(
    message: &[u8],
    key: &[u8],
    at_time: i64,
    trust_anchors: &[Option<&str>],
) {
    let _ =
        crate::pgp::verify_message_unified_at(message, key, at_time, trust_anchors.iter().copied());
}

pub fn verify_detached_unified_at(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: i64,
    trust_anchors: &[Option<&str>],
) {
    let _ = crate::pgp::verify_detached_unified_at(
        data,
        signature,
        key,
        at_time,
        trust_anchors.iter().copied(),
    );
}

pub fn parse_detached_signature(signature: &[u8]) -> bool {
    crate::pgp::fuzz_parse_detached_signature(signature)
}

pub fn parse_key_block(key: &[u8]) -> bool {
    crate::pgp::fuzz_parse_key_block(key)
}

pub fn key_status(key: &[u8], at_time: i64) -> bool {
    crate::pgp::fuzz_key_status(key, at_time)
}

pub fn key_status_v6(key: &[u8], at_time: i64) -> bool {
    crate::pgp::fuzz_key_status_v6(key, at_time)
}

pub fn sym_decrypt(data: &[u8], passphrase: &[u8], options: Option<&[u8]>, text_mode: bool) {
    let mut notice = |_message: &str| {};
    let _ = crate::pgp::sym_decrypt(data, passphrase, options, text_mode, &mut notice);
}

pub fn pub_decrypt(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    text_mode: bool,
) {
    let mut notice = |_message: &str| {};
    let _ = crate::pgp::pub_decrypt(data, key, password, options, text_mode, &mut notice);
}

pub fn sym_decrypt_unified(
    data: &[u8],
    passphrase: &[u8],
    options: Option<&[u8]>,
    text_mode: bool,
) {
    let mut notice = |_message: &str| {};
    let _ = crate::pgp::fuzz_sym_decrypt_unified(data, passphrase, options, text_mode, &mut notice);
}

pub fn pub_encrypt_unified(data: &[u8], key: &[u8], options: Option<&[u8]>, text_mode: bool) {
    let _ = crate::pgp::pub_encrypt_unified(data, key, options, text_mode);
}

pub fn pub_decrypt_unified(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    text_mode: bool,
) {
    let mut notice = |_message: &str| {};
    let _ = crate::pgp::pub_decrypt_unified(data, key, password, options, text_mode, &mut notice);
}

pub fn armor(data: &[u8]) {
    let encoded = crate::armor::encode(data, &[]);
    let _ = crate::armor::decode(encoded.as_bytes());
    let _ = crate::armor::extract_headers(encoded.as_bytes());
    let _ = crate::armor::decode(data);
    let _ = crate::armor::extract_headers(data);
}

/// Decode a fixture armor block with rPGP's reader. Unlike the frozen
/// contrib-compatible `dearmor()` SQL function, this accepts the CRC-less
/// blocks in RFC 9580 Appendix A (for example A.4), which fuzz targets
/// include only to obtain the raw key bytes.
pub fn armor_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut dearmor = ::pgp::armor::Dearmor::new(data);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut dearmor, &mut bytes).ok()?;
    Some(bytes)
}
