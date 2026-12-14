//! Emulation of PostgreSQL's `downcase_truncate_identifier()`.
//!
//! contrib `pgcrypto` feeds algorithm names through that function before
//! looking them up, so the exact folding and truncation rules are observable:
//! names are ASCII-lowercased, left at most `NAMEDATALEN - 1` (63) bytes, and
//! never split in the middle of a multibyte character.

/// Fold ASCII letters to lower case and truncate to 63 bytes on a character
/// boundary, mirroring `downcase_truncate_identifier(..., false)`.
pub(crate) fn normalize(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    if lowered.len() <= 63 {
        return lowered;
    }

    let mut end = 63;
    while !lowered.is_char_boundary(end) {
        end -= 1;
    }
    lowered[..end].to_string()
}
