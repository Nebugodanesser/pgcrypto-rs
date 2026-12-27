//! OpenPGP signing and verification for the extension-only 2.1/2.2 API.
//!
//! rPGP implements the public-key operations (Ed25519, RSA and ECDSA) and
//! packet parsing. This module owns the parts that are part of the extension
//! contract: the restricted options grammar, raw key-block inspection and
//! signing-key selection, secret-key protection validation, exact signature
//! counting, issuer matching and error mapping.
//!
//! The implementation is split into key-block parsing (`key_block`),
//! lifecycle/key-status evaluation (`lifecycle`), signing (`signing`) and
//! verification (`verify`).

mod key_block;
mod lifecycle;
mod signing;
#[cfg(test)]
mod tests;
mod verify;

#[cfg(test)]
use key_block::*;
#[cfg(test)]
use lifecycle::*;
#[cfg(test)]
use signing::*;
#[cfg(test)]
use verify::*;

#[cfg(feature = "fuzzing")]
pub(crate) use key_block::fuzz_parse_key_block;
pub(crate) use key_block::parse_trust_anchors;
#[cfg(feature = "fuzzing")]
pub(crate) use lifecycle::{fuzz_key_status, fuzz_key_status_v6};
pub(crate) use lifecycle::{key_status, key_status_unified};
pub(crate) use signing::{
    sign_detached, sign_detached_at, sign_detached_unified_at, sign_message, sign_message_at,
    sign_message_unified_at,
};
#[cfg(feature = "fuzzing")]
pub(crate) use verify::fuzz_parse_detached_signature;
pub(crate) use verify::{
    verify_detached, verify_detached_at, verify_detached_unified_at, verify_message,
    verify_message_at, verify_message_unified_at,
};

// Shared with `pubkey_v6` for recipient key selection.
pub(crate) use key_block::{RawKeyPacket, ValidatedSubkey, parse_key_blocks_v6};
pub(crate) use lifecycle::{evaluate_primary_lifecycle, evaluate_subkey_lifecycle};

/// Errors reported by the signing and verification SQL API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SignError {
    // Options and digest selection.
    MalformedOptions,
    UnknownOption(String),
    UnsupportedDigest(String),
    DigestTooWeak {
        digest: &'static str,
        curve: &'static str,
    },

    // Key parsing, selection and protection.
    MultipleKeys,
    ExpectSecretKey,
    NoSigningKey,
    MultipleSigningKeys,
    UnsupportedSigningAlgorithm,
    NeedSecretPassword,
    WrongPassword,
    UnsupportedCipher,
    CorruptKey,
    UnsupportedKeyVersion,
    MixedKeyVersions,

    // Signed message parsing and verification.
    MalformedMessage,
    UnsignedMessage,
    UnsupportedSignature,
    MultipleSignatures,
    WrongKey,
    SignatureMismatch,
    SigningFailed,

    // Explicit lifecycle and trust policy (SQL 2.2).
    InvalidTime,
    InvalidTrustAnchor(String),
    UntrustedKey,
    KeyNotYetValid,
    KeyNotValid,
    KeyNotSigning,
    KeyExpired,
    KeyRevoked,
    UnsupportedRevocation,
    SignatureMissingCreationTime,
    SignatureNotYetValid,
    SignatureExpired,
}
