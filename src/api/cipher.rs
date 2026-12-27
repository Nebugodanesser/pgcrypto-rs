//! Raw symmetric cipher SQL wrappers.

use pgrx::prelude::*;

use crate::symmetric;

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn encrypt(data: &[u8], key: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::encrypt(data, key, cipher_type)
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn decrypt(data: &[u8], key: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::decrypt(data, key, cipher_type)
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn encrypt_iv(data: &[u8], key: &[u8], iv: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::encrypt_iv(data, key, iv, cipher_type)
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn decrypt_iv(data: &[u8], key: &[u8], iv: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::decrypt_iv(data, key, iv, cipher_type)
}
