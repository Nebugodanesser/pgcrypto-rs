//! `crypt()` and `gen_salt()` SQL wrappers.

use pgrx::prelude::*;

use crate::crypt;

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn crypt(password: &str, salt: &str) -> String {
    crypt::crypt(password, salt)
}

#[pg_extern(volatile, strict, parallel_safe)]
pub(crate) fn gen_salt(kind: &str) -> String {
    crypt::gen_salt(kind, 0)
}

#[pg_extern(name = "gen_salt", volatile, strict, parallel_safe)]
pub(crate) fn gen_salt_rounds(kind: &str, rounds: i32) -> String {
    crypt::gen_salt(kind, rounds)
}
