//! Unit tests over the frozen contrib symmetric known-answer vectors.
use super::VECTORS;
use crate::pgp::sym_decrypt;
use crate::pgp::test_support::unhex;

#[test]
fn contrib_vectors_decrypt() {
    for &(name, message, options, plain) in VECTORS {
        let decrypted = sym_decrypt(
            &unhex(message),
            b"pw",
            options.map(str::as_bytes),
            false,
            &mut |_| {},
        )
        .unwrap_or_else(|err| panic!("{name}: {err:?}"));
        assert_eq!(decrypted.data, unhex(plain), "{name}");
    }
}

#[test]
fn contrib_vectors_fail_with_wrong_key() {
    for &(name, message, options, _) in VECTORS {
        assert!(
            sym_decrypt(
                &unhex(message),
                b"wrong",
                options.map(str::as_bytes),
                false,
                &mut |_| {},
            )
            .is_err(),
            "{name}"
        );
    }
}
