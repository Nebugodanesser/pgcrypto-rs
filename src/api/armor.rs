//! ASCII armor SQL wrappers.

use pgrx::prelude::*;

use crate::{armor, error};

// -- ASCII armor -----------------------------------------------------------

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn armor(data: &[u8]) -> String {
    armor::encode(data, &[])
}

#[pg_extern(name = "armor", immutable, strict, parallel_safe)]
pub(crate) fn armor_with_headers<'a>(
    data: &[u8],
    keys: pgrx::datum::Array<'a, &'a str>,
    values: pgrx::datum::Array<'a, &'a str>,
) -> String {
    armor::encode(data, &header_pairs(keys, values))
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn dearmor(data: &str) -> Vec<u8> {
    armor::decode(data.as_bytes()).unwrap_or_else(|| error::corrupt_armor())
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn pgp_armor_headers(
    data: &str,
) -> TableIterator<'static, (name!(key, String), name!(value, String))> {
    let headers = armor::extract_headers(data.as_bytes()).unwrap_or_else(|| error::corrupt_armor());
    TableIterator::new(headers)
}

/// `parse_key_value_arrays()`: validate the header arrays and pair them up.
///
/// `Array::into_array_type()` is used to recover the dimensionality that
/// pgrx's element iterators intentionally hide; the pointer is then handed
/// back to the same array wrapper, so no data is copied or freed twice.
pub(crate) fn header_pairs<'a>(
    keys: pgrx::datum::Array<'a, &'a str>,
    values: pgrx::datum::Array<'a, &'a str>,
) -> Vec<(String, String)> {
    fn restore<'a>(
        array: pgrx::datum::Array<'a, &'a str>,
    ) -> (i32, pgrx::datum::Array<'a, &'a str>) {
        let raw = array.into_array_type();
        // SAFETY: `raw` points at a live ArrayType for the duration of the
        // call, and the reconstructed wrapper reads the same elements.
        let ndim = unsafe { (*raw).ndim };
        let array = unsafe {
            pgrx::datum::Array::from_polymorphic_datum(
                pgrx::pg_sys::Datum::from(raw.cast_mut()),
                false,
                pgrx::pg_sys::TEXTOID,
            )
        }
        .expect("strict array argument is not NULL");
        (ndim, array)
    }

    let (keys_ndim, keys) = restore(keys);
    let (values_ndim, values) = restore(values);
    if keys_ndim > 1 || keys_ndim != values_ndim {
        error::array_subscripts("wrong number of array subscripts");
    }
    if keys_ndim == 0 {
        return Vec::new();
    }

    let keys: Vec<_> = keys.iter().collect();
    let values: Vec<_> = values.iter().collect();
    if keys.len() != values.len() {
        error::array_subscripts("mismatched array dimensions");
    }

    keys.into_iter()
        .zip(values)
        .map(|(key, value)| {
            let Some(key) = key else {
                error::header_null("key");
            };
            let Some(value) = value else {
                error::header_null("value");
            };
            if !key.is_ascii() {
                error::header_non_ascii("key");
            }
            if key.contains(": ") {
                error::header_contains("key", ": ");
            }
            if key.contains('\n') {
                error::header_newlines("key");
            }
            if !value.is_ascii() {
                error::header_non_ascii("value");
            }
            if value.contains('\n') {
                error::header_newlines("value");
            }
            (key.to_owned(), value.to_owned())
        })
        .collect()
}
