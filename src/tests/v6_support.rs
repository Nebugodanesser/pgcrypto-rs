// SQL-level tests (v6 support). Included into `mod tests` in src/lib.rs.

    // -- pgp_key_id() / pgp_key_status() (SQL 2.4) ---------------------

    fn key_id_v6_of(bytes: &[u8]) -> String {
        query_text(&format!(
            "SELECT pgp_key_id(decode('{}', 'hex'))",
            hex(bytes)
        ))
    }

    fn v6_dearmor(text: &str) -> Vec<u8> {
        let mut dearmor = ::pgp::armor::Dearmor::new(text.as_bytes());
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut dearmor, &mut bytes).expect("v6 armor");
        bytes
    }

    fn minimal_v6_key(version: u8, algorithm: u8, material: &[u8]) -> Vec<u8> {
        let mut body = vec![version];
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(algorithm);
        body.extend_from_slice(&(material.len() as u32).to_be_bytes());
        body.extend_from_slice(material);
        let mut packet = vec![0xc0 | 6];
        if body.len() < 192 {
            packet.push(body.len() as u8);
        } else {
            packet.push(255);
            packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        packet.extend_from_slice(&body);
        packet
    }

    fn rewrite_v6_secret_packet(
        key: &[u8],
        target_tag: u8,
        mutate: impl FnOnce(&mut [u8], usize),
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(key.len());
        let mut pos = 0usize;
        let mut pending = Some(mutate);
        while pos < key.len() {
            let header_start = pos;
            let first = key[pos];
            pos += 1;
            let (tag, len) = if first & 0x40 != 0 {
                let tag = first & 0x3f;
                let len = match key[pos] {
                    b if b < 192 => {
                        pos += 1;
                        b as usize
                    }
                    b if b <= 223 => {
                        let b2 = key[pos + 1] as usize;
                        pos += 2;
                        (((b as usize) - 192) << 8) + b2 + 192
                    }
                    255 => {
                        let value = u32::from_be_bytes(
                            key[pos + 1..pos + 5].try_into().expect("packet length"),
                        ) as usize;
                        pos += 5;
                        value
                    }
                    _ => panic!("partial packet length in V6 key fixture"),
                };
                (tag, len)
            } else {
                let tag = (first >> 2) & 0x0f;
                let len = match first & 0x03 {
                    0 => {
                        let value = key[pos] as usize;
                        pos += 1;
                        value
                    }
                    1 => {
                        let value = u16::from_be_bytes(
                            key[pos..pos + 2].try_into().expect("packet length"),
                        ) as usize;
                        pos += 2;
                        value
                    }
                    2 => {
                        let value = u32::from_be_bytes(
                            key[pos..pos + 4].try_into().expect("packet length"),
                        ) as usize;
                        pos += 4;
                        value
                    }
                    _ => panic!("indeterminate packet length in V6 key fixture"),
                };
                (tag, len)
            };
            let body_start = pos;
            let body_end = body_start + len;
            let mut body = key[body_start..body_end].to_vec();
            if tag == target_tag && pending.is_some() {
                let material_len =
                    u32::from_be_bytes(body[6..10].try_into().expect("key material length"))
                        as usize;
                let public_len = 10 + material_len;
                pending.take().expect("pending mutation")(&mut body, public_len);
            }
            out.extend_from_slice(&key[header_start..body_start]);
            out.extend_from_slice(&body);
            pos = body_end;
        }
        assert!(
            pending.is_none(),
            "key has a V6 secret packet with tag {target_tag}"
        );
        out
    }

    fn rewrite_first_v6_secret_packet(
        key: &[u8],
        mutate: impl FnOnce(&mut [u8], usize),
    ) -> Vec<u8> {
        rewrite_v6_secret_packet(key, 5, mutate)
    }

    fn status_rows_v6_sql(key: &[u8], at_time: &str, anchors: &str) -> String {
        format!(
            "SELECT coalesce(string_agg(row_text, E'\\n' ORDER BY rn), '') FROM ( \
                 SELECT row_number() OVER () AS rn, concat_ws('|', \
                     fingerprint, key_id, primary_fingerprint, \
                     is_subkey::text, can_certify::text, can_sign::text, \
                     can_encrypt::text, can_authenticate::text, \
                     extract(epoch FROM created_at)::bigint::text, \
                     coalesce(extract(epoch FROM expires_at)::bigint::text, 'NULL'), \
                     coalesce(extract(epoch FROM revoked_at)::bigint::text, 'NULL'), \
                     trusted::text, valid::text, status, coalesce(reason, 'NULL')) AS row_text \
                 FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchors}) \
             ) rows",
            hex(key),
        )
    }

    fn status_rows_v6(key: &[u8], at_time: &str, anchors: &str) -> String {
        query_text(&status_rows_v6_sql(key, at_time, anchors))
    }
