# Lifecycle and trust cookbook (SQL 2.2, 2.3, 2.4, 2.5 and 2.6)

SQL 2.2 adds explicit-time, caller-supplied trust policy to signing and
verification, SQL 2.3 adds `pgp_key_status()` for read-only lifecycle
introspection, SQL 2.4 upgrades `pgp_key_id()` and `pgp_key_status()` in place
to detect RFC 9580 v6 key blocks automatically, SQL 2.5 upgrades the four
lifecycle-aware `pgp_verify*` overloads in place to verify V4 and V6 signed
messages and detached signatures, and SQL 2.6 upgrades the four
lifecycle-aware `pgp_sign*` / `pgp_sign_detached*` overloads in place to sign
with V4 and V6 keys (including protected V6 secret keys). This cookbook shows
runnable examples for the `pgp_key_status()` workflow using the deterministic
GnuPG fixtures in `tests/keys/`, plus the same unified functions over the
fixtures in `tests/v6/`:

- **SQL 2.2**: verify and sign with `at_time timestamptz` and
  `trust_anchors text[]`, enforce expiration and revocation boundaries, and
  understand the updated-key-block requirement.
- **SQL 2.3**: interpret `pgp_key_status()` rows, status codes, capabilities,
  trust and timestamps, and build a safe authorization check.
- **SQL 2.4**: inspect both V4 and v6 key blocks through the same unified
  `pgp_key_id()` and `pgp_key_status()` names, using strict 64-hex v6
  primary-fingerprint anchors for v6 input; the same status/reason semantics
  apply.
- **SQL 2.5**: verify V4 and v6 signed messages and detached signatures through
  the same lifecycle-aware `pgp_verify*` names, with explicit `at_time` and
  version-matched (40-hex V4 or 64-hex V6) trust anchors.
- **SQL 2.6**: sign with V4 and v6 keys through the same lifecycle-aware
  `pgp_sign*` / `pgp_sign_detached*` names, including protected Ed25519/Ed448
  v6 keys, direct-key-only keys and signing subkeys; v6 signatures are salted
  and non-deterministic, and frozen SQL 2.0–2.5 signing stays V4-only.

The complete API contract and error table are in
[docs/signing.md](signing.md); the fixture generation commands and fingerprints
are in [tests/keys/README.md](../tests/keys/README.md). The frozen 2.1
verification functions remain lifecycle-blind and are **not** a policy
enforcement mechanism.

## Prerequisites and fixture setup

The cookbook assumes PostgreSQL with the Rust `pgcrypto` extension installed at
SQL version **2.6** (which includes all SQL 2.2 overloads, `pgp_key_status()`,
unified V4/V6 key inspection, unified V4/V6 lifecycle-aware verification and
unified V4/V6 lifecycle-aware signing).
Start `psql` in the
repository checkout and run:

```sh
psql -d postgres
```

```sql
\set fixture_root '/path/to/pgcrypto-rs/tests/keys'

CREATE EXTENSION IF NOT EXISTS pgcrypto;
-- Expected: 2.6. If an older extension is already installed, run:
-- ALTER EXTENSION pgcrypto UPDATE TO '2.6';
SELECT extversion FROM pg_extension WHERE extname = 'pgcrypto';

CREATE TEMP TABLE cookbook_keys AS
SELECT name,
       pg_read_binary_file(:'fixture_root' || '/' || pub_file) AS pub,
       CASE WHEN sec_file IS NOT NULL
            THEN pg_read_binary_file(:'fixture_root' || '/' || sec_file)
       END AS sec
FROM (VALUES
    ('control',            'lifecycle-control.pub.gpg',            'lifecycle-control.sec.gpg'),
    ('expired-key',        'lifecycle-expired-key.pub.gpg',        'lifecycle-expired-key.sec.gpg'),
    ('expired-subkey',     'lifecycle-expired-subkey.pub.gpg',     'lifecycle-expired-subkey.sec.gpg'),
    ('revoked-key',        'lifecycle-revoked-key.pub.gpg',        'lifecycle-revoked-key.sec.gpg'),
    ('revoked-key-old',    'lifecycle-revoked-key-old.pub.gpg',    NULL),
    ('revoked-subkey',     'lifecycle-revoked-subkey.pub.gpg',     'lifecycle-revoked-subkey.sec.gpg'),
    ('revoked-uid',        'lifecycle-revoked-uid.pub.gpg',        'lifecycle-revoked-uid.sec.gpg'),
    ('revoked-uid-only',   'lifecycle-revoked-uid-only.pub.gpg',   NULL),
    ('designated-revoker', 'lifecycle-designated-revoker.pub.gpg', NULL),
    ('revoked-primary-subkey', 'lifecycle-revoked-primary-subkey.pub.gpg', NULL),
    ('double-revoked-key', 'lifecycle-double-revoked-key.pub.gpg', NULL),
    ('multi-uid',          'lifecycle-multi-uid.pub.gpg',          NULL)
) AS t(name, pub_file, sec_file);

CREATE TEMP TABLE cookbook_messages AS
SELECT prefix,
       key_name,
       payload_label,
       pg_read_binary_file(:'fixture_root' || '/' || prefix || '.bin') AS signed,
       pg_read_binary_file(:'fixture_root' || '/' || prefix || '.sig') AS detached,
       convert_to('lifecycle payload ' || payload_label || E'\n', 'UTF8') AS payload
FROM (VALUES
    ('lifecycle-control',            'control',            'lifecycle-control'),
    ('lifecycle-expired-key',        'expired-key',        'lifecycle-expired-key'),
    ('lifecycle-expired-subkey',     'expired-subkey',     'lifecycle-expired-subkey'),
    ('lifecycle-expired-signature',  'control',            'expired-signature'),
    ('lifecycle-revoked-key',        'revoked-key',        'lifecycle-revoked-key'),
    ('lifecycle-revoked-subkey',     'revoked-subkey',     'lifecycle-revoked-subkey'),
    ('lifecycle-revoked-uid',        'revoked-uid',        'lifecycle-revoked-uid'),
    ('lifecycle-designated-revoker', 'designated-revoker', 'lifecycle-designated-revoker')
) AS t(prefix, key_name, payload_label);
```

The deterministic fixture times used below are:

| Name | Timestamp (UTC) | Meaning |
| --- | --- | --- |
| `T0` | `2025-01-01 00:00:00+00` | all fixture keys created |
| `TSIGN` | `2025-01-01 01:00:00+00` | fixture signatures created |
| `TREV` | `2025-01-01 02:00:00+00` | fixture revocations created |
| `TEXP` | `2025-01-02 00:00:00+00` | `T0 + 1 day` key expiry |
| `TSIGEXP` | `2025-01-02 01:00:00+00` | `TSIGN + 1 day` signature expiry |

The fingerprints used as anchors are:

- control: `295F44C997A36054D83CEF79F0834C7C7C189CF7`
- expired key: `0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F`
- revoked key: `B49C6F436E9826130826C762101ADF9F6C0004E7`
- designated revoker: `7DE4679358958404FDF72A529D4BAD522C9B79C9`
- revoked primary with signing subkey: `0B74A29F0F462574FA3E99A321AAEB6748300DFF`
- double-revoked key: `233C1BE7BA910703A01D7E541501C01DAAAFFE37`

## 1. Verification with explicit time and trust anchors (SQL 2.2)

`pgp_verify_bytea(message, key, at_time, trust_anchors)` verifies the signed
message, checks the supplied key's self-signatures/bindings, evaluates key and
signature lifecycle at `at_time`, and requires the primary fingerprint to be in
`trust_anchors`. It returns the payload only on success.

```sql
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-01 01:30:00+00',
           ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
       ) = m.payload AS signed_message_ok
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-control';
```

Detached verification has the same policy arguments:

```sql
SELECT pgp_verify_detached_bytea(
           m.payload,
           m.detached,
           k.pub,
           timestamptz '2025-01-01 01:30:00+00',
           ARRAY[' 295f44c997a36054d83cef79f0834c7c7c189cf7 ']
       ) AS detached_signature_ok
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-control';
```

Trust anchors are caller policy, not key-embedded facts:

- Each entry must be a full 40-hex V4 **primary** fingerprint; matching is
  case-insensitive and trims ASCII whitespace. Duplicate anchors are harmless.
- A subkey fingerprint never makes the primary key trusted.
- `ARRAY[]::text[]` is valid but trusts nothing. Verification then raises
  `Key is not trusted` (`39000`).
- A malformed entry raises `Malformed trust anchor "<value>"` (`22023`).
- `NULL` arguments return `NULL` via `STRICT`; any policy failure in
  an actual verification raises an error instead of returning a payload. In
  particular, never treat a `NULL` boolean result from a policy check as
  authorization.

## 2. Expiration boundaries and `at_time`

The expired-key fixture expires at `T0 + 1 day`. The whole-second boundary is
inclusive: valid before `2025-01-02 00:00:00+00`, expired at that timestamp.
Fractional `at_time` values floor to the containing whole second (including
pre-1970 timestamps), so `23:59:59.999999` is still before the boundary.

```sql
-- Valid: one second before expiry (fractional microseconds floor to :59).
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-01 23:59:59.999999+00',
           ARRAY['0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F']
       ) = m.payload AS valid_before_expiry
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-expired-key';

-- ERROR: Key has expired (SQLSTATE 39000) at T0 + 1 day and later.
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-02 00:00:00+00',
           ARRAY['0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F']
       )
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-expired-key';
```

Both primary and subkey expiration apply. In the expired-subkey fixture the
primary is cert-only and has no expiry, while its signing subkey expires at the
same boundary; verification raises `Key has expired` at and after
`2025-01-02 00:00:00+00`.

```sql
-- Valid before the subkey's expiry.
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-01 23:59:59+00',
           ARRAY['80ACFEC86E57B39DBAB7E394AC52E43A8B28ECDA']
       ) = m.payload AS valid_before_subkey_expiry
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-expired-subkey';
```

The control key has no expiry, but the `lifecycle-expired-signature` fixture's
signature was created with a one-day signature expiration:

```sql
-- Valid until TSIGN + 1 day.
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-02 00:59:59+00',
           ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
       ) = m.payload AS valid_before_signature_expiry
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-expired-signature';
```

At `2025-01-02 01:00:00+00` that verification raises `Signature has expired`
(`39000`). Signing with an expired or not-yet-valid key at `at_time` raises the
same key lifecycle errors before producing a signature.

## 3. Revocation boundaries and updated key blocks

A primary or subkey is revoked from the verified revocation packet's creation
time (`TREV` for these fixtures), and verification fails at and after that
instant.

```sql
-- Valid at TREV - 1 second.
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-01 01:59:59+00',
           ARRAY['B49C6F436E9826130826C762101ADF9F6C0004E7']
       ) = m.payload AS valid_before_revocation
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-revoked-key';

-- ERROR: Key has been revoked (SQLSTATE 39000) from TREV onward.
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-01 02:00:00+00',
           ARRAY['B49C6F436E9826130826C762101ADF9F6C0004E7']
       )
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-revoked-key';
```

Subkey revocation fails the whole signature verification at the same boundary.
Revoking one non-primary user ID does not necessarily invalidate the key: the
`lifecycle-revoked-uid` fixture has another active user ID and still verifies,
whereas `lifecycle-revoked-uid-only` has no active user ID left and raises
`Key has been revoked` at and after `TREV`.

### Updated key blocks are required

Lifecycle data comes only from packets in the supplied key block. The
`lifecycle-revoked-key-old` block is an older public export without the
revocation packet. It still verifies at and after `TREV` because the supplied
snapshot contains no revocation:

```sql
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-01 02:00:00+00',
           ARRAY['B49C6F436E9826130826C762101ADF9F6C0004E7']
       ) = m.payload AS old_block_snapshot_still_verifies
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = 'revoked-key-old'
WHERE m.prefix = 'lifecycle-revoked-key';
```

Callers must refresh public key blocks from the key distribution channel
before verifying; an old block cannot prove that the key is still unrevoked.

### Fail-closed revocation mechanisms

Designated revokers and revocation mechanisms this implementation cannot
verify fail closed with `Unsupported revocation mechanism` (`39000`) whenever
lifecycle is evaluated, regardless of `at_time`:

```sql
-- ERROR: Unsupported revocation mechanism (SQLSTATE 39000).
SELECT pgp_verify_bytea(
           m.signed,
           k.pub,
           timestamptz '2025-01-01 01:00:00+00',
           ARRAY['7DE4679358958404FDF72A529D4BAD522C9B79C9']
       )
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-designated-revoker';
```

## 4. Explicit-time signing (SQL 2.2)

The five-argument signing overload takes `(data, key, password, options,
at_time)`. Pass `''` for an unprotected key and `''` for default options.
Signing validates and selects the key at `at_time`, but it does **not**
backdate the signature: the OpenPGP signature creation time is the server's
current wall-clock time. There is no backdating option.

```sql
WITH signed AS (
    SELECT pgp_sign_bytea(
               'cookbook live signing'::bytea,
               (SELECT sec FROM cookbook_keys WHERE name = 'control'),
               '',
               '',
               now()
           ) AS message
)
SELECT pgp_verify_bytea(
           message,
           (SELECT pub FROM cookbook_keys WHERE name = 'control'),
           now() + interval '1 minute',
           ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
       ) = 'cookbook live signing'::bytea AS roundtrip_ok
FROM signed;
```

Signing with the expired key at or after its expiry raises `Key has expired`
before any signature is produced:

```sql
-- ERROR: Key has expired (SQLSTATE 39000).
SELECT pgp_sign_bytea(
           'too late'::bytea,
           (SELECT sec FROM cookbook_keys WHERE name = 'expired-key'),
           '',
           '',
           timestamptz '2025-01-02 00:00:00+00'
       );
```

## 5. Interpreting `pgp_key_status()` (SQL 2.3)

`pgp_key_status(key, at_time, trust_anchors)` returns one row per primary key
and subkey, in key-block/keyring order (within a block: primary first, then its
subkeys in packet order). Public and secret key blocks are accepted; no
password is used and secret bytes are never returned. Malformed key blocks
still raise `Corrupt key packet` (`39000`), malformed times/anchors raise the
same `22023` errors as SQL 2.2, and `STRICT` means any `NULL` input returns
zero rows.

For the control key at `TSIGN`:

```sql
SELECT fingerprint, key_id, primary_fingerprint, is_subkey,
       can_certify, can_sign, can_encrypt, can_authenticate,
       created_at, expires_at, revoked_at,
       trusted, valid, status, reason
FROM pgp_key_status(
    (SELECT pub FROM cookbook_keys WHERE name = 'control'),
    timestamptz '2025-01-01 01:00:00+00',
    ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
);
```

Key fields:

- `fingerprint`, `key_id`, `primary_fingerprint`: uppercase hex. Subkey rows
  carry their primary's `primary_fingerprint` and `is_subkey = true`.
- `created_at`: component creation time. `expires_at`: active expiration
  boundary (for subkeys, the earliest of the subkey and primary expiry).
  `revoked_at`: earliest verified revocation timestamp, including a future
  revocation that is not yet effective at `at_time`; `NULL` when absent.
- `can_certify`, `can_sign`, `can_encrypt`, `can_authenticate`: capabilities
  from the newest active verified self-signature(s), combined across equal
  newest creation times. `can_encrypt` is true for either communications or
  storage encryption capability. Invalid rows may still report capabilities;
  they describe the binding, not authorization.
- `trusted`: true only when this block's primary fingerprint is in
  `trust_anchors`; copied to its subkey rows. It never changes `valid` or
  `status`, and a subkey fingerprint anchor never establishes trust.
- `valid`: lifecycle-only validity at `at_time`. It is **not** a trust check
  and does **not** say that any particular signature verifies.
- `status` and `reason`: lifecycle outcome and exact SQL 2.2 error text.
  `reason` is `NULL` for `valid`.

### Status codes

| `status` | `reason` | Meaning |
| --- | --- | --- |
| `valid` | `NULL` | Valid at `at_time` (lifecycle only; check `trusted`, capabilities and the actual signature separately) |
| `not_yet_valid` | `Key is not yet valid` | `at_time` is before the primary or subkey creation time |
| `revoked` | `Key has been revoked` | Effective direct primary/subkey revocation, or no active self-signature remains after an effective UID revocation with certifications |
| `expired` | `Key has expired` | At/after active key expiration, or no active self-signature remains because self-signatures expired |
| `no_valid_self_signature` | `Key has no valid self-signature` | No verified self-signature is active at `at_time` |
| `unsupported_revocation` | `Unsupported revocation mechanism` | Designated revoker or unverifiable revocation mechanism; fails closed with capabilities false and timestamps `NULL` |

Status precedence matches SQL 2.2: not-yet-valid first, then effective
revocation, then no-active-self-signature/expiry conditions, then key
expiration. A subkey is valid only while its primary is valid; if the primary
is invalid, subkey rows copy the primary's `status`/`reason`, remain
`valid = false`, and retain the subkey's reported capabilities.

### Expiration, revocation and unsupported rows

```sql
WITH cases(key_name, at_time, anchors) AS (
    VALUES
        ('control',            timestamptz '2024-12-31 23:59:59+00', ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']),
        ('expired-key',        timestamptz '2025-01-02 00:00:00+00', ARRAY['0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F']),
        ('revoked-key',        timestamptz '2025-01-01 02:00:00+00', ARRAY['B49C6F436E9826130826C762101ADF9F6C0004E7']),
        ('designated-revoker', timestamptz '2025-01-01 01:00:00+00', ARRAY['7DE4679358958404FDF72A529D4BAD522C9B79C9'])
)
SELECT c.key_name, c.at_time, s.trusted, s.valid, s.status, s.reason,
       s.expires_at, s.revoked_at
FROM cases c
JOIN cookbook_keys k ON k.name = c.key_name
CROSS JOIN LATERAL pgp_key_status(k.pub, c.at_time, c.anchors) s
ORDER BY c.key_name;
```

The control key is `not_yet_valid` one second before `T0`; the expired key is
`expired` at `TEXP`; the revoked key is `revoked` at `TREV`; and the
designated-revoker fixture is always `unsupported_revocation` with all
capabilities false and `expires_at`/`revoked_at` `NULL`.

A future verified revocation is already reported in `revoked_at` while the key
is still valid before its effective time:

```sql
SELECT fingerprint, trusted, valid, status, reason, revoked_at
FROM pgp_key_status(
    (SELECT pub FROM cookbook_keys WHERE name = 'double-revoked-key'),
    timestamptz '2025-01-01 01:30:00+00',
    ARRAY['233C1BE7BA910703A01D7E541501C01DAAAFFE37']
);
```

This returns `valid = true`, `status = 'valid'`, and the earliest revocation
timestamp (`TREV`); the second revocation at `TREV + 1 hour` does not replace
the earliest boundary.

### Keyrings, subkeys and trust per block

```sql
SELECT fingerprint, primary_fingerprint, is_subkey,
       trusted, valid, status, reason
FROM pgp_key_status(
    (SELECT pub FROM cookbook_keys WHERE name = 'control') ||
    (SELECT pub FROM cookbook_keys WHERE name = 'revoked-key') ||
    (SELECT pub FROM cookbook_keys WHERE name = 'revoked-subkey'),
    timestamptz '2025-01-01 02:00:00+00',
    ARRAY[
        '295F44C997A36054D83CEF79F0834C7C7C189CF7',
        'B49C6F436E9826130826C762101ADF9F6C0004E7',
        'F7B5EC41968E875CE4D045A71E727920291496AB'
    ]
);
```

Rows appear in block order: the valid trusted control primary, the revoked
trusted revoked-key primary, then the revoked-subkey block's primary followed
by its revoked subkey. Trust is evaluated per primary block and copied to that
block's subkey rows; it does not rescue an invalid component.

When the primary itself is revoked, every subkey row fails closed with the
primary's status and reason while retaining the subkey's reported capabilities:

```sql
SELECT fingerprint, is_subkey, trusted, valid, status, reason, can_sign
FROM pgp_key_status(
    (SELECT pub FROM cookbook_keys WHERE name = 'revoked-primary-subkey'),
    timestamptz '2025-01-01 02:00:00+00',
    ARRAY['0B74A29F0F462574FA3E99A321AAEB6748300DFF']
);
```

Trust is independent of lifecycle validity. An empty anchor list or a subkey
anchor leaves `trusted = false` while `valid`/`status` stay lifecycle-only:

```sql
SELECT fingerprint, is_subkey, trusted, valid, status
FROM pgp_key_status(
    (SELECT pub FROM cookbook_keys WHERE name = 'expired-subkey'),
    timestamptz '2025-01-01 01:30:00+00',
    ARRAY['8C71B8B51A20A89CB6E5E090D6282482197548FA']
);
```

Both rows report `trusted = false` and `status = 'valid'` because the anchor
is a subkey fingerprint, not the primary fingerprint. Trusting the primary
fingerprint makes both rows trusted without changing their lifecycle status.

### V6 key inspection (SQL 2.4)

SQL 2.4 detects the key version automatically in `pgp_key_id()` and
`pgp_key_status()`. For V6 input the status function uses the same
status/reason codes and column layout as SQL 2.3, with 64-hex fingerprints and
16-hex key IDs, and trust anchors must be strict 64-hex V6 primary
fingerprints. V4 input keeps 40-hex anchors; V5 key blocks and mixed V4/V6
keyrings are rejected explicitly. The deterministic v6 fixtures in
`tests/v6/generated/` use fixed timestamps
(`T0 = 2026-01-01 00:00:00+00`), so their lifecycle rows are reproducible:

```sql
SELECT pgp_key_id(pg_read_binary_file(
    '/path/to/pgcrypto-rs/tests/v6/generated/ed25519-x25519-v6.pub.gpg'));
-- EF17768708971326

SELECT fingerprint, key_id, is_subkey, can_certify, can_sign,
       can_encrypt, trusted, valid, status, reason
FROM pgp_key_status(
    pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/ed25519-x25519-v6.pub.gpg'),
    timestamptz '2026-01-01 00:00:00+00',
    ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']
);
```

The fixture exercises the direct-key self-signature-only path (no User ID) and
returns the primary (`can_certify`, `can_sign`, key ID `D5DE8F51FE9FFD82`)
followed by its X25519 encryption subkey (key ID `EF17768708971326`), both
`trusted`, `valid`, and `status = 'valid'`. The other generated fixtures cover
the same boundary, expiry, revocation, `no_valid_self_signature` and
fail-closed `unsupported_revocation` outcomes as SQL 2.3.

### V6 signature verification (SQL 2.5)

SQL 2.5 keeps the same `pgp_verify*` signatures and binds the lifecycle-aware
overloads to unified V4/V6 wrappers. V6 verification needs the strict 64-hex V6
primary fingerprint as its trust anchor (a 40-hex anchor is rejected for V6
input) and the same explicit `at_time`; the frozen SQL 2.2–2.4 verification
functions remain V4-only and reject V6 input. With the generated fixtures at
`T0 = 2026-01-01 00:00:00+00`:

```sql
-- Detached V6 signature over message.txt (true).
SELECT pgp_verify_detached_bytea(
    pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/message.txt'),
    pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/detached-ed25519-v6.sig'),
    pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/ed25519-x25519-v6.pub.gpg'),
    timestamptz '2026-01-01 00:00:00+00',
    ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']
);

-- Inline-signed V6 message; returns the verified payload text.
SELECT pgp_verify(
    pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/signed-ed25519-v6.msg'),
    pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/ed25519-x25519-v6.pub.gpg'),
    timestamptz '2026-01-01 00:00:00+00',
    ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']
);
```

A wrong anchor width, an untrusted primary fingerprint, a lifecycle boundary
violation or a key/signature version mismatch raises the same 2.2/2.5 errors as
V4 (`Malformed trust anchor "<value>"`, `Key is not trusted`, `Key has
expired`/`revoked`, `Unsupported signature`). Because V6 signatures are salted
and non-deterministic, verify fixed vectors rather than comparing fresh raw
signature bytes. See [docs/rfc9580-v6.md](rfc9580-v6.md) and
[tests/v6/README.md](../tests/v6/README.md) for fingerprints and timestamps.

### V6 signing (SQL 2.6)

SQL 2.6 keeps the same lifecycle-aware `pgp_sign*` / `pgp_sign_detached*`
signatures and binds those four overloads to unified V4/V6 wrappers. The key
packet version selects the V4 or V6 parser and lifecycle/binding rules at
`at_time`; V5 keys fail with `Only V4 and V6 key packets are supported` and
mixed V4/V6 keyrings with `Cannot mix V4 and V6 keys in one keyring`. Frozen
SQL 2.0–2.5 signing remains V4-only and rejects V6 keys as `Corrupt key
packet` even after the shared library is upgraded.

V6 signing supports unprotected and protected Ed25519/Ed448 secret keys,
direct-key-only keys and signing subkeys. Protected fixtures use the passphrase
`secret`. For example, sign with the protected Ed448 fixture and verify the
result with SQL 2.5+ unified verification:

```sql
WITH signed AS (
    SELECT pgp_sign(
               'protected V6 Ed448 signing',
               pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/ed448-x448-v6-protected.sec.gpg'),
               'secret', '', timestamptz '2026-01-01 00:00:00+00'
           ) AS message
)
SELECT pgp_verify(
           message,
           pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/ed448-x448-v6-protected.pub.gpg'),
           now() + interval '1 minute',
           ARRAY['59193EC14644E434B33E62D7F1CAB128B0191354CE24B6E965D0C8BE5AB15E9A']
       ) AS verified_payload
FROM signed;
```

The `_bytea` and detached variants have the same five-argument shape
(`data, key, password, options, at_time`). `options` keeps the
`digest-algo=sha256|sha384|sha512` grammar: Ed25519 defaults to SHA-256, Ed448
defaults to SHA-512 and rejects SHA-256/SHA-384. `at_time` is a lifecycle
selection/check time only, not a signature creation timestamp, so verify at or
after the actual signing time. Protected keys distinguish missing passwords
(`Need password for secret key`), wrong passwords (`Wrong password for secret
key`), unsupported ciphers (`Unsupported cipher algorithm`) and malformed
protection headers (`Corrupt key packet`). V6 signatures carry fresh random
salts, so signing the same payload twice produces different bytes; verify them
rather than comparing raw signature bytes. Stages 4–6 (v6 encryption, remaining
protected-secret-key hardening and release hardening) remain deferred.

## 6. Safe authorization checks

`pgp_key_status()` is an introspection/preflight tool, not an authorization
oracle. A row with `status = 'valid'` means only that the component is
lifecycle-valid at `at_time`; it says nothing about whether the caller trusts
the primary key, whether the component has the required capability, or whether
a particular signature was made by it.

For authorization:

1. Prefer the SQL 2.2/2.5 lifecycle-aware verification functions
   (`pgp_verify*` / `pgp_verify_detached*`) with the correct `at_time` and
   caller-supplied version-matched primary-fingerprint `trust_anchors`. They
   enforce key validity, trust, capability, and cryptographic verification
   together, raising on failure. Use SQL 2.6 for V6 signing.
2. If you use `pgp_key_status()` to select or preflight a key, require
   `trusted AND valid AND can_sign` (or the needed capability), require the
   expected primary fingerprint, and still verify the actual data/signature
   with the same key block, `at_time` and anchors. Treat any error, `false` or
   `NULL` as denial. Do not use only `valid` or only `trusted`.
3. Use fresh key blocks. An old block verifies as the old snapshot even if a
   newer export contains a revocation.
4. Do not use the frozen SQL 2.1 verification functions for lifecycle-aware
   authorization: they are intentionally lifecycle-blind and V4-only. Use the
   SQL 2.2/2.5 overloads with explicit time and version-matched trust anchors
   (SQL 2.5+ is required for V6 signatures).

A safe preflight plus cryptographic decision for a detached signature:

```sql
WITH policy AS (
    SELECT k.pub,
           s.fingerprint,
           s.is_subkey,
           s.trusted,
           s.valid,
           s.can_sign,
           s.status,
           s.reason
    FROM cookbook_keys k
    CROSS JOIN LATERAL pgp_key_status(
        k.pub,
        timestamptz '2025-01-01 01:30:00+00',
        ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
    ) s
    WHERE k.name = 'control'
      AND s.fingerprint = '295F44C997A36054D83CEF79F0834C7C7C189CF7'
)
SELECT p.fingerprint,
       p.trusted, p.valid, p.can_sign, p.status,
       CASE
           WHEN p.trusted AND p.valid AND p.can_sign
           THEN pgp_verify_detached_bytea(
                    m.payload,
                    m.detached,
                    p.pub,
                    timestamptz '2025-01-01 01:30:00+00',
                    ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
                )
           ELSE false
       END AS authorized
FROM policy p
JOIN cookbook_messages m ON m.prefix = 'lifecycle-control';
```

The simpler and preferred check is just the SQL 2.2 verification call itself:

```sql
SELECT pgp_verify_detached_bytea(
           m.payload,
           m.detached,
           k.pub,
           timestamptz '2025-01-01 01:30:00+00',
           ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
       ) AS authorized
FROM cookbook_messages m
JOIN cookbook_keys k ON k.name = m.key_name
WHERE m.prefix = 'lifecycle-control';
```

For authorization decisions over multiple candidate keys, evaluate each key
block with its own `pgp_key_status()`/verification call and enforce the exact
key identity you intended. Do not concatenate unrelated key blocks and treat a
single `trusted` or `valid` row as permission for another block's signature.

## 7. Error quick reference

| SQLSTATE | Message | Trigger |
| --- | --- | --- |
| `22023` | `Invalid lifecycle time` | `at_time` is `infinity`, `-infinity` or unrepresentable |
| `22023` | `Digest algorithm "<digest>" is too weak for <curve>` | V6 Ed448 signing digest is SHA-256 or SHA-384 (only SHA-512 is allowed) |
| `22023` | `Malformed trust anchor "<value>"` | anchor entry is not 40 hex characters for V4/unknown input (`2.2`/`2.3`, and V4/unknown `2.4`/`2.5`) or not 64 hex characters for V6 input (`2.4` key inspection/`2.5` verification); V5/mixed inputs still validate 40- or 64-hex anchor syntax before the key-version error (a `NULL` element reports `""`) |
| `39000` | `Key is not trusted` | SQL 2.2 primary fingerprint is not in `trust_anchors` |
| `39000` | `Key is not yet valid` | `at_time` is before primary or subkey creation |
| `39000` | `Key has no valid self-signature` | no active verified self-signature at `at_time` |
| `39000` | `Key is not valid for signing` | signing key/component lacks active signing capability |
| `39000` | `Key has expired` | key or subkey at/after its active expiration |
| `39000` | `Key has been revoked` | direct primary/subkey revocation, or revoked-UID-only block at/after revocation |
| `39000` | `Unsupported revocation mechanism` | designated revoker or unverifiable revocation present |
| `39000` | `Signature has no creation time` | data signature has no creation-time subpacket |
| `39000` | `Signature is not yet valid` | signature creation time is after `at_time` |
| `39000` | `Signature has expired` | signature is at/after creation + signature expiration |
| `39000` | `Corrupt key packet` | malformed/truncated key block, malformed V6 secret-key protection header in SQL 2.6 signing, or failed key-binding validation |
| `39000` | `Need password for secret key` | SQL 2.6 protected signing key with missing or empty password |
| `39000` | `Wrong password for secret key` | SQL 2.6 protected signing key with an incorrect password |
| `39000` | `Unsupported cipher algorithm` | SQL 2.6 protected V6/V4 signing key with an unsupported S2K cipher/AEAD code |
| `39000` | `Unsupported signature` | unsupported signature version/type/hash, V5/mixed key input, or key/signature version mismatch in SQL 2.5+ verification |
| `39000` | `Only V4 and V6 key packets are supported` | V5 key block passed to unified `pgp_key_id`/`pgp_key_status` (2.4+), unified verification (2.5+) or unified signing (2.6) |
| `39000` | `Cannot mix V4 and V6 keys in one keyring` | mixed V4/V6 keyring passed to unified `pgp_key_id`/`pgp_key_status` (2.4+), unified verification (2.5+) or unified signing (2.6) |

See [docs/signing.md](signing.md#errors) for the complete
2.1/2.2/2.3/2.4/2.5/2.6 error table, NULL handling rules and API signatures.
