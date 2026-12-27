# pgcrypto (Rust)

[![CI](https://github.com/Nebugodanesser/pgcrypto-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Nebugodanesser/pgcrypto-rs/actions/workflows/ci.yml)
[![Release packages](https://github.com/Nebugodanesser/pgcrypto-rs/actions/workflows/release.yml/badge.svg)](https://github.com/Nebugodanesser/pgcrypto-rs/actions/workflows/release.yml)

A pure-Rust, drop-in replacement for PostgreSQL's contrib `pgcrypto` extension.

The extension is deliberately named **`pgcrypto`**: `CREATE EXTENSION pgcrypto`,
`pgcrypto.control`, `pgcrypto.so` and `pgcrypto--*.sql` are the same names the
contrib module uses. The long-term goal is a superset of the contrib API,
including modern hash names and elliptic curves.

> **Extension-only SQL 2.1/2.2/2.3/2.4 API — not compatible with contrib.**
> Release 1.1.0 added OpenPGP signing and verification (`pgp_sign*` /
> `pgp_verify*`) as extension SQL version **2.1**: Ed25519, RSA
> (2048/3072/4096) and ECDSA (NIST P-256/P-384/P-521) signed messages and
> detached signatures. Release **1.1.1** is a security fix that validates key
> bindings before using any key. Release **1.2.0** adds SQL version **2.2**:
> explicit-time, explicit-trust-anchor lifecycle overloads for expiration,
> revocation and caller-supplied trust policy. Release **1.3.0** added SQL
> version **2.3**: the additive `pgp_key_status` key-status/introspection
> helper. Release **1.4.0** ships SQL version **2.4**, which keeps the
> 62-function catalogue and upgrades
> key inspection, signature verification, signing and encryption/decryption in
> place for unified V4/V6 RFC 9580 support: `pgp_key_id` and `pgp_key_status`
> detect V4 or V6 key blocks automatically (including 64-hex V6 fingerprints
> and matching 64-hex trust anchors), the four lifecycle-aware `pgp_verify*`
> overloads verify V4 and V6 signed messages and detached signatures (including
> salted V6 signatures; no lifecycle-blind V6 API), the four lifecycle-aware
> `pgp_sign*` / `pgp_sign_detached*` overloads sign with V4 and V6 keys
> (including protected V6 secret keys, direct-key-only keys and signing
> subkeys; no lifecycle-blind V6 API), and the unified `pgp_pub_encrypt*`/
> `pgp_pub_decrypt*` and `pgp_sym_decrypt*` overloads write/read V6 PKESK v6 +
> SEIPDv2 (AEAD/HKDF), V6 SKESK v6 and v4 Argon2 SKESK messages while frozen
> V4 symmetric encryption remains byte-compatible. These functions do not exist in contrib
> `pgcrypto`. A database that uses them cannot be downgraded or restored
> against contrib. The existing `2.0` surface stays frozen and
> contrib-compatible (37 functions), and frozen SQL `2.0`–`2.3` keep strict V4
> behaviour; see [docs/signing.md](docs/signing.md) for the API contract and
> links to the official PostgreSQL `pgcrypto` documentation, and
> [docs/rfc9580-v6.md](docs/rfc9580-v6.md) for the v6 plan. The
> [lifecycle and trust cookbook](docs/lifecycle-cookbook.md) has runnable SQL
> 2.2/2.3/2.4 examples for expiration, revocation, trust anchors, v6
> inspection/verification/signing and safe authorization checks.

## Status

Current package release: **1.4.1**. The default extension SQL version in
this tree is **2.4** (the contrib-compatible `2.0` surface, the frozen 2.1
OpenPGP signing API, the frozen 2.2 lifecycle-aware overloads with explicit
time and trust anchors, the frozen 2.3 key-status introspection helper, and
the unified SQL 2.4 `pgp_key_id`/`pgp_key_status` key inspection,
lifecycle-aware `pgp_verify*` V4/V6 signature verification,
`pgp_sign*`/`pgp_sign_detached*` V4/V6 signing and unified V4/V6
public-key/symmetric decryption, 62 functions in total). SQL `2.4` adds no
functions over `2.3`; it rebinds 24 existing functions in place: two
key-inspection functions, four lifecycle-aware verification overloads, four
lifecycle-aware signing overloads, four `pgp_sym_decrypt*` overloads, four
`pgp_pub_encrypt*` overloads and six `pgp_pub_decrypt*` overloads. Frozen SQL
`2.0`–`2.3` keep strict V4 behaviour with 40-hex anchors and V4-only key
inspection, verification, signing and encryption/decryption. Database `2.0`
remains frozen at the 37-function
contrib 1.4 catalogue, `2.1` remains frozen at 53 lifecycle-blind functions,
`2.2` at 61 functions and `2.3` at 62 functions; all are still installable
with `CREATE EXTENSION pgcrypto VERSION '2.0'` / `'2.1'` / `'2.2'` / `'2.3'`,
and databases created with previous releases upgrade to `2.4` in place. See
[CHANGELOG.md](CHANGELOG.md) for the release summary.

Milestone M1 is complete:

- `digest(text, text)` and `digest(bytea, text)`
- `hmac(text, text, text)` and `hmac(bytea, bytea, text)`
- `gen_random_bytes(int4)`
- `gen_random_uuid()`
- `fips_mode()` (always `false`)

Milestone M2 is complete — the password-hashing family:

- `crypt(password, salt)` for traditional DES, extended DES (`_`), md5-crypt
  (`$1$`), bcrypt (`$2a$` and `$2x$`) and sha-crypt (`$5$`, `$6$`)
- `gen_salt(type)` and `gen_salt(type, rounds)` for `des`, `xdes`, `md5`, `bf`,
  `sha256crypt` and `sha512crypt`

The implementation reproduces the observable quirks of contrib rather than an
idealised spec: `strtoint()` saturation on `rounds=` (a `NOTICE`, not an error),
the raw salt prefix fed to sha-crypt's digest B, DES lenient salt decoding and
eight-byte password truncation, and the bcrypt `$2x$` sign-extension bug.

Milestone M3 is complete — raw symmetric encryption:

- `encrypt(data, key, type)` and `decrypt(data, key, type)`
- `encrypt_iv(data, key, iv, type)` and `decrypt_iv(data, key, iv, type)`
- AES-128/192/256, Blowfish, DES, 3DES and CAST5
- CBC, ECB and CFB modes; `/pad:pkcs` (default) and `/pad:none`
- contrib's cipher aliases: `aes`, `rijndael`, `blowfish`, `bf`, `des`,
  `3des`, `cast5`, plus `-cbc`/`-ecb`/`-cfb` forms

The key and IV rules follow contrib exactly: keys are truncated to the
algorithm maximum and zero-padded (AES picks 128/192/256 bits from the input
length, DES/3DES use 8/24 bytes, CAST5 pads short keys, Blowfish cycles short
keys), IVs are truncated or zero-padded to the block size, and the CFB modes
ignore the padding option because OpenSSL treats them as stream ciphers.

Milestone M4 is complete — PGP ASCII armor:

- `armor(bytea)` and `armor(bytea, keys text[], values text[])`
- `dearmor(text)`
- `pgp_armor_headers(text)` returning `(key, value)` rows

Milestone M5 is complete — symmetric OpenPGP:

- `pgp_sym_encrypt` / `pgp_sym_decrypt` and their `_bytea` variants
- SEIPD packets (tag 18) with MDC, and the resynchronising CFB of the old
  pre-MDC packet (tag 9) via `disable-mdc=1`
- ciphers AES-128/192/256, 3DES, CAST5 and Blowfish; Twofish is accepted by
  the parser and rejected at initialisation, exactly like contrib
- S2K modes 0, 1 and 3 with MD5, SHA-1, RIPEMD-160 and SHA-256/384/512,
  including contrib's iteration-count rounding
- ZIP (raw DEFLATE) and ZLIB compression; bzip2 is rejected with
  `Unsupported compression algorithm`, as contrib does
- options `cipher-algo`, `s2k-mode`, `s2k-count`, `s2k-digest-algo`,
  `s2k-cipher-algo`, `sess-key`, `compress-algo`, `compress-level`,
  `disable-mdc`, `convert-crlf`, `unicode-mode`, `ignore-cipher-failure`,
  `ignore-mdc-error`, `debug` and `expect-*`

The quirks are reproduced deliberately: with `sess-key=0` the packet names
`aes128` while the S2K-derived key is reshaped for whatever data cipher the
SEIPD packet uses, AES picks 128/192/256 bits from the derived length, 3DES
zero-pads or truncates to 24 bytes, CAST5 truncates to 16 and Blowfish takes
the key verbatim. `expect-*` mismatches raise `NOTICE`, not an error, and the
iteration count chosen for a fresh `s2k-count=-1` key floats between 65 536
and 262 144 iterations like contrib's.

Milestone M6 is complete — public-key OpenPGP:

- `pgp_pub_encrypt` / `pgp_pub_decrypt` and their `_bytea` variants, with the
  same 2/3/4-argument signatures as contrib
- `pgp_key_id(bytea)`, including `SYMKEY`, `ANYKEY` and the contrib error
  cases (keyrings, V3 packets, unknown algorithms)
- V4 key parsing for RSA, ElGamal, DSA, ECDH, ECDSA and EdDSA, both public and
  secret packets, with the S2K-protected secret forms (clear, checksum and
  SHA-1 hide types); `pgp_key_id` reports the encryption subkey ID for every
  supported curve, where contrib only knows RSA and ElGamal
- RSA and ElGamal PKESK encryption/decryption, plus ECDH as a superset:
  Curve25519Legacy, NIST P-256, P-384 and P-521
- rPGP supplies only the public-key primitives and the secret-key parser; the
  packet framing, options, session-key checksum and error mapping stay ours so
  the output and the messages match contrib byte for byte

ElGamal is implemented locally on top of `num-bigint-dig` because rPGP does not
implement it: V4 ElGamal encryption keys (algorithm 16), the secret-key
protection unwrapping, EME-PKCS1-v1_5 padding and contrib's `decide_k_bits()`
rule are all in `src/pgp/elgamal.rs` and `src/pgp/key.rs`. Encryption computes
`c1 = g^k mod p` and `c2 = m·y^k mod p`; decryption recovers
`m = c2·(c1^x)^(p-2) mod p`, rejects a zero shared value, verifies the session
key checksum and length (`Session key too big` above 32 bytes), and requires
the PKESK to end after the second MPI. The secret key's checksum/SHA-1
protection is verified locally with the same failures as contrib. Contrib's
`pgcrypto` exposes no signature functions, so signing and verification are not
part of the contrib compatibility surface; they are the extension-only SQL
2.1/2.2/2.3/2.4 API described below.

### OpenPGP signing and verification (SQL 2.1, extension-only)

SQL 2.1 adds sixteen signing and verification overloads and nothing else, for
53 functions in total; the frozen `2.0` catalogue stays at the exact 37
contrib functions. **This API is not compatible with contrib:** the functions
do not exist there, so a database that uses them cannot be downgraded or
restored against contrib `pgcrypto`. The full contract, error table and
algorithm details are in [docs/signing.md](docs/signing.md); the reused armoring,
NULL-handling and key-handling primitives link to the official PostgreSQL
manual from there rather than duplicating it.

Signed messages:

- `pgp_sign(text, bytea [, text [, text]]) -> bytea` and
  `pgp_sign_bytea(bytea, bytea [, text [, text]]) -> bytea`
- `pgp_verify(bytea, bytea) -> text` and `pgp_verify_bytea(bytea, bytea) -> bytea`

Detached signatures:

- `pgp_sign_detached(text, bytea [, text [, text]]) -> bytea` and
  `pgp_sign_detached_bytea(bytea, bytea [, text [, text]]) -> bytea`
- `pgp_verify_detached(text, bytea, bytea) -> boolean` and
  `pgp_verify_detached_bytea(bytea, bytea, bytea) -> boolean`

The first data argument selects text or raw bytea input; signing overloads
accept an optional key password (empty means unprotected, `NULL` returns
`NULL` via `STRICT`) followed by an optional options string, with positional
arguments and unnamed SQL argument lists. Signing functions are
`VOLATILE STRICT PARALLEL SAFE`; verification functions are
`IMMUTABLE STRICT PARALLEL SAFE`. Signing requires an unlocked secret key and
emits binary OpenPGP output; compose ASCII armor with the existing `armor()` /
`dearmor()` functions, because armor is not a signing option. A signed message
contains one-pass signature, literal-data and signature packets; detached
signing produces one standalone signature packet.

The only option is `digest-algo=sha256|sha384|sha512`. Defaults and minimums
follow the key: SHA-256 for RSA, Ed25519 and NIST P-256; SHA-384 for P-384
(which rejects SHA-256); SHA-512 for P-521 (which rejects SHA-256 and SHA-384).
Malformed, unknown or too-weak options raise SQLSTATE `22023`; key, password,
parsing and signature failures raise `39000`. `text-mode=1` and `armor` are
intentionally rejected as options. Verification accepts both binary signatures
and OpenPGP text signatures (including `gpg --sign --textmode` /
`--detach-sign --textmode`, with standard LF/CRLF canonicalisation), but the
signing functions always emit binary signatures.

Signing supports RSA PKCS#1 v1.5 (2048/3072/4096-bit keys), Ed25519 and ECDSA
over NIST P-256/P-384/P-521, with SHA-256/SHA-384/SHA-512 subject to the curve
minimums. DSA keys and SHA-1 signatures are accepted on **verification only**
for legacy OpenPGP data; signing rejects them. Brainpool curves and post-quantum
algorithms are out of scope for 1.x. RFC 9580 v6 keys are supported in SQL 2.4
below with unified key inspection, lifecycle-aware signature verification,
lifecycle-aware signing and unified public-key/symmetric decryption; Stage 5
protected-key hardening/zeroization and Stage 6 release hardening are
complete in release 1.4.0, including optional third-party OpenPGP.js 6.3.3
interoperability checks.

Signing key selection prefers a signing-capable primary key and otherwise uses
the single signing subkey; public-only keys, keys with no signing capability,
ambiguous multiple signing subkeys, multiple key blocks and unsupported
key algorithms/curves are rejected (algorithm support is checked before the
password). Key blocks are cryptographically validated before use in release
1.1.1: primary self-signatures, user-ID/user-attribute certifications, subkey
bindings and signing-subkey back-signatures must verify, unsigned or forged
components are rejected as `Corrupt key packet`, and key flags come only from
verified self-signatures (third-party certifications are ignored).
Verification accepts public or secret key blocks and needs no
password; a signed message returns its verified payload or raises an error and
never returns unverified data, while detached verification returns `false` for
a validly parsed supported signature over different data or with a different
key, and raises an error for malformed, unsupported, multi-signature or
ambiguous input. The frozen 2.1 verification functions are lifecycle-blind:
key expiration, revocation and owner trust are not evaluated; the SQL 2.2
overloads add that policy. GnuPG interoperability in both directions, including
`gpg --detach-sign` and `gpg --verify sig data`, is covered by
`scripts/interop-pgp-sign.sh` and the committed fixtures in `tests/signed/`
and `tests/detached/`. Optional third-party RFC 9580 v6 interoperability with
pinned OpenPGP.js 6.3.3 is covered by `scripts/interop-v6-openpgp.sh` after
`npm ci --prefix tests/v6/interop`; it tests bidirectional signatures,
encryption/decryption, protected/unprotected Ed25519/Ed448 keys, PKESK v6 +
SEIPDv2 (EAX/OCB/GCM), SKESK v6/v4 and RFC 9580 Appendix A vectors. Node/npm
and OpenPGP.js are only test-time dependencies, never extension or package
dependencies. See [SECURITY.md](SECURITY.md) for the zeroization, fuzzing and
dependency-policy notes.

### Lifecycle-aware signing and verification (SQL 2.2, extension-only)

SQL 2.2 adds eight lifecycle-aware overloads and nothing else, for 61
functions in total while the frozen `2.1` catalogue stays at 53 functions and
`2.0` at 37. The new overloads are **additive**: the existing 2.1 functions
keep their signatures, `IMMUTABLE` attributes and lifecycle-blind behaviour.
All 2.2 arguments are positional and unnamed.

Signed messages:

- `pgp_sign(text, bytea, text, text, timestamptz) -> bytea` and
  `pgp_sign_bytea(bytea, bytea, text, text, timestamptz) -> bytea`
- `pgp_verify(bytea, bytea, timestamptz, text[]) -> text` and
  `pgp_verify_bytea(bytea, bytea, timestamptz, text[]) -> bytea`

Detached signatures:

- `pgp_sign_detached(text, bytea, text, text, timestamptz) -> bytea` and
  `pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz) -> bytea`
- `pgp_verify_detached(text, bytea, bytea, timestamptz, text[]) -> boolean`
  and `pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]) ->
  boolean`

Signing overloads are `VOLATILE STRICT PARALLEL SAFE` and require all four
password/options/time arguments (`''` selects an unprotected key/default
options; `NULL` returns `NULL` via `STRICT`). Verification overloads are
`IMMUTABLE STRICT PARALLEL SAFE` and take explicit `at_time timestamptz` and
`trust_anchors text[]`; `NULL` in any argument returns `NULL`.

Lifecycle and trust rules:

- **Trust anchors are caller policy.** For V4/unknown input (frozen SQL
  2.2/2.3 verification, and V4/unknown SQL 2.4 verification), `trust_anchors`
  must be a non-`NULL` array of full 40-hex V4 primary fingerprints
  (case-insensitive, ASCII whitespace trimmed around entries). SQL 2.4 key
  inspection and verification require strict 64-hex V6 primary fingerprints
  for V6 input instead; a malformed or mismatched-width entry
  raises `Malformed trust anchor "<value>"` (`22023`), and an empty array or a
  primary fingerprint not in the list raises `Key is not trusted` (`39000`).
  Trust is never inferred from key packets, self-signatures or third-party
  certifications; trust anchors apply to signatures from the primary key or
  its subkeys. `at_time` is converted to whole Unix seconds; `infinity`,
  `-infinity` and unrepresentable values raise `Invalid lifecycle time`
  (`22023`).
- **Explicit validity boundaries.** A data signature needs a creation time
  (`Signature has no creation time`), is not yet valid before it
  (`Signature is not yet valid`) and expires at
  `creation + signature_expiration` (`Signature has expired`). Primary keys
  and subkeys are not yet valid before their creation time, expire at
  `creation + key_expiration` (`Key has expired`), and are revoked from the
  verified revocation's creation time (`Key has been revoked`). Primary
  lifecycle is checked before subkeys; both primary and subkey expiration
  apply.
- **Only verified self-signatures establish lifecycle metadata.** Future
  self-signatures are ignored and expired ones excluded; the newest active
  self-signature determines flags and expiration. Key-binding validation from
  1.1.1 remains mandatory. Primary-key revocations, subkey revocations and
  user-ID certification revocations are evaluated. Revoking a non-primary UID
  leaves the key usable through another active self-signature; a block whose
  only UID is revoked fails as `Key has been revoked` at/after the revocation.
  Designated revokers and unverifiable revocation mechanisms fail closed with
  `Unsupported revocation mechanism` (`39000`).
- **Updated key blocks are required.** Revocation/expiration are evaluated
  only from packets in the supplied key block. An old export without the
  revocation packet still verifies under the old snapshot at a later `at_time`;
  callers must supply an updated block carrying revocations.
- **Detached policy failures raise errors.** A supported detached signature
  with no matching issuer or over wrong data still returns `false` after
  policy passes, but every lifecycle or trust failure raises an error rather
  than returning `false`. Signed-message verification never returns payload
  bytes on failure.
- **No backdating.** 2.2 signing validates/selects the key at `at_time`, but
  rPGP stamps the produced signature with the current wall-clock time. There
  is no backdating option: a key valid at a historical `at_time` but expired
  now cannot produce a signature that passes 2.2 verification, and a signature
  produced for a historical time is not-yet-valid at that time.
- **Key-status helper omitted from 2.2.** 1.2.0 deliberately exposes only
  these eight overloads; the structured key-status/introspection helper is
  added additively by SQL 2.3 below without changing the frozen 2.2 contract.

The full contract, boundary rules and error table are in
[docs/signing.md](docs/signing.md).

### Key-status introspection (SQL 2.3, extension-only)

SQL 2.3 adds one function and nothing else, for 62 functions in total, while
the frozen `2.2` catalogue stays at 61 functions, `2.1` at 53 and `2.0` at 37.
The new function is **additive**: all 2.0, 2.1 and 2.2 signatures, attributes
and behaviour are unchanged.

```sql
pgp_key_status(key bytea, at_time timestamptz, trust_anchors text[])
  RETURNS TABLE (
    fingerprint text, key_id text, primary_fingerprint text,
    is_subkey boolean, can_certify boolean, can_sign boolean,
    can_encrypt boolean, can_authenticate boolean,
    created_at timestamptz, expires_at timestamptz, revoked_at timestamptz,
    trusted boolean, valid boolean, status text, reason text)
```

The function is `IMMUTABLE STRICT PARALLEL SAFE`, with positional unnamed
inputs and named `OUT` columns. It returns one row per primary key and subkey
in key-block/keyring order (primary then subkeys per block). `key` is parsed
and cryptographically validated like a 2.2 verification key block; malformed
blocks raise `Corrupt key packet` (`39000`), invalid times or trust anchors
raise `22023` with the same messages as 2.2, and `NULL` in any argument returns
zero rows through `STRICT`. Public and secret blocks are accepted; no password
is used and secret material is not returned.

- `status` is one of `valid`, `not_yet_valid`, `expired`, `revoked`,
  `no_valid_self_signature` or `unsupported_revocation`; `reason` is the
  exact 2.2 error text for invalid rows (`Key is not yet valid`,
  `Key has expired`, `Key has been revoked`, `Key has no valid self-signature`,
  `Unsupported revocation mechanism`) and `NULL` for `valid`. Lifecycle
  failures become row status/reason values rather than raised errors, with the
  same precedence as 2.2 (not-yet-valid first, then effective revocation,
  active-empty revoked/expired/no-self-signature, then expiry). The
  `unsupported_revocation` rows fail closed with all capabilities false and
  `expires_at`/`revoked_at` `NULL`.
- Capabilities come from the newest active verified self-signature(s),
  combined across equal newest creation times; `can_encrypt` is the union of
  communications and storage encryption flags. `expires_at`/`revoked_at`
  report the earliest active/verified boundary, including a future verified
  revocation that is not yet effective; subkey rows also carry the earliest
  primary boundary. If the primary is invalid, subkey rows fail closed with
  the primary's `status`/`reason` while retaining the subkey's own
  capabilities.
- `trusted` is true only when the block's primary fingerprint appears in
  `trust_anchors` (same 40-hex, case-insensitive, whitespace-trimmed,
  duplicate-safe matching as 2.2; subkey anchors never establish trust). Trust
  is per primary block, is copied to its subkey rows, and does not alter
  `valid`/`status`. `valid` is lifecycle-only, so authorization callers must
  check `trusted`, `valid`, capabilities and their own signature verification,
  or use the 2.2 verification functions.
- `at_time` uses the same floor-to-whole-Unix-seconds conversion as 2.2
  (`micros.div_euclid(1_000_000)`), including pre-1970 fractional timestamps.

SQL `2.3` itself is frozen and remains strict V4 with 40-hex anchors. SQL
`2.4` rebinds `pgp_key_id` and `pgp_key_status` to unified V4/V6 wrappers,
rebinds the four lifecycle-aware `pgp_verify*` overloads to unified V4/V6
verification wrappers, rebinds the four lifecycle-aware signing overloads to
unified V4/V6 signing wrappers, and rebinds the 14 symmetric-decryption and
public-key encryption/decryption overloads to unified V4/V6 wrappers without
adding any SQL functions. Frozen SQL `2.2`/`2.3` key inspection, verification,
signing and encryption/decryption stay V4-only; the lifecycle-blind SQL 2.1
functions stay V4-only too.

The complete column, status and error contract is in
[docs/signing.md](docs/signing.md); the
[lifecycle and trust cookbook](docs/lifecycle-cookbook.md) works through the
status codes and a safe authorization pattern with the committed fixtures.

### RFC 9580 v6 key inspection (SQL 2.4, extension-only)

SQL 2.4 adds no functions and keeps the 62-function catalogue, while frozen
SQL `2.0` (37), `2.1` (53), `2.2` (61) and `2.3` (62) stay unchanged. It
replaces `pgp_key_id` and `pgp_key_status` with unified wrappers that detect
V4 or V6 key packets internally and select the matching parser and trust-anchor
width:

```sql
pgp_key_id(key bytea) -> text
pgp_key_status(key bytea, at_time timestamptz, trust_anchors text[])
  RETURNS TABLE ( ... same fifteen columns as SQL 2.3 ... )
```

`pgp_key_id` returns the upper-case 16-hex key ID of the single encryption
subkey: the V6 key ID is the high 64 bits of the 32-byte V6 fingerprint. V4
and non-key inputs keep the frozen V4 path (including PKESK/SKESK message
inspection), so V6 PKESK/SKESK message inspection remains outside SQL 2.4.
V5 keys are
rejected with `Only V4 and V6 key packets are supported` (`39000`), and mixed
V4/V6 keyrings with `Cannot mix V4 and V6 keys in one keyring` (`39000`).

`pgp_key_status` is `IMMUTABLE STRICT PARALLEL SAFE`, uses the exact 2.3
column names/types and status/reason semantics, returns upper-case 40-hex V4
or 64-hex V6 fingerprints and 16-hex key IDs in input order (primary then
subkeys), treats v6 direct-key self-signatures as first-class lifecycle
sources, and fails closed on unsupported revocation mechanisms with
`unsupported_revocation`, all capabilities false and
`expires_at`/`revoked_at` `NULL`. Trust anchors are strict 40-hex V4 primary
fingerprints for V4/unknown input and strict 64-hex V6 primary fingerprints for
V6 input; a mismatched width raises `Malformed trust anchor "<value>"`
(`22023`), while malformed anchors still take precedence over V5/mixed
key-version errors and invalid lifecycle times take precedence over both. The
mandatory minimum is Ed25519 (27) + X25519 (25); Ed448 (28) + X448 (26) are
also supported, with SHA-256/SHA-384/SHA-512 and SHA3-256/SHA3-512
verification when rPGP validates the signature.

Frozen SQL `2.0`–`2.3` scripts, functions and catalogs keep strict V4 parsing
and strict 40-hex anchors; they reject V6 keys and 64-hex anchors even after
shared-library upgrades. SQL `2.4` itself also provides unified V4/V6 signature
verification and signing as described below; no frozen `2.4` base script is
shipped (the default `2.4` base is generated by pgrx). See
[docs/rfc9580-v6.md](docs/rfc9580-v6.md) for the full v6 plan and
[tests/v6/README.md](tests/v6/README.md) for the deterministic rPGP fixtures
and RFC 9580 Appendix A vectors.

### RFC 9580 v6 signature verification (SQL 2.4, extension-only)

SQL 2.4 adds no functions and keeps the 62-function catalogue. It rebinds
`pgp_verify`, `pgp_verify_bytea`, `pgp_verify_detached` and
`pgp_verify_detached_bytea` (the lifecycle-aware overloads introduced in SQL
2.2) to unified wrappers that detect V4 or V6 key packets and dispatch to the
matching parser, trust-anchor width and signature rules, as part of the
24-rebind `2.3--2.4` upgrade script:

- V4/unknown input keeps the frozen V4 path with strict 40-hex anchors;
  V6 input uses strict 64-hex V6 primary fingerprints. Anchor syntax, NULL
  elements, case/whitespace trimming, empty arrays, subkey-anchor rejection
  and error precedence follow 2.4 (invalid lifecycle time first, anchors before
  key/message/signature errors, V5/mixed keyrings validate 40-or-64-hex syntax
  before the version error and report `Only V4 and V6 key packets are
  supported` / `Cannot mix V4 and V6 keys in one keyring`, SQLSTATE `39000`).
- The message or detached signature must contain exactly one supported data
  signature whose version matches the key version; unsupported versions,
  types, hashes or cross-version key/signature pairs raise `Unsupported
  signature` (`39000`). V4 keeps SHA-1/SHA-256/SHA-384/SHA-512 verification;
  V6 accepts SHA-256/SHA-384/SHA-512 and SHA3-256/SHA3-512, including salted
  V6 signatures. V6 issuer matching accepts 64-hex fingerprints and 16-hex key
  IDs. The 2.2 lifecycle, revocation, trust and fail-closed unsupported-
  revocation rules apply identically to both versions.
- Frozen SQL `2.0`–`2.3` keep strict V4 verification and 40-hex anchors even
  after a shared-library upgrade, and the lifecycle-blind SQL 2.1 functions
  stay V4-only; there is no lifecycle-blind V6 API. V6 signature bytes are
  non-deterministic (random salts), so tests verify fixed vectors and
  signatures rather than comparing fresh raw signature bytes. SQL 2.4 also
  provides unified V6 signing and encryption/decryption, with Stage 5
  protected-key hardening/zeroization and Stage 6 release hardening complete
  in release 1.4.0. Deterministic fixtures add 14 detached
  V6 signatures, 7 inline-signed messages and 6 encrypted V6 messages under
  `tests/v6/generated/`, alongside the RFC 9580 Appendix A.7–A.12 vectors;
  optional third-party OpenPGP.js 6.3.3 interop is exercised by
  `scripts/interop-v6-openpgp.sh`. See
  [tests/v6/README.md](tests/v6/README.md).

### RFC 9580 v6 signing (SQL 2.4, extension-only)

SQL 2.4 adds no functions and keeps the 62-function catalogue. It rebinds
`pgp_sign`, `pgp_sign_bytea`, `pgp_sign_detached` and
`pgp_sign_detached_bytea` (the lifecycle-aware overloads introduced in SQL
2.2) to unified wrappers that detect V4 or V6 key packets and dispatch to the
matching parser, signing-key selection and lifecycle rules, as part of the
24-rebind `2.3--2.4` upgrade script:

- V4 and unknown/framing-error input keep the frozen V4 path; V6 key blocks
  use the V6 parser and lifecycle/binding rules at `at_time`, including
  direct-key-only keys and V6 signing subkeys with verified bindings and
  embedded back-signatures. V5 keys fail with `Only V4 and V6 key packets are
  supported` and mixed V4/V6 keyrings with `Cannot mix V4 and V6 keys in one
  keyring` (`39000`).
- V6 signing supports unprotected and password-protected Ed25519 (27) and
  Ed448 (28) secret keys. Ed25519 defaults to SHA-256; Ed448 defaults to
  SHA-512 and rejects SHA-256/SHA-384 with
  `Digest algorithm "<digest>" is too weak for Ed448` (`22023`). The options
  grammar remains `digest-algo=sha256|sha384|sha512`. `at_time` is a lifecycle
  selection/check time only, not a signature creation timestamp, and V6
  signatures carry random salts and are non-deterministic.
- Protected V6 keys validate the RFC 9580 secret-key protection header before
  unlocking: usage `0` (unprotected), `253` (AEAD with AES-128/192/256 and
  EAX/OCB/GCM nonces plus Argon2 or IteratedAndSalted S2K) or `254` (CFB
  ciphers 1–4/7–13 with Salted or IteratedAndSalted S2K), SHA-2/SHA-3 S2K
  hashes, exact cumulative parameter length and shared rPGP Argon2 bounds
  (`t,p 1..=32`, memory exponent `3+ceil(log2(p))..=21`). Protected signing
  and PKESK decryption unlock the owned packet once, drop the password object
  and use `Password::empty()` so Argon2 is not run twice; SQL wrappers copy
  password/passphrase arguments into `Zeroizing<Vec<u8>>` for each call.
  Missing passwords raise `Need password for secret key`, wrong passwords
  raise `Wrong password for secret key`, unsupported cipher/AEAD codes raise
  `Unsupported cipher algorithm`, and malformed protection headers raise
  `Corrupt key packet`. The protected V6 fixtures use Argon2 + AES-256-OCB
  with passphrase `secret`.
- Frozen SQL `2.0`–`2.3` signing bindings remain V4-only even after a
  shared-library upgrade: SQL 2.2/2.3 keep the `*_at_wrapper` signing symbols
  and the lifecycle-blind SQL 2.1 signing functions stay V4-only; V6 keys
  passed to frozen signing wrappers fail as `Corrupt key packet` (`39000`).
  There is no lifecycle-blind V6 API and no `_v6` SQL family.
- Deterministic fixtures add protected Ed448 (`ed448-x448-v6-protected`) and
  protected signing-subkey (`ed25519-x25519-v6-signsub-protected`) key bundles
  under `tests/v6/generated/`; SQL 2.4 tests cover inline/detached round trips
  across all four overloads, text/bytea,
  protected/unprotected/direct-key-only/signing subkey/Ed448 fixtures,
  signature non-determinism, digest and lifecycle errors, protection error
  precedence, Ed25519/Ed448 tampered protected-header/Argon2-boundary cases
  and frozen SQL 2.1–2.3 V4-only signing rejection. See
  [tests/v6/README.md](tests/v6/README.md).

### RFC 9580 v6 encryption and decryption (SQL 2.4, extension-only)

SQL 2.4 adds no functions and keeps the 62-function catalogue. It rebinds the
four `pgp_sym_decrypt*` overloads, the four `pgp_pub_encrypt*` overloads and
the six `pgp_pub_decrypt*` overloads to unified V4/V6 wrappers as part of the
24-rebind `2.3--2.4` upgrade script. `pgp_sym_encrypt*` stays on the frozen V4
wrappers so symmetric V4/contrib-compatible output is byte-for-byte unchanged.

- **Version dispatch.** V4 and unknown input keeps the frozen V4 path and
  bytes; V6 recipient/decryption keys use V6 PKESK/SEIPDv2 handling. V5 keys
  fail with `Only V4 and V6 key packets are supported` and mixed V4/V6
  keyrings with `Cannot mix V4 and V6 keys in one keyring` (`39000`). Options
  are parsed before key/packet validation to preserve V4 error precedence.
- **V6 public-key encryption.** `pgp_pub_encrypt*` validates the V6 recipient
  key block (single block, bindings/lifecycle flags, single encryption subkey,
  public key only), selects V6 RSA/ECDH/X25519/X448 encryption keys and writes
  **PKESK v6** + **SEIPDv2** with AES-128/192/256 and OCB (default 4 KiB
  chunks, AEAD/HKDF). Text/unicode/CRLF and compression options are supported.
- **V6 public-key decryption.** `pgp_pub_decrypt*` accepts PKESK v6 +
  SEIPDv2 with AES-128/192/256 and EAX, OCB or GCM, including anonymous PKESK,
  validates recipient/key algorithm compatibility and session-key length, and
  rejects PKESK v3, SEIPDv1, SKESK v5, duplicate/misordered packets and mixed
  framing. Protected V6 keys distinguish missing/empty passwords (`Need
  password for secret key`) from wrong passwords (`Wrong password for secret
  key`); a wrong recipient or key raises `Wrong key`.
- **V6 SKESK and Argon2 symmetric decryption.** `pgp_sym_decrypt*` accepts V6
  SKESK + SEIPDv2 (AES-128/192/256, EAX/OCB/GCM, RFC 9580 HKDF, strict
  count/S2K/nonce/encrypted-key validation, SHA-2/SHA-3 S2K hashes,
  Simple/Salted/IteratedAndSalted/Argon2 with bounded parameters up to 2 GiB,
  padding packets and `expect-*` metadata), and additively decodes v4 SKESK
  with Argon2 S2K (type 4) plus optional ESK with v1 SEIPD or legacy SED.
  Frozen SQL `2.0`–`2.3` and frozen V4 `parse_skesk`/S2K behavior are
  untouched.
- **Fixtures and coverage.** RFC 9580 Appendix A.8 (X25519 OCB `Hello,
  world!` with A.4), A.9–A.11 (SKESK v6 + SEIPDv2 EAX/OCB/GCM, passphrase
  `password`) and A.12.1–A.12.3 (v4 Argon2 SKESK) are tested with binary
  literal handling (`text_mode=false` for the binary vectors; text mode raises
  `Not text data`). Six deterministic generated fixtures
  (`encrypted-*.msg`) cover AES-128/192/256, protected keys, Ed448/X448 and
  text literals. Unit soak tests cover repeated round trips, every truncation
  and single-byte mutation, and malformed packet rejection; three V6 fuzz
  targets (`sym_decrypt_v6`, `pub_decrypt_v6`, `pub_encrypt_v6`) bring the
  total to 11; see [tests/v6/README.md](tests/v6/README.md) and
  [fuzz/README.md](fuzz/README.md).

Milestone M7 is complete — install and upgrade scripts:

- `pgcrypto--1.3.sql` and `pgcrypto--1.4.sql` install the same catalogue at the
  contrib versions, and `pgcrypto--1.3--1.4.sql` adds `fips_mode()`
- `pgcrypto--2.0.sql` is the frozen 2.0 base script with the exact contrib 1.4
  catalogue (37 functions), and `pgcrypto--1.4--2.0.sql` only records the
  version bump: 2.0 adds no SQL functions, so a database created at 1.3 or 1.4
  upgrades in place and keeps its objects
- `pgcrypto--2.0--2.1.sql` adds the sixteen extension-only signed-message and
  detached-signature overloads (53 functions in total) without touching the
  frozen 2.0 surface
- `sql/pgcrypto--2.1.sql` is the frozen 2.1 base script, and
  `pgcrypto--2.1--2.2.sql` adds the eight lifecycle-aware, explicit-time and
  explicit-trust-anchor overloads (61 functions in total) without touching
  2.0 or 2.1
- `sql/pgcrypto--2.2.sql` is the frozen 2.2 base script, and
  `pgcrypto--2.2--2.3.sql` adds the single `pgp_key_status` introspection
  helper (62 functions in total) without touching 2.0, 2.1 or 2.2
- `sql/pgcrypto--2.3.sql` is the frozen 2.3 base script, and
  `pgcrypto--2.3--2.4.sql` rebinds 24 existing functions in place:
  `pgp_key_id` and `pgp_key_status` to the unified V4/V6 key-inspection
  wrappers, the four lifecycle-aware `pgp_verify*` overloads to the unified
  V4/V6 verification wrappers, the four lifecycle-aware
  `pgp_sign*`/`pgp_sign_detached*` overloads to the unified V4/V6 signing
  wrappers, and the 14 `pgp_sym_decrypt*`/`pgp_pub_encrypt*`/
  `pgp_pub_decrypt*` overloads to the unified V4/V6 encryption/decryption
  wrappers, without adding functions (62 functions in total) and without
  touching 2.0, 2.1, 2.2 or 2.3 (symmetric `pgp_sym_encrypt*` stays frozen
  V4)
- the default `2.4` base script is generated by pgrx; no frozen `2.4` base
  script is shipped
- the legacy scripts and upgrade scripts are generated from the catalogue and
  API blocks in `src/lib.rs` by `scripts/gen-legacy-sql.py`, and tests fail if
  the scripts or the frozen 2.0/2.1/2.2/2.3 catalogues drift

Contrib's own regression suite passes in full: all 25 tests in
`contrib/pgcrypto/sql` on PostgreSQL 19, run by `scripts/regress.sh` and in CI.
That covers the parts of the C implementation that only the test suite
exercises:

- the `pgcrypto.builtin_crypto_enabled` GUC (`on`/`off`/`fips`, context
  `SUSET`, `pgcrypto.` prefix reserved). `crypt()` and `gen_salt()` refuse to
  run while it is `off`, before any salt is parsed, with contrib's
  `use of built-in crypto functions is disabled` error. `fips` behaves like
  `on`, because no OpenSSL FIPS mode can apply to this implementation;
- the `debug=1` `NOTICE`s on the decrypt path: `prefix_init: corrupt prefix`,
  `parse_literal_data: data type=…`, `parse_compressed_data: bzip2 unsupported`
  and `mdcbuf_finish: bad MDC pkt hdr`. They appear in contrib's order: the
  inner packets are parsed before the trailing MDC header is checked, and a
  corrupt prefix is reported only after the whole message has been processed;
- contrib's error for a crafted RSA session key: `Session key too big` rather
  than `Wrong key`, which is why RSA is decrypted locally instead of through
  rPGP's PKESK parser (rPGP rejects the wrong key length before contrib's own
  length check).


The quirks are reproduced here as well: a symmetric session-key packet before
the public-key one is parsed with the empty passphrase (and therefore fails),
one after it is skipped without consuming its body, the secret-key checksum
ignores the algorithm byte, a wrong password surfaces as `Wrong key or corrupt
data` when the decrypted MPI cannot be parsed and as `Corrupt key packet` when
it can but the checksum disagrees, and signing-only subkeys are skipped
silently while two encryption subkeys raise `Several subkeys not supported`.
A PKESK is accepted only for algorithms 1, 2 and 16 — RSA sign is rejected
even though it is a valid key algorithm — and its body must end exactly after
the MPIs, so a single trailing byte is corrupt data.

The output is byte-for-byte identical to contrib: the `PGP MESSAGE` guard
lines, optional `Key: value` headers, Base64 wrapped at 76 columns, and the
CRC-24 check line. Decoding also mirrors contrib's permissive scanner — it
accepts CRLF line endings and surrounding text, ignores whitespace inside the
payload, and rejects a missing blank line, malformed Base64 or a CRC mismatch
with `Corrupt ascii-armor` (SQLSTATE `39000`). Header arrays are validated
like contrib: non-ASCII data, embedded newlines, `": "` in a key, NULL
elements, and mismatched or multidimensional arrays all produce the same
errors and SQLSTATEs.

Supported digest and HMAC algorithms:

`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`,
`sha512-224`, `sha512-256`,
`sha3-224`, `sha3-256`, `sha3-384`, `sha3-512`,
`shake128` (16-byte output), `shake256` (32-byte output),
`blake2b512`, `blake2s256`, `sm3`, `ripemd160`, `md5-sha1`.

Algorithm names follow OpenSSL's lookup rules: matching is case-insensitive and
the usual aliases are accepted (`sha-256`, `sha2-256`, `sha-512/224`,
`blake2b-512`, `shake-128`, `ssl3-md5`, `rsa-sha256`, `…withRSAEncryption`).

The following names are rejected on purpose: `md4`, `whirlpool`, `mdc2`,
`ripemd128`, `ripemd256`. Stock OpenSSL 3 builds do not offer `md4` and
`whirlpool` without the legacy provider either, so contrib cannot use them
there; the remaining ones are not part of contrib's working set.

The OpenPGP stack (symmetric and public-key, including the ECDH curves) is
implemented on top of these primitives; see the milestone list above.

### Usage examples

The committed test keys make the signing APIs reproducible. Replace
`/path/to/pgcrypto-rs` with the absolute checkout path visible to the
PostgreSQL server (or load the same bytes into your own `bytea` columns); the
repository's `*.sec.gpg` files are test keys, never use them for production
data. Complete examples and outputs are in
[docs/signing.md](docs/signing.md#practical-examples).

```sql
CREATE TEMP TABLE demo_keys (
    name text PRIMARY KEY,
    pub bytea NOT NULL,
    sec bytea
);
INSERT INTO demo_keys (name, pub, sec) VALUES
  ('rsa2048',
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/rsa2048.pub.gpg'),
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/rsa2048.sec.gpg')),
  ('lifecycle-control',
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.pub.gpg'),
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.sec.gpg'));
```

Sign a text payload and verify both the signed message and the detached
signature (SQL 2.1):

```sql
WITH msg AS (
    SELECT 'contract signed at 2026-12-20'::text AS body,
           (SELECT sec FROM demo_keys WHERE name = 'rsa2048') AS sec,
           (SELECT pub FROM demo_keys WHERE name = 'rsa2048') AS pub
), signed AS (
    SELECT body, pub,
           pgp_sign(body, sec) AS message,
           pgp_sign_detached(body, sec) AS signature
    FROM msg
)
SELECT pgp_verify(message, pub) = body AS verified,
       pgp_verify_detached(body, signature, pub) AS detached_verified
FROM signed;
-- verified = t, detached_verified = t
```

Verify a committed GnuPG signature with an explicit time and caller trust
anchor (SQL 2.2), and inspect a key with `pgp_key_status` (SQL 2.3):

```sql
SELECT pgp_verify_bytea(
           pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.bin'),
           pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.pub.gpg'),
           timestamptz '2025-01-01 01:00:00+00',
           ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
       ) = convert_to(E'lifecycle payload lifecycle-control\n', 'UTF8') AS verified;
-- verified = t

SELECT is_subkey, fingerprint, can_certify, can_sign,
       trusted, valid, status, reason
FROM pgp_key_status(
    (SELECT pub FROM demo_keys WHERE name = 'lifecycle-control'),
    timestamptz '2025-01-01 01:00:00+00',
    ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']);
-- is_subkey=f, can_certify=t, can_sign=t, trusted=t, valid=t, status=valid, reason=NULL
```

### Compatibility with contrib

The implemented surface has been verified against contrib `pgcrypto` 1.4
running on the same server (installed under an alias, see
`scripts/contrib-alias.sh`):

- identical output for every algorithm over a byte corpus (0 bytes to 1 MiB)
  and text inputs including Unicode;
- identical HMAC output for key lengths 0–1000 bytes, including keys longer
  than the block size;
- identical `pg_proc` catalog shape: volatility, strictness, parallel safety,
  cost (`1`), return type, and *no argument names* (`proargnames IS NULL`),
  exactly as contrib declares them;
- identical errors: unknown algorithm → SQLSTATE `22023`
  `Cannot use "<name>": No such hash algorithm`; out-of-range
  `gen_random_bytes` length → SQLSTATE `39001` `Length not in range`;
- identical ciphertext and plaintext for every cipher, mode and padding over
  key lengths 0–57 bytes and data lengths 0–100 bytes, including short-key
  schedules, IV truncation and zero-padding, and partial-block/padding errors
  (SQLSTATE `39000` with the `encrypt`/`encrypt_iv`/`decrypt`/`decrypt_iv`
  prefixes);
- identical armor text for 0–200-byte payloads, with and without headers,
  cross-decoding in both directions, CRLF and surrounding-text tolerance,
  corrupt-input errors, header validation errors and `pgp_armor_headers`
  extraction (657 cases);
- identical symmetric PGP data: every cipher, S2K mode and digest, both
  compression algorithms and levels, session keys, MDC on/off, CRLF and
  Unicode text mode, payloads from 0 bytes to 100 KiB, cross-encrypted in both
  directions, plus identical SQLSTATE and message for wrong keys, truncated,
  doubled or padded packets, Twofish, unknown digests, bad S2K modes, bzip2,
  empty passphrases and unknown options (434 checks);
- identical public-key PGP data for RSA and ElGamal (plus Curve25519 and NIST
  P-256/384/521 as a superset), cleartext and password-protected keys, and the
  same `Wrong key`, `Corrupt key packet`, `Session key too big` and option
  errors (166 cross-checks and 28 error checks);
- contrib's own regression suite: 25/25 tests, including the
  `pgcrypto.builtin_crypto_enabled` GUC and the `debug=1` NOTICEs.

The same differential scripts pass on PostgreSQL 17 against contrib 1.3.
Contrib 1.3 predates the PostgreSQL 18 pgcrypto additions
(`sha256crypt`/`sha512crypt`, raw CFB, `fips_mode()` and the GUC); the Rust
extension provides all of them on every supported PostgreSQL major, and the
harness skips sha-crypt/CFB comparisons and the absent `fips_mode()` catalog
entry when the local contrib does not implement them.

Blowfish, DES and CAST5 are still compiled into contrib on stock OpenSSL 3,
but the provider refuses to initialise them without the legacy provider. This
implementation always supports them, so it is a strict superset there as well;
the differential harness skips the legacy ciphers with a notice unless the
server is started with a legacy-enabled `openssl.cnf`.

`ripemd160` is supported here although stock OpenSSL 3 refuses it without the
legacy provider, so this extension is a strict superset in that case.

Note that `cargo pgrx test` installs a build with the test functions in the SQL
script. Run `cargo pgrx install` afterwards before using the extension or the
differential script.

## Compatibility

- PostgreSQL 15, 16, 17, 18 and 19.
- Extension version `2.4` by default in this tree (`1.4.x` packages ship
  `2.4`; `1.3.0` packages shipped `2.3`), with the frozen `2.0`, `2.1`, `2.2`
  and `2.3` scripts still installable and upgrade paths from the contrib
  versions `1.3` and `1.4` as well as from `2.0`, `2.1`, `2.2` and `2.3`.
- Function catalog attributes (volatility, strictness, parallel safety) follow
  contrib unless a difference is documented.
- `pgcrypto.builtin_crypto_enabled` (`on`/`off`/`fips`, `SUSET`) is present
  with contrib's semantics; without OpenSSL, `fips` is equivalent to `on`.
- The implementation does not link OpenSSL. `fips_mode()` therefore always
  returns `false`; this is intentional and documented.
- The SQL `2.1`, `2.2`, `2.3` and `2.4` APIs (`pgp_sign*` /
  `pgp_verify*`, including detached signatures, explicit-time and trust-anchor
  overloads, unified V4/V6 key inspection, verification and signing in 2.4 and
  `pgp_key_status`) are extension-only APIs that do not exist in
  contrib. They are a one-way superset: keep portable schemas on the `2.0`
  surface, because a database using `2.1`/`2.2`/`2.3`/`2.4`
  functions cannot run on contrib `pgcrypto`.

Because the extension occupies the same files as contrib `pgcrypto`, the two
cannot be installed side by side. On Debian/Ubuntu, use `dpkg-divert` for
`pgcrypto.so`, `pgcrypto.control` and the SQL scripts, or build PostgreSQL
without contrib `pgcrypto`. The distribution packages take over those file
names for the selected PostgreSQL major; see
[Distribution packages](#distribution-packages) below.

When a package takes over an existing contrib installation, databases created
with contrib's SQL `1.3` or `1.4` scripts still have `pg_proc` rows referring to
contrib's bare C entry points (`pg_digest`, `pgp_sym_encrypt_bytea`,
`pgp_key_id_w`, ...). The shared library exports those legacy names and their
`pg_finfo_*` records as aliases to the Rust implementations, so applications
continue to work immediately after package replacement, before
`ALTER EXTENSION pgcrypto UPDATE`, and for frozen rows that an upgrade leaves
unchanged. The frozen SQL signatures are not modified; the package upgrade test
exercises these symbols against real distro contrib scripts.

### CVE-2026-14663 and `ignore-cipher-failure`

CVE-2026-14663 affects OpenSSL-backed contrib: when OpenSSL is configured
without a cipher (for example Blowfish, DES or CAST5 without the legacy
provider), older releases could silently treat encryption/decryption as a
no-op and expose plaintext. PostgreSQL fixed this by making a cipher
initialisation failure an error, and added `ignore-cipher-failure=1` as a
deliberate recovery option for messages produced by the broken fallback.

This implementation is **not affected**:

- no OpenSSL provider is consulted, and every supported cipher is compiled in;
- `Cipher::load()` returns `Unsupported cipher algorithm` instead of falling
  back to cleartext (Twofish is the only accepted-by-parser cipher that cannot
  be initialised, exactly as in contrib);
- `ignore-cipher-failure` is accepted and parsed for SQL compatibility, but it
  is intentionally inert. With the cipher available, contrib fails to decrypt
  a CVE sample both with and without the option, and so does this extension.

The CVE regression sample and both option settings are covered by the pg_test
suite and by `scripts/differential-pgp.sh`, so they run on every PostgreSQL
major in CI.

### Strict Base64 after padding

PostgreSQL commit `7f81519ec3` makes `dearmor()` reject Base64 data after the
padding characters. The change was deliberately **not backpatched** because
existing data may rely on the permissive behaviour; contrib 15–19 still decodes
such blocks. This extension keeps that behaviour for drop-in compatibility and
tests it in `dearmor_accepts_data_after_padding_like_contrib` and in
`scripts/differential.sh`. It will be revisited when PostgreSQL 20 becomes a
supported target.

### Known limitations and upstream blockers

- **Brainpool PGP ECDH curves** (P256r1, P384r1, P512r1): rPGP reports them as
  unsupported, so keys using them are rejected rather than accepted and then
  failing at use time. This does not affect contrib parity, because contrib
  only knows RSA and ElGamal; the Rust extension's ECDH superset covers
  Curve25519Legacy and NIST P-256/384/521. Unblocked when rPGP gains
  brainpool support.
- **`bp512` crate** (`elliptic-curves#1914`): no pure-Rust brainpool-512
  provider is used by the stack; tracked together with the rPGP blocker and
  not needed for M1.
- **RFC 9580 v6 keys** (X25519, X448, Ed25519, Ed448) are supported through
  the unified SQL 2.4 API in release 1.4.0: `pgp_key_id`/`pgp_key_status` key
  inspection, lifecycle-aware `pgp_verify*` verification, lifecycle-aware
  `pgp_sign*`/`pgp_sign_detached*` signing (protected/unprotected keys,
  direct-key-only keys and signing subkeys), V6 PKESK v6 + SEIPDv2
  public-key encryption/decryption, and V6 SKESK/v4-Argon2 symmetric
  decryption while frozen V4 symmetric encryption remains byte-compatible.
  Protected-key hardening/zeroization (Stage 5) and release hardening
  (Stage 6: full V4 differentials on PostgreSQL 15–19, pinned optional
  OpenPGP.js 6.3.3 interop and package takeover/upgrade/removal tests) are
  complete in 1.4.0 without changing any frozen SQL contract; the plan is in
  [docs/rfc9580-v6.md](docs/rfc9580-v6.md). Deterministic fixtures and RFC
  9580 Appendix A vectors live in [tests/v6/](tests/v6/README.md). GnuPG
  follows LibrePGP v5 rather than RFC 9580 v6, so v6 interop is verified with
  rPGP/OpenPGP.js and optional third-party implementations. Only
  post-quantum algorithms (RFC 9980 and related drafts) remain out of scope
  for 1.x.
- **FIPS mode**: impossible by design without OpenSSL. `fips_mode()` returns
  `false` and the `fips` GUC setting behaves like `on`; this is documented
  behaviour rather than a bug.
- **PostgreSQL 20**: will be supported when pgrx adds that major version;
  CI currently covers 15–19.

## Requirements

- Rust 1.99.1 or newer (edition 2024)
- `cargo-pgrx` 0.20.1
- PostgreSQL server development headers for the target major version
- `clang` and `libclang` for bindgen

## Build and test

```sh
cargo pgrx init --pg19 "$(command -v pg_config)"
cargo pgrx test pg19
# `test` leaves a test-only SQL script installed; reinstall cleanly afterwards.
# Unlike plain `cargo pgrx install`, this also installs the 1.3, 1.4, 2.0 and
# frozen 2.1/2.2/2.3 base scripts (pgrx writes the generated 2.4 base script
# and the upgrade scripts from sql/; no frozen 2.4 base script is shipped).
# Add `--release` before `--pg-config` for an optimised
# build (benchmarks).
scripts/install.sh --pg-config "$(command -v pg_config)"
```

For another supported major version, replace `pg19` with `pg15` … `pg18` and
select the matching feature, for example:

```sh
cargo pgrx init --pg17 /usr/lib/postgresql/17/bin/pg_config
cargo pgrx test pg17
```

CI runs the same suite for every major version from 15 to 19
(`.github/workflows/ci.yml`); `pgcrypto` is built and tested against each
server's headers rather than only the newest one.

### Distribution packages

`scripts/package.sh` builds both a `.deb` and an `.rpm` for the PostgreSQL
major selected by `pg_config`, using `cargo pgrx package`'s built-in packaging
and a release build with fat LTO:

```sh
scripts/package.sh --pg-config /usr/lib/postgresql/19/bin/pg_config
# dist/postgresql-19-pgcrypto_1.4.1_amd64.deb
# dist/pgcrypto_19-1.4.1-1.x86_64.rpm
```

The `v1.4.1` GitHub release ships a `.deb` and an `.rpm` for **every**
supported major version (PostgreSQL 15, 16, 17, 18 and 19), built on
Ubuntu 22.04 x86_64 against the PGDG server headers, plus `SHA256SUMS`.
Packages built from this tree contain the pgrx-generated PostgreSQL extension
SQL version `2.4` together with the frozen `2.3`, `2.2`, `2.1`, `2.0`, `1.4`
and `1.3` scripts and all upgrade scripts through `2.3 -> 2.4`; the published
`v1.3.0` packages contained SQL version `2.3`. No frozen `2.4` base script is
shipped. The `v1.4.1` patch release preserves the unified V4/V6 RFC 9580
SQL `2.4` surface delivered in `v1.4.0`; `v1.3.0` added SQL `2.3` key-status
introspection, `v1.2.0` added the SQL `2.2` lifecycle/trust API, `v1.1.1`
was a key-binding security fix for SQL `2.1`, `v1.1.0` introduced the SQL
`2.1` signing API, and `v1.0.1` contains SQL version `2.0`. For another
architecture or distribution, rebuild with `scripts/package.sh` on the target
(or in a matching container), because the binaries are not portable across
older glibc versions.

`.github/workflows/release.yml` automates that matrix: on a `v*` tag (or by
manual dispatch) it builds the `.deb` and `.rpm` for PostgreSQL 15–19, stages
the distro contrib files, and runs `scripts/test-package-upgrade.sh --remove`
for both formats. That test installs the real package over contrib, verifies
file ownership and packaged APIs, upgrades an existing SQL `1.3` database to
`2.4` while preserving old ciphertext/digest, exercises fresh `2.4`, the
frozen `2.3` intermediate step and direct `1.4`/`2.0`/`2.1`/`2.2`/`2.3 -> 2.4`
upgrades, and checks clean removal. The workflow then checks that both package
formats contain every base and upgrade SQL script, reinstalls the `.deb` on a
throwaway cluster and smoke-tests a fresh `CREATE EXTENSION` at `2.4`
(including V4/V6 inspection, signing/verification, the lifecycle/trust API,
`pgp_key_status` and unified V6 `pgp_key_id`, `pgp_key_status` and
signed-message/detached-signature verification), a direct `2.2` install
upgraded through `2.3` to `2.4`, and a `2.0 -> 2.1 -> 2.2 -> 2.3 -> 2.4`
upgrade with lifecycle verification and v6 inspection/verification/signing
checks (including frozen `2.3` rejecting V6 before `2.4` succeeds), writes
`dist/SHA256SUMS`, and uploads all ten
packages and the checksum file to the GitHub release (creating it with
generated notes if the tag has none yet). The `v1.0.1`, `v1.1.0`, `v1.1.1`,
`v1.2.0`, `v1.3.0`, `v1.4.0` and `v1.4.1` assets were built and published by this
workflow. The
earlier `v1.0.0` assets were produced with `scripts/package.sh` before it
existed; the workflow itself was first verified end-to-end with a manual
dispatch (ten packages and checksums).

The package-level test can also be run locally against any package built by
`scripts/package.sh` (it needs root or passwordless sudo for package
installation and a throwaway PostgreSQL cluster):

```sh
PGCRYPTO_CONTRIB_ROOT=/path/to/distro-contrib \
  scripts/test-package-upgrade.sh \
    --package dist/postgresql-19-pgcrypto_1.4.1_amd64.deb \
    --pg-config /usr/lib/postgresql/19/bin/pg_config --remove
```

`PGCRYPTO_CONTRIB_ROOT` points at staged distro contrib `pgcrypto.control`,
`pgcrypto--1.3.sql`, the other contrib SQL scripts and `pgcrypto.so`; it is
optional when the server already has contrib installed. The script rejects a
staged root whose `pgcrypto--1.3.sql` does not call contrib's `pg_digest`
symbol, so an accidental staging of the Rust package scripts cannot mask a
takeover failure. It accepts `.deb` or `.rpm`, tests a SQL `1.3` and, when
contrib's default is `1.4`, a default-version cluster created before
installation, and restores any temporarily bridged system files on exit.

The metadata lives in `[package.metadata.deb]` and `[package.metadata.rpm]`
in `Cargo.toml`:

- Debian/Ubuntu layout: `postgresql-<major>-pgcrypto`, depending on
  `postgresql-<major>`, installing `/usr/lib/postgresql/<major>/lib/pgcrypto.so`
  and the extension SQL scripts under `/usr/share/postgresql/<major>/extension/`
  (including the generated 2.4 base script, `2.3 -> 2.4` and earlier upgrade
  scripts, plus the base 1.3, 1.4 and frozen 2.0/2.1/2.2/2.3 scripts, which
  pgrx does not copy by itself; no frozen 2.4 base script is shipped).
  `Replaces: postgresql-<major>` lets the package take over the contrib
  `pgcrypto` files from the server package; other contrib extensions are not
  touched.
- RPM/PGDG layout: `pgcrypto_<major>-1.4.1-1`, depending on
  `postgresql<major>-server`, installing under `/usr/pgsql-<major>/lib` and
  `/usr/pgsql-<major>/share/extension`. If `postgresql<major>-contrib` is
  installed it owns the same `pgcrypto` files; remove it or install with
  `rpm --replacefiles` when switching that one extension.

Release `1.4.1` is a patch refactoring release that preserves the project /
package `1.4.0` feature surface. Release `1.4.0` delivered the complete
unified V4/V6 SQL `2.4` API: 62 functions, 24 in-place rebinds, key
inspection, lifecycle-aware verification and signing (including protected V6
secret-key handling), unified V4/V6 encryption/decryption, protected-key
hardening/zeroization and Stage 6 release hardening (differentials,
OpenPGP.js 6.3.3 interop, package takeover/upgrade/removal). Published `1.3.0`
packages contained SQL `2.3` with strict-V4 `pgp_key_status`; the frozen 2.3,
2.2, 2.1 and 2.0 APIs remain available via `VERSION '2.3'` / `'2.2'` /
`'2.1'` / `'2.0'`; 2.2 packages were released as 1.2.x, 2.0 packages as 1.0.x
and 2.1 packages as 1.1.x. Post-quantum algorithms and PostgreSQL 20 remain
the only future roadmap items. Packages are unsigned
and are built for the host's architecture and libc, so for a distribution
release run `scripts/package.sh` on the target distribution (or a matching
container). The RPM layout follows the PGDG `/usr/pgsql-<major>` convention.

### Versions and upgrades

The extension installs as version `2.4` by default. Version `2.0`
is frozen with the exact contrib 1.4 catalogue (all 37 functions, same
signatures and attributes); 2.1 is frozen at 53 functions (the sixteen
extension-only signed-message and detached-signature overloads); 2.2 is frozen
at 61 functions (adding eight lifecycle-aware signing/verification overloads);
2.3 is frozen at 62 functions (adding the key-status introspection helper and
keeping strict V4 behaviour); 2.4 keeps the 62-function catalogue and rebinds
24 existing functions in place: `pgp_key_id`/`pgp_key_status` for unified
V4/V6 key inspection, the four lifecycle-aware verification overloads for
unified V4/V6 verification, the four lifecycle-aware signing overloads for
unified V4/V6 signing (including protected V6 secret keys), and the 14
`pgp_sym_decrypt*`/`pgp_pub_encrypt*`/`pgp_pub_decrypt*` overloads for unified
V4/V6 decryption and V6 public-key encryption (`pgp_sym_encrypt*` stays frozen
V4). The legacy scripts
let a database pin the old version and upgrade in place:

```sh
psql -c "CREATE EXTENSION pgcrypto VERSION '1.3'"   # like contrib before 1.4
psql -c "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"  # runs 1.3->1.4->2.0->2.1->2.2->2.3->2.4
psql -c "CREATE EXTENSION pgcrypto VERSION '2.0'"   # frozen 2.0 surface
psql -c "CREATE EXTENSION pgcrypto VERSION '2.1'"   # frozen 2.1 signing API
psql -c "CREATE EXTENSION pgcrypto VERSION '2.2'"   # frozen 2.2 lifecycle API
psql -c "CREATE EXTENSION pgcrypto VERSION '2.3'"   # frozen 2.3 key status (strict V4)
```

`sql/pgcrypto--1.4--2.0.sql` only records the version change: the Rust
implementation does not add SQL functions, so the new hashes, ciphers, curves
and key formats are picked at run time. `sql/pgcrypto--2.0--2.1.sql` creates
the sixteen extension-only signed-message and detached-signature functions;
`sql/pgcrypto--2.1--2.2.sql` adds the eight lifecycle-aware, explicit-time and
explicit-trust-anchor overloads; `sql/pgcrypto--2.2--2.3.sql` adds
`pgp_key_status`; `sql/pgcrypto--2.3--2.4.sql` contains 24
`CREATE OR REPLACE FUNCTION` statements that rebind the two key-inspection
functions, the four lifecycle-aware `pgp_verify*` overloads, the four
lifecycle-aware `pgp_sign*` / `pgp_sign_detached*` overloads, the four
`pgp_sym_decrypt*` overloads, the four `pgp_pub_encrypt*` overloads and the
six `pgp_pub_decrypt*` overloads to the unified V4/V6 wrappers without adding
functions.
`sql/pgcrypto--1.3--1.4.sql` adds `fips_mode()` exactly
like contrib's script. `sql/pgcrypto--2.0.sql`, `sql/pgcrypto--2.1.sql`,
`sql/pgcrypto--2.2.sql` and `sql/pgcrypto--2.3.sql` are the frozen base
scripts (2.0 is generated by pgrx with the `contrib_catalog_parity` block
applied; 2.1, 2.2 and 2.3 are frozen pgrx-generated copies; the default `2.4`
base is generated by pgrx and no frozen `2.4` base script is shipped).

`scripts/gen-legacy-sql.py` derives the 1.3 and 1.4 install scripts and the
upgrade scripts from the `contrib_catalog_parity`, `signing_api`,
`lifecycle_api`, `key_status_api`, `key_inspection_api_24`,
`key_verification_api_24`, `key_signing_api_24` and
`key_encryption_api_24` blocks, and the
`sql_scripts_match_the_catalog_parity_block` test fails when a checked-in
script and the Rust definitions drift apart. `scripts/test-upgrade.sh` creates
a database at 1.3 and upgrades it through 1.4, 2.0, 2.1, 2.2, 2.3 to 2.4,
checks the direct 1.4 -> 2.4, `2.0 -> ... -> 2.4`, `2.1 -> ... -> 2.4`,
`2.2 -> ... -> 2.4` and `2.3 -> 2.4` paths, verifies frozen versions still
bind the V4-only wrappers and reject V6 keys, verification/signing/encryption
and 64-hex anchors, verifies 2.0 at 37, 2.1 at 53, 2.2 at 61 and 2.3/2.4 at
62 functions, checks unified V6 inspection/verification/signing and
encryption/decryption succeeds at 2.4, and compares every catalogue with a
fresh 2.4 install (62 functions):

```sh
PGHOST=/tmp/pglegacy/sock PGPORT=5498 PGUSER=user scripts/test-upgrade.sh
```

### Differential testing against contrib

```sh
scripts/contrib-alias.sh          # install contrib pgcrypto under an alias
scripts/install.sh                # clean build without test functions
scripts/differential.sh           # compare output, catalog and errors
scripts/differential-pgp.sh       # cross-encrypt symmetric PGP in both directions
scripts/differential-pgp-pubkey.sh  # cross-encrypt public-key PGP (keys in tests/keys)
```

If the Rust extension already overwrote contrib's files (the usual case after
`scripts/install.sh`), extract the distro package and point the alias script at
it; the alias's default version follows the package (`1.3` on PostgreSQL
15–17, `1.4` on 18–19):

```sh
mkdir -p /tmp/pgcrypto-contrib
apt-get download "postgresql-${major?}"
dpkg-deb -x postgresql-"${major}"_*.deb /tmp/pgcrypto-contrib
PGCRYPTO_CONTRIB_ROOT=/tmp/pgcrypto-contrib \
  scripts/contrib-alias.sh install "$(command -v pg_config)"
```

This needs a superuser connection (`sudo -u postgres psql` by default) and
leaves both implementations installed side by side on one server. `PGHOST`,
`PGPORT` and `PGUSER` are honoured, which is how the full cipher matrix is
checked against a throwaway cluster started with the OpenSSL legacy provider
enabled:

```sh
PGHOST=/tmp/pglegacy/sock PGPORT=5498 PGUSER=user scripts/differential-pgp.sh
```

The PGP scripts need a server that loads OpenSSL's legacy provider, because
contrib cannot initialise Blowfish, DES or CAST5 without it; the Rust
implementation does not have that limitation. The scripts also `LOAD` the
contrib alias before the Rust library: both define
`pgcrypto.builtin_crypto_enabled` in `_PG_init()`, and loading contrib first
lets the Rust library keep contrib's definition instead of raising
`attempt to redefine parameter`. CI runs all three differential scripts on
PostgreSQL 15–19: it saves the distro contrib files before installing the Rust
extension, builds the `pgcrypto_contrib` alias from them, and starts the
throwaway cluster with the OpenSSL legacy provider so the Blowfish/DES/CAST5
cases compare against a working contrib. The suite has also been verified
locally on PostgreSQL 17 (contrib 1.3) and PostgreSQL 19 (contrib 1.4).

### Benchmarks

`scripts/benchmark.sh` measures digest and HMAC throughput of the Rust
implementation against the contrib alias on the same server, using a 1 MiB
payload for throughput and 32 bytes to include per-call overhead. It also
measures `pgp_key_status()` scaling over keyrings made from 1, 16, 64, 256 and
1024 concatenated lifecycle-control key blocks:

```sh
scripts/install.sh --release
scripts/benchmark.sh
```

The measured results and methodology are in [BENCHMARKS.md](BENCHMARKS.md).

### Contrib's regression suite

`scripts/regress.sh` runs contrib's SQL tests against the installed extension.
The inputs are not part of the binary packages, so point it at a PostgreSQL
source tree of the same major version:

```sh
version=$(pg_config --version | awk '{print $2}')
mkdir -p /tmp/pgcrypto-regress-input
curl -fsSL "https://ftp.postgresql.org/pub/source/v${version}/postgresql-${version}.tar.bz2" \
  | tar -xj -C /tmp/pgcrypto-regress-input --strip-components=3 \
      "postgresql-${version}/contrib/pgcrypto"
scripts/install.sh
scripts/regress.sh /tmp/pgcrypto-regress-input
```

The script drops and recreates the `pgcrypto_regress` database, so point
`PGHOST`, `PGPORT` and `PGUSER` at a scratch server; `PG_CONFIG` selects the
major version. CI runs the same suite on PostgreSQL 15–19.

## Testing policy

Every supported algorithm and every supported curve is covered by:

- a known-answer test (RFC/NIST or a reference implementation),
- a round-trip test,
- edge-case and negative tests,
- a byte-for-byte differential test against contrib `pgcrypto` where contrib
  supports the same feature.

For M1 this means known-answer vectors for all 19 digest algorithms and their
HMACs (the RFC 4231 "Jefe" case plus published SHA-2/SHA-3/SHAKE vectors), the
`bytea` overloads, empty and Unicode input, case-insensitive names, alias
resolution, `NULL` propagation through `STRICT`, invalid algorithm names,
`gen_random_bytes` bounds, UUID version/variant, and catalog checks. The
differential script adds a deterministic byte corpus up to 1 MiB, HMAC key
lengths up to 1000 bytes, `pg_proc` comparison and error-code comparison.

For M2 the pg_test suite covers every `crypt` scheme (DES, xdes, md5-crypt,
bcrypt `$2a$`/`$2x$`, sha-256-crypt, sha-512-crypt) with contrib-generated
known-answer vectors, password/salt truncation limits, 8-bit passwords,
invalid-format and invalid-character salts, and round-count clamping.
`scripts/differential.sh` additionally compares `crypt`/`gen_salt` against
contrib in both directions: identical hashes, identical SQLSTATE and message
for every rejected salt, and cross-checks that each side hashes the other
side's generated salts identically.

For M5 the pg_test suite covers every symmetric cipher with every S2K mode,
every S2K digest, both compression algorithms and levels, session-key
combinations, MDC on/off, text/Unicode/CRLF modes, payload sizes straddling
the block and chunk boundaries (including 100 KiB), contrib-generated
known-answer packets, `expect-*` metadata, and the error paths (wrong key,
corrupt and truncated packets, Twofish, bzip2, empty passphrase, unknown
option). `scripts/differential-pgp.sh` adds two-way cross-encryption and
error/SQLSTATE parity against contrib.

For M6 the pg_test suite covers RSA, ElGamal, Curve25519 and NIST P-256/384/521
round-trips in both text and bytea mode with every cipher and compression
option, protected keys with and without the right passphrase, and the error
paths (secret key for encryption, public key for decryption, wrong key,
missing or wrong password, signing-only keys, keyrings, V3 and unknown-algorithm
packets). `scripts/differential-pgp-pubkey.sh` cross-encrypts with contrib in
both directions for RSA and ElGamal, compares the SQLSTATE and message for 28
malformed key/packet/option cases, checks the 10-function catalogue and
`pgp_key_id()` on both implementations' output, and round-trips the ECDH curves
against themselves.

The signing API adds pg_test coverage for Ed25519, RSA 2048/3072/4096 and
ECDSA P-256/P-384/P-521 signed-message and detached-signature text/bytea
round-trips, protected and unprotected keys, per-curve digest minimums,
signing-subkey selection and primary-key preference, multi-key keyrings,
missing/ambiguous/encryption-only signing-key errors, wrong/missing passwords,
tampered payloads/signatures, wrong/missing keys, detached `false` semantics
for mismatched data or keys, DSA and SHA-1 verification-only cases,
`--textmode`/OpenPGP text-signature canonicalisation, option/SQLSTATE errors
and committed GnuPG signed-message and detached fixtures. The SQL 2.2 tests
add lifecycle and trust-policy coverage: explicit time and trust-anchor
success/failure, malformed anchors and invalid times, expiration boundaries
for primary keys, signing subkeys and data signatures, primary/subkey/user-ID
revocation, revoked-UID-only blocks, old-key-block caveats, fail-closed
designated revokers, detached policy errors, explicit-time signing round-trips
and no-backdating, plus 2.1 lifecycle-blind compatibility. The SQL 2.3 tests
cover the `pgp_key_status` catalog signature and attributes, row capabilities
and trust handling, public/secret and keyring ordering, floor-to-seconds
timestamp boundaries, expiration and revocation boundaries, future UID
self-signatures, revoked-UID-only rows, primary-revocation cascade into
subkeys, multiple revocations with earliest timestamp selection, fail-closed
designated revokers, malformed inputs and `STRICT` `NULL` behavior. The SQL
2.4 tests cover the unified `pgp_key_id`/`pgp_key_status` catalogue signature
and wrapper bindings, deterministic rPGP and RFC 9580 Appendix A vectors,
64-hex fingerprints/16-hex key IDs, direct-key-only validity, capabilities,
trust anchors and boundary times, expiry/revocation/no-active-self-signature
lifecycle rows, fail-closed designated-revoker and foreign-revocation cases,
keyring ordering, V5 and mixed V4/V6 rejection, anchor-width dispatch/error
precedence and malformed/`STRICT` inputs. The SQL 2.4 verification tests cover
the four rebound verification wrappers and catalog attributes, V6 detached and
inline signed fixtures and RFC 9580 Appendix A.7, SHA-384/SHA3-256/SHA3-512,
Ed448, signing subkeys, 64-hex fingerprint/16-hex key-ID issuer matching,
lifecycle boundaries and fail-closed revocations, version-mismatch rejection,
anchor widths and error precedence, keyrings/duplicates, `STRICT` NULLs and
frozen 2.1–2.3 V4-only behavior. The SQL 2.4 signing tests cover the four
rebound signing wrappers and catalog attributes, unified V6 inline/detached
round trips across all four overloads and text/bytea variants,
unprotected/protected/direct-key-only/signing-subkey/Ed448 fixtures, signature
non-determinism, digest and Ed448 minimum errors, lifecycle and V5/mixed
version errors, protected password/header/cipher error precedence, and frozen
SQL 2.1–2.3 V4-only signing rejection.
`scripts/interop-pgp-sign.sh` checks both directions live against GnuPG for
Ed25519, RSA and ECDSA, including `gpg --detach-sign`, `gpg --verify sig
data`, deterministic `--faked-system-time` lifecycle fixtures, explicit
time/trust-anchor API behavior, and `pgp_key_status` rows (and runs in CI on
PostgreSQL 15–19); V6 verification and signing use the pinned rPGP fixtures
and RFC 9580 vectors instead because GnuPG follows LibrePGP v5 rather than RFC
9580 v6. The deterministic soak tests also exercise
`pgp_key_status` over repeated multi-block keyrings, every truncated prefix and
sampled byte mutations of the lifecycle fixtures, and timestamp boundaries
from `i64::MIN` to `i64::MAX`. Deterministic soak tests also cover repeated V6
encryption/decryption round trips, every truncation and single-byte mutation
of V6 public-key and symmetric messages, and malformed V6 SKESK/S2K/PKESK/
SEIPDv2 framing. `.github/workflows/fuzz.yml` runs eleven `fuzz/` libFuzzer
targets nightly (or on manual dispatch) — V4/V6 unified signature/message
verification, V4/V6 key status, symmetric/public-key V4 and V6
encryption/decryption and ASCII armor — restoring and saving each target's
evolved corpus between runs; see [fuzz/README.md](fuzz/README.md).

The full matrix covers all raw cipher and mode combinations, all OpenPGP
symmetric ciphers, RSA and ElGamal in both directions against contrib, and every
ECDH curve rPGP supports. Brainpool curves are tracked as an upstream
dependency: rPGP rejects them, so the parser refuses them too rather than
silently accepting a key it cannot use.

`scripts/test-upgrade.sh` installs the extension at 1.3, upgrades it through
1.4, 2.0, 2.1, 2.2 and 2.3 to 2.4, repeats the direct `1.4 -> 2.4`,
`2.0 -> ... -> 2.4`, `2.1 -> ... -> 2.4`, `2.2 -> ... -> 2.4`,
`2.3 -> 2.4` and fresh 2.2/2.3/2.4 paths, and compares every catalogue with a
fresh 2.4 install (62 functions). The
`sql_scripts_match_the_catalog_parity_block` test keeps the
checked-in legacy and upgrade scripts in sync with the Rust definitions and
checks that the frozen 2.0 script contains exactly the 37 contrib functions,
the 2.1 script stays lifecycle-blind, the 2.2 script is clean/frozen without
the helper, the 2.3 script is clean/frozen at 62 functions with the V4-only
wrappers, and the 2.3--2.4 upgrade contains only the 24 unified in-place
rebinds (two key inspection, four lifecycle-aware verification, four
lifecycle-aware signing and 14 encryption/decryption), with no new functions
and no `_v6` SQL names. At the package level,
`scripts/test-package-upgrade.sh` runs in the release workflow against the real
`.deb` and `.rpm`; the runnable lifecycle/trust examples in
[docs/lifecycle-cookbook.md](docs/lifecycle-cookbook.md) are kept aligned with
the committed fixtures and error contract.

See `TODO.md` for the detailed checklist.

## Contributing

Build and test instructions, the test policy and the code layout are in
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports and the threat model are
in [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

All dependencies are permissively licensed; the cryptographic crates come
from RustCrypto and rPGP, and no C or OpenSSL crypto code is linked. Secret
material is zeroized on drop where practical (`zeroize`), the dependency policy
is enforced by `cargo deny check` (`deny.toml`), and libFuzzer targets for the
signing parsers live in `fuzz/`; see [SECURITY.md](SECURITY.md).
