// Optional third-party RFC 9580 v6 interoperability check for SQL 2.4.
//
// Driven by scripts/interop-v6-openpgp.sh. The pinned OpenPGP.js version is
// installed with npm ci from tests/v6/interop/package-lock.json; all fixture
// bytes are passed to PostgreSQL as hex literals and read back as hex, so the
// server does not need filesystem access to the repository or temp files.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as openpgp from 'openpgp';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../../..');
const generatedDir = path.join(root, 'tests/v6/generated');
const rfcDir = path.join(root, 'tests/v6/rfc9580');

const database = process.argv[2] || 'pgcrypto_v6_openpgp_interop';
assert.match(database, /^[A-Za-z0-9_]+$/, 'database name must be alphanumeric/underscore');

// Fixtures use 2026-01-01 00:00:00 UTC as their creation time.
const VERIFY_AT = '2026-01-02 13:00:00+00';
const OPENPGP_SIGN_DATE = new Date('2026-01-02T12:00:00Z');
const GENERATED_KEY_DATE = new Date('2026-01-02T00:00:00Z');
const PASSWORD = 'password';
const KEY_PASSPHRASE = 'secret';

function fixture(name) {
  return fs.readFileSync(path.join(generatedDir, name));
}

function fixtureText(name) {
  return fixture(name).toString('utf8');
}

function rfcText(name) {
  return fs.readFileSync(path.join(rfcDir, name), 'utf8');
}

// Decode the CRC-less RFC 9580 Appendix A armor blocks to raw packet bytes.
function dearmor(text) {
  const body = [];
  let started = false;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('-----BEGIN')) continue;
    if (line.startsWith('-----END')) break;
    if (!started) {
      if (!line.trim()) started = true;
      continue;
    }
    if (line.startsWith('=')) continue;
    body.push(line.trim());
  }
  return Buffer.from(body.join(''), 'base64');
}

function rfcBytes(name) {
  return dearmor(rfcText(name));
}

// PostgreSQL client wrapper matching the other interop scripts.
const psqlPrefix = process.env.PGHOST ? ['psql'] : ['sudo', '-u', 'postgres', 'psql'];

function psql(sql, targetDatabase = database) {
  const args = [
    ...psqlPrefix.slice(1),
    '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-At',
  ];
  if (process.env.PGPORT) args.push('-p', process.env.PGPORT);
  if (process.env.PGUSER) args.push('-U', process.env.PGUSER);
  args.push('-d', targetDatabase);
  const result = spawnSync(psqlPrefix[0], args, {
    input: sql,
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    env: process.env,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(
      `psql failed (exit ${result.status}) for ${targetDatabase}:\n` +
        `${result.stderr}\nSQL:\n${sql.length > 4000 ? `${sql.slice(0, 4000)}...` : sql}`,
    );
  }
  return result.stdout;
}

function scalar(sql) {
  return psql(sql).trim();
}

const bytea = (data) => `decode('${Buffer.from(data).toString('hex')}', 'hex')`;
const quote = (value) => `'${value.replaceAll("'", "''")}'`;

function byteaExpr(expression) {
  const hex = scalar(`SELECT encode(${expression}, 'hex');`);
  assert.match(hex, /^(?:[0-9a-f]{2})*$/i, 'expected bytea hex output');
  return Buffer.from(hex, 'hex');
}

function dataToBuffer(data) {
  if (typeof data === 'string') return Buffer.from(data, 'utf8');
  if (data instanceof Uint8Array) return Buffer.from(data);
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  throw new TypeError(`unexpected OpenPGP.js data type: ${data?.constructor?.name}`);
}

function keyFingerprints(key) {
  return key.getKeys().map((component) => {
    assert.equal(component.keyPacket.version, 6, 'expected a v6 key packet');
    return component.getFingerprint().toUpperCase();
  });
}

function assertStatusMatches(label, statusRows, key, expectedCapabilities) {
  const fingerprints = keyFingerprints(key);
  assert.deepEqual(
    statusRows.map((row) => row.fingerprint),
    fingerprints,
    `${label}: pgp_key_status fingerprint order must match OpenPGP.js`,
  );
  assert.equal(statusRows.length, fingerprints.length, `${label}: component count`);
  for (const [index, row] of statusRows.entries()) {
    assert.equal(row.key_id, row.fingerprint.slice(0, 16), `${label}: key_id`);
    assert.equal(row.primary_fingerprint, fingerprints[0], `${label}: primary_fingerprint`);
    assert.equal(row.is_subkey, index !== 0, `${label}: is_subkey`);
    assert.equal(row.trusted, true, `${label}: trusted`);
    assert.equal(row.valid, true, `${label}: valid`);
    assert.equal(row.status, 'valid', `${label}: status`);
    assert.equal(row.reason, null, `${label}: reason`);
    if (expectedCapabilities) {
      const expected = expectedCapabilities[index];
      assert.ok(expected, `${label}: missing expected capabilities for row ${index}`);
      assert.equal(row.can_certify, expected.certify, `${label}: can_certify row ${index}`);
      assert.equal(row.can_sign, expected.sign, `${label}: can_sign row ${index}`);
      assert.equal(row.can_encrypt, expected.encrypt, `${label}: can_encrypt row ${index}`);
      assert.equal(row.can_authenticate, false, `${label}: can_authenticate row ${index}`);
    }
  }
}

function statusRows(keyBytes, fingerprint, atTime = VERIFY_AT) {
  const json = scalar(`
    SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text
    FROM pgp_key_status(
      ${bytea(keyBytes)},
      timestamptz ${quote(atTime)},
      ARRAY[${quote(fingerprint)}]::text[]
    ) t;
  `);
  return JSON.parse(json);
}

async function unlockIfProtected(privateKey, protectedKey) {
  return protectedKey
    ? openpgp.decryptKey({ privateKey, passphrase: KEY_PASSPHRASE })
    : privateKey;
}

async function verifyOpenPGPMessage(mode, signature, publicKey, payload) {
  if (mode === 'inline') {
    const message = await openpgp.readMessage({ binaryMessage: signature });
    const result = await openpgp.verify({
      message,
      verificationKeys: publicKey,
      format: 'binary',
    });
    assert.equal(result.signatures.length, 1, 'expected exactly one signature');
    assert.equal(await result.signatures[0].verified, true, 'OpenPGP.js inline verification');
    assert.ok(dataToBuffer(result.data).equals(payload), 'OpenPGP.js inline payload mismatch');
  } else {
    const message = await openpgp.createMessage({ binary: payload });
    const signaturePacket = await openpgp.readSignature({ binarySignature: signature });
    const result = await openpgp.verify({
      message,
      signature: signaturePacket,
      verificationKeys: publicKey,
    });
    assert.equal(result.signatures.length, 1, 'expected exactly one detached signature');
    assert.equal(await result.signatures[0].verified, true, 'OpenPGP.js detached verification');
  }
}

async function decryptOpenPGPMessage(ciphertext, decryptionKey, passphrase) {
  const message = await openpgp.readMessage({ binaryMessage: ciphertext });
  const options = { message, format: 'binary' };
  if (passphrase === undefined) options.decryptionKeys = decryptionKey;
  else options.passwords = [passphrase];
  const result = await openpgp.decrypt(options);
  return dataToBuffer(result.data);
}

async function main() {
  const openpgpPackage = JSON.parse(
    fs.readFileSync(path.join(here, 'node_modules/openpgp/package.json'), 'utf8'),
  );
  assert.equal(openpgpPackage.version, '6.3.3', 'OpenPGP.js must be pinned to 6.3.3');

  psql(`DROP DATABASE IF EXISTS "${database}";`, 'postgres');
  psql(`CREATE DATABASE "${database}";`, 'postgres');
  psql('CREATE EXTENSION pgcrypto;');
  assert.equal(
    scalar("SELECT extversion FROM pg_extension WHERE extname = 'pgcrypto';"),
    '2.4',
    'OpenPGP.js interop requires SQL extension version 2.4',
  );

  console.log('OpenPGP.js 6.3.3: SQL extension 2.4 loaded');

  // --- Committed V6 key parsing and SQL key-status agreement --------------
  const committedKeys = [
    {
      base: 'ed25519-x25519-v6',
      fingerprint: 'D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D',
      capabilities: [
        { certify: true, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    },
    {
      base: 'ed25519-x25519-v6-protected',
      fingerprint: '0A9448FBC447D9FABDA3914792BDC7F2E51EFD3641ABD9630809F63BB0503EBA',
      capabilities: [
        { certify: true, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    },
    {
      base: 'ed448-x448-v6',
      fingerprint: '7E28DE22CCEABE90999CF636A93E9D2DE2E4E62ADDA7B58B1F4E670A2B2CC314',
      capabilities: [
        { certify: true, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    },
    {
      base: 'ed448-x448-v6-protected',
      fingerprint: '59193EC14644E434B33E62D7F1CAB128B0191354CE24B6E965D0C8BE5AB15E9A',
      capabilities: [
        { certify: true, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    },
    {
      base: 'ed25519-x25519-v6-signsub',
      fingerprint: '10ED9CF07AA2650D273E1D8FE2636AB02434FC3A348A593E72D98EBA0B58600F',
      capabilities: [
        { certify: true, sign: false, encrypt: false },
        { certify: false, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    },
    {
      base: 'ed25519-x25519-v6-signsub-protected',
      fingerprint: 'BE09CFBA4AFFDD1CBE0BC6D0C370C2DCFB9A7418E32078AEEA7CA0D32ECF981C',
      capabilities: [
        { certify: true, sign: false, encrypt: false },
        { certify: false, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    },
    {
      base: 'ed25519-x25519-v6-direct',
      fingerprint: '6DF312145CD8E95BEACDABE00149446FDF2610386A8CB8EC804EDC8134ABCBC2',
      capabilities: [
        { certify: true, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    },
  ];

  const committed = new Map();
  for (const entry of committedKeys) {
    const publicKey = await openpgp.readKey({ armoredKey: fixtureText(`${entry.base}.pub.asc`) });
    const privateKey = await openpgp.readPrivateKey({
      armoredKey: fixtureText(`${entry.base}.sec.asc`),
    });
    assert.equal(
      publicKey.getFingerprint().toUpperCase(),
      entry.fingerprint,
      `${entry.base}: OpenPGP.js primary fingerprint`,
    );
    assert.equal(
      privateKey.getFingerprint().toUpperCase(),
      entry.fingerprint,
      `${entry.base}: secret key fingerprint`,
    );
    const rows = statusRows(fixture(`${entry.base}.pub.gpg`), entry.fingerprint);
    assertStatusMatches(entry.base, rows, publicKey, entry.capabilities);
    committed.set(entry.base, {
      publicKey,
      privateKey,
      publicBytes: fixture(`${entry.base}.pub.gpg`),
      secretBytes: fixture(`${entry.base}.sec.gpg`),
      fingerprint: entry.fingerprint,
    });
  }
  assert.equal(
    statusRows(fixture('ed25519-x25519-v6.sec.gpg'), committedKeys[0].fingerprint).length,
    2,
    'pgp_key_status must also inspect committed secret key blocks',
  );
  console.log('OpenPGP.js <-> SQL key parsing/status: committed fixtures agree');

  // --- RFC 9580 Appendix A independent vectors ---------------------------
  const rfcA3 = await openpgp.readKey({ armoredKey: rfcText('rfc9580-a3-v6-cert.asc') });
  const rfcA4 = await openpgp.readPrivateKey({ armoredKey: rfcText('rfc9580-a4-v6-secret.asc') });
  const rfcA3Fingerprint = 'CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9';
  assert.equal(rfcA3.getFingerprint().toUpperCase(), rfcA3Fingerprint);
  assert.equal(rfcA4.getFingerprint().toUpperCase(), rfcA3Fingerprint);
  assertStatusMatches(
    'RFC A.3',
    statusRows(rfcBytes('rfc9580-a3-v6-cert.asc'), rfcA3Fingerprint),
    rfcA3,
  );
  assertStatusMatches(
    'RFC A.4',
    statusRows(rfcBytes('rfc9580-a4-v6-secret.asc'), rfcA3Fingerprint),
    rfcA3,
  );

  {
    const message = await openpgp.readMessage({
      binaryMessage: rfcBytes('rfc9580-a7-inline-signed.asc'),
    });
    const result = await openpgp.verify({
      message,
      verificationKeys: rfcA3,
      format: 'binary',
    });
    assert.equal(await result.signatures[0].verified, true, 'RFC A.7 verified by OpenPGP.js');
    const text = dataToBuffer(result.data).toString('utf8');
    assert.ok(text.includes('- tofu\n- vegetables\n- noodles\n'), 'RFC A.7 payload');
  }
  {
    const plaintext = await decryptOpenPGPMessage(
      rfcBytes('rfc9580-a8-x25519-ocb.asc'),
      rfcA4,
    );
    assert.equal(plaintext.toString('utf8'), 'Hello, world!', 'RFC A.8 decrypt');
  }
  for (const name of ['rfc9580-a9-eax.asc', 'rfc9580-a10-ocb.asc', 'rfc9580-a11-gcm.asc']) {
    const message = await openpgp.readMessage({ binaryMessage: rfcBytes(name) });
    const result = await openpgp.decrypt({
      message,
      passwords: ['password'],
      format: 'binary',
    });
    assert.equal(dataToBuffer(result.data).toString('utf8'), 'Hello, world!', name);
  }
  console.log('OpenPGP.js RFC 9580 Appendix A.3/A.4/A.7/A.8-A.11 vectors: OK');

  // --- SQL 2.4 signatures verified by OpenPGP.js -------------------------
  const binaryPayload = Buffer.from([0x00, 0x01, 0x02, 0x0a, 0x0d, 0xff, 0x80]);
  const sqlSignatureCases = [
    ['inline-ed25519', 'ed25519-x25519-v6', 'inline', false, '', 'SQL 2.4 -> OpenPGP.js inline Ed25519'],
    ['inline-ed25519-binary', 'ed25519-x25519-v6', 'inline', false, '', binaryPayload],
    ['inline-ed25519-protected', 'ed25519-x25519-v6-protected', 'inline', true, '', 'SQL 2.4 -> OpenPGP.js protected Ed25519'],
    ['inline-ed25519-signsub', 'ed25519-x25519-v6-signsub', 'inline', false, '', 'SQL 2.4 -> OpenPGP.js signing subkey'],
    ['inline-ed25519-sha384', 'ed25519-x25519-v6', 'inline', false, 'digest-algo=sha384', 'SQL 2.4 -> OpenPGP.js SHA-384'],
    ['inline-ed448', 'ed448-x448-v6', 'inline', false, '', 'SQL 2.4 -> OpenPGP.js inline Ed448'],
    ['inline-ed448-protected', 'ed448-x448-v6-protected', 'inline', true, '', 'SQL 2.4 -> OpenPGP.js protected Ed448'],
    ['detached-ed25519', 'ed25519-x25519-v6', 'detached', false, '', 'SQL 2.4 -> OpenPGP.js detached Ed25519'],
    ['detached-ed25519-binary', 'ed25519-x25519-v6', 'detached', false, '', binaryPayload],
    ['detached-ed25519-protected', 'ed25519-x25519-v6-protected', 'detached', true, '', 'SQL 2.4 -> OpenPGP.js detached protected Ed25519'],
    ['detached-ed25519-signsub', 'ed25519-x25519-v6-signsub', 'detached', false, '', 'SQL 2.4 -> OpenPGP.js detached signing subkey'],
    ['detached-ed25519-sha384', 'ed25519-x25519-v6', 'detached', false, 'digest-algo=sha384', 'SQL 2.4 -> OpenPGP.js detached SHA-384'],
    ['detached-ed448', 'ed448-x448-v6', 'detached', false, '', 'SQL 2.4 -> OpenPGP.js detached Ed448'],
    ['detached-ed448-protected', 'ed448-x448-v6-protected', 'detached', true, '', 'SQL 2.4 -> OpenPGP.js detached protected Ed448'],
  ];
  for (const [label, base, mode, protectedKey, options, payload] of sqlSignatureCases) {
    const key = committed.get(base);
    const payloadBytes = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8');
    const functionName = mode === 'inline' ? 'pgp_sign_bytea' : 'pgp_sign_detached_bytea';
    const passphrase = protectedKey ? KEY_PASSPHRASE : '';
    const signature = byteaExpr(
      `${functionName}(${bytea(payloadBytes)}, ${bytea(key.secretBytes)}, ` +
        `${quote(passphrase)}, ${quote(options)}, timestamptz ${quote(VERIFY_AT)})`,
    );
    await verifyOpenPGPMessage(mode, signature, key.publicKey, payloadBytes);
    console.log(`  SQL -> OpenPGP.js signature: ${label}`);
  }

  // --- SQL 2.4 encryption/decryption and OpenPGP.js ----------------------
  const sqlEncryptCases = [
    ['pub-ed25519-default', 'ed25519-x25519-v6', false, '', 'SQL 2.4 -> OpenPGP.js Ed25519 default'],
    ['pub-ed25519-aes128', 'ed25519-x25519-v6', false, 'cipher-algo=aes128', 'SQL 2.4 -> OpenPGP.js AES-128'],
    ['pub-ed25519-aes192', 'ed25519-x25519-v6', false, 'cipher-algo=aes192', 'SQL 2.4 -> OpenPGP.js AES-192'],
    ['pub-ed25519-aes256-zlib', 'ed25519-x25519-v6', false, 'cipher-algo=aes256,compress-algo=2', 'SQL 2.4 -> OpenPGP.js AES-256 zlib'],
    ['pub-ed25519-protected', 'ed25519-x25519-v6-protected', true, '', 'SQL 2.4 -> OpenPGP.js protected recipient'],
    ['pub-ed25519-signsub', 'ed25519-x25519-v6-signsub', false, '', 'SQL 2.4 -> OpenPGP.js encryption subkey'],
    ['pub-ed448', 'ed448-x448-v6', false, '', 'SQL 2.4 -> OpenPGP.js Ed448/X448'],
    ['pub-ed448-protected', 'ed448-x448-v6-protected', true, '', 'SQL 2.4 -> OpenPGP.js protected Ed448/X448'],
  ];
  for (const [label, base, protectedKey, options, payload] of sqlEncryptCases) {
    const key = committed.get(base);
    const payloadBytes = Buffer.from(payload, 'utf8');
    const expression = options
      ? `pgp_pub_encrypt_bytea(${bytea(payloadBytes)}, ${bytea(key.publicBytes)}, ${quote(options)})`
      : `pgp_pub_encrypt_bytea(${bytea(payloadBytes)}, ${bytea(key.publicBytes)})`;
    const ciphertext = byteaExpr(expression);
    const decryptionKey = await unlockIfProtected(key.privateKey, protectedKey);
    const plaintext = await decryptOpenPGPMessage(ciphertext, decryptionKey);
    assert.ok(plaintext.equals(payloadBytes), `${label}: OpenPGP.js decrypt payload`);
    console.log(`  SQL -> OpenPGP.js public-key decryption: ${label}`);
  }

  for (const [label, options] of [
    ['sym-v4-default', ''],
    ['sym-v4-aes128-zlib', 'cipher-algo=aes128,compress-algo=2'],
  ]) {
    const payloadBytes = Buffer.from(`SQL 2.4 -> OpenPGP.js ${label}`, 'utf8');
    const expression = options
      ? `pgp_sym_encrypt_bytea(${bytea(payloadBytes)}, ${quote(PASSWORD)}, ${quote(options)})`
      : `pgp_sym_encrypt_bytea(${bytea(payloadBytes)}, ${quote(PASSWORD)})`;
    const ciphertext = byteaExpr(expression);
    const plaintext = await decryptOpenPGPMessage(ciphertext, undefined, PASSWORD);
    assert.ok(plaintext.equals(payloadBytes), `${label}: OpenPGP.js symmetric decrypt payload`);
    console.log(`  SQL -> OpenPGP.js symmetric decryption: ${label}`);
  }

  // --- OpenPGP.js-generated V6 keys processed by SQL 2.4 -----------------
  const generatedSpecs = [
    ['ed25519', 'curve25519', false],
    ['ed25519-protected', 'curve25519', true],
    ['ed448', 'curve448', false],
    ['ed448-protected', 'curve448', true],
  ];
  for (const [name, type, protectedKey] of generatedSpecs) {
    const keyBundle = await openpgp.generateKey({
      type,
      userIDs: [
        {
          name: `OpenPGP.js V6 ${name}`,
          email: `openpgp-${name}@example.invalid`,
        },
      ],
      format: 'armored',
      date: GENERATED_KEY_DATE,
      ...(protectedKey ? { passphrase: KEY_PASSPHRASE } : {}),
      config: { v6Keys: true, aeadProtect: true },
    });
    const publicKey = await openpgp.readKey({ armoredKey: keyBundle.publicKey });
    const privateKey = await openpgp.readPrivateKey({ armoredKey: keyBundle.privateKey });
    const unlockedPrivateKey = await unlockIfProtected(privateKey, protectedKey);
    const publicBytes = Buffer.from(publicKey.write());
    const secretBytes = Buffer.from(privateKey.write());
    const fingerprint = publicKey.getFingerprint().toUpperCase();
    assert.equal(fingerprint.length, 64, `${name}: v6 fingerprint length`);
    assert.deepEqual(publicKey.getKeys().map((key) => key.keyPacket.version), [6, 6]);

    assertStatusMatches(
      `OpenPGP.js ${name}`,
      statusRows(publicBytes, fingerprint),
      publicKey,
      [
        { certify: true, sign: true, encrypt: false },
        { certify: false, sign: false, encrypt: true },
      ],
    );

    // OpenPGP.js signs inline/detached with its generated key; SQL verifies.
    for (const mode of ['inline', 'detached']) {
      const payloadBytes = Buffer.from(
        `OpenPGP.js 6.3.3 -> SQL 2.4 ${mode} ${name}`,
        'utf8',
      );
      const message = await openpgp.createMessage({ binary: payloadBytes });
      const signature = Buffer.from(
        await openpgp.sign({
          message,
          signingKeys: unlockedPrivateKey,
          detached: mode === 'detached',
          format: 'binary',
          date: OPENPGP_SIGN_DATE,
        }),
      );
      if (mode === 'inline') {
        const plaintext = byteaExpr(
          `pgp_verify_bytea(${bytea(signature)}, ${bytea(publicBytes)}, ` +
            `timestamptz ${quote(VERIFY_AT)}, ARRAY[${quote(fingerprint)}]::text[])`,
        );
        assert.ok(plaintext.equals(payloadBytes), `${name}: SQL inline verify payload`);
      } else {
        const valid = scalar(
          `SELECT pgp_verify_detached_bytea(${bytea(payloadBytes)}, ${bytea(signature)}, ` +
            `${bytea(publicBytes)}, timestamptz ${quote(VERIFY_AT)}, ` +
            `ARRAY[${quote(fingerprint)}]::text[])::text;`,
        );
        assert.equal(valid, 'true', `${name}: SQL detached verification`);
      }
    }
    console.log(`  OpenPGP.js -> SQL signature verification: ${name}`);

    // SQL signs inline/detached with the OpenPGP.js secret key; Node verifies.
    for (const mode of ['inline', 'detached']) {
      const payloadBytes = Buffer.from(
        `SQL 2.4 -> OpenPGP.js generated key ${mode} ${name}`,
        'utf8',
      );
      const functionName = mode === 'inline' ? 'pgp_sign_bytea' : 'pgp_sign_detached_bytea';
      const passphrase = protectedKey ? KEY_PASSPHRASE : '';
      const signature = byteaExpr(
        `${functionName}(${bytea(payloadBytes)}, ${bytea(secretBytes)}, ` +
          `${quote(passphrase)}, '', timestamptz ${quote(VERIFY_AT)})`,
      );
      await verifyOpenPGPMessage(mode, signature, publicKey, payloadBytes);
    }
    console.log(`  SQL -> OpenPGP.js signature with generated key: ${name}`);

    // SQL encrypts to the generated key; OpenPGP.js decrypts.
    {
      const payloadBytes = Buffer.from(
        `SQL 2.4 -> OpenPGP.js generated key decrypt ${name}`,
        'utf8',
      );
      const ciphertext = byteaExpr(
        `pgp_pub_encrypt_bytea(${bytea(payloadBytes)}, ${bytea(publicBytes)})`,
      );
      const plaintext = await decryptOpenPGPMessage(ciphertext, unlockedPrivateKey);
      assert.ok(plaintext.equals(payloadBytes), `${name}: SQL encrypt/Node decrypt payload`);
    }

    // OpenPGP.js encrypts to the generated key; SQL decrypts.
    {
      const payloadBytes = Buffer.from(
        `OpenPGP.js -> SQL generated key decrypt ${name}`,
        'utf8',
      );
      const message = await openpgp.createMessage({ binary: payloadBytes });
      const ciphertext = Buffer.from(
        await openpgp.encrypt({
          message,
          encryptionKeys: publicKey,
          format: 'binary',
        }),
      );
      const passphrase = protectedKey ? KEY_PASSPHRASE : '';
      const expression = protectedKey
        ? `pgp_pub_decrypt_bytea(${bytea(ciphertext)}, ${bytea(secretBytes)}, ${quote(passphrase)})`
        : `pgp_pub_decrypt_bytea(${bytea(ciphertext)}, ${bytea(secretBytes)})`;
      const plaintext = byteaExpr(expression);
      assert.ok(plaintext.equals(payloadBytes), `${name}: Node encrypt/SQL decrypt payload`);
    }
    console.log(`  SQL <-> OpenPGP.js public-key encryption: ${name}`);
  }

  // --- OpenPGP.js signatures verified by SQL with committed keys ---------
  const openpgpSignatureCases = [
    ['ed25519', 'ed25519-x25519-v6', false],
    ['ed25519-protected', 'ed25519-x25519-v6-protected', true],
    ['ed448', 'ed448-x448-v6', false],
    ['ed448-protected', 'ed448-x448-v6-protected', true],
    ['ed25519-signsub', 'ed25519-x25519-v6-signsub', false],
    ['ed25519-direct', 'ed25519-x25519-v6-direct', false],
  ];
  for (const [label, base, protectedKey] of openpgpSignatureCases) {
    const key = committed.get(base);
    const signingKey = await unlockIfProtected(key.privateKey, protectedKey);
    for (const mode of ['inline', 'detached']) {
      const payloadBytes = Buffer.from(
        `OpenPGP.js 6.3.3 -> SQL 2.4 ${mode} ${label}`,
        'utf8',
      );
      const message = await openpgp.createMessage({ binary: payloadBytes });
      const signature = Buffer.from(
        await openpgp.sign({
          message,
          signingKeys: signingKey,
          detached: mode === 'detached',
          format: 'binary',
          date: OPENPGP_SIGN_DATE,
        }),
      );
      if (mode === 'inline') {
        const plaintext = byteaExpr(
          `pgp_verify_bytea(${bytea(signature)}, ${bytea(key.publicBytes)}, ` +
            `timestamptz ${quote(VERIFY_AT)}, ARRAY[${quote(key.fingerprint)}]::text[])`,
        );
        assert.ok(plaintext.equals(payloadBytes), `${label}: SQL inline verify payload`);
      } else {
        const valid = scalar(
          `SELECT pgp_verify_detached_bytea(${bytea(payloadBytes)}, ${bytea(signature)}, ` +
            `${bytea(key.publicBytes)}, timestamptz ${quote(VERIFY_AT)}, ` +
            `ARRAY[${quote(key.fingerprint)}]::text[])::text;`,
        );
        assert.equal(valid, 'true', `${label}: SQL detached verification`);
      }
    }
    console.log(`  OpenPGP.js -> SQL signature verification: ${label}`);
  }

  // --- OpenPGP.js public-key ciphertexts -> SQL 2.4 decryption -----------
  const openpgpEncryptCases = [
    [
      'ed25519-default',
      'ed25519-x25519-v6',
      false,
      {},
    ],
    [
      'ed25519-gcm',
      'ed25519-x25519-v6',
      false,
      { preferredAEADAlgorithm: openpgp.enums.aead.gcm },
    ],
    [
      'ed25519-eax',
      'ed25519-x25519-v6',
      false,
      { preferredAEADAlgorithm: openpgp.enums.aead.eax },
    ],
    [
      'ed25519-ocb-aes128',
      'ed25519-x25519-v6',
      false,
      {
        preferredAEADAlgorithm: openpgp.enums.aead.ocb,
        preferredSymmetricAlgorithm: openpgp.enums.symmetric.aes128,
      },
    ],
    [
      'ed25519-protected',
      'ed25519-x25519-v6-protected',
      true,
      {},
    ],
    [
      'ed448',
      'ed448-x448-v6',
      false,
      {},
    ],
    [
      'ed448-protected',
      'ed448-x448-v6-protected',
      true,
      {},
    ],
  ];
  for (const [label, base, protectedKey, config] of openpgpEncryptCases) {
    const key = committed.get(base);
    const payloadBytes = Buffer.from(
      `OpenPGP.js 6.3.3 -> SQL 2.4 encrypt ${label}`,
      'utf8',
    );
    const message = await openpgp.createMessage({ binary: payloadBytes });
    const ciphertext = Buffer.from(
      await openpgp.encrypt({
        message,
        encryptionKeys: key.publicKey,
        format: 'binary',
        config,
      }),
    );
    const passphrase = protectedKey ? KEY_PASSPHRASE : '';
    const expression = protectedKey
      ? `pgp_pub_decrypt_bytea(${bytea(ciphertext)}, ${bytea(key.secretBytes)}, ${quote(passphrase)})`
      : `pgp_pub_decrypt_bytea(${bytea(ciphertext)}, ${bytea(key.secretBytes)})`;
    const plaintext = byteaExpr(expression);
    assert.ok(plaintext.equals(payloadBytes), `${label}: SQL decrypt payload`);
    console.log(`  OpenPGP.js -> SQL public-key decryption: ${label}`);
  }

  // --- OpenPGP.js symmetric ciphertexts -> SQL 2.4 decryption ------------
  const openpgpSymCases = [
    ['v4-skesk', {}],
    [
      'v6-skesk-eax',
      {
        v6Keys: true,
        aeadProtect: true,
        preferredAEADAlgorithm: openpgp.enums.aead.eax,
      },
    ],
    [
      'v6-skesk-ocb',
      {
        v6Keys: true,
        aeadProtect: true,
        preferredAEADAlgorithm: openpgp.enums.aead.ocb,
      },
    ],
    [
      'v6-skesk-gcm',
      {
        v6Keys: true,
        aeadProtect: true,
        preferredAEADAlgorithm: openpgp.enums.aead.gcm,
      },
    ],
  ];
  for (const [label, config] of openpgpSymCases) {
    const payloadBytes = Buffer.from(
      `OpenPGP.js 6.3.3 -> SQL 2.4 symmetric ${label}`,
      'utf8',
    );
    const message = await openpgp.createMessage({ binary: payloadBytes });
    const ciphertext = Buffer.from(
      await openpgp.encrypt({
        message,
        passwords: [PASSWORD],
        format: 'binary',
        config,
      }),
    );
    const plaintext = byteaExpr(
      `pgp_sym_decrypt_bytea(${bytea(ciphertext)}, ${quote(PASSWORD)})`,
    );
    assert.ok(plaintext.equals(payloadBytes), `${label}: SQL symmetric decrypt payload`);
    console.log(`  OpenPGP.js -> SQL symmetric decryption: ${label}`);
  }

  console.log(`OK: OpenPGP.js 6.3.3 RFC 9580 v6 interop verified (database: ${database})`);
}

main().catch((error) => {
  console.error(`FAIL: ${error.stack || error.message || error}`);
  process.exitCode = 1;
});
