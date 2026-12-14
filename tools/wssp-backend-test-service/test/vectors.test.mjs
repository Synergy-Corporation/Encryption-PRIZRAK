import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import crypto from 'node:crypto';
import { test } from 'node:test';
import {
  aesGcmEncrypt, aesGcmNonce, buildAad, canonicalTransportBindingBytes, canonicalTransportBindingHash,
  deriveSessionKeys, deriveUpdatedKeys, diffieHellman, encodeClientFinish, encodeHeader, parseHeader,
  parseClientFinish, sha256
} from '../src/wssp-v2.mjs';
import {
  helloTranscript, makeClientHello, serverFinish, verifyClientFinish, verifyServerHello, verifyUpdate, SESSION_TTL
} from '../src/handshake.mjs';

const v = JSON.parse(readFileSync(new URL('../../../docs/security/wssp-cross-language-vectors-v2.json', import.meta.url)));
const hex = s => Buffer.from(s, 'hex');
const edKey = s => crypto.createPublicKey({
  format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: hex(s).toString('base64url') }
});
const ed = v.ed25519_server_hello;
const now = BigInt(ed.time_ms);
const k = v.hkdf;
const x = v.x25519;
const pin = edKey(ed.server_signing_public_key);
const sid = hex(k.session_id);

// Public example seeds only. Never use these predictable inputs in a client or a relay.
function exampleKey(label, signing) {
  const seed = crypto.createHash('sha256').update('PRIZRAK public test only / ' + label).digest();
  // RFC 8410 PKCS#8 prefix for Ed25519 (OID 1.3.101.112) or X25519 (1.3.101.110).
  const prefix = Buffer.from(signing ? '302e020100300506032b657004220420' : '302e020100300506032b656e04220420', 'hex');
  const privateKey = crypto.createPrivateKey({ format: 'der', type: 'pkcs8', key: Buffer.concat([prefix, seed]) });
  return { privateKey, publicKey: crypto.createPublicKey(privateKey) };
}

test('public fixture keys and rotation secret can be reproduced without any credentials', () => {
  const raw = pair => pair.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  assert.deepEqual(raw(exampleKey('server signing', true)), hex(ed.server_signing_public_key));
  assert.deepEqual(raw(exampleKey('device signing', true)), hex(v.client_finish.device_public_key));
  const proof = crypto.createHash('sha256').update('WSSP public fixture only').digest();
  assert.deepEqual(proof, hex(v.client_finish.public_test_proof_key));

  const client = exampleKey('client update', false);
  const server = exampleKey('server update', false);
  const update = v.key_update;
  assert.deepEqual(raw(client), hex(update.request).subarray(4, 36));
  assert.deepEqual(raw(server), hex(update.reply).subarray(4, 36));
  const secret = crypto.diffieHellman({ privateKey: client.privateKey, publicKey: server.publicKey });
  assert.deepEqual(secret, hex(update.shared_secret));
});

test('length-prefixed transport binding matches Android vector', () => {
  const tb = v.transport_binding;
  assert.deepEqual(canonicalTransportBindingBytes(tb.method, tb.path, tb.host), hex(tb.bytes));
  assert.deepEqual(canonicalTransportBindingHash(tb.method, tb.path, tb.host), hex(tb.sha256));
  for (const path of ['bad', '/bad\n', '/' + 'x'.repeat(2048)]) {
    assert.throws(() => canonicalTransportBindingBytes(tb.method, path, tb.host));
  }
});

test('same canonical signed inputs and proofs as Kotlin, including every hello byte', () => {
  const ch = makeClientHello(hex(x.client_public), hex(k.client_nonce), now, hex(v.client_finish.device_id));
  const sh = hex(ed.server_hello);
  assert.deepEqual(ch, hex(ed.client_hello));
  assert.deepEqual(helloTranscript(ch, sh.subarray(0, 110)), hex(ed.signed_bytes));
  assert.deepEqual(sh.subarray(110), hex(ed.signature));
  const result = verifyServerHello(ch, sh, pin, now);
  assert.deepEqual(result.hash, hex(ed.transcript_hash));
  for (const msg of [ch, sh]) {
    for (let i = 0; i < msg.length; i++) {
      const copy = Buffer.from(msg);
      copy[i] ^= 1;
      assert.throws(() => verifyServerHello(msg === ch ? copy : ch, msg === sh ? copy : sh, pin, now));
    }
  }
  assert.throws(() => verifyServerHello(ch, sh, pin, now + 120000n));
  const f = v.client_finish;
  const enrollment = {
    deviceId: hex(f.device_id), devicePublicKey: hex(f.device_public_key),
    verifyKey: edKey(f.device_public_key), proofKey: hex(f.public_test_proof_key)
  };
  const scopes = verifyClientFinish(hex(f.encoded), { ...result, deviceId: enrollment.deviceId }, enrollment);
  assert.deepEqual(serverFinish(sid, scopes, now + SESSION_TTL, result.hash, hex(f.encoded)), hex(f.server_finish));
});

test('ClientFinish binary parser rejects one-field mutations and enforces Kotlin integer boundaries', () => {
  const bytes = hex(v.client_finish.encoded);
  const fields = parseClientFinish(bytes);
  assert.deepEqual(encodeClientFinish(fields), bytes);
  const algorithm = 8 + fields.accountProof.length + 16;
  for (const [offset, value] of [[0, 0], [4, 2], [5, 2], [6, 5], [algorithm, 2],
    [algorithm + 2, 31], [algorithm + 36, 63], [bytes.length - 9, 0], [bytes.length - 4, 128]]) {
    const changed = Buffer.from(bytes);
    changed[offset] = value;
    assert.throws(() => parseClientFinish(changed));
  }
  assert.throws(() => parseClientFinish(Buffer.concat([bytes, Buffer.alloc(1)])));
  for (let n = 0; n < bytes.length; n++) assert.throws(() => parseClientFinish(bytes.subarray(0, n)));
  for (const invalid of [{ accountProof: Buffer.alloc(1025) }, { requestedScopes: 0 },
    { requestedScopes: 8 }, { capabilities: 4 }, { localDbKeyVersion: 0x80000000 }]) {
    assert.throws(() => encodeClientFinish({ ...fields, ...invalid }));
  }
  const max = encodeClientFinish({ ...fields, localDbKeyVersion: 0x7fff_ffff });
  assert.equal(parseClientFinish(max).localDbKeyVersion, 0x7fff_ffff);
});

test('X25519, HKDF, headers, nonces and both traffic directions match the shared pack', () => {
  const sk = crypto.createPrivateKey({
    format: 'jwk', key: { kty: 'OKP', crv: 'X25519',
      d: hex(x.client_private).toString('base64url'), x: hex(x.client_public).toString('base64url') }
  });
  const secret = diffieHellman(sk, hex(x.server_public));
  assert.deepEqual(secret, hex(x.shared_secret));
  assert.throws(() => diffieHellman(sk, Buffer.alloc(32)));
  assert.deepEqual(sha256(hex(k.handshake_context)), hex(k.salt));
  const keys = deriveSessionKeys(secret, hex(x.client_public), hex(x.server_public), hex(k.client_nonce), hex(k.server_nonce), sid);
  assert.deepEqual(Buffer.concat(Object.values(keys)), hex(k.okm));
  assert.deepEqual(keys.clientWriteKey, hex(k.client_write_key));
  assert.deepEqual(keys.serverWriteKey, hex(k.server_write_key));
  assert.deepEqual(keys.clientWriteIv, hex(k.client_write_iv));
  assert.deepEqual(keys.serverWriteIv, hex(k.server_write_iv));
  assert.deepEqual(keys.rekeySecret, hex(k.rekey_secret));
  for (const [example, key, iv] of [[v.client_request, keys.clientWriteKey, keys.clientWriteIv],
    [v.server_response, keys.serverWriteKey, keys.serverWriteIv]]) {
    const header = hex(example.header);
    const parsed = parseHeader(header);
    assert.deepEqual(encodeHeader(parsed), header);
    const aad = buildAad(header, hex(v.transport_binding.sha256));
    const nonce = aesGcmNonce(iv, parsed.epoch, parsed.seq);
    assert.deepEqual(aad, hex(example.aad));
    assert.deepEqual(nonce, hex(example.nonce));
    const result = aesGcmEncrypt(key, nonce, aad, Buffer.from(example.plaintext_utf8));
    assert.deepEqual(result.ciphertext, hex(example.ciphertext));
    assert.deepEqual(result.tag, hex(example.tag));
    for (const index of [28, 32, 40]) {
      const bad = Buffer.from(header);
      bad[index] = 128;
      assert.throws(() => parseHeader(bad));
    }
  }
});

test('rotation signature and chained keys agree with Kotlin and bind the request, epoch and message', () => {
  const u = v.key_update;
  const request = hex(u.request);
  const reply = hex(u.reply);
  const msg = hex(u.msg_id);
  const { signed } = verifyUpdate(sid, msg, request, reply, 0, now, pin);
  assert.deepEqual(signed, hex(u.signed_bytes));
  const keys = deriveUpdatedKeys(hex(u.shared_secret), hex(k.rekey_secret), signed);
  assert.deepEqual(Buffer.concat(Object.values(keys)), hex(u.okm));
  const other = deriveUpdatedKeys(hex(u.shared_secret), Buffer.alloc(32, 7), signed);
  assert.notDeepEqual(keys.clientWriteKey, other.clientWriteKey);
  for (const field of [request, msg, reply]) {
    field[4] ^= 1;
    assert.throws(() => verifyUpdate(sid, msg, request, reply, 0, now, pin));
    field[4] ^= 1;
  }
  assert.throws(() => verifyUpdate(sid, msg, request, reply, 1, now, pin));
});
