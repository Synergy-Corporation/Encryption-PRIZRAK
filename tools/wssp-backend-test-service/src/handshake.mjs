// Local review protocol. Trust anchors and synthetic enrolments come from the test runner.
import crypto from 'node:crypto';
import {
  VERSION, CIPHER_SUITE_AES_256_GCM, CLIENT_FINISH_SCOPE_SYNC, encodeClientFinish,
  parseClientFinish, sha256, u32
} from './wssp-v2.mjs';

export const HELLO = '/v1/wssp/handshake/client-hello';
export const FINISH = '/v1/wssp/handshake/client-finish';
export const RPC = '/v1/wssp/secure-rpc-test';
export const UPDATE = '/v1/wssp/key-update-test';
export const WINDOW = 4096;
export const HELLO_TTL = 120_000n;
export const MAX_SKEW = 300_000n;
export const SESSION_TTL = 86_400_000n;
const SUITE = Buffer.from([VERSION, CIPHER_SUITE_AES_256_GCM]);
const CHLO = Buffer.concat([Buffer.from('CHLO'), SUITE]);
const SHLO = Buffer.concat([Buffer.from('SHLO'), SUITE]);
const KEY_ID = 1; // One pre-provisioned Ed25519 test pin. No key discovery on the wire.
const KUPD = Buffer.from('KUPD');

export function u64(value) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(value);
  return out;
}

export function check(valid, reason = 'invalid handshake') {
  if (!valid) throw new Error(reason);
}

export function timely(value, now, skew = MAX_SKEW) {
  return value >= now - skew && value <= now + skew;
}

export function makeClientHello(publicKey, nonce, time, deviceId) {
  check(publicKey.length === 32 && nonce.length === 32 && deviceId.length === 16);
  return Buffer.concat([CHLO, publicKey, nonce, u64(time), deviceId]);
}

// Authenticate admission before allocating a session. The signed server transcript
// still uses the canonical 94-byte CHLO and ClientFinish still proves device ownership.
export function helloProof(hello, proofKey) {
  check(hello.length === 94 && proofKey.length === 32);
  return crypto.createHmac('sha256', proofKey).update('WIREPOST-ADMISSION-v1').update(hello).digest();
}

export function readClientHello(bytes, now) {
  check(bytes.length === 94 && bytes.subarray(0, 6).equals(CHLO));
  check(timely(bytes.readBigUInt64BE(70), now, HELLO_TTL));
  const publicKey = bytes.subarray(6, 38);
  const nonce = bytes.subarray(38, 70);
  check(publicKey.some(Boolean) && nonce.some(Boolean));
  return { publicKey, nonce, deviceId: bytes.subarray(78) };
}

export function helloTranscript(clientHello, unsignedHello) {
  check(clientHello.length === 94 && unsignedHello.length === 110);
  return Buffer.concat([Buffer.from('WIREPOST-SERVERHELLO-v1'), clientHello, unsignedHello]);
}

export function signServerHello(clientHello, sessionId, publicKey, nonce, now, signingKey) {
  const body = Buffer.concat([
    SHLO, sessionId, publicKey, nonce, u64(now), u32(WINDOW), u32(KEY_ID), u64(now + HELLO_TTL)
  ]);
  const signed = helloTranscript(clientHello, body);
  return { bytes: Buffer.concat([body, crypto.sign(null, signed, signingKey)]), hash: sha256(signed) };
}

export function verifyServerHello(clientHello, bytes, pin, now) {
  readClientHello(clientHello, now);
  check(bytes.length === 174 && bytes.subarray(0, 6).equals(SHLO));
  const time = bytes.readBigUInt64BE(86);
  const expiry = bytes.readBigUInt64BE(102);
  check(bytes.readUInt32BE(94) === WINDOW && bytes.readUInt32BE(98) === KEY_ID);
  check(timely(time, now, HELLO_TTL) && expiry === time + HELLO_TTL && now < expiry);
  const signed = helloTranscript(clientHello, bytes.subarray(0, 110));
  check(crypto.verify(null, signed, pin, bytes.subarray(110)), 'invalid server signature');
  const publicKey = bytes.subarray(22, 54);
  const nonce = bytes.subarray(54, 86);
  check(publicKey.some(Boolean) && nonce.some(Boolean));
  return { sessionId: bytes.subarray(6, 22), publicKey, nonce, hash: sha256(signed) };
}

function accountProof(enrollment, hash, scopes) {
  return crypto.createHmac('sha256', enrollment.proofKey)
    .update('WIREPOST-ACCOUNT-v1').update(hash).update(enrollment.deviceId)
    .update(enrollment.devicePublicKey).update(u32(scopes)).digest();
}

function deviceTranscript(hash, finish) {
  // Keep the entire canonical CFIN, replacing only the signature itself.
  const unsigned = encodeClientFinish({ ...finish, deviceSignature: Buffer.alloc(64) });
  return Buffer.concat([Buffer.from('WIREPOST-DEVICE-v1'), hash, unsigned]);
}

export function makeClientFinish(hash, identity, requestedScopes = CLIENT_FINISH_SCOPE_SYNC) {
  const fields = {
    accountProofType: 255,
    accountProof: accountProof(identity, hash, requestedScopes),
    deviceId: identity.deviceId,
    devicePublicKey: identity.devicePublicKey,
    requestedScopes,
    capabilities: 1,
    localDbKeyVersion: 1
  };
  const deviceSignature = crypto.sign(null, deviceTranscript(hash, fields), identity.devicePrivateKey);
  return encodeClientFinish({ ...fields, deviceSignature });
}

export function verifyClientFinish(bytes, session, enrollment) {
  const f = parseClientFinish(bytes);
  check(f.accountProofType === 255 && f.accountProof.length === 32);
  check(f.deviceId.equals(session.deviceId) && f.deviceId.equals(enrollment.deviceId));
  check(f.devicePublicKey.equals(enrollment.devicePublicKey) && f.requestedScopes === CLIENT_FINISH_SCOPE_SYNC);
  check(crypto.timingSafeEqual(f.accountProof, accountProof(enrollment, session.hash, f.requestedScopes)));
  check(crypto.verify(null, deviceTranscript(session.hash, f), enrollment.verifyKey, f.deviceSignature));
  return f.requestedScopes;
}

export function serverFinish(sessionId, scopes, expiry, hash, clientFinish) {
  return Buffer.concat([
    Buffer.from('SFIN'), sessionId, u32(scopes), u64(expiry), sha256(Buffer.concat([hash, clientFinish]))
  ]);
}

export function makeUpdateRequest(publicKey, nonce, epoch) {
  check(epoch >= 0 && epoch < 0x7fff_ffff);
  return Buffer.concat([KUPD, publicKey, nonce, u32(epoch), u32(epoch + 1)]);
}

export function readUpdateRequest(bytes, epoch) {
  check(bytes.length === 76 && bytes.subarray(0, 4).equals(KUPD) && epoch < 0x7fff_ffff);
  check(bytes.readUInt32BE(68) === epoch && bytes.readUInt32BE(72) === epoch + 1);
  const publicKey = bytes.subarray(4, 36);
  const nonce = bytes.subarray(36, 68);
  check(publicKey.some(Boolean) && nonce.some(Boolean));
  return publicKey;
}

function updateTranscript(sessionId, msgId, request, reply) {
  return Buffer.concat([Buffer.from('WIREPOST-REKEY-v1'), sessionId, msgId, request, reply]);
}

export function signUpdate(sessionId, msgId, request, publicKey, nonce, nextEpoch, now, signingKey) {
  const body = Buffer.concat([KUPD, publicKey, nonce, u32(nextEpoch), u64(now)]);
  const signed = updateTranscript(sessionId, msgId, request, body);
  return { signed, bytes: Buffer.concat([body, crypto.sign(null, signed, signingKey)]) };
}

export function verifyUpdate(sessionId, msgId, request, reply, epoch, now, pin) {
  check(reply.length === 144 && reply.subarray(0, 4).equals(KUPD));
  check(reply.readUInt32BE(68) === epoch + 1 && timely(reply.readBigUInt64BE(72), now, HELLO_TTL));
  const signed = updateTranscript(sessionId, msgId, request, reply.subarray(0, 80));
  check(crypto.verify(null, signed, pin, reply.subarray(80)), 'invalid update signature');
  check(reply.subarray(36, 68).some(Boolean));
  return { signed, publicKey: reply.subarray(4, 36) };
}
