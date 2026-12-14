import crypto from 'node:crypto';

export const VERSION = 1;
export const CIPHER_SUITE_AES_256_GCM = 1;
export const HEADER_SIZE_BYTES = 64;
export const TAG_SIZE_BYTES = 16;
export const SESSION_ID_SIZE_BYTES = 16;
export const MSG_ID_SIZE_BYTES = 16;
export const X25519_SIZE_BYTES = 32;
export const NONCE_SIZE_BYTES = 12;
export const DEVICE_ID_SIZE_BYTES = 16;
export const ED25519_PUBLIC_KEY_SIZE_BYTES = 32;
export const ED25519_SIGNATURE_SIZE_BYTES = 64;
export const CLIENT_FINISH_MAX_ACCOUNT_PROOF_BYTES = 1024;
export const CLIENT_FINISH_SCOPE_SYNC = 0x0000_0001;
export const CLIENT_FINISH_SCOPE_SEARCH = 0x0000_0002;
export const CLIENT_FINISH_SCOPE_RECOVERY = 0x0000_0004;
export const CLIENT_FINISH_CAP_NATIVE_ANDROID = 0x0000_0001;
export const CLIENT_FINISH_CAP_OFFLINE_QUEUE = 0x0000_0002;
export const CLIENT_FINISH_ALLOWED_SCOPE_MASK =
  CLIENT_FINISH_SCOPE_SYNC | CLIENT_FINISH_SCOPE_SEARCH | CLIENT_FINISH_SCOPE_RECOVERY;
export const CLIENT_FINISH_ALLOWED_CAPABILITY_MASK =
  CLIENT_FINISH_CAP_NATIVE_ANDROID | CLIENT_FINISH_CAP_OFFLINE_QUEUE;
export const MAGIC = Buffer.from('57505431', 'hex'); // WPT1
export const TRANSPORT_BINDING_LABEL = Buffer.from('WIREPOST-TB-v1-LP', 'utf8');
export const CLIENT_FINISH_MAGIC = Buffer.from('CFIN', 'utf8');

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const SESSION_KEY_INFO = Buffer.from('WIREPOST session keys v1', 'utf8');
const HANDSHAKE_LABEL = Buffer.from('WIREPOST-HS-v1', 'utf8');

export function sha256(bytes) {
  return crypto.createHash('sha256').update(Buffer.from(bytes)).digest();
}

export function canonicalTransportBindingBytes(method, path, host) {
  rejectCrLf(method, 'method');
  rejectCrLf(path, 'path');
  rejectCrLf(host, 'host');
  if (method.trim() !== method || method.length === 0) throw new Error('bad method');
  if (!path.startsWith('/')) throw new Error('path must be absolute');
  if (host.trim() !== host || host.length === 0) throw new Error('bad host');
  if (/[\/\\:\s]/u.test(host)) throw new Error('host must not include port/path/space');

  const canonicalMethod = method.toUpperCase();
  if (!/^[A-Z]+$/u.test(canonicalMethod)) throw new Error('bad method');
  if ([canonicalMethod, path, host].some(part => Buffer.byteLength(part) > 2048)) throw new Error('binding too long');

  return concatLengthPrefixed([
    TRANSPORT_BINDING_LABEL,
    Buffer.from(canonicalMethod, 'utf8'),
    Buffer.from(path, 'utf8'),
    Buffer.from(host.toLowerCase(), 'utf8')
  ]);
}

export function canonicalTransportBindingHash(method, path, host) {
  return sha256(canonicalTransportBindingBytes(method, path, host));
}

export function buildAad(header, transportBindingHash) {
  if (header.length !== HEADER_SIZE_BYTES) throw new Error('bad header length');
  if (transportBindingHash.length !== 32) throw new Error('bad transport hash length');
  return Buffer.concat([Buffer.from(header), Buffer.from(transportBindingHash)]);
}

export function encodeHeader({
  direction,
  contentType,
  sessionId,
  epoch,
  seq,
  timestampMs,
  msgId,
  version = VERSION,
  cipherSuite = CIPHER_SUITE_AES_256_GCM,
  flags = 0
}) {
  if (sessionId.length !== SESSION_ID_SIZE_BYTES) throw new Error('bad session id length');
  if (msgId.length !== MSG_ID_SIZE_BYTES) throw new Error('bad msg id length');
  checkCounters(epoch, seq, timestampMs);

  const out = Buffer.alloc(HEADER_SIZE_BYTES);
  MAGIC.copy(out, 0);
  out.writeUInt8(version, 4);
  out.writeUInt8(cipherSuite, 5);
  out.writeUInt8(direction, 6);
  out.writeUInt8(contentType, 7);
  out.writeUInt32BE(flags, 8);
  Buffer.from(sessionId).copy(out, 12);
  out.writeUInt32BE(epoch, 28);
  out.writeBigUInt64BE(BigInt(seq), 32);
  out.writeBigUInt64BE(BigInt(timestampMs), 40);
  Buffer.from(msgId).copy(out, 48);
  return out;
}

export function parseHeader(header) {
  const bytes = Buffer.from(header);
  if (bytes.length !== HEADER_SIZE_BYTES) throw new Error('bad header length');
  if (!bytes.subarray(0, 4).equals(MAGIC)) throw new Error('bad magic');

  const direction = bytes.readUInt8(6);
  const contentType = bytes.readUInt8(7);
  const epoch = bytes.readUInt32BE(28);
  const seq = bytes.readBigUInt64BE(32);
  const timestampMs = bytes.readBigUInt64BE(40);
  if (![0, 1].includes(direction)) throw new Error('bad direction');
  if (![1, 2, 3, 4].includes(contentType)) throw new Error('bad content type');
  checkCounters(epoch, seq, timestampMs);

  return {
    version: bytes.readUInt8(4),
    cipherSuite: bytes.readUInt8(5),
    direction,
    contentType,
    flags: bytes.readUInt32BE(8),
    sessionId: bytes.subarray(12, 28),
    epoch,
    seq,
    timestampMs,
    msgId: bytes.subarray(48, 64)
  };
}

function checkCounters(epoch, seq, timestampMs) {
  // Intersect the wire widths with the non-negative Kotlin Int and Long ranges.
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0x7fff_ffff ||
      typeof seq !== 'bigint' || seq <= 0n || seq > 0x7fff_ffff_ffff_ffffn ||
      typeof timestampMs !== 'bigint' || timestampMs < 0n || timestampMs > 0x7fff_ffff_ffff_ffffn) {
    throw new Error('bad counter field');
  }
}

export function aesGcmNonce(writeIv, epoch, seq) {
  checkCounters(epoch, seq, 0n);
  if (writeIv.length !== NONCE_SIZE_BYTES) throw new Error('bad IV length');
  const counter = Buffer.alloc(NONCE_SIZE_BYTES);
  counter.writeUInt32BE(epoch, 0);
  counter.writeBigUInt64BE(BigInt(seq), 4);
  const nonce = Buffer.alloc(NONCE_SIZE_BYTES);
  for (let index = 0; index < NONCE_SIZE_BYTES; index += 1) {
    nonce[index] = writeIv[index] ^ counter[index];
  }
  return nonce;
}

export function aesGcmEncrypt(key, nonce, aad, plaintext) {
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(key), Buffer.from(nonce));
  cipher.setAAD(Buffer.from(aad));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  return { ciphertext, tag: cipher.getAuthTag() };
}

export function aesGcmDecrypt(key, nonce, aad, ciphertext, tag) {
  if (tag.length !== TAG_SIZE_BYTES || nonce.length !== NONCE_SIZE_BYTES) throw new Error('bad AEAD size');
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(key), Buffer.from(nonce));
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(tag));
  return Buffer.concat([decipher.update(Buffer.from(ciphertext)), decipher.final()]);
}

export function splitEnvelope(envelope) {
  const bytes = Buffer.from(envelope);
  if (bytes.length < HEADER_SIZE_BYTES + TAG_SIZE_BYTES) throw new Error('short envelope');
  return {
    header: bytes.subarray(0, HEADER_SIZE_BYTES),
    ciphertext: bytes.subarray(HEADER_SIZE_BYTES, bytes.length - TAG_SIZE_BYTES),
    tag: bytes.subarray(bytes.length - TAG_SIZE_BYTES)
  };
}

export function encodeClientFinish({
  accountProofType = 1,
  accountProof,
  deviceId,
  deviceKeyAlgorithm = 1,
  devicePublicKey,
  deviceSignature,
  requestedScopes,
  capabilities,
  localDbKeyVersion
}) {
  if (![1, 255].includes(accountProofType) || deviceKeyAlgorithm !== 1) throw new Error('bad proof type');
  if (!Number.isInteger(localDbKeyVersion) || localDbKeyVersion < 0 || localDbKeyVersion > 0x7fff_ffff) {
    throw new Error('bad database key version');
  }
  if (accountProof.length < 1 || accountProof.length > CLIENT_FINISH_MAX_ACCOUNT_PROOF_BYTES) {
    throw new Error('bad account proof length');
  }
  if (deviceId.length !== DEVICE_ID_SIZE_BYTES) throw new Error('bad device id length');
  if (devicePublicKey.length !== ED25519_PUBLIC_KEY_SIZE_BYTES) throw new Error('bad device public key length');
  if (deviceSignature.length !== ED25519_SIGNATURE_SIZE_BYTES) throw new Error('bad device signature length');
  if (requestedScopes === 0 || (requestedScopes & CLIENT_FINISH_ALLOWED_SCOPE_MASK) !== requestedScopes) {
    throw new Error('bad requested scopes');
  }
  if ((capabilities & CLIENT_FINISH_ALLOWED_CAPABILITY_MASK) !== capabilities) {
    throw new Error('bad capabilities');
  }

  return Buffer.concat([
    CLIENT_FINISH_MAGIC,
    Buffer.from([VERSION, accountProofType]),
    u16(accountProof.length),
    Buffer.from(accountProof),
    Buffer.from(deviceId),
    Buffer.from([deviceKeyAlgorithm]),
    u16(devicePublicKey.length),
    Buffer.from(devicePublicKey),
    u16(deviceSignature.length),
    Buffer.from(deviceSignature),
    u32(requestedScopes),
    u32(capabilities),
    u32(localDbKeyVersion)
  ]);
}

export function parseClientFinish(bytes) {
  const body = Buffer.from(bytes);
  if (body.length < 4 + 1 + 1 + 2 + 1 + 16 + 1 + 2 + 32 + 2 + 64 + 12) {
    throw new Error('short ClientFinish');
  }
  let offset = 0;
  const magic = body.subarray(offset, offset + 4); offset += 4;
  if (!magic.equals(CLIENT_FINISH_MAGIC)) throw new Error('bad ClientFinish magic');
  const version = body.readUInt8(offset); offset += 1;
  if (version !== VERSION) throw new Error('bad ClientFinish version');
  const accountProofType = body.readUInt8(offset); offset += 1;
  if (![1, 255].includes(accountProofType)) throw new Error('bad account proof type');
  const proofLength = body.readUInt16BE(offset); offset += 2;
  if (proofLength < 1 || proofLength > CLIENT_FINISH_MAX_ACCOUNT_PROOF_BYTES) {
    throw new Error('bad account proof length');
  }
  ensureRemaining(body, offset, proofLength + 16 + 1 + 2 + 32 + 2 + 64 + 12);
  const accountProof = body.subarray(offset, offset + proofLength); offset += proofLength;
  const deviceId = body.subarray(offset, offset + DEVICE_ID_SIZE_BYTES); offset += DEVICE_ID_SIZE_BYTES;
  const deviceKeyAlgorithm = body.readUInt8(offset); offset += 1;
  if (deviceKeyAlgorithm !== 1) throw new Error('bad device key algorithm');
  const publicKeyLength = body.readUInt16BE(offset); offset += 2;
  if (publicKeyLength !== ED25519_PUBLIC_KEY_SIZE_BYTES) throw new Error('bad device public key length');
  const devicePublicKey = body.subarray(offset, offset + publicKeyLength); offset += publicKeyLength;
  const signatureLength = body.readUInt16BE(offset); offset += 2;
  if (signatureLength !== ED25519_SIGNATURE_SIZE_BYTES) throw new Error('bad device signature length');
  const deviceSignature = body.subarray(offset, offset + signatureLength); offset += signatureLength;
  const requestedScopes = body.readUInt32BE(offset); offset += 4;
  const capabilities = body.readUInt32BE(offset); offset += 4;
  const localDbKeyVersion = body.readUInt32BE(offset); offset += 4;
  if (localDbKeyVersion > 0x7fff_ffff) throw new Error('bad database key version');
  if (offset !== body.length) throw new Error('trailing ClientFinish bytes');
  if (requestedScopes === 0 || (requestedScopes & CLIENT_FINISH_ALLOWED_SCOPE_MASK) !== requestedScopes) {
    throw new Error('bad requested scopes');
  }
  if ((capabilities & CLIENT_FINISH_ALLOWED_CAPABILITY_MASK) !== capabilities) {
    throw new Error('bad capabilities');
  }

  return {
    version,
    accountProofType,
    accountProof,
    deviceId,
    deviceKeyAlgorithm,
    devicePublicKey,
    deviceSignature,
    requestedScopes,
    capabilities,
    localDbKeyVersion
  };
}

export function joinEnvelope({ header, ciphertext, tag }) {
  if (tag.length !== TAG_SIZE_BYTES) throw new Error('bad tag length');
  return Buffer.concat([Buffer.from(header), Buffer.from(ciphertext), Buffer.from(tag)]);
}

export function generateX25519() {
  return crypto.generateKeyPairSync('x25519');
}

export function rawX25519Public(publicKey) {
  return publicKey.export({ format: 'der', type: 'spki' }).subarray(-X25519_SIZE_BYTES);
}

export function x25519PublicFromRaw(raw) {
  if (raw.length !== X25519_SIZE_BYTES) throw new Error('bad X25519 public length');
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(raw)]),
    format: 'der',
    type: 'spki'
  });
}

export function deriveSessionKeys(sharedSecret, clientPublic, serverPublic, clientNonce, serverNonce, sessionId) {
  if (sharedSecret.length !== X25519_SIZE_BYTES) throw new Error('bad shared secret length');
  if (sharedSecret.every((byte) => byte === 0)) throw new Error('all-zero shared secret');
  const context = Buffer.concat([
    HANDSHAKE_LABEL,
    Buffer.from(clientPublic),
    Buffer.from(serverPublic),
    Buffer.from(clientNonce),
    Buffer.from(serverNonce),
    Buffer.from(sessionId)
  ]);
  return expandKeys(sharedSecret, sha256(context), SESSION_KEY_INFO);
}

export function deriveUpdatedKeys(sharedSecret, previousSecret, signedUpdate) {
  if (previousSecret.length !== 32 || sharedSecret.length !== 32 || sharedSecret.every(b => b === 0)) {
    throw new Error('invalid rekey material');
  }
  const salt = crypto.createHmac('sha256', previousSecret).update(sha256(signedUpdate)).digest();
  return expandKeys(sharedSecret, salt, Buffer.from('WIREPOST update keys v1'));
}

function expandKeys(sharedSecret, salt, info) {
  const okm = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, info, 120));
  return {
    clientWriteKey: okm.subarray(0, 32),
    serverWriteKey: okm.subarray(32, 64),
    clientWriteIv: okm.subarray(64, 76),
    serverWriteIv: okm.subarray(76, 88),
    rekeySecret: okm.subarray(88, 120)
  };
}

export function randomBytes(size) {
  return crypto.randomBytes(size);
}

export function diffieHellman(privateKey, peerRawPublic) {
  return crypto.diffieHellman({
    privateKey,
    publicKey: x25519PublicFromRaw(peerRawPublic)
  });
}

function rejectCrLf(value, name) {
  if (value.includes('\n') || value.includes('\r')) throw new Error(`${name} contains CR/LF`);
}

function ensureRemaining(buffer, offset, needed) {
  if (buffer.length - offset < needed) throw new Error('truncated binary structure');
}

function u16(value) {
  const out = Buffer.alloc(2);
  out.writeUInt16BE(value);
  return out;
}

export function u32(value) {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(value);
  return out;
}

function concatLengthPrefixed(parts) {
  const chunks = [Buffer.from(parts[0])];
  for (const part of parts.slice(1)) {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(part.length, 0);
    chunks.push(length, Buffer.from(part));
  }
  return Buffer.concat(chunks);
}
