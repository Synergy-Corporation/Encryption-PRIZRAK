import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { createPrivateRelay, PRIVATE_SYNC } from './private-relay.mjs';
import {
  VERSION, CIPHER_SUITE_AES_256_GCM, aesGcmDecrypt, aesGcmEncrypt, aesGcmNonce, buildAad,
  canonicalTransportBindingHash, deriveSessionKeys, deriveUpdatedKeys, diffieHellman, encodeHeader,
  generateX25519, joinEnvelope, parseHeader, randomBytes, rawX25519Public, sha256, splitEnvelope
} from './wssp-v2.mjs';
import {
  HELLO, FINISH, RPC, UPDATE, HELLO_TTL, SESSION_TTL, WINDOW, helloProof, readClientHello,
  signServerHello, verifyClientFinish, serverFinish, readUpdateRequest, signUpdate, timely
} from './handshake.mjs';

const MAX_BODY = 64 * 1024;
const MAX_SESSIONS = 128;
const MAX_ACTIVE_PER_DEVICE = 2;
const IDLE_TTL = 30n * 60_000n;
const MAX_PENDING_PER_DEVICE = 16;
const MAX_RECENT_HELLOS = 64;
const MAX_MESSAGES = 100_000n;
const MAX_DATA = 1 << 30;
const REPLAY_WIDTH = BigInt(WINDOW);

class Reject extends Error {}
function requireValid(condition, category) {
  if (!condition) throw new Reject(category);
}
function decode(category, operation) {
  try { return operation(); } catch { throw new Reject(category); }
}

function wipe(keys) {
  for (const value of Object.values(keys)) value.fill(0);
}

// Synthetic transport enrolments only. The relay never receives device message keys.
export function createServer({ signingKey, enrollments, diagnosticEcho = false, clock = Date.now, storage }) {
  if (diagnosticEcho && storage !== undefined) throw new Error('The diagnostic service has no private store');
  const relay = diagnosticEcho ? null : createPrivateRelay(storage);
  const sessions = new Map();
  function retire(id) {
    wipe(sessions.get(id).keys);
    sessions.delete(id);
  }
  const admissions = new Map();
  const server = http.createServer(async (request, response) => {
    try {
      requireValid(request.method === 'POST', 'method');
      requireValid(request.headers['content-type'] === 'application/octet-stream', 'bad_content_type');
      const chunks = [];
      let size = 0;
      for await (const chunk of request) {
        size += chunk.length;
        requireValid(size <= MAX_BODY, 'too_large');
        chunks.push(chunk);
      }
      // Commit application state before exposing the corresponding response.
      const result = dispatch(request.url, Buffer.concat(chunks), BigInt(clock()));
      response.writeHead(200, { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' });
      response.end(result);
    } catch (error) {
      const category = error instanceof Reject ? error.message : 'internal';
      const status = { method: 405, not_found: 404, too_large: 413, internal: 500 }[category] ?? 400;
      response.writeHead(status, { 'x-wssp-error': category, 'cache-control': 'no-store' });
      response.end();
    }
  });
  const discardSessions = () => {
    for (const session of sessions.values()) wipe(session.keys);
    sessions.clear();
    admissions.clear();
  };
  server.on('close', discardSessions);
  if (relay) server.once('close', relay.close);
  // Control hook for this single account fixture. There is no HTTP admin route.
  let revoked = false;
  server.revokeDevice = () => {
    revoked = true;
    discardSessions();
  };
  return server;

  function dispatch(path, body, now) {
    requireValid(!revoked, 'revoked');
    for (const [id, session] of sessions) {
      if (now >= session.expiry || (session.active && now >= session.idleExpiry)) retire(id);
    }
    if (path === HELLO) return hello(body, now);
    // Private sessions have no route back to the old decrypting echo.
    requireValid([FINISH, UPDATE, relay ? PRIVATE_SYNC : RPC].includes(path), 'not_found');
    const { session, header, plaintext } = openEnvelope(sessions, path, body, now);
    const respond = payload => {
      const reply = sealReply(session, path, header.msgId, payload, now);
      session.idleExpiry = now + IDLE_TTL;
      return reply;
    };

    if (path === FINISH) {
      const enrollment = enrollments.find(item => item.deviceId.equals(session.deviceId));
      requireValid(enrollment, 'bad_client_finish');
      const scopes = decode('bad_client_finish', () => verifyClientFinish(plaintext, session, enrollment));
      const active = [...sessions.values()].filter(s => s.active);
      const own = active.filter(s => s.deviceId.equals(session.deviceId));
      const oldest = own.length >= MAX_ACTIVE_PER_DEVICE ? own[0] : null;
      requireValid(oldest || active.length < MAX_SESSIONS, 'session_limit');
      const expiry = now + SESSION_TTL;
      const reply = respond(serverFinish(session.sessionId, scopes, expiry, session.hash, plaintext));
      commitReceive(session, header.seq, plaintext.length);
      // Order active sessions by successful finish, even when hellos finish out of order.
      if (oldest) retire(oldest.sessionId.toString('hex'));
      const id = session.sessionId.toString('hex');
      sessions.delete(id);
      sessions.set(id, session);
      session.active = true;
      session.expiry = expiry;
      return reply;
    }

    if (path === UPDATE) {
      const peer = decode('bad_key_update', () => readUpdateRequest(plaintext, session.epoch));
      const fresh = generateX25519();
      const secret = decode('bad_key_update', () => diffieHellman(fresh.privateKey, peer));
      const ack = signUpdate(session.sessionId, header.msgId, plaintext,
        rawX25519Public(fresh.publicKey), randomBytes(32), session.epoch + 1, now, signingKey);
      const next = deriveUpdatedKeys(secret, session.keys.rekeySecret, ack.signed);
      secret.fill(0);
      // The peer needs the ACK to derive the next keys. Seal it under the current
      // epoch, then commit once before returning. No grace period or ACK replay.
      const reply = respond(ack.bytes);
      wipe(session.keys);
      Object.assign(session, epochState(next, session.epoch + 1));
      return reply;
    }

    if (path === PRIVATE_SYNC) {
      const result = relay(session.deviceId, plaintext, now);
      const reply = respond(result);
      commitReceive(session, header.seq, plaintext.length);
      return reply;
    }

    const msg = header.msgId.toString('hex');
    const digest = sha256(plaintext);
    const cached = session.idempotency.get(msg);
    requireValid(!cached || cached.equals(digest), 'idempotency_mismatch');
    requireValid(cached || session.idempotency.size < 4096, 'session_limit');
    const reply = respond(Buffer.concat([Buffer.from('ECHO'), plaintext]));
    commitReceive(session, header.seq, plaintext.length);
    session.idempotency.set(msg, digest);
    return reply;
  }

  function hello(request, now) {
    requireValid(request.length === 126, 'bad_client_hello');
    const body = request.subarray(0, 94);
    const client = decode('bad_client_hello', () => readClientHello(body, now));
    const enrollment = enrollments.find(item => item.deviceId.equals(client.deviceId));
    requireValid(enrollment && timingSafeEqual(helloProof(body, enrollment.proofKey), request.subarray(94)),
      'bad_client_hello');
    // A captured admission must not allocate a second pending session, even
    // after the first one expires. Bound the cache by the enrolled identity.
    const recent = admissions.get(enrollment) ?? new Map();
    for (const [id, until] of recent) if (until < now) recent.delete(id);
    const proof = request.subarray(94).toString('hex');
    requireValid(!recent.has(proof), 'bad_client_hello');
    const pending = [...sessions.values()].filter(s => !s.active && s.deviceId.equals(client.deviceId));
    requireValid(pending.length < MAX_PENDING_PER_DEVICE && recent.size < MAX_RECENT_HELLOS, 'session_limit');
    const sessionId = randomBytes(16);
    const serverNonce = randomBytes(32);
    const fresh = generateX25519();
    const publicKey = rawX25519Public(fresh.publicKey);
    const shared = decode('bad_client_hello', () => diffieHellman(fresh.privateKey, client.publicKey));
    const keys = deriveSessionKeys(shared, client.publicKey, publicKey, client.nonce, serverNonce, sessionId);
    shared.fill(0);
    const hello = signServerHello(body, sessionId, publicKey, serverNonce, now, signingKey);
    recent.set(proof, body.readBigUInt64BE(70) + HELLO_TTL);
    admissions.set(enrollment, recent);
    sessions.set(sessionId.toString('hex'), {
      sessionId, deviceId: client.deviceId, hash: hello.hash, active: false,
      expiry: now + HELLO_TTL, idempotency: new Map(), ...epochState(keys, 0)
    });
    return hello.bytes;
  }
}

function epochState(keys, epoch) {
  return { keys, epoch, serverSeq: 1n, replay: new BigUint64Array(WINDOW), highest: 0n, sentBytes: 0, receivedBytes: 0 };
}

function openEnvelope(sessions, path, body, now) {
  const parts = decode('bad_envelope', () => splitEnvelope(body));
  const h = decode('bad_header', () => parseHeader(parts.header));
  const s = sessions.get(h.sessionId.toString('hex'));
  requireValid(s, 'unknown_session');
  requireValid(path === FINISH ? !s.active : s.active, path === FINISH ? 'already_active' : 'inactive');
  requireValid(h.version === VERSION && h.cipherSuite === CIPHER_SUITE_AES_256_GCM &&
    h.direction === 0 && h.flags === 0 && h.contentType === (path === UPDATE ? 4 : 1), 'bad_header');
  requireValid(h.epoch === s.epoch, 'bad_epoch');
  requireValid(timely(h.timestampMs, now), 'bad_timestamp');
  requireValid(h.seq > s.highest - REPLAY_WIDTH && h.seq <= s.highest + REPLAY_WIDTH &&
    s.replay[Number(h.seq % REPLAY_WIDTH)] !== h.seq, 'replay');
  requireValid(h.seq <= MAX_MESSAGES && s.receivedBytes + parts.ciphertext.length <= MAX_DATA, 'epoch_limit');
  const aad = buildAad(parts.header, canonicalTransportBindingHash('POST', path, '127.0.0.1'));
  const plaintext = decode('invalid_aead', () => aesGcmDecrypt(
    s.keys.clientWriteKey, aesGcmNonce(s.keys.clientWriteIv, s.epoch, h.seq), aad, parts.ciphertext, parts.tag
  ));
  return { session: s, header: h, plaintext };
}

function commitReceive(session, seq, size) {
  session.receivedBytes += size;
  // Two sequences mapping to the same slot can never both be in the current window.
  session.replay[Number(seq % REPLAY_WIDTH)] = seq;
  if (seq > session.highest) session.highest = seq;
}

function sealReply(session, path, msgId, plaintext, now) {
  requireValid(session.serverSeq <= MAX_MESSAGES && session.sentBytes + plaintext.length <= MAX_DATA, 'epoch_limit');
  const seq = session.serverSeq++; // Burn the number even if sealing fails.
  const header = encodeHeader({
    direction: 1, contentType: 2, sessionId: session.sessionId,
    epoch: session.epoch, seq, timestampMs: now, msgId
  });
  const aad = buildAad(header, canonicalTransportBindingHash('POST', path, '127.0.0.1'));
  const nonce = aesGcmNonce(session.keys.serverWriteIv, session.epoch, seq);
  const sealed = aesGcmEncrypt(session.keys.serverWriteKey, nonce, aad, plaintext);
  session.sentBytes += plaintext.length;
  return joinEnvelope({ header, ...sealed });
}
