import {
  aesGcmDecrypt, aesGcmEncrypt, aesGcmNonce, buildAad, canonicalTransportBindingHash,
  deriveSessionKeys, deriveUpdatedKeys, diffieHellman, encodeHeader, generateX25519,
  joinEnvelope, parseHeader, randomBytes, rawX25519Public, splitEnvelope
} from '../src/wssp-v2.mjs';
import {
  HELLO, FINISH, RPC, UPDATE, SESSION_TTL, check, helloProof, makeClientHello, makeClientFinish,
  makeUpdateRequest, serverFinish, timely, verifyServerHello, verifyUpdate
} from '../src/handshake.mjs';

export async function post(url, path, body) {
  check(/^http:\/\/127\.0\.0\.1:\d+$/.test(url), 'loopback required');
  const response = await fetch(url + path, {
    method: 'POST', headers: { 'content-type': 'application/octet-stream' },
    body, redirect: 'error', signal: AbortSignal.timeout(5000)
  });
  return {
    status: response.status, category: response.headers.get('x-wssp-error'),
    body: Buffer.from(await response.arrayBuffer())
  };
}

async function send(url, path, bytes) {
  const result = await post(url, path, bytes);
  check(result.status === 200, result.category ?? 'HTTP failure');
  return result.body;
}

// Keep raw seal/open operations available to tests of invalid transitions.
// Normal callers use finish, echo and rotate. Only one request is in flight.
export async function begin({ url, identity, pin }, { now = Date.now, transport = send } = {}) {
  const clock = () => BigInt(now());
  const pair = generateX25519();
  const publicKey = rawX25519Public(pair.publicKey);
  const nonce = randomBytes(32);
  const hello = makeClientHello(publicKey, nonce, clock(), identity.deviceId);
  const response = await transport(url, HELLO, Buffer.concat([hello, helloProof(hello, identity.proofKey)]));
  const server = verifyServerHello(hello, response, pin, clock());
  const secret = diffieHellman(pair.privateKey, server.publicKey);
  let keys = deriveSessionKeys(secret, publicKey, server.publicKey, nonce, server.nonce, server.sessionId);
  secret.fill(0);
  let epoch = 0;
  let nextSend = 1n;
  let nextReceive = 1n;
  let active = false;
  let pending = false;
  let closed = false;
  let expiry = response.readBigUInt64BE(102);
  const wipe = () => { for (const value of Object.values(keys)) value.fill(0); };
  function close() {
    closed = true;
    wipe();
  }

  function seal(path, plaintext, msgId = randomBytes(16)) {
    check(!closed && nextSend <= 100_000n && clock() < expiry, 'closed or expired');
    const seq = nextSend++;
    const header = encodeHeader({
      direction: 0, contentType: path === UPDATE ? 4 : 1,
      sessionId: server.sessionId, epoch, seq, timestampMs: clock(), msgId
    });
    const aad = buildAad(header, canonicalTransportBindingHash('POST', path, '127.0.0.1'));
    const sealed = aesGcmEncrypt(keys.clientWriteKey, aesGcmNonce(keys.clientWriteIv, epoch, seq), aad, plaintext);
    return joinEnvelope({ header, ...sealed });
  }

  function open(path, envelope, msgId) {
    check(!closed && clock() < expiry, 'closed or expired');
    const parts = splitEnvelope(envelope);
    const h = parseHeader(parts.header);
    check(h.version === 1 && h.cipherSuite === 1 && h.flags === 0 && h.direction === 1 &&
      h.contentType === 2 && h.sessionId.equals(server.sessionId) && h.msgId.equals(msgId) &&
      h.epoch === epoch && h.seq === nextReceive && timely(h.timestampMs, clock()), 'bad response header');
    const aad = buildAad(parts.header, canonicalTransportBindingHash('POST', path, '127.0.0.1'));
    const plaintext = aesGcmDecrypt(keys.serverWriteKey, aesGcmNonce(keys.serverWriteIv, epoch, h.seq),
      aad, parts.ciphertext, parts.tag);
    nextReceive++;
    return plaintext;
  }

  async function exchange(path, bytes, validate, msgId = randomBytes(16)) {
    check(!closed && !pending && (path === FINISH ? !active : active), 'invalid state');
    pending = true;
    try {
      const reply = await transport(url, path, seal(path, bytes, msgId));
      return validate(open(path, reply, msgId), msgId);
    } catch (error) {
      close(); // A lost reply, especially a rotation ACK, leaves state uncertain.
      throw error;
    } finally {
      pending = false;
    }
  }

  return {
    hash: server.hash, sessionId: server.sessionId, seal, open, close,
    get epoch() { return epoch; },
    finish() {
      const bytes = makeClientFinish(server.hash, identity);
      return exchange(FINISH, bytes, reply => {
        check(reply.length === 64);
        const until = reply.readBigUInt64BE(24);
        check(until > clock() && timely(until - SESSION_TTL, clock()));
        check(reply.equals(serverFinish(server.sessionId, 1, until, server.hash, bytes)), 'bad server finish');
        expiry = until;
        active = true;
      });
    },
    echo(data, msgId) {
      return exchange(RPC, data, reply => {
        check(reply.equals(Buffer.concat([Buffer.from('ECHO'), data])), 'bad echo');
        return reply.subarray(4);
      }, msgId);
    },
    rotate() {
      const fresh = generateX25519();
      const request = makeUpdateRequest(rawX25519Public(fresh.publicKey), randomBytes(32), epoch);
      return exchange(UPDATE, request, (reply, msgId) => {
        const update = verifyUpdate(server.sessionId, msgId, request, reply, epoch, clock(), pin);
        const shared = diffieHellman(fresh.privateKey, update.publicKey);
        const next = deriveUpdatedKeys(shared, keys.rekeySecret, update.signed);
        shared.fill(0);
        wipe();
        keys = next;
        epoch++;
        nextSend = nextReceive = 1n;
      });
    }
  };
}
