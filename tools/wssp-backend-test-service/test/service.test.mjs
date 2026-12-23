import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, mock, test } from 'node:test';
import {
  HELLO, FINISH, RPC, UPDATE, HELLO_TTL, SESSION_TTL, WINDOW, makeClientFinish,
  makeClientHello, makeUpdateRequest
} from '../src/handshake.mjs';
import {
  encodeClientFinish, generateX25519, parseClientFinish, parseHeader, randomBytes, rawX25519Public, splitEnvelope
} from '../src/wssp-v2.mjs';
import { begin, post } from '../support/client.mjs';
import { listenFixture } from '../support/fixture.mjs';

// Audit both sides of this isolated HTTP suite. Record only a digest, never keys or IVs.
const pairs = new Set();
const createCipher = crypto.createCipheriv;
let repetitions = 0;
const audit = mock.method(crypto, 'createCipheriv', function (algorithm, key, iv, ...rest) {
  if (algorithm === 'aes-256-gcm') {
    const fingerprint = crypto.createHash('sha256').update(key).update(iv).digest('hex');
    if (pairs.has(fingerprint)) repetitions++;
    pairs.add(fingerprint);
  }
  return createCipher.call(this, algorithm, key, iv, ...rest);
});
after(() => {
  audit.mock.restore();
  assert.ok(pairs.size > 0, 'the live encryption path was not exercised');
  assert.equal(repetitions, 0, 'AES-GCM key/nonce pair reused across encryption calls');
  console.log('AES-GCM encryptions: ' + pairs.size + ', repeated pairs: ' + repetitions);
});

async function fixture(t, options) {
  const service = await listenFixture({ diagnosticEcho: true, ...options });
  t.after(() => service.close());
  return service;
}

function assertRejected(result, category, status = 400) {
  assert.equal(result.status, status);
  assert.equal(result.category, category);
  assert.equal(result.body.length, 0, 'rejections must not echo input or diagnostics');
}

function change(bytes, index) {
  const out = Buffer.from(bytes);
  out[index] ^= 1;
  return out;
}

function recording(record) {
  return async (url, path, bytes) => {
    const response = await post(url, path, bytes);
    assert.equal(response.status, 200);
    record.push({ path, bytes, reply: response.body });
    return response.body;
  };
}

test('authenticated encrypted echo, independent sessions and idempotent retry', async t => {
  const f = await fixture(t);
  const history = [];
  const a = await begin(f, { transport: recording(history) });
  const b = await begin(f);
  assert.notDeepEqual(a.sessionId, b.sessionId);
  assert.notDeepEqual(a.hash, b.hash);
  await Promise.all([a.finish(), b.finish()]);
  const data = Buffer.from('hello backend');
  const msgId = randomBytes(16);
  assert.deepEqual(await a.echo(data, msgId), data);
  assert.deepEqual(await a.echo(data, msgId), data);
  assert.deepEqual(await b.echo(data), data);
  const [, finish, first, retry] = history;
  assert.deepEqual([finish, first, retry].map(r => r.bytes.readBigUInt64BE(32)), [1n, 2n, 3n]);
  assert.notDeepEqual(splitEnvelope(first.bytes).ciphertext, splitEnvelope(retry.bytes).ciphertext);
  assertRejected(await post(f.url, FINISH, finish.bytes), 'already_active');
  assertRejected(await post(f.url, FINISH, a.seal(FINISH, makeClientFinish(a.hash, f.identity))), 'already_active');
  assertRejected(await post(f.url, RPC, first.bytes), 'replay');
  assertRejected(await post(f.url, RPC, a.seal(RPC, Buffer.from('different'), msgId)), 'idempotency_mismatch');
});

test('bad pin, modified server signature and modified hello fail before sending ClientFinish', async t => {
  const f = await fixture(t);
  const wrong = crypto.generateKeyPairSync('ed25519').publicKey;
  await assert.rejects(begin({ ...f, pin: wrong }), /invalid server signature/);
  for (const offset of [0, 4, 5, 6, 22, 54, 86, 94, 98, 102, 110, 173]) {
    let requests = 0;
    const transport = async (url, path, bytes) => {
      requests++;
      return change((await post(url, path, bytes)).body, offset);
    };
    await assert.rejects(begin(f, { transport }));
    assert.equal(requests, 1);
  }
});

test('a valid parsed finish still needs the registered device, account, session and authorised scope', async t => {
  const f = await fixture(t);
  const c = await begin(f);
  const another = await begin(f);
  const original = makeClientFinish(c.hash, f.identity);
  const fields = parseClientFinish(original);
  const changes = [
    { deviceSignature: change(fields.deviceSignature, 0) },
    { capabilities: 3 }, { localDbKeyVersion: 2 }, { accountProofType: 1 },
    { accountProof: change(fields.accountProof, 0) }
  ];
  const bad = changes.map(override => encodeClientFinish({ ...fields, ...override }));
  bad.push(
    makeClientFinish(c.hash, { ...f.identity, proofKey: randomBytes(32) }),
    makeClientFinish(c.hash, { ...f.identity, deviceId: randomBytes(16) }),
    makeClientFinish(c.hash, { ...f.identity, devicePrivateKey: crypto.generateKeyPairSync('ed25519').privateKey }),
    makeClientFinish(c.hash, { ...f.identity, devicePublicKey: randomBytes(32) }),
    makeClientFinish(c.hash, f.identity, 2), makeClientFinish(another.hash, f.identity)
  );
  for (const bytes of bad) {
    assertRejected(await post(f.url, FINISH, c.seal(FINISH, bytes)), 'bad_client_finish');
    assertRejected(await post(f.url, RPC, c.seal(RPC, Buffer.from('denied'))), 'inactive');
  }
  await assert.rejects(begin({ ...f, identity: { ...f.identity, deviceId: randomBytes(16) } }), /bad_client_hello/);
  await c.finish();
  await c.echo(Buffer.from('ok'));
});

test('only a fresh enrolled hello reserves pending space, independent of active sessions', async t => {
  const f = await fixture(t);
  const log = [];
  const active = await begin(f, { transport: recording(log) });
  await active.finish();
  const hello = log[0].bytes;
  assert.equal(hello.length, 126);
  for (const invalid of [hello.subarray(0, 94), change(hello, 78), change(hello, 125), hello]) {
    assertRejected(await post(f.url, HELLO, invalid), 'bad_client_hello');
  }
  await assert.rejects(begin({ ...f, identity: { ...f.identity, proofKey: randomBytes(32) } }), /bad_client_hello/);
  const pending = await Promise.all(Array.from({ length: 16 }, () => begin(f)));
  await assert.rejects(begin(f), /session_limit/);
  await active.echo(Buffer.from('active'));
  await pending[0].finish();
  await (await begin(f)).finish();
});

test('redacted rejections, unique retry nonce and wrong route, tag or payload', async t => {
  const f = await fixture(t);
  const data = Buffer.from('secret message text');
  assertRejected(await post(f.url, HELLO, data), 'bad_client_hello');
  const c = await begin(f);
  const malformed = c.seal(FINISH, data);
  assertRejected(await post(f.url, FINISH, malformed), 'bad_client_finish');
  const msg = randomBytes(16);
  const valid = c.seal(FINISH, makeClientFinish(c.hash, f.identity), msg);
  assert.equal(malformed.readBigUInt64BE(32), 1n);
  assert.equal(valid.readBigUInt64BE(32), 2n);
  const finish = await post(f.url, FINISH, valid);
  assert.equal(finish.status, 200);
  assert.equal(c.open(FINISH, finish.body, msg).length, 64);
  assertRejected(await post(f.url, RPC, c.seal('/different', data)), 'invalid_aead');
  const request = c.seal(RPC, data);
  for (const offset of [48, 64, request.length - 1]) {
    assertRejected(await post(f.url, RPC, change(request, offset)), 'invalid_aead');
  }
  // Retrying identical sealed bytes is safe. Re-encrypting under the same nonce isn't.
  assert.equal((await post(f.url, RPC, request)).status, 200);
  assertRejected(await post(f.url, RPC, request), 'replay');
});

test('bounded HTTP input and malformed pre-auth messages fail without diagnostics', async t => {
  const f = await fixture(t);
  for (const length of [0, 1, 93, 94, 95, 4096]) {
    assertRejected(await post(f.url, HELLO, Buffer.alloc(length)), 'bad_client_hello');
  }
  assertRejected(await post(f.url, HELLO, Buffer.alloc(65537)), 'too_large', 413);
  assertRejected(await post(f.url, RPC, Buffer.alloc(79)), 'bad_envelope');
  assertRejected(await post(f.url, RPC, Buffer.alloc(80)), 'bad_header');
  const hello = makeClientHello(Buffer.alloc(32), randomBytes(32), BigInt(Date.now()), f.identity.deviceId);
  assertRejected(await post(f.url, HELLO, hello), 'bad_client_hello');
  assertRejected(await post(f.url, '/unknown', Buffer.alloc(0)), 'not_found', 404);
});

test('pending and active sessions expire and timestamps are checked before replay commit', async t => {
  let time = 1700000000000;
  const clock = () => time;
  const f = await fixture(t, { clock });
  const c = await begin(f, { now: clock });
  const finish = c.seal(FINISH, makeClientFinish(c.hash, f.identity));
  time += Number(HELLO_TTL);
  assertRejected(await post(f.url, FINISH, finish), 'unknown_session');
  const active = await begin(f, { now: clock });
  await active.finish();
  const data = active.seal(RPC, Buffer.from('data'));
  assertRejected(await post(f.url, RPC, change(data, 40)), 'bad_timestamp');
  assert.equal((await post(f.url, RPC, data)).status, 200);
  time += Number(SESSION_TTL);
  assertRejected(await post(f.url, RPC, data), 'unknown_session');
  await assert.rejects(active.echo(Buffer.alloc(1)), /closed or expired/);
});

test('only a successful third activation replaces the oldest active session for this device', async t => {
  const f = await fixture(t);
  const newer = await begin(f), older = await begin(f), next = await begin(f);
  await older.finish();
  await newer.finish();
  assertRejected(await post(f.url, FINISH, next.seal(FINISH, Buffer.alloc(1))), 'bad_client_finish');
  await older.echo(Buffer.from('still active'));
  await newer.echo(Buffer.from('independent'));
  await next.finish();
  await assert.rejects(older.echo(Buffer.alloc(1)), /unknown_session/);
  await newer.echo(Buffer.from('kept'));
  await next.echo(Buffer.from('connected'));
});

test('a phone can reconnect three times immediately without closing its old sessions', async t => {
  const clock = () => 1700000000000; // No idle expiry or admission window can elapse.
  const f = await fixture(t, { diagnosticEcho: false, clock });
  const sessions = [];
  for (let i = 0; i < 4; i++) {
    const connection = await begin(f, { now: clock });
    await connection.finish();
    sessions.push(connection);
  }
  // Original plus three reconnects. Only the last two sessions should still work.
  await assert.rejects(sessions[0].rotate(), /unknown_session/);
  await assert.rejects(sessions[1].rotate(), /unknown_session/);
  await sessions[2].rotate();
  await sessions[3].rotate();
  assert.equal(sessions[2].epoch, 1);
  assert.equal(sessions[3].epoch, 1);
});

test('a reconnecting device leaves capacity for other enrolled devices', async t => {
  let time = 1700000000000;
  const clock = () => time;
  const f = await fixture(t, { diagnosticEcho: false, clock });
  const peer = { ...f, identity: f.identityFor(1) };
  const existing = await begin(peer, { now: clock });
  await existing.finish();
  for (let i = 0; i < 130; i++) {
    if (i % 50 === 0) time += 121000;
    const connection = await begin(f, { now: clock });
    await connection.finish();
    connection.close();
  }
  await existing.rotate();
  await (await begin(peer, { now: clock })).finish();
});

test('only authenticated activity renews idle time, never the absolute lifetime', async t => {
  let time = 1700000000000;
  const clock = () => time;
  const f = await fixture(t, { clock });
  const idle = await begin(f, { now: clock }), busy = await begin(f, { now: clock });
  await idle.finish();
  await busy.finish();
  time += 15 * 60_000;
  await busy.rotate();
  assertRejected(await post(f.url, RPC, change(idle.seal(RPC, Buffer.alloc(1)), 64)), 'invalid_aead');
  time += 15 * 60_000;
  await assert.rejects(idle.echo(Buffer.alloc(1)), /unknown_session/);
  for (let i = 2; i < 96; i++) {
    await busy.echo(Buffer.from('active'));
    time += 15 * 60_000;
  }
  time--;
  const late = busy.seal(RPC, Buffer.alloc(1));
  time++;
  assertRejected(await post(f.url, RPC, late), 'unknown_session');
  await assert.rejects(busy.echo(Buffer.alloc(1)), /closed or expired/);
});

test('rotation ACK is sealed in old epoch, then strict cutover and fresh sequence 1 in both directions', async t => {
  const f = await fixture(t);
  const log = [];
  const c = await begin(f, { transport: recording(log) });
  await c.finish();
  const delayed = c.seal(RPC, Buffer.from('in flight'));
  await c.rotate();
  assert.equal(c.epoch, 1);
  const update = log.at(-1);
  assert.equal(update.path, UPDATE);
  assert.equal(update.reply.readUInt32BE(28), 0);
  assert.equal(update.reply.readBigUInt64BE(32), 2n);
  assertRejected(await post(f.url, UPDATE, update.bytes), 'bad_epoch');
  assertRejected(await post(f.url, RPC, delayed), 'bad_epoch');
  await c.echo(Buffer.from('after'));
  for (const bytes of [log.at(-1).bytes, log.at(-1).reply]) {
    const header = parseHeader(splitEnvelope(bytes).header);
    assert.equal(header.epoch, 1);
    assert.equal(header.seq, 1n);
  }
  await c.rotate();
  assert.equal(c.epoch, 2);
  await c.echo(Buffer.from('still works'));
});

test('malformed rekey never changes epoch or resets counters', async t => {
  const f = await fixture(t);
  const c = await begin(f);
  await c.finish();
  const req = makeUpdateRequest(rawX25519Public(generateX25519().publicKey), randomBytes(32), 0);
  for (const bad of [req.subarray(1), Buffer.concat([req, Buffer.alloc(1)]), change(req, 71),
    change(req, 75), Buffer.from(req).fill(0, 4, 36), Buffer.from(req).fill(0, 36, 68)]) {
    assertRejected(await post(f.url, UPDATE, c.seal(UPDATE, bad)), 'bad_key_update');
  }
  await c.echo(Buffer.from('epoch 0 still live'));
  assert.equal(c.epoch, 0);
  await c.rotate();
});

test('replay window accepts its last unseen slot and refuses the first stale slot and excessive gaps', async t => {
  const f = await fixture(t);
  const c = await begin(f);
  await c.finish();
  const next = () => c.seal(RPC, Buffer.from('data'));
  const stale = next();
  const lastInWindow = next();
  for (let i = 4; i <= WINDOW; i++) next(); // Simulate dropped requests without ever rewinding.
  const edge = next();
  const beyond = next();
  assertRejected(await post(f.url, RPC, beyond), 'replay');
  assert.equal((await post(f.url, RPC, edge)).status, 200);
  assert.equal((await post(f.url, RPC, beyond)).status, 200);
  assertRejected(await post(f.url, RPC, stale), 'replay');
  assert.equal((await post(f.url, RPC, lastInWindow)).status, 200);
  assertRejected(await post(f.url, RPC, lastInWindow), 'replay');
});

test('revocation blocks pending finishes, active traffic, key updates and a new hello', async t => {
  const f = await fixture(t);
  const active = await begin(f);
  await active.finish();
  const pending = await begin(f);
  const update = makeUpdateRequest(rawX25519Public(generateX25519().publicKey), randomBytes(32), 0);
  f.revoke();
  assertRejected(await post(f.url, UPDATE, active.seal(UPDATE, update)), 'revoked');
  await assert.rejects(pending.finish(), /revoked/);
  await assert.rejects(active.echo(Buffer.from('denied')), /revoked/);
  await assert.rejects(begin(f), /revoked/);
});

test('lost or altered rotation ACK closes client, old traffic fails and a fresh handshake recovers', async t => {
  const f = await fixture(t);
  for (const lost of [true, false]) {
    const c = await begin(f, {
      transport: async (url, path, bytes) => {
        const result = await post(url, path, bytes);
        assert.equal(result.status, 200);
        if (path !== UPDATE) return result.body;
        if (lost) throw new Error('lost reply');
        return change(result.body, result.body.length - 1);
      }
    });
    await c.finish();
    const delayed = c.seal(RPC, Buffer.from('earlier'));
    await assert.rejects(c.rotate());
    await assert.rejects(c.echo(Buffer.from('blocked')), /invalid state/);
    assertRejected(await post(f.url, RPC, delayed), 'bad_epoch');
  }
  const fresh = await begin(f);
  await fresh.finish();
  await fresh.echo(Buffer.from('recovered'));
});
