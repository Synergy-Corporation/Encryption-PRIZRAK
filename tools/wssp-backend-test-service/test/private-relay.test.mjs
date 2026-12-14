import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { PRIVATE_SYNC, createPrivateRelay } from '../src/private-relay.mjs';
import { u64, RPC } from '../src/handshake.mjs';
import { begin, post } from '../support/client.mjs';
import { listenFixture } from '../support/fixture.mjs';
import { sha256 } from '../src/wssp-v2.mjs';

const bytes = (...parts) => Buffer.concat(parts);
const text = s => Buffer.from(s);
const octet = n => Buffer.from([n]);
const op = (n, ...parts) => bytes(text('PZP1'), octet(n), ...parts);
const raw = key => key.export({ type: 'spki', format: 'der' }).subarray(-32);
const signWith = (keys, data) => sign(null, data, keys.privateKey);
const now = 1700000000000n;
const sized = data => {
  const size = Buffer.alloc(2);
  size.writeUInt16BE(data.length);
  return bytes(size, data);
};

function member() {
  const signer = generateKeyPairSync('ed25519');
  const root = generateKeyPairSync('ed25519');
  const route = randomBytes(16);
  const card = bytes(route, raw(signer.publicKey), octet(0));
  const id = raw(root.publicKey);
  const prekey = raw(generateKeyPairSync('x25519').publicKey);
  return {
    signer, id, route, card, prekey,
    list(revision, extra = []) {
      const body = bytes(text('PZR1'), id, u64(revision), u64(now + 86400000n),
        octet(extra.length + 1), card, ...extra);
      return op(1, body, signWith(root, body));
    },
    offer(account = id) {
      const signature = signWith(signer, bytes(text('PZK1'), account, route, prekey));
      return op(3, octet(1), prekey, signature);
    }
  };
}

test('private mode is the default and cannot use the old echo or an unapproved mailbox', async t => {
  const f = await listenFixture();
  t.after(() => f.close());
  const client = await begin(f);
  await client.finish();
  const id = randomBytes(16);
  const blocked = await post(f.url, RPC, client.seal(RPC, randomBytes(12), id));
  assert.equal(blocked.status, 404);
  assert.equal(blocked.body.length, 0);
  const result = await post(f.url, PRIVATE_SYNC, client.seal(PRIVATE_SYNC, op(5), id));
  assert.deepEqual(client.open(PRIVATE_SYNC, result.body, id), octet(1));
});

test('only the pinned primary can change a list, and retired routes cannot be reactivated', () => {
  const relay = createPrivateRelay();
  const a = member(), b = member();
  const send = (sender, frame) => relay(sender.route, frame, now)[0];
  assert.equal(send(a, a.list(1n)), 0);
  const link = a.list(2n, [b.card]);
  assert.equal(send(b, link), 1);
  const changed = Buffer.from(link);
  changed[80] ^= 1;
  assert.equal(send(a, changed), 1);
  assert.equal(send(b, b.offer()), 1);
  assert.equal(send(a, link), 0);
  assert.equal(send(a, a.list(1n)), 1);
  assert.equal(send(b, b.offer()), 1);
  assert.equal(send(b, b.offer(a.id)), 0);
  assert.equal(send(a, a.list(3n)), 0);
  assert.equal(send(a, a.list(4n, [b.card])), 1);
  assert.equal(send(b, b.list(1n)), 1);
  assert.equal(send(b, op(5)), 1);
  assert.equal(relay(a.route, op(5), now + 86400000n)[0], 1);
});

test('keyless relay validates addresses and signatures without needing to open content', () => {
  const relay = createPrivateRelay();
  const a = member(), b = member(), c = member();
  const send = (sender, frame) => relay(sender.route, frame, now);
  for (const owner of [a, b]) assert.equal(send(owner, owner.list(1n))[0], 0);
  assert.equal(send(b, b.list(2n, [c.card]))[0], 0);
  const forgedOffer = b.offer();
  forgedOffer[9] ^= 1;
  assert.equal(send(b, forgedOffer)[0], 1);
  for (const owner of [b, c]) assert.equal(send(owner, owner.offer(b.id))[0], 0);
  const id = randomBytes(16);
  const header = bytes(text('PZB1'), octet(1), id, a.id, a.route, u64(1n), b.id, u64(2n));
  // Intentionally opaque bytes. The independent Kotlin and emulator tests exercise real HPKE.
  const copy = target => {
    const content = bytes(target.route, target.prekey, randomBytes(32 + 256 + 16));
    return bytes(content, signWith(a.signer, bytes(header, content)));
  };
  const first = copy(b), second = copy(c);
  const submit = (...copies) => op(4, header, octet(copies.length), ...copies.map(sized));
  const batch = submit(first, second);
  const corrupt = Buffer.from(batch);
  corrupt[corrupt.length - 1] ^= 1;
  for (const invalid of [submit(first), submit(first, first), corrupt, batch.subarray(0, -1), bytes(batch, octet(1))]) {
    assert.equal(send(a, invalid)[0], 1);
    assert.deepEqual(send(b, op(5)), octet(0));
    assert.deepEqual(send(c, op(5)), octet(0));
  }
  assert.equal(send(c, batch)[0], 1);
  assert.deepEqual(send(a, batch), bytes(octet(0), id));
  assert.deepEqual(send(a, batch), bytes(octet(0), id));
  assert.equal(send(a, submit(copy(b), second))[0], 1);
  assert.equal(send(b, b.offer())[0], 1);
  assert.equal(send(b, op(6, randomBytes(32)))[0], 1);
  const proof = sized(a.list(1n).subarray(5));
  assert.deepEqual(send(b, op(5)), bytes(octet(0), proof, header, first));
  assert.deepEqual(send(c, op(5)), bytes(octet(0), proof, header, second));
  assert.equal(send(c, op(6, sha256(bytes(proof, header, first))))[0], 1);
  assert.equal(send(b, op(6, sha256(bytes(proof, header, first))))[0], 0);
  assert.deepEqual(send(b, op(5)), octet(0));
  assert.equal(send(b, b.list(3n))[0], 0);
  assert.equal(send(c, op(5))[0], 1);
});
