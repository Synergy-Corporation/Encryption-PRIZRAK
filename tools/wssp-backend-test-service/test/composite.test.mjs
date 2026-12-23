import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { offerReference, verifyComposite } from '../src/composite.mjs';
import { createPrivateRelay } from '../src/private-relay.mjs';
import { u64 } from '../src/handshake.mjs';

const bytes = (...parts) => Buffer.concat(parts);
const text = s => Buffer.from(s);
const op = (n, ...parts) => bytes(text('PZP3'), Buffer.of(n), ...parts);
const now = 1700000000000n;

function changed(data, index) {
  const copy = Buffer.from(data);
  copy[index] ^= 1;
  return copy;
}

test('RFC 10073 Appendix E requires the exact key, both signatures and the application context', () => {
  const file = new URL('./data/rfc10073-ml-dsa-65-ed25519.json', import.meta.url);
  const fixture = JSON.parse(readFileSync(file, 'utf8'));
  const [pk, msg, s, withCtx, ctx] = ['pk', 'm', 's', 'sWithContext', 'ctx'].map(k => Buffer.from(fixture[k], 'base64'));
  assert(verifyComposite(pk, msg, s, Buffer.alloc(0)));
  assert(verifyComposite(pk, msg, withCtx, ctx));
  assert(!verifyComposite(pk, msg, withCtx, Buffer.alloc(0)));
  assert(!verifyComposite(pk, msg, s, ctx));
  assert(!verifyComposite(pk, msg, withCtx));
  for (const offset of [0, 1952]) assert(!verifyComposite(changed(pk, offset), msg, withCtx, ctx));
  for (const offset of [0, 3309]) assert(!verifyComposite(pk, msg, changed(withCtx, offset), ctx));
  for (const half of [s.subarray(0, 3309), s.subarray(3309)]) assert(!verifyComposite(pk, msg, half, ctx));
});

// Only the synthetic peer signs here. The relay never gets a signing seed.
function signer() {
  const ml = generateKeyPairSync('ml-dsa-65');
  const ed = generateKeyPairSync('ed25519');
  const raw = (pair, length) => pair.publicKey.export({ type: 'spki', format: 'der' }).subarray(-length);
  return {
    public: bytes(raw(ml, 1952), raw(ed, 32)),
    sign(message) {
      const label = text('COMPSIG-MLDSA65-Ed25519-SHA512');
      const ctx = text('PRIZRAK private signatures v3');
      const input = bytes(text('CompositeAlgorithmSignatures2025'), label, Buffer.of(ctx.length), ctx,
        createHash('sha512').update(message).digest());
      return bytes(sign(null, input, { key: ml.privateKey, context: label }), sign(null, input, ed.privateKey));
    }
  };
}

function endpoint() {
  const owner = signer();
  const device = signer();
  const root = createHash('sha256').update('PZA3').update(owner.public).digest();
  const route = randomBytes(16);
  const card = bytes(route, device.public, Buffer.of(0));
  const roster = bytes(text('PZR3'), root, owner.public, u64(1n), u64(now + 86400000n), Buffer.of(1), card);
  const list = op(1, roster, owner.sign(roster));
  const key = randomBytes(1216);
  const data = bytes(key, u64(1n), u64(now + 86400000n));
  const offer = op(3, Buffer.of(1), data, device.sign(bytes(text('PZK3'), root, route, data)));
  function approve(other) {
    const body = bytes(text('PZC3'), root, owner.public, u64(1n), Buffer.of(0, 1), other.root);
    return op(10, body, owner.sign(body));
  }
  return { root, route, list, offer, device, approve, ref: offerReference(key) };
}

test('v3 rejects a correctly signed roster reusing a signing component', t => {
  const relay = createPrivateRelay();
  t.after(() => relay.close());
  const owner = signer(), device = signer();
  const root = createHash('sha256').update('PZA3').update(owner.public).digest();
  const route = randomBytes(16);
  for (const pk of [
    bytes(owner.public.subarray(0, 1952), device.public.subarray(1952)),
    bytes(device.public.subarray(0, 1952), owner.public.subarray(1952))
  ]) {
    const list = bytes(text('PZR3'), root, owner.public, u64(1n), u64(now + 86400000n),
      Buffer.of(1), route, pk, Buffer.of(0));
    assert.deepEqual(relay(route, op(1, list, owner.sign(list)), now), Buffer.of(1));
  }
});

test('v3 relay checks the account fingerprint and both signatures before retiring an offer', t => {
  const relay = createPrivateRelay();
  t.after(() => relay.close());
  const a = endpoint(), b = endpoint();
  const send = (sender, frame) => relay(sender.route, frame, now);
  const reject = (who, frame) => assert.deepEqual(send(who, frame), Buffer.of(1));
  const accept = (who, frame) => assert.deepEqual(send(who, frame), Buffer.of(0));
  for (const sender of [a, b]) {
    for (const i of [9, 41, sender.list.length - 3373, sender.list.length - 1]) reject(sender, changed(sender.list, i));
    accept(sender, sender.list);
    reject(sender, bytes(text('PZP2'), Buffer.of(5)));
  }
  for (const [sender, peer] of [[a, b], [b, a]]) {
    const approval = sender.approve(peer);
    for (const i of [approval.length - 3373, approval.length - 1]) reject(sender, changed(approval, i));
    accept(sender, approval);
  }
  for (const i of [6, b.offer.length - 3373, b.offer.length - 1]) reject(b, changed(b.offer, i));
  const single = b.offer.subarray(6);
  reject(b, op(3, Buffer.of(15), ...Array(15).fill(single)));
  accept(b, b.offer);
  const id = randomBytes(16);
  const header = bytes(text('PZB3'), Buffer.of(1), id, a.root, a.route, u64(1n), b.root, u64(1n));
  function submit(ref) {
    const sealed = bytes(b.route, ref, randomBytes(1120 + 256 + 16));
    const copy = bytes(sealed, a.device.sign(bytes(header, sealed)));
    const length = Buffer.alloc(2);
    length.writeUInt16BE(copy.length);
    return op(4, header, Buffer.of(1), length, copy);
  }
  const unavailable = submit(changed(b.ref, 0));
  reject(a, changed(unavailable, unavailable.length - 1));
  assert.deepEqual(send(a, unavailable), Buffer.of(1, 5));
  const batch = submit(b.ref);
  for (const i of [batch.length - 3373, batch.length - 1]) reject(a, changed(batch, i));
  reject(a, batch.subarray(0, -64));
  reject(a, bytes(text('PZP2'), batch.subarray(4)));
  accept(b, op(5));
  assert.deepEqual(send(a, batch), bytes(Buffer.of(0), id));
  assert.deepEqual(send(a, batch), bytes(Buffer.of(0), id));
  reject(b, b.offer);
  const packet = send(b, op(5));
  assert.equal(packet[0], 0);
  assert(packet.length > 3373);
  accept(b, op(6, createHash('sha256').update(packet.subarray(1)).digest()));
  accept(b, op(5));
});
