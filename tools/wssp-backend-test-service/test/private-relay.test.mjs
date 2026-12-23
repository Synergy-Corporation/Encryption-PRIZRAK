import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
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
    list(revision, extra = [], expiry = now + 86400000n) {
      const body = bytes(text('PZR1'), id, u64(revision), u64(expiry),
        octet(extra.length + 1), card, ...extra);
      return op(1, body, signWith(root, body));
    },
    claim(other, revision = 1n) {
      const proof = bytes(text('PZJ1'), id, u64(revision), u64(now + 120000n), other.card);
      return op(9, proof, signWith(other.signer, proof));
    },
    contacts(version, ...peers) {
      const body = bytes(text('PZC1'), id, u64(version), sizedCount(peers.length), ...peers.map(p => p.id));
      return op(10, body, signWith(root, body));
    },
    offer(account = id, serial = 1n, expiry = now + 86400000n) {
      const data = bytes(this.prekey, u64(serial), u64(expiry));
      const signature = signWith(signer, bytes(text('PZK1'), account, route, data));
      return op(3, octet(1), data, signature);
    }
  };
}

function sizedCount(n) {
  const result = Buffer.alloc(2);
  result.writeUInt16BE(n);
  return result;
}

function authorise(send, recipient, ...senders) {
  assert.equal(send(recipient, recipient.contacts(1n, ...senders))[0], 0);
  for (const sender of senders) assert.equal(send(sender, sender.contacts(1n, recipient))[0], 0);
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
  assert.equal(send(a, link), 1);
  assert.equal(send(a, a.claim(b)), 1);
  assert.equal(send(b, a.claim(b)), 0);
  assert.equal(send(a, link), 0);
  assert.equal(send(a, a.list(1n)), 1);
  assert.equal(send(b, b.offer()), 1);
  assert.equal(send(b, b.offer(a.id)), 0);
  assert.equal(send(a, a.list(3n)), 0);
  assert.equal(send(a, a.list(4n, [b.card])), 1);
  assert.equal(send(b, b.list(1n)), 1);
  assert.equal(send(b, op(5)), 1);
  assert.equal(relay(a.route, a.list(3n), now + 86400000n)[0], 0);
  assert.equal(relay(a.route, op(5), now + 86400000n)[0], 1);
  assert.equal(relay(a.route, a.list(4n), now + 86400000n)[0], 1);
});

test('keyless relay validates addresses and signatures without needing to open content', () => {
  const relay = createPrivateRelay();
  const a = member(), b = member(), c = member();
  const send = (sender, frame) => relay(sender.route, frame, now);
  for (const owner of [a, b]) assert.equal(send(owner, owner.list(1n))[0], 0);
  authorise(send, b, a);
  assert.equal(send(c, b.claim(c))[0], 0);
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

function diskFixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'prizrak-relay-test-'));
  const storage = { file: join(dir, 'test.sqlite'), key: randomBytes(32) };
  let relay = createPrivateRelay({ ...storage, create: true });
  const files = () => ['', '-wal', '-shm', '-journal'].map(suffix => storage.file + suffix).filter(existsSync);
  t.after(() => {
    relay.close();
    storage.key.fill(0);
    for (const path of files()) unlinkSync(path);
    rmdirSync(dir);
  });
  return {
    storage, files,
    send: (owner, frame, at = now) => relay(owner.route, frame, at),
    restart() { relay.close(); relay = createPrivateRelay(storage); }
  };
}

function sealedBatch(a, b, ...companions) {
  return batchAt(a, b, 1n, companions.length ? 2n : 1n, ...companions);
}

function batchAt(a, b, fromVersion, toVersion, ...companions) {
  const id = randomBytes(16);
  const header = bytes(text('PZB1'), octet(1), id, a.id, a.route, u64(fromVersion), b.id, u64(toVersion));
  const copies = [b, ...companions].map(target => {
    const body = bytes(target.route, target.prekey, randomBytes(32 + 256 + 16));
    return sized(bytes(body, signWith(a.signer, bytes(header, body))));
  });
  return { id, frame: op(4, header, octet(copies.length), ...copies) };
}

test('an idle week requires renewal or an explicit signed pause, never silent partial delivery', t => {
  const relay = createPrivateRelay();
  t.after(() => relay.close());
  const a = member(), phone = member(), laptop = member();
  let clock = now;
  const send = (m, frame) => relay(m.route, frame, clock);
  for (const m of [a, phone]) assert.equal(send(m, m.list(1n))[0], 0);
  authorise(send, phone, a);
  assert.equal(send(laptop, phone.claim(laptop))[0], 0);
  assert.equal(send(phone, phone.list(2n, [laptop.card]))[0], 0);
  const week = 7n * 86400000n;
  assert.equal(send(laptop, laptop.offer(phone.id, 1n, clock + week))[0], 0);
  clock += week + 1n;
  const until = clock + 86400000n;
  assert.equal(send(a, a.list(2n, [], until))[0], 0);
  assert.equal(send(phone, phone.list(3n, [laptop.card], until))[0], 0);
  assert.equal(send(phone, phone.offer(phone.id, 1n, until))[0], 0);
  assert.equal(send(a, batchAt(a, phone, 2n, 3n).frame)[0], 1);
  assert.equal(send(a, batchAt(a, phone, 2n, 3n, laptop).frame)[0], 1);
  assert.deepEqual(send(phone, op(5)), octet(0));
  const paused = bytes(laptop.card.subarray(0, -1), octet(2));
  const change = phone.list(4n, [paused], until);
  assert.equal(send(laptop, change)[0], 1);
  const unknown = bytes(laptop.card.subarray(0, -1), octet(4));
  assert.equal(send(phone, phone.list(4n, [unknown], until))[0], 1);
  assert.equal(send(phone, change)[0], 0);
  assert.equal(send(laptop, op(12))[0], 0);
  laptop.prekey = randomBytes(32);
  assert.equal(send(laptop, laptop.offer(phone.id, 2n, until))[0], 0);
  assert.equal(send(a, batchAt(a, phone, 2n, 3n, laptop).frame)[0], 1);
  assert.equal(send(a, batchAt(a, phone, 2n, 4n, laptop).frame)[0], 1);
  assert.equal(send(a, batchAt(a, { ...laptop, id: phone.id }, 2n, 4n).frame)[0], 1);
  assert.equal(send(a, a.offer(a.id, 1n, until))[0], 0);
  assert.equal(send(laptop, batchAt({ ...laptop, id: phone.id }, a, 4n, 2n, phone).frame)[0], 1);
  assert.deepEqual(send(a, op(5)), octet(0));
  assert.equal(send(a, batchAt(a, phone, 2n, 4n).frame)[0], 0);
  assert.deepEqual(send(laptop, op(5)), octet(0));
  assert.equal(send(phone, phone.list(5n, [laptop.card], until))[0], 0);
  phone.prekey = randomBytes(32);
  assert.equal(send(phone, phone.offer(phone.id, 2n, until))[0], 0);
  assert.equal(send(a, batchAt(a, phone, 2n, 5n).frame)[0], 1);
  assert.equal(send(a, batchAt(a, phone, 2n, 5n, laptop).frame)[0], 0);
  assert.ok(send(laptop, op(5)).length > 1);
});

for (const durable of [false, true]) {
  test('overlapping lookups skip expired offers and rotate live keys on ' + (durable ? 'disk' : 'memory'), t => {
    const relay = durable ? null : createPrivateRelay();
    const db = durable ? diskFixture(t) : null;
    if (relay) t.after(() => relay.close());
    const a = member(), b = member(), c = member();
    let time = now;
    const send = (m, frame) => db ? db.send(m, frame, time) : relay(m.route, frame, time);
    for (const m of [a, b, c]) assert.equal(send(m, m.list(1n))[0], 0);
    authorise(send, b, a, c);
    assert.equal(send(b, b.offer(b.id, 1n, now + 1n))[0], 0);
    const first = { ...b, prekey: randomBytes(32) }, second = { ...b, prekey: randomBytes(32) };
    assert.equal(send(first, first.offer(b.id, 2n))[0], 0);
    assert.equal(send(second, second.offer(b.id, 3n))[0], 0);
    time++;
    const offered = sender => send(sender, op(2, b.id)).subarray(-112, -80);
    assert.deepEqual(offered(a), first.prekey);
    assert.deepEqual(offered(c), second.prekey);
    assert.deepEqual(offered(a), first.prekey);
    assert.equal(send(a, sealedBatch(a, first).frame)[0], 0);
    assert.deepEqual(send(c, sealedBatch(c, first).frame), Buffer.of(1, 5));
    assert.equal(send(c, sealedBatch(c, second).frame)[0], 0);
    assert.equal(send(c, op(2, b.id)).at(-1), 0);
  });
}

test('a route is claimed only by its authenticated device for the chosen account and version', t => {
  const relay = createPrivateRelay();
  t.after(() => relay.close());
  const a = member(), b = member(), c = member();
  const send = (m, frame, at = now) => relay(m.route, frame, at);
  for (const m of [a, c]) assert.equal(send(m, m.list(1n))[0], 0);
  const claim = a.claim(b);
  const damaged = Buffer.from(claim);
  damaged[damaged.length - 1] ^= 1;
  assert.equal(send(b, damaged)[0], 1);
  assert.equal(send(c, claim)[0], 1);
  assert.equal(send(c, c.list(2n, [b.card]))[0], 1);
  assert.equal(send(b, claim)[0], 0);
  assert.equal(send(c, c.list(3n, [b.card]))[0], 1);
  assert.equal(send(a, a.list(2n, [b.card]), now + 120000n)[0], 1);
  assert.equal(send(b, b.list(1n))[0], 0);
});

test('only the removed route can read its own signed exclusion, even after expiry', t => {
  const db = diskFixture(t);
  const a = member(), b = member(), c = member();
  for (const m of [a, c]) assert.equal(db.send(m, m.list(1n))[0], 0);
  assert.equal(db.send(b, a.claim(b))[0], 0);
  assert.equal(db.send(a, a.list(2n, [b.card]))[0], 0);
  const removal = a.list(4n);
  assert.equal(db.send(a, removal)[0], 0);
  assert.equal(db.send(a, a.list(5n))[0], 0);
  assert.equal(db.send(a, a.offer())[0], 0);
  db.restart();
  const notice = bytes(octet(0), sized(removal.subarray(5)), octet(0));
  assert.deepEqual(db.send(b, op(2, a.id)), notice);
  assert.equal(db.send(b, op(2, c.id))[0], 1);
  for (const n of [5, 7, 11, 12]) assert.equal(db.send(b, op(n))[0], 1);
  const reopened = createPrivateRelay(db.storage);
  try {
    assert.deepEqual(reopened(b.route, op(2, a.id), now + 86400000n), notice);
  } finally { reopened.close(); }
});

test('recipient approval protects offers and the enqueue itself, including stale contact lists', t => {
  const relay = createPrivateRelay();
  t.after(() => relay.close());
  const a = member(), b = member(), c = member();
  const send = (m, frame) => relay(m.route, frame, now);
  for (const m of [a, b, c]) assert.equal(send(m, m.list(1n))[0], 0);
  assert.equal(send(b, b.offer())[0], 0);
  assert.equal(send(c, c.contacts(1n, b))[0], 0);
  const old = b.contacts(1n, c);
  assert.equal(send(b, old)[0], 0);
  assert.ok(send(c, op(2, b.id)).length > 1);
  assert.equal(send(b, b.contacts(2n, a))[0], 0);
  assert.equal(send(b, old)[0], 1);
  assert.equal(send(c, op(2, b.id))[0], 1);
  assert.equal(send(c, sealedBatch(c, b).frame)[0], 1);
  assert.deepEqual(send(b, op(5)), octet(0));
  assert.equal(send(a, a.contacts(1n, b))[0], 0);
  assert.equal(send(a, sealedBatch(a, b).frame)[0], 0);
});

test('one approved account cannot spend another sender’s space, and postponing a receipt loses no copy', t => {
  const db = diskFixture(t);
  const a = member(), b = member(), c = member();
  for (const m of [a, b, c]) assert.equal(db.send(m, m.list(1n))[0], 0);
  authorise(db.send, b, a, c);
  for (let serial = 1n; serial <= 65n; serial++) {
    b.prekey = randomBytes(32);
    assert.equal(db.send(b, b.offer(b.id, serial))[0], 0);
    const status = db.send(a, sealedBatch(a, b).frame)[0];
    assert.equal(status, serial <= 64n ? 0 : 1);
  }
  assert.equal(db.send(c, sealedBatch(c, b).frame)[0], 0);
  const first = db.send(b, op(5));
  assert.equal(db.send(b, op(13, randomBytes(32)))[0], 1);
  assert.deepEqual(db.send(b, op(5)), first);
  assert.equal(db.send(b, op(13, sha256(first.subarray(1))))[0], 0);
  db.restart();
  for (let i = 0; i < 64; i++) {
    const packet = db.send(b, op(5));
    assert.notDeepEqual(packet, first);
    assert.equal(db.send(b, op(6, sha256(packet.subarray(1))))[0], 0);
  }
  assert.deepEqual(db.send(b, op(5)), first);
  b.prekey = randomBytes(32);
  assert.equal(db.send(b, b.offer(b.id, 66n))[0], 0);
  assert.equal(db.send(a, sealedBatch(a, b).frame)[0], 0);
});

test('expired offers cannot be used or replayed, and rotation cannot erase a queued copy', t => {
  const db = diskFixture(t);
  const a = member(), b = member();
  for (const m of [a, b]) assert.equal(db.send(m, m.list(1n))[0], 0);
  authorise(db.send, b, a);
  assert.equal(db.send(b, b.offer(b.id, 1n, now))[0], 1);
  const offer = b.offer(b.id, 2n, now + 1n);
  assert.equal(db.send(b, offer)[0], 0);
  const reopened = createPrivateRelay(db.storage);
  try {
    assert.equal(reopened(a.route, sealedBatch(a, b).frame, now + 1n)[0], 1);
    assert.equal(reopened(b.route, op(12), now + 1n)[0], 0);
  } finally { reopened.close(); }
  db.restart();
  assert.equal(db.send(b, offer)[0], 1);
  assert.equal(db.send(b, b.offer())[0], 1);
  b.prekey = randomBytes(32);
  assert.equal(db.send(b, b.offer(b.id, 3n))[0], 0);
  assert.equal(db.send(a, sealedBatch(a, b).frame)[0], 0);
  assert.equal(db.send(b, op(12))[0], 1);
  assert.ok(db.send(b, op(5)).length > 1);
});

test('receipt eviction and more than 8192 deliveries never reopen a spent offer or block another device', t => {
  const relay = createPrivateRelay();
  t.after(() => relay.close());
  const a = member(), b = member(), c = member();
  const send = (m, frame) => relay(m.route, frame, now);
  for (const m of [a, b, c]) assert.equal(send(m, m.list(1n))[0], 0);
  authorise(send, b, a, c);
  let first, last, old;
  for (let i = 1; i <= 8193; i++) {
    b.prekey = randomBytes(32);
    const offer = b.offer(b.id, BigInt(i));
    assert.equal(send(b, offer)[0], 0);
    last = sealedBatch(a, b);
    if (i === 1) { first = last; old = offer; }
    assert.equal(send(a, last.frame)[0], 0);
    const packet = send(b, op(5)).subarray(1);
    assert.equal(send(b, op(6, sha256(packet)))[0], 0);
  }
  assert.deepEqual(send(a, op(8, first.id)), octet(0));
  assert.equal(send(b, old)[0], 1);
  assert.equal(send(a, first.frame)[0], 1);
  assert.equal(send(a, last.frame)[0], 0);
  assert.deepEqual(send(b, op(5)), octet(0));
  b.prekey = randomBytes(32);
  assert.equal(send(b, b.offer(b.id, 8194n))[0], 0);
  assert.equal(send(c, sealedBatch(c, b).frame)[0], 0);
});

test('durable relay survives restarts, keeps its database opaque and never resurrects an unlinked route', t => {
  const db = diskFixture(t);
  const a = member(), b = member(), c = member();
  for (const m of [a, b]) assert.equal(db.send(m, m.list(1n))[0], 0);
  authorise(db.send, b, a);
  assert.equal(db.send(c, b.claim(c))[0], 0);
  assert.equal(db.send(b, b.list(2n, [c.card]))[0], 0);
  for (const m of [b, c]) assert.equal(db.send(m, m.offer(b.id))[0], 0);
  db.restart();
  const { id, frame } = sealedBatch(a, b, c);
  assert.deepEqual(db.send(a, frame), bytes(octet(0), id));
  const original = db.send(b, op(5));
  assert.ok(original.length > 100);
  for (const path of db.files()) {
    const content = readFileSync(path);
    for (const value of [a.route, a.id, b.route, b.id, c.prekey, id, frame, original.subarray(1), db.storage.key]) {
      assert.equal(content.includes(value), false);
    }
  }
  db.restart();
  assert.deepEqual(db.send(a, frame), bytes(octet(0), id));
  assert.deepEqual(db.send(a, op(8, id)), bytes(octet(0), sha256(frame.subarray(5))));
  assert.deepEqual(db.send(b, op(8, id)), octet(0));
  assert.deepEqual(db.send(a, op(8, id, octet(0))), octet(1));
  assert.deepEqual(db.send(b, op(5)), original);
  assert.equal(db.send(b, b.offer())[0], 1);
  assert.equal(db.send(b, op(6, sha256(original.subarray(1))))[0], 0);
  assert.equal(db.send(b, b.list(3n))[0], 0);
  db.restart();
  assert.deepEqual(db.send(b, op(5)), octet(0));
  assert.deepEqual(db.send(c, op(5)), octet(1));
  assert.equal(db.send(b, b.list(4n, [c.card]))[0], 1);
  assert.deepEqual(db.send(a, frame), bytes(octet(0), id));
  assert.equal(db.send(b, b.offer())[0], 1);
});

test('two independent relay workers cannot claim the same prekey after a restart', async t => {
  const db = diskFixture(t);
  const a = member(), b = member(), c = member();
  for (const m of [a, b, c]) assert.equal(db.send(m, m.list(1n))[0], 0);
  authorise(db.send, b, a, c);
  assert.equal(db.send(b, b.offer())[0], 0);
  const jobs = [a, c].map(from => ({ route: from.route, frame: sealedBatch(from, b).frame, now }));
  const workers = jobs.map(() => new Worker(new URL('../support/relay-worker.mjs', import.meta.url),
    { workerData: db.storage }));
  try {
    const ready = await Promise.all(workers.map(worker => once(worker, 'message')));
    assert.deepEqual(ready, [['ready'], ['ready']]);
    const replies = workers.map(worker => once(worker, 'message'));
    workers.forEach((worker, i) => worker.postMessage(jobs[i]));
    const statuses = (await Promise.all(replies)).map(([reply]) => reply[0]).sort();
    assert.deepEqual(statuses, [0, 1]);
  } finally {
    await Promise.all(workers.map(worker => worker.terminate()));
  }
  db.restart();
  const packet = db.send(b, op(5));
  assert.ok(packet.length > 1);
  assert.equal(db.send(b, op(6, sha256(packet.subarray(1))))[0], 0);
  assert.deepEqual(db.send(b, op(5)), octet(0));
});

test('failed multi-device commit leaves no partial copies or lost keys, then exact retry succeeds', async t => {
  const { DatabaseSync } = await import('node:sqlite');
  const db = diskFixture(t);
  const a = member(), b = member(), c = member();
  for (const m of [a, b]) assert.equal(db.send(m, m.list(1n))[0], 0);
  authorise(db.send, b, a);
  assert.equal(db.send(c, b.claim(c))[0], 0);
  assert.equal(db.send(b, b.list(2n, [c.card]))[0], 0);
  for (const m of [b, c]) assert.equal(db.send(m, m.offer(b.id))[0], 0);
  const { id, frame } = sealedBatch(a, b, c);
  const control = new DatabaseSync(db.storage.file);
  try {
    // Fail the final retry-record write after both packets and key retirements have been staged.
    control.exec(`CREATE TRIGGER stop_commit BEFORE INSERT ON records WHEN NEW.kind='batch'
                  BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END;`);
    assert.throws(() => db.send(a, frame), /unavailable/);
    control.exec('DROP TRIGGER stop_commit');
  } finally { control.close(); }
  db.restart();
  for (const m of [b, c]) assert.deepEqual(db.send(m, op(5)), octet(0));
  assert.deepEqual(db.send(a, frame), bytes(octet(0), id));
  for (const m of [b, c]) assert.ok(db.send(m, op(5)).length > 100);
});

test('lost storage keys, corrupted values and accidental reinitialisation fail closed', async t => {
  const { DatabaseSync } = await import('node:sqlite');
  const db = diskFixture(t);
  const a = member();
  assert.equal(db.send(a, a.list(1n))[0], 0);
  assert.throws(() => createPrivateRelay({ ...db.storage, create: true }));
  assert.throws(() => createPrivateRelay({ ...db.storage, key: randomBytes(32) }));
  assert.throws(() => createPrivateRelay({ file: db.storage.file }));
  assert.throws(() => createPrivateRelay({ ...db.storage, file: db.storage.file + '.missing' }));
  db.restart();
  assert.equal(db.send(a, op(2, a.id))[0], 0);
  const control = new DatabaseSync(db.storage.file);
  try {
    control.exec("UPDATE records SET value=zeroblob(length(value)) WHERE kind='account'");
  } finally { control.close(); }
  assert.throws(() => db.send(a, op(2, a.id)), /unavailable/);
});
