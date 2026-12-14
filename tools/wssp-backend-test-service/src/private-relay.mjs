// The relay has public keys and opaque addressed copies only. No message decryption primitive.
import { createPublicKey, verify } from 'node:crypto';
import { sha256 } from './wssp-v2.mjs';

export const PRIVATE_SYNC = '/v1/wssp/private-sync';
const MAX_DEVICES = 5;
const MAILBOX_LIMIT = 128;
const HEADER_BYTES = 117;
const hex = b => b.toString('hex');
const cat = (...parts) => Buffer.concat(parts);
const ok = (...parts) => cat(Buffer.from([0]), ...parts);

function check(valid) {
  if (!valid) throw new Error('invalid private frame');
}

function verifySignature(pub, bytes, signature) {
  const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: pub.toString('base64url') } });
  check(signature.length === 64 && verify(null, bytes, key, signature));
}

class Reader {
  constructor(bytes) { this.bytes = bytes; this.pos = 0; }
  take(n) {
    check(n >= 0 && n <= this.bytes.length - this.pos);
    this.pos += n;
    return this.bytes.subarray(this.pos - n, this.pos);
  }
  tag(label) { check(this.take(4).equals(Buffer.from(label))); }
  byte() { return this.take(1)[0]; }
  sized() { return this.take(this.take(2).readUInt16BE()); }
  counter() {
    const n = this.take(8).readBigUInt64BE();
    check(n > 0n && n <= 0x7fff_ffff_ffff_ffffn);
    return n;
  }
  end() { check(this.pos === this.bytes.length); }
}

// Only a root-signed list, submitted by the original primary, can add or remove devices.
function readRoster(bytes, now) {
  const r = new Reader(bytes);
  r.tag('PZR1');
  const root = r.take(32);
  const version = r.counter();
  const expires = r.counter();
  const count = r.byte();
  check(count >= 1 && count <= MAX_DEVICES && expires > now && expires <= now + 86_520_000n);
  const members = [];
  for (let i = 0; i < count; i++) {
    const route = r.take(16);
    const signing = r.take(32);
    const history = r.byte();
    check(history === 0 || (i !== 0 && history === 1));
    check(!members.some(m => m.route.equals(route) || m.signing.equals(signing)));
    members.push({ route, signing, history });
  }
  const signature = r.take(64);
  r.end();
  verifySignature(root, bytes.subarray(0, -64), signature);
  return { root, version, expires, members, bytes: Buffer.from(bytes) };
}

function newBox(member, root) {
  return { ...member, root, keys: new Map(), retired: new Set(), queue: [], deliveredHistory: false };
}

function sized(bytes) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.length);
  return cat(length, bytes);
}

export function createPrivateRelay() {
  const accounts = new Map();
  const boxes = new Map();
  const retired = new Set();
  const batches = new Map();

  function account(root, now) {
    const a = accounts.get(hex(root));
    check(a && a.expires > now);
    return a;
  }

  function updateRoster(sender, bytes, now) {
    const roster = readRoster(bytes, now);
    const id = hex(roster.root);
    const prior = accounts.get(id);
    check(roster.members[0].route.equals(sender));
    if (prior?.bytes.equals(roster.bytes)) return ok();
    check(prior ? prior.members[0].route.equals(sender) && roster.version === prior.version + 1n :
      roster.version === 1n && roster.members.length === 1 && accounts.size < 32);
    for (const m of roster.members) {
      const current = boxes.get(hex(m.route));
      check(!retired.has(hex(m.route)));
      if (current) check(current.root.equals(roster.root) && current.signing.equals(m.signing) && current.history === m.history);
    }
    // After validation commit the exact list. A revoked route cannot register again.
    for (const old of prior?.members ?? []) {
      if (roster.members.some(m => m.route.equals(old.route))) continue;
      boxes.delete(hex(old.route));
      retired.add(hex(old.route));
    }
    for (const m of roster.members) {
      if (!boxes.has(hex(m.route))) boxes.set(hex(m.route), newBox(m, roster.root));
    }
    accounts.set(id, roster);
    return ok();
  }

  function directory(root, now) {
    const a = account(root, now);
    const offers = a.members.map(m => {
      const first = boxes.get(hex(m.route)).keys.values().next().value;
      return first ? cat(Buffer.from([1]), first) : Buffer.from([0]);
    });
    return ok(sized(a.bytes), ...offers);
  }

  function publishKeys(owner, r) {
    const count = r.byte();
    check(count > 0 && count <= MAILBOX_LIMIT);
    const additions = new Map();
    for (let i = 0; i < count; i++) {
      const offer = r.take(96);
      const pk = offer.subarray(0, 32);
      const id = hex(pk);
      check(pk.some(Boolean) && !additions.has(id) && !owner.retired.has(id));
      verifySignature(owner.signing, cat(Buffer.from('PZK1'), owner.root, owner.route, pk), offer.subarray(32));
      additions.set(id, Buffer.from(offer));
    }
    r.end();
    const combined = new Map([...owner.keys, ...additions]);
    check(combined.size <= MAILBOX_LIMIT && owner.retired.size + combined.size <= 8192);
    owner.keys = combined;
    return ok();
  }

  function enqueue(owner, bytes, now) {
    const r = new Reader(bytes);
    const header = r.take(HEADER_BYTES);
    const h = new Reader(header);
    h.tag('PZB1');
    const kind = h.byte();
    const batchId = h.take(16);
    const from = h.take(32);
    const route = h.take(16);
    const fromVersion = h.counter();
    const to = h.take(32);
    const toVersion = h.counter();
    h.end();
    check(route.equals(owner.route) && from.equals(owner.root));
    const sender = account(from, now);
    const other = account(to, now);
    const recordId = hex(route) + hex(batchId);
    const digest = sha256(bytes);
    const previous = batches.get(recordId);
    if (previous) {
      check(previous.equals(digest));
      return ok(batchId);
    }
    check(batches.size < 8192 && fromVersion === sender.version && toVersion === other.version);
    const count = r.byte();
    const history = kind === 2;
    if (history) {
      check(from.equals(to) && sender.members[0].route.equals(route) && count === 1);
    } else {
      check(kind === 1 && !from.equals(to) && count === sender.members.length + other.members.length - 1);
    }

    const staged = new Map();
    for (let i = 0; i < count; i++) {
      const copy = r.sized();
      // route, published X25519 key, HPKE encapsulation, ciphertext with tag, Ed25519 signature
      const plainSize = copy.length - (16 + 32 + 32 + 16 + 64);
      check(plainSize >= 256 && plainSize % 256 === 0 && plainSize <= (history ? 36_864 : 2304));
      const dest = boxes.get(hex(copy.subarray(0, 16)));
      const key = hex(copy.subarray(16, 48));
      check(dest && dest !== owner && !staged.has(dest) && dest.keys.has(key) && dest.queue.length < MAILBOX_LIMIT);
      check(dest.root.equals(from) || dest.root.equals(to));
      if (history) check(dest.history === 1 && !dest.deliveredHistory);
      verifySignature(owner.signing, cat(header, copy.subarray(0, -64)), copy.subarray(-64));
      // A receiver can authenticate and discard a previously queued copy from
      // a since-unlinked sender without blocking later legitimate deliveries.
      staged.set(dest, { key, packet: cat(sized(sender.bytes), header, copy) });
    }
    r.end();
    // A race for the same one-use key fails the entire batch, never a partial fan-out.
    for (const [dest, { key, packet }] of staged) {
      dest.keys.delete(key);
      dest.retired.add(key);
      dest.queue.push(packet);
      if (history) dest.deliveredHistory = true;
    }
    batches.set(recordId, digest);
    return ok(batchId);
  }

  return function handle(route, frame, now) {
    try {
      const r = new Reader(frame);
      r.tag('PZP1');
      const operation = r.byte();
      if (operation === 1) return updateRoster(route, frame.subarray(5), now);
      const owner = boxes.get(hex(route));
      check(owner);
      account(owner.root, now);
      if (operation === 2) {
        const root = r.take(32);
        r.end();
        return directory(root, now);
      }
      if (operation === 3) return publishKeys(owner, r);
      if (operation === 4) return enqueue(owner, frame.subarray(5), now);
      if (operation === 5) {
        r.end();
        return ok(owner.queue[0] ?? Buffer.alloc(0));
      }
      if (operation === 6) {
        const receipt = r.take(32);
        r.end();
        check(owner.queue.length && sha256(owner.queue[0]).equals(receipt));
        owner.queue.shift();
        return ok();
      }
      throw new Error('unknown private frame');
    } catch {
      return Buffer.from([1]); // No app diagnostics, untrusted bytes or plaintext echo.
    }
  };
}
