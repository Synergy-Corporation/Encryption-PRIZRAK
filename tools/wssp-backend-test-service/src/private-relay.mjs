// The relay has public keys and opaque addressed copies only. No message decryption primitive.
import { createPublicKey, verify } from 'node:crypto';
import { offerReference, verifyComposite } from './composite.mjs';
import { openRelayStore } from './relay-store.mjs';
import { sha256 } from './wssp-v2.mjs';

export const PRIVATE_SYNC = '/v1/wssp/private-sync';
const MAX_DEVICES = 5;
const MAILBOX_LIMIT = 128;
const HEADER_BYTES = 117;
const legacy = { signing: 32, signature: 64 };
const CLASSIC = Object.freeze({ ...legacy, version: 1, keyBytes: 32, refBytes: 32, encBytes: 32, upload: 128 });
const HYBRID = Object.freeze({ ...legacy, version: 2, keyBytes: 1216, refBytes: 1216, encBytes: 1120, upload: 32 });
const COMPOSITE = Object.freeze({
  version: 3, keyBytes: 1216, refBytes: 48, encBytes: 1120, upload: 14, signing: 1984, signature: 3373
});
const hex = b => b.toString('hex');
const cat = (...parts) => Buffer.concat(parts);
const ok = (...parts) => cat(Buffer.from([0]), ...parts);

class InvalidFrame extends Error {}
function check(valid) {
  if (!valid) throw new InvalidFrame('invalid private frame');
}

function verifySignature(profile, pub, bytes, signature) {
  check(pub.length === profile.signing && signature.length === profile.signature);
  if (profile === COMPOSITE) return check(verifyComposite(pub, bytes, signature));
  const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: pub.toString('base64url') } });
  check(verify(null, bytes, key, signature));
}

class Reader {
  constructor(bytes) { this.bytes = bytes; this.pos = 0; }
  take(n) {
    check(n >= 0 && n <= this.bytes.length - this.pos);
    this.pos += n;
    return this.bytes.subarray(this.pos - n, this.pos);
  }
  tag(label) { check(this.take(label.length).equals(Buffer.from(label))); }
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
function readRoster(bytes, now, profile) {
  const r = new Reader(bytes);
  r.tag('PZR' + profile.version);
  const root = r.take(32);
  const authority = profile === COMPOSITE ? r.take(profile.signing) : root;
  if (profile === COMPOSITE) check(sha256(cat(Buffer.from('PZA3'), authority)).equals(root));
  const version = r.counter();
  const expires = r.counter();
  const count = r.byte();
  check(count >= 1 && count <= MAX_DEVICES && (now === null || (expires > now && expires <= now + 86_520_000n)));
  const members = [];
  for (let i = 0; i < count; i++) {
    const route = r.take(16);
    const signing = r.take(profile.signing);
    const history = r.byte();
    check(history === 0 || (i !== 0 && history === 1));
    check(!members.some(m => m.route.equals(route) || m.signing.equals(signing)));
    if (profile === COMPOSITE) {
      const keys = [authority, ...members.map(m => m.signing)];
      check(!keys.some(key => key.subarray(0, 1952).equals(signing.subarray(0, 1952)) ||
        key.subarray(1952).equals(signing.subarray(1952))));
    }
    members.push({ route, signing, history });
  }
  const signature = r.take(profile.signature);
  r.end();
  verifySignature(profile, authority, bytes.subarray(0, -profile.signature), signature);
  return { root, version, expires, members, bytes: Buffer.from(bytes), profile };
}

function sized(bytes) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.length);
  return cat(length, bytes);
}

export function createPrivateRelay(storage) {
  const records = openRelayStore(storage);
  const marker = Buffer.from([1]);

  function account(root, now, profile) {
    const raw = records.get('account', root);
    check(raw);
    const roster = readRoster(raw, now, profile);
    check(roster.root.equals(root));
    return roster;
  }

  function device(route, profile) {
    const raw = records.get('member', route);
    check(raw?.length === 33 + profile.signing);
    return { route, root: raw.subarray(0, 32), signing: raw.subarray(32, -1), history: raw.at(-1) };
  }

  function updateRoster(sender, bytes, now, profile) {
    const roster = readRoster(bytes, null, profile);
    const priorBytes = records.get('account', roster.root);
    const prior = priorBytes && readRoster(priorBytes, null, profile);
    check(roster.members[0].route.equals(sender));
    // A lost confirmation can be reconciled even after expiry. This never renews the list.
    if (prior?.bytes.equals(roster.bytes)) return ok();
    check(roster.expires > now && roster.expires <= now + 86_520_000n);
    check(prior ? prior.members[0].route.equals(sender) && roster.version === prior.version + 1n :
      roster.version === 1n && roster.members.length === 1 && records.count('account') < 32);
    for (const m of roster.members) {
      const current = records.get('member', m.route);
      check(!records.get('revoked', m.route));
      if (current) check(current.equals(cat(roster.root, m.signing, Buffer.from([m.history]))));
    }
    for (const old of prior?.members ?? []) {
      if (roster.members.some(m => m.route.equals(old.route))) continue;
      records.put('revoked', old.route, marker);
      for (const kind of ['member', 'lastUpload', 'history']) records.remove(kind, old.route);
      for (const kind of ['offers', 'used', 'queue']) records.clear(kind, old.route);
    }
    for (const m of roster.members) {
      records.put('member', m.route, cat(roster.root, m.signing, Buffer.from([m.history])));
    }
    records.put('account', roster.root, roster.bytes);
    return ok();
  }

  function directory(root, now, profile) {
    const a = account(root, now, profile);
    const offers = a.members.map(m => {
      const first = records.first('offers', m.route);
      return first ? cat(marker, first) : Buffer.from([0]);
    });
    return ok(sized(a.bytes), ...offers);
  }

  function publishKeys(owner, r, profile) {
    const count = r.byte();
    check(count > 0 && count <= profile.upload);
    const additions = new Map();
    let total = records.count('offers', owner.route);
    for (let i = 0; i < count; i++) {
      const offer = r.take(profile.keyBytes + profile.signature);
      const pk = offer.subarray(0, profile.keyBytes);
      const ref = profile === COMPOSITE ? offerReference(pk) : pk;
      const id = hex(ref);
      check(pk.some(Boolean) && !additions.has(id) && !records.get('used', ref, owner.route));
      verifySignature(profile, owner.signing, cat(Buffer.from('PZK' + profile.version), owner.root, owner.route, pk),
        offer.subarray(profile.keyBytes));
      const current = records.get('offers', ref, owner.route);
      if (current) check(current.subarray(0, profile.keyBytes).equals(pk));
      else total++;
      additions.set(id, { ref, offer });
    }
    r.end();
    check(total <= MAILBOX_LIMIT && records.count('used', owner.route) + total <= 8192);
    for (const { ref, offer } of additions.values()) records.put('offers', ref, offer, owner.route);
    records.put('lastUpload', owner.route, sha256(r.bytes.subarray(5)));
    return ok();
  }

  function enqueue(owner, bytes, now, profile) {
    const r = new Reader(bytes);
    const header = r.take(HEADER_BYTES);
    const h = new Reader(header);
    h.tag('PZB' + profile.version);
    const kind = h.byte();
    const batchId = h.take(16);
    const from = h.take(32);
    const route = h.take(16);
    const fromVersion = h.counter();
    const to = h.take(32);
    const toVersion = h.counter();
    h.end();
    check(route.equals(owner.route) && from.equals(owner.root));
    const sender = account(from, now, profile);
    const other = account(to, now, profile);
    const recordId = cat(route, batchId);
    const digest = sha256(bytes);
    const previous = records.get('batch', recordId);
    if (previous) {
      check(previous.equals(digest));
      return ok(batchId);
    }
    check(records.count('batch') < 8192 && fromVersion === sender.version && toVersion === other.version);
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
      // route, recipient key, HPKE encapsulation, ciphertext with tag, Ed25519 signature
      const plainSize = copy.length - (16 + profile.refBytes + profile.encBytes + 16 + profile.signature);
      check(plainSize >= 256 && plainSize % 256 === 0 && plainSize <= (history ? 36_864 : 2304));
      const dest = device(copy.subarray(0, 16), profile);
      const key = copy.subarray(16, 16 + profile.refBytes);
      check(!dest.route.equals(owner.route) && !staged.has(hex(dest.route)));
      check(records.get('offers', key, dest.route) && records.count('queue', dest.route) < MAILBOX_LIMIT);
      check(dest.root.equals(from) || dest.root.equals(to));
      if (history) check(dest.history === 1 && !records.get('history', dest.route));
      verifySignature(profile, owner.signing, cat(header, copy.subarray(0, -profile.signature)),
        copy.subarray(-profile.signature));
      // A receiver can authenticate and discard a previously queued copy from
      // a since-unlinked sender without blocking later legitimate deliveries.
      staged.set(hex(dest.route), { address: dest.route, key, packet: cat(sized(sender.bytes), header, copy) });
    }
    r.end();
    // A race for the same one-use key fails the entire batch, never a partial fan-out.
    for (const { address, key, packet } of staged.values()) {
      records.remove('offers', key, address);
      records.put('used', key, marker, address);
      records.put('queue', sha256(packet), packet, address);
      if (history) records.put('history', address, marker);
    }
    records.put('batch', recordId, digest);
    return ok(batchId);
  }

  function dispatch(route, frame, now) {
    check(route.length === 16 && frame.length <= 65_456);
    const r = new Reader(frame);
    r.tag('PZP');
    const version = r.byte();
    check(version === 0x31 || version === 0x32 || version === 0x33);
    const profile = version === 0x33 ? COMPOSITE : version === 0x32 ? HYBRID : CLASSIC;
    const operation = r.byte();
    if (operation === 1) return updateRoster(route, frame.subarray(5), now, profile);
    const owner = device(route, profile);
    account(owner.root, now, profile);
    if (operation === 2) {
      const root = r.take(32);
      r.end();
      return directory(root, now, profile);
    }
    if (operation === 3) return publishKeys(owner, r, profile);
    if (operation === 4) return enqueue(owner, frame.subarray(5), now, profile);
    if (operation === 5) {
      r.end();
      return ok(records.first('queue', route) ?? Buffer.alloc(0));
    }
    if (operation === 6) {
      const receipt = r.take(32);
      r.end();
      const first = records.first('queue', route);
      check(first && sha256(first).equals(receipt));
      records.remove('queue', receipt, route);
      return ok();
    }
    if (operation === 7) {
      r.end();
      return ok(records.get('lastUpload', route) ?? Buffer.alloc(0));
    }
    if (operation === 8) {
      const id = r.take(16);
      r.end();
      return ok(records.get('batch', cat(route, id)) ?? Buffer.alloc(0));
    }
    throw new InvalidFrame();
  }

  function handle(route, frame, now) {
    try {
      return records.transaction(() => dispatch(route, frame, now));
    } catch (error) {
      if (error instanceof InvalidFrame) return Buffer.from([1]);
      // A storage failure is never a definitive rejection. The sender must retain its sealed retry.
      throw new Error('Private relay unavailable');
    }
  }
  handle.close = () => records.close();
  return handle;
}
