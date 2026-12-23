// The relay has public keys and opaque addressed copies only. No message decryption primitive.
import { createPublicKey, verify } from 'node:crypto';
import { u64 } from './handshake.mjs';
import { offerReference, verifyComposite } from './composite.mjs';
import { openRelayStore } from './relay-store.mjs';
import { sha256 } from './wssp-v2.mjs';

export const PRIVATE_SYNC = '/v1/wssp/private-sync';
const MAX_DEVICES = 5;
const MAILBOX_LIMIT = 128;
const PER_SENDER_LIMIT = MAILBOX_LIMIT / 2;
const RETRY_LIMIT = 256;
const MAX_CONTACTS = 1024;
const OFFER_LIFETIME = 7n * 86_400_000n;
const EXPIRED = 1, ROUTE_UNAVAILABLE = 2, APPROVAL_REQUIRED = 3, BUSY = 4, KEY_UNAVAILABLE = 5;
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

class InvalidFrame extends Error {
  constructor(reason) { super('invalid private frame'); this.reason = reason; }
}
function check(valid, reason) {
  if (!valid) throw new InvalidFrame(reason);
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
  check(count >= 1 && count <= MAX_DEVICES);
  const members = [];
  for (let i = 0; i < count; i++) {
    const route = r.take(16);
    const signing = r.take(profile.signing);
    const flags = r.byte();
    check(i === 0 ? flags === 0 : flags <= 3);
    check(!members.some(m => m.route.equals(route) || m.signing.equals(signing)));
    if (profile === COMPOSITE) {
      const keys = [authority, ...members.map(m => m.signing)];
      check(!keys.some(key => key.subarray(0, 1952).equals(signing.subarray(0, 1952)) ||
        key.subarray(1952).equals(signing.subarray(1952))));
    }
    members.push({ route, signing, history: flags & 1, paused: Boolean(flags & 2) });
  }
  const signature = r.take(profile.signature);
  r.end();
  verifySignature(profile, authority, bytes.subarray(0, -profile.signature), signature);
  if (now !== null) {
    check(expires > now, EXPIRED);
    check(expires <= now + 86_520_000n);
  }
  return { root, authority, version, expires, members, bytes: Buffer.from(bytes), profile };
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

  // The route comes from ClientFinish. A primary cannot reserve somebody
  // else's address just by constructing a card with its own signing key.
  function claimRoute(route, r, now, profile) {
    check(!records.get('member', route) && !records.get('revoked', route), ROUTE_UNAVAILABLE);
    const proof = r.bytes.subarray(r.pos);
    r.tag('PZJ' + profile.version);
    const root = r.take(32);
    const primary = account(root, now, profile);
    const version = r.counter();
    const expiry = r.counter();
    check(version === primary.version && expiry > now && expiry <= now + 240_000n);
    check(r.take(16).equals(route));
    const signing = r.take(profile.signing);
    const history = r.byte();
    check(history <= 1);
    verifySignature(profile, signing, proof.subarray(0, -profile.signature), r.take(profile.signature));
    r.end();
    records.put('claim', route, cat(root, u64(version), u64(expiry), signing, Buffer.of(history)));
    return ok();
  }

  function updateRoster(sender, bytes, now, profile) {
    const roster = readRoster(bytes, null, profile);
    const priorBytes = records.get('account', roster.root);
    const prior = priorBytes && readRoster(priorBytes, null, profile);
    check(roster.members[0].route.equals(sender));
    // A lost confirmation can be reconciled even after expiry. This never renews the list.
    if (prior?.bytes.equals(roster.bytes)) return ok();
    check(roster.expires > now && roster.expires <= now + 86_520_000n, EXPIRED);
    check(prior ? prior.members[0].route.equals(sender) && roster.version > prior.version :
      roster.members.length === 1 && records.count('account') < 32);
    for (const m of roster.members) {
      const current = records.get('member', m.route);
      check(!records.get('revoked', m.route), ROUTE_UNAVAILABLE);
      if (current) {
        check(current.equals(cat(roster.root, m.signing, Buffer.of(m.history))), ROUTE_UNAVAILABLE);
      } else if (!m.route.equals(sender)) {
        const claim = records.get('claim', m.route);
        check(!m.paused && claim?.length === 49 + profile.signing && claim.subarray(0, 32).equals(roster.root) &&
          claim.readBigUInt64BE(32) === prior?.version && claim.readBigUInt64BE(40) > now &&
          claim.subarray(48, -1).equals(m.signing) && m.history <= claim.at(-1), ROUTE_UNAVAILABLE);
      }
    }
    for (const old of prior?.members ?? []) {
      if (roster.members.some(m => m.route.equals(old.route))) continue;
      records.put('revoked', old.route, roster.bytes);
      for (const kind of ['member', 'lastUpload', 'serial', 'history']) records.remove(kind, old.route);
      for (const kind of ['offers', 'used', 'queue', 'occupancy', 'batch']) records.clear(kind, old.route);
    }
    for (const m of roster.members) {
      records.remove('claim', m.route);
      records.put('member', m.route, cat(roster.root, m.signing, Buffer.from([m.history])));
    }
    records.put('account', roster.root, roster.bytes);
    return ok();
  }

  function publishContacts(owner, roster, bytes, profile) {
    check(roster.members[0].route.equals(owner.route));
    const r = new Reader(bytes);
    r.tag('PZC' + profile.version);
    check(r.take(32).equals(owner.root));
    if (profile === COMPOSITE) check(r.take(profile.signing).equals(roster.authority));
    const offset = r.pos;
    const version = r.counter();
    const count = r.take(2).readUInt16BE();
    check(count <= MAX_CONTACTS);
    const allowed = new Set();
    for (let i = 0; i < count; i++) {
      const root = r.take(32);
      check(!root.equals(owner.root) && !allowed.has(hex(root)));
      allowed.add(hex(root));
    }
    const body = bytes.subarray(0, -profile.signature);
    verifySignature(profile, roster.authority, body, r.take(profile.signature));
    r.end();
    const previous = records.get('contacts', owner.root);
    if (previous) {
      const last = previous.readBigUInt64BE(offset);
      check(version > last || (version === last && previous.subarray(0, -profile.signature).equals(body)));
    }
    records.put('contacts', owner.root, bytes);
    return ok();
  }

  function approved(roster, peer) {
    const data = records.get('contacts', roster.root);
    if (!data) return false;
    const start = 46 + (roster.profile === COMPOSITE ? roster.profile.signing : 0);
    for (let i = start; i < data.length - roster.profile.signature; i += 32) {
      if (data.subarray(i, i + 32).equals(peer)) return true;
    }
    return false;
  }

  function occupancy(route, root) {
    return records.get('occupancy', root, route)?.[0] ?? 0;
  }

  function liveOffer(offer, now, profile) {
    return offer?.length === profile.keyBytes + 16 + profile.signature &&
      offer.readBigUInt64BE(profile.keyBytes + 8) > now;
  }

  function directory(owner, root, now, profile) {
    const a = account(root, now, profile);
    const own = owner.root.equals(root);
    check(own || approved(a, owner.root), APPROVAL_REQUIRED);
    const offers = a.members.map(m => {
      if (!own && (m.paused || occupancy(m.route, owner.root) >= PER_SENDER_LIMIT)) return Buffer.of(0);
      // Uploads can have different expiries. Only retire expired, correctly sized offers.
      for (let left = records.count('offers', m.route); left > 0; left--) {
        const first = records.first('offers', m.route);
        if (first?.length !== profile.keyBytes + 16 + profile.signature) return Buffer.of(0);
        const pk = first.subarray(0, profile.keyBytes);
        const ref = profile === COMPOSITE ? offerReference(pk) : pk;
        if (!liveOffer(first, now, profile)) {
          records.remove('offers', ref, m.route);
          continue;
        }
        // Spread overlapping lookups across the pool without consuming or reserving a live key.
        if (!m.route.equals(owner.route) && left > 1) {
          records.remove('offers', ref, m.route);
          records.put('offers', ref, first, m.route);
        }
        return cat(marker, first);
      }
      return Buffer.of(0);
    });
    return ok(sized(a.bytes), ...offers);
  }

  function publishKeys(owner, r, now, profile) {
    const count = r.byte();
    check(count > 0 && count <= profile.upload);
    const additions = new Map();
    let serial = records.get('serial', owner.route)?.readBigUInt64BE() ?? 0n;
    check(records.count('offers', owner.route) + count <= MAILBOX_LIMIT);
    for (let i = 0; i < count; i++) {
      const start = r.pos;
      const pk = r.take(profile.keyBytes);
      const next = r.counter();
      const expiry = r.counter();
      check(next > serial && expiry <= now + OFFER_LIFETIME + 120_000n);
      check(expiry > now, EXPIRED);
      serial = next;
      const ref = profile === COMPOSITE ? offerReference(pk) : pk;
      const id = hex(ref);
      check(pk.some(Boolean) && !additions.has(id) && !records.get('offers', ref, owner.route) &&
        !records.get('used', ref, owner.route));
      const input = cat(Buffer.from('PZK' + profile.version), owner.root, owner.route, r.bytes.subarray(start, r.pos));
      verifySignature(profile, owner.signing, input, r.take(profile.signature));
      additions.set(id, { ref, offer: r.bytes.subarray(start, r.pos) });
    }
    r.end();
    for (const { ref, offer } of additions.values()) records.put('offers', ref, offer, owner.route);
    records.put('serial', owner.route, u64(serial));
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
    const digest = sha256(bytes);
    const previous = receipt(route, batchId);
    if (previous) {
      check(previous.equals(digest));
      return ok(batchId);
    }
    check(fromVersion === sender.version && toVersion === other.version);
    check(sender.members.some(m => m.route.equals(route) && !m.paused));
    const count = r.byte();
    const history = kind === 2;
    // Only a primary-signed pause can take a companion out of the required set.
    const required = new Set([...sender.members, ...other.members]
      .filter(m => !m.paused && !m.route.equals(route)).map(m => hex(m.route)));
    if (history) {
      check(from.equals(to) && sender.members[0].route.equals(route) && count === 1);
    } else {
      check(kind === 1 && !from.equals(to) && count === required.size);
      check(approved(other, from) && approved(sender, to), APPROVAL_REQUIRED);
    }

    const staged = new Map();
    for (let i = 0; i < count; i++) {
      const copy = r.sized();
      // route, recipient key, HPKE encapsulation, ciphertext with tag, Ed25519 signature
      const plainSize = copy.length - (16 + profile.refBytes + profile.encBytes + 16 + profile.signature);
      check(plainSize >= 256 && plainSize % 256 === 0 && plainSize <= (history ? 36_864 : 2304));
      const dest = device(copy.subarray(0, 16), profile);
      const key = copy.subarray(16, 16 + profile.refBytes);
      check(required.delete(hex(dest.route)));
      check(dest.root.equals(from) || dest.root.equals(to));
      if (history) check(dest.history === 1 && !records.get('history', dest.route));
      verifySignature(profile, owner.signing, cat(header, copy.subarray(0, -profile.signature)),
        copy.subarray(-profile.signature));
      const usage = dest.root.equals(from) ? null : occupancy(dest.route, from);
      check(usage === null || usage < PER_SENDER_LIMIT, BUSY);
      check(records.count('queue', dest.route) < MAILBOX_LIMIT, BUSY);
      check(liveOffer(records.get('offers', key, dest.route), now, profile), KEY_UNAVAILABLE);
      // A receiver can authenticate and discard a previously queued copy from
      // a since-unlinked sender without blocking later legitimate deliveries.
      staged.set(hex(dest.route), { address: dest.route, key, usage, packet: cat(sized(sender.bytes), header, copy) });
    }
    r.end();
    // A race for the same one-use key fails the entire batch, never a partial fan-out.
    for (const { address, key, usage, packet } of staged.values()) {
      records.remove('offers', key, address);
      records.put('queue', sha256(packet), packet, address);
      if (usage !== null) records.put('occupancy', from, Buffer.of(usage + 1), address);
      if (history) records.put('history', address, marker);
    }
    // Receipt eviction does not make old copies usable again. The signed
    // upload serial only advances and a used key is no longer in 'offers'.
    records.put('batch', batchId, digest, route);
    records.trim('batch', route, RETRY_LIMIT);
    return ok(batchId);
  }

  function receipt(route, batchId) {
    // Old stores used a single, globally bounded bucket.
    return records.get('batch', batchId, route) ?? records.get('batch', cat(route, batchId));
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
    if (operation === 9) return claimRoute(route, r, now, profile);
    const removal = operation === 2 && records.get('revoked', route);
    if (removal) {
      // Only the signed exclusion for this route's former account. It
      // remains evidence of removal after expiry, never a grant of access.
      const root = r.take(32);
      r.end();
      const roster = readRoster(removal, null, profile);
      check(roster.root.equals(root) && !roster.members.some(m => m.route.equals(route)));
      return ok(sized(roster.bytes), Buffer.alloc(roster.members.length));
    }
    const owner = device(route, profile);
    const roster = account(owner.root, now, profile);
    if (operation === 2) {
      const root = r.take(32);
      r.end();
      return directory(owner, root, now, profile);
    }
    if (operation === 3) return publishKeys(owner, r, now, profile);
    if (operation === 4) return enqueue(owner, frame.subarray(5), now, profile);
    if (operation === 5) {
      r.end();
      return ok(records.first('queue', route) ?? Buffer.alloc(0));
    }
    if (operation === 6 || operation === 13) {
      const receipt = r.take(32);
      r.end();
      const first = records.first('queue', route);
      check(first && sha256(first).equals(receipt));
      if (operation === 13) {
        records.remove('queue', receipt, route);
        records.put('queue', receipt, first, route);
        return ok();
      }
      const message = new Reader(first);
      message.sized();
      message.take(21);
      const from = message.take(32);
      const usage = occupancy(route, from);
      if (usage === 1) records.remove('occupancy', from, route);
      else if (usage > 1) records.put('occupancy', from, Buffer.of(usage - 1), route);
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
      return ok(receipt(route, id) ?? Buffer.alloc(0));
    }
    if (operation === 10) return publishContacts(owner, roster, frame.subarray(5), profile);
    if (operation === 11) {
      r.end();
      return ok(records.get('contacts', owner.root) ?? Buffer.alloc(0));
    }
    if (operation === 12) {
      r.end();
      // An offer may have become a delivery since the last poll. Rotate the
      // unused pool only while holding the same lock as an empty-queue check.
      check(!records.first('queue', route), BUSY);
      records.clear('offers', route);
      records.remove('lastUpload', route);
      return ok();
    }
    throw new InvalidFrame();
  }

  function handle(route, frame, now) {
    try {
      return records.transaction(() => dispatch(route, frame, now));
    } catch (error) {
      if (error instanceof InvalidFrame) return error.reason ? Buffer.of(1, error.reason) : Buffer.of(1);
      // A storage failure is never a definitive rejection. The sender must retain its sealed retry.
      throw new Error('Private relay unavailable');
    }
  }
  handle.close = () => records.close();
  return handle;
}
