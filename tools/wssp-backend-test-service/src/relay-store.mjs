import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, lstatSync, openSync } from 'node:fs';
import { createRequire } from 'node:module';
import { isAbsolute } from 'node:path';

const empty = Buffer.alloc(0);
const format = Buffer.from('PRIZRAK private relay storage v1');

// The default fixture is disposable. Only an explicit store may create or open a database.
export function openRelayStore(options) {
  if (options === undefined) return memory();
  const { file, key, create = false } = options;
  if (!isAbsolute(file) || !Buffer.isBuffer(key) || key.length !== 32 || typeof create !== 'boolean') {
    throw new Error('A dedicated absolute path and 32-byte storage key are required');
  }
  const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite');
  if (create) closeSync(openSync(file, 'wx', 0o600));
  const info = lstatSync(file);
  if (!info.isFile() || (!create && !info.size)) throw new Error('Invalid relay database');
  const db = new DatabaseSync(file, { timeout: 5000, allowExtension: false });
  try {
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL;');
    if (create) {
      db.exec(`PRAGMA journal_mode=WAL;
        CREATE TABLE header (id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, verifier BLOB NOT NULL);
        CREATE TABLE records (
          seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, bucket BLOB NOT NULL, name BLOB NOT NULL,
          value BLOB NOT NULL, UNIQUE(kind, bucket, name)
        );
        CREATE INDEX fifo ON records(kind, bucket, seq);`);
    }
    const header = create ? { salt: randomBytes(32) } : db.prepare('SELECT * FROM header WHERE id=1').get();
    if (header?.salt?.length !== 32) throw new Error('Missing relay storage header');
    const derive = use => Buffer.from(hkdfSync('sha256', key, header.salt, Buffer.concat([format, Buffer.from(use)]), 32));
    const indexKey = derive('/index');
    const storageKey = derive('/value');
    const mac = (...inputs) => {
      const h = createHmac('sha256', indexKey);
      for (const input of inputs) h.update(input);
      return h.digest();
    };
    const verifier = mac(format);
    if (create) db.prepare('INSERT INTO header VALUES (1, ?, ?)').run(header.salt, verifier);
    else if (!timingSafeEqual(verifier, header.verifier)) throw new Error('Relay storage key rejected');

    const get = db.prepare('SELECT name, value FROM records WHERE kind=? AND bucket=? AND name=?');
    const first = db.prepare('SELECT name, value FROM records WHERE kind=? AND bucket=? ORDER BY seq LIMIT 1');
    const count = db.prepare('SELECT COUNT(*) AS n FROM records WHERE kind=? AND bucket=?');
    const put = db.prepare(`INSERT INTO records(kind,bucket,name,value) VALUES (?,?,?,?)
      ON CONFLICT(kind,bucket,name) DO UPDATE SET value=excluded.value`);
    const remove = db.prepare('DELETE FROM records WHERE kind=? AND bucket=? AND name=?');
    const clear = db.prepare('DELETE FROM records WHERE kind=? AND bucket=?');
    const trim = db.prepare(`DELETE FROM records WHERE seq IN
      (SELECT seq FROM records WHERE kind=? AND bucket=? ORDER BY seq DESC LIMIT -1 OFFSET ?)`);
    const bucket = (kind, owner) => mac('bucket/', kind, '/', owner);
    const name = (b, id) => mac('name/', b, id);
    const aad = (kind, b, n) => Buffer.concat([format, Buffer.from(kind), b, n]);

    function read(kind, b, row) {
      if (!row) return undefined;
      const data = Buffer.from(row.value);
      if (data.length < 28) throw new Error('Truncated record');
      const cipher = createDecipheriv('aes-256-gcm', storageKey, data.subarray(0, 12), { authTagLength: 16 });
      cipher.setAAD(aad(kind, b, row.name));
      cipher.setAuthTag(data.subarray(-16));
      return Buffer.concat([cipher.update(data.subarray(12, -16)), cipher.final()]);
    }

    return {
      // The writer lock covers selection, validation, every destination and the retry result.
      transaction(operation) {
        db.exec('BEGIN IMMEDIATE');
        try {
          const result = operation();
          db.exec('COMMIT');
          return result;
        } catch (error) {
          if (db.isTransaction) db.exec('ROLLBACK');
          throw error;
        }
      },
      get(kind, id, owner = empty) {
        const b = bucket(kind, owner);
        return read(kind, b, get.get(kind, b, name(b, id)));
      },
      first(kind, owner) {
        const b = bucket(kind, owner);
        return read(kind, b, first.get(kind, b));
      },
      count(kind, owner = empty) { return count.get(kind, bucket(kind, owner)).n; },
      put(kind, id, value, owner = empty) {
        const b = bucket(kind, owner);
        const n = name(b, id);
        const iv = randomBytes(12);
        const cipher = createCipheriv('aes-256-gcm', storageKey, iv);
        cipher.setAAD(aad(kind, b, n));
        const sealed = Buffer.concat([iv, cipher.update(value), cipher.final(), cipher.getAuthTag()]);
        put.run(kind, b, n, sealed);
      },
      remove(kind, id, owner = empty) {
        const b = bucket(kind, owner);
        remove.run(kind, b, name(b, id));
      },
      clear(kind, owner) { clear.run(kind, bucket(kind, owner)); },
      trim(kind, owner, limit) { trim.run(kind, bucket(kind, owner), limit); },
      close() {
        indexKey.fill(0);
        storageKey.fill(0);
        db.close();
      }
    };
  } catch (failure) {
    db.close();
    throw failure;
  }
}

function memory() {
  const groups = new Map();
  const bucket = (kind, owner) => kind + ':' + owner.toString('hex');
  const group = (kind, owner) => groups.get(bucket(kind, owner));
  return {
    transaction(operation) { return operation(); },
    get(kind, id, owner = empty) { return group(kind, owner)?.get(id.toString('hex')); },
    first(kind, owner) { return group(kind, owner)?.values().next().value; },
    count(kind, owner = empty) { return group(kind, owner)?.size ?? 0; },
    put(kind, id, value, owner = empty) {
      const key = bucket(kind, owner);
      if (!groups.has(key)) groups.set(key, new Map());
      groups.get(key).set(id.toString('hex'), Buffer.from(value));
    },
    remove(kind, id, owner = empty) { group(kind, owner)?.delete(id.toString('hex')); },
    clear(kind, owner) { groups.delete(bucket(kind, owner)); },
    trim(kind, owner, limit) {
      const entries = group(kind, owner);
      while (entries?.size > limit) entries.delete(entries.keys().next().value);
    },
    close() { groups.clear(); }
  };
}
