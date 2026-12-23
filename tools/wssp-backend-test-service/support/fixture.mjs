import crypto from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from '../src/server.mjs';

function raw(key) {
  return key.export({ format: 'der', type: 'spki' }).subarray(-32);
}

// Creates a new fake account, device and server pin for each run. No enrolment
// route, persisted credentials or trust-on-first-use through the test HTTP API.
export async function listenFixture({ clock = Date.now, diagnosticEcho = false, durable = false, fullRoster = false } = {}) {
  if (durable && diagnosticEcho) throw new Error('Durability is limited to the private relay');
  const signer = crypto.generateKeyPairSync('ed25519');
  const devices = Array.from({ length: diagnosticEcho ? 1 : fullRoster ? 10 : 4 }, () => crypto.generateKeyPairSync('ed25519'));
  const enrollments = devices.map(device => ({
    deviceId: crypto.randomBytes(16),
    devicePublicKey: raw(device.publicKey),
    verifyKey: device.publicKey,
    proofKey: crypto.randomBytes(32)
  }));
  // Only the test controller retains enrolments and the database key across restarts.
  const dir = durable ? mkdtempSync(join(tmpdir(), 'prizrak-fixture-')) : null;
  const storage = durable ? { file: join(dir, 'fixture.sqlite'), key: crypto.randomBytes(32) } : undefined;
  async function start(port, create) {
    const server = createServer({
      signingKey: signer.privateKey, enrollments, diagnosticEcho, clock,
      storage: storage && { ...storage, create }
    });
    server.listen(port, '127.0.0.1');
    await once(server, 'listening');
    return server;
  }
  let server = await start(0, true);
  const stop = () => new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  });
  function identityFor(index) {
    const enrollment = enrollments[index];
    return {
      deviceId: Buffer.from(enrollment.deviceId), devicePublicKey: Buffer.from(enrollment.devicePublicKey),
      proofKey: Buffer.from(enrollment.proofKey), devicePrivateKey: devices[index].privateKey
    };
  }
  const port = server.address().port;
  return {
    port,
    url: 'http://127.0.0.1:' + port,
    pin: signer.publicKey,
    revoke: () => server.revokeDevice(),
    async restart() {
      if (!durable) throw new Error('This fixture is memory-only');
      await stop();
      server = await start(port, false);
    },
    identity: identityFor(0), identityFor,
    // Test runners transfer this once, outside the protocol connection.
    provision() {
      return Buffer.concat(enrollments.map((record, index) => Buffer.concat([
        raw(signer.publicKey), record.deviceId, record.devicePublicKey,
        devices[index].privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32), record.proofKey
      ])));
    },
    async close() {
      await stop();
      if (storage) {
        storage.key.fill(0);
        for (const suffix of ['', '-shm', '-wal', '-journal']) {
          const path = storage.file + suffix;
          if (existsSync(path)) unlinkSync(path);
        }
        rmdirSync(dir);
      }
    }
  };
}
