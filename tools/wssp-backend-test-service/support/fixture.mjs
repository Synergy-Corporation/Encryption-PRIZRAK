import crypto from 'node:crypto';
import { once } from 'node:events';
import { createServer } from '../src/server.mjs';

function raw(key) {
  return key.export({ format: 'der', type: 'spki' }).subarray(-32);
}

// Creates a new fake account, device and server pin for each run. No enrolment
// route, persisted credentials or trust-on-first-use through the test HTTP API.
export async function listenFixture({ clock = Date.now, diagnosticEcho = false } = {}) {
  const signer = crypto.generateKeyPairSync('ed25519');
  const devices = Array.from({ length: diagnosticEcho ? 1 : 4 }, () => crypto.generateKeyPairSync('ed25519'));
  const enrollments = devices.map(device => ({
    deviceId: crypto.randomBytes(16),
    devicePublicKey: raw(device.publicKey),
    verifyKey: device.publicKey,
    proofKey: crypto.randomBytes(32)
  }));
  const server = createServer({ signingKey: signer.privateKey, enrollments, diagnosticEcho, clock });
  const enrollment = enrollments[0];
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  return {
    port,
    url: 'http://127.0.0.1:' + port,
    pin: signer.publicKey,
    revoke: server.revokeDevice,
    identity: {
      deviceId: Buffer.from(enrollment.deviceId), devicePublicKey: Buffer.from(enrollment.devicePublicKey),
      proofKey: Buffer.from(enrollment.proofKey), devicePrivateKey: devices[0].privateKey
    },
    // Test runners transfer this once, outside the protocol connection.
    provision() {
      return Buffer.concat(enrollments.map((record, index) => Buffer.concat([
        raw(signer.publicKey), record.deviceId, record.devicePublicKey,
        devices[index].privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32), record.proofKey
      ])));
    },
    close: () => new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    })
  };
}
