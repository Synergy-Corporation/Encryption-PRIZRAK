import { createHash, createPublicKey, verify } from 'node:crypto';

// RFC 10073, ML-DSA-65 + Ed25519. The context applies to the composite, the label to pure ML-DSA.
const label = Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512');
const domain = Buffer.from('CompositeAlgorithmSignatures2025');
const context = Buffer.from('PRIZRAK private signatures v3');
// RFC 9881 SubjectPublicKeyInfo header for a 1,952-byte raw ML-DSA-65 public key.
const mlHeader = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');

export function verifyComposite(pub, bytes, signature, ctx = context) {
  if (pub.length !== 1984 || signature.length !== 3373 || ctx.length > 255) return false;
  const input = Buffer.concat([domain, label, Buffer.of(ctx.length), ctx, createHash('sha512').update(bytes).digest()]);
  const ed = createPublicKey({ format: 'jwk', key: {
    kty: 'OKP', crv: 'Ed25519', x: pub.subarray(1952).toString('base64url')
  } });
  if (!verify(null, input, ed, signature.subarray(3309))) return false;
  const ml = createPublicKey({ format: 'der', type: 'spki', key: Buffer.concat([mlHeader, pub.subarray(0, 1952)]) });
  return ml.asymmetricKeyType === 'ml-dsa-65' &&
    verify(null, input, { key: ml, context: label }, signature.subarray(0, 3309));
}

export function offerReference(pub) {
  return createHash('sha384').update('PZF3').update(pub).digest();
}
