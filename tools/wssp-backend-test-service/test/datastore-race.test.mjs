import assert from 'node:assert/strict';
import { test } from 'node:test';
import { WsspDatastoreHarness } from '../src/datastore.mjs';

test('datastore rejects duplicate seq with same ciphertext under concurrency', async () => {
  const store = new WsspDatastoreHarness();
  store.addSession();
  let applied = 0;

  const results = await settleTwo(
    () => store.processWrite(write({ seq: 1, ciphertextHash: 'cipher-a', operation: () => `ok-${++applied}` })),
    () => store.processWrite(write({ seq: 1, ciphertextHash: 'cipher-a', operation: () => `ok-${++applied}` }))
  );

  assert.equal(results.fulfilled.length, 1);
  assert.equal(results.rejected[0].category, 'replay');
  assert.equal(applied, 1);
});

test('datastore rejects duplicate seq even when ciphertext differs', async () => {
  const store = new WsspDatastoreHarness();
  store.addSession();
  let applied = 0;

  const results = await settleTwo(
    () => store.processWrite(write({ seq: 1, ciphertextHash: 'cipher-a', operation: () => `ok-${++applied}` })),
    () => store.processWrite(write({ seq: 1, ciphertextHash: 'cipher-b', operation: () => `ok-${++applied}` }))
  );

  assert.equal(results.fulfilled.length, 1);
  assert.equal(results.rejected[0].category, 'replay');
  assert.equal(applied, 1);
});

test('duplicate msg_id with same payload returns cached result without duplicate apply', async () => {
  const store = new WsspDatastoreHarness();
  store.addSession();
  let applied = 0;

  const first = await store.processWrite(write({ seq: 1, msgId: 'msg-a', payloadHash: 'payload-a', operation: () => `ok-${++applied}` }));
  const second = await store.processWrite(write({ seq: 2, msgId: 'msg-a', payloadHash: 'payload-a', operation: () => `ok-${++applied}` }));

  assert.equal(first.applied, true);
  assert.equal(second.applied, false);
  assert.equal(second.result, first.result);
  assert.equal(applied, 1);
});

test('duplicate msg_id with different payload rejects after replay validation', async () => {
  const store = new WsspDatastoreHarness();
  store.addSession();
  await store.processWrite(write({ seq: 1, msgId: 'msg-a', payloadHash: 'payload-a' }));

  await assert.rejects(
    () => store.processWrite(write({ seq: 2, msgId: 'msg-a', payloadHash: 'payload-b' })),
    { category: 'idempotency_mismatch' }
  );
});

test('request racing with revocation expiry or rekey fails before replay commit', async () => {
  for (const [name, mutate, category] of [
    ['revocation', (store) => store.revokeSession('session-a'), 'revoked'],
    ['expiry', (store) => store.expireSession('session-a', 5), 'expired'],
    ['rekey', (store) => store.rekeySession('session-a', 1), 'wrong_epoch']
  ]) {
    const store = new WsspDatastoreHarness();
    store.addSession({ expiresAtMs: 10 });

    await assert.rejects(
      () => store.processWrite(write({
        seq: 1,
        nowMs: 6,
        beforeReplayCommit: async (db) => mutate(db)
      })),
      { category }
    );
    assert.equal(store.replay.size, 0, `${name} race consumed replay state`);
    assert.equal(store.committedOperations.size, 0, `${name} race committed operation`);
  }
});

test('crash after replay write before operation commit discards session', async () => {
  const store = new WsspDatastoreHarness();
  store.addSession();

  await assert.rejects(
    () => store.processWrite(write({ seq: 1, crashPoint: 'afterReplayBeforeOperation' })),
    { category: 'crash_after_replay' }
  );
  assert.equal(store.committedOperations.size, 0);
  await assert.rejects(
    () => store.processWrite(write({ seq: 2, msgId: 'msg-b' })),
    { category: 'discarded' }
  );
});

test('crash after operation commit before idempotency result recovers without duplicate apply', async () => {
  const store = new WsspDatastoreHarness();
  store.addSession();
  let applied = 0;

  await assert.rejects(
    () => store.processWrite(write({
      seq: 1,
      msgId: 'msg-a',
      payloadHash: 'payload-a',
      crashPoint: 'afterOperationBeforeIdempotency',
      operation: () => `ok-${++applied}`
    })),
    { category: 'crash_after_operation' }
  );

  const retry = await store.processWrite(write({
    seq: 2,
    msgId: 'msg-a',
    payloadHash: 'payload-a',
    operation: () => `ok-${++applied}`
  }));

  assert.equal(retry.recovered, true);
  assert.equal(retry.result, 'ok-1');
  assert.equal(applied, 1);
});

async function settleTwo(left, right) {
  const settled = await Promise.allSettled([left(), right()]);
  return {
    fulfilled: settled.filter((item) => item.status === 'fulfilled').map((item) => item.value),
    rejected: settled.filter((item) => item.status === 'rejected').map((item) => item.reason)
  };
}

function write(overrides = {}) {
  return {
    sessionId: 'session-a',
    epoch: 0,
    seq: 1,
    ciphertextHash: `cipher-${overrides.seq ?? 1}`,
    msgId: 'msg-a',
    payloadHash: 'payload-a',
    nowMs: 0,
    operation: () => 'ok',
    ...overrides
  };
}
