export class WsspDatastoreHarness {
  constructor() {
    this.sessions = new Map();
    this.replay = new Map();
    this.idempotency = new Map();
    this.committedOperations = new Map();
    this.lock = Promise.resolve();
  }

  addSession({
    sessionId = 'session-a',
    accountId = 'account-a',
    deviceId = 'device-a',
    epoch = 0,
    expiresAtMs = Number.MAX_SAFE_INTEGER
  } = {}) {
    this.sessions.set(sessionId, {
      sessionId,
      accountId,
      deviceId,
      epoch,
      expiresAtMs,
      revoked: false,
      discarded: false
    });
    return sessionId;
  }

  revokeSession(sessionId) {
    this.getSession(sessionId).revoked = true;
  }

  expireSession(sessionId, expiresAtMs) {
    this.getSession(sessionId).expiresAtMs = expiresAtMs;
  }

  rekeySession(sessionId, epoch) {
    this.getSession(sessionId).epoch = epoch;
  }

  async processWrite({
    sessionId,
    epoch,
    seq,
    ciphertextHash,
    msgId,
    payloadHash,
    nowMs = 0,
    beforeReplayCommit = null,
    crashPoint = null,
    operation
  }) {
    return this.withLock(async () => {
      const session = this.getSession(sessionId);
      validateSession(session, epoch, nowMs);

      const replayKey = `${sessionId}:${epoch}:${seq}`;
      if (this.replay.has(replayKey)) throw new WsspDatastoreReject('replay');

      if (beforeReplayCommit) await beforeReplayCommit(this);
      validateSession(session, epoch, nowMs);

      this.replay.set(replayKey, { ciphertextHash });
      if (crashPoint === 'afterReplayBeforeOperation') {
        session.discarded = true;
        throw new WsspDatastoreReject('crash_after_replay');
      }

      const idempotencyKey = `${session.accountId}:${session.deviceId}:${msgId}`;
      const existingIdempotency = this.idempotency.get(idempotencyKey);
      if (existingIdempotency) {
        if (existingIdempotency.payloadHash !== payloadHash) {
          throw new WsspDatastoreReject('idempotency_mismatch');
        }
        return { applied: false, recovered: false, result: existingIdempotency.result };
      }

      const committed = this.committedOperations.get(idempotencyKey);
      if (committed) {
        if (committed.payloadHash !== payloadHash) {
          throw new WsspDatastoreReject('idempotency_mismatch');
        }
        this.idempotency.set(idempotencyKey, committed);
        return { applied: false, recovered: true, result: committed.result };
      }

      const result = operation();
      this.committedOperations.set(idempotencyKey, { payloadHash, result });
      if (crashPoint === 'afterOperationBeforeIdempotency') {
        throw new WsspDatastoreReject('crash_after_operation');
      }

      this.idempotency.set(idempotencyKey, { payloadHash, result });
      return { applied: true, recovered: false, result };
    });
  }

  getSession(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session) throw new WsspDatastoreReject('unknown_session');
    return session;
  }

  async withLock(callback) {
    const previous = this.lock;
    let release;
    this.lock = new Promise((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await callback();
    } finally {
      release();
    }
  }
}

export class WsspDatastoreReject extends Error {
  constructor(category) {
    super(category);
    this.category = category;
  }
}

function validateSession(session, epoch, nowMs) {
  if (session.discarded) throw new WsspDatastoreReject('discarded');
  if (session.revoked) throw new WsspDatastoreReject('revoked');
  if (nowMs >= session.expiresAtMs) throw new WsspDatastoreReject('expired');
  if (epoch !== session.epoch) throw new WsspDatastoreReject('wrong_epoch');
}
