// Each test worker opens an independent connection to the same synthetic relay.
import { parentPort, workerData } from 'node:worker_threads';
import { createPrivateRelay } from '../src/private-relay.mjs';

const relay = createPrivateRelay({ file: workerData.file, key: Buffer.from(workerData.key) });
parentPort.once('message', ({ route, frame, now }) => {
  try {
    parentPort.postMessage(relay(Buffer.from(route), Buffer.from(frame), now));
  } finally {
    relay.close();
  }
});
parentPort.postMessage('ready');
