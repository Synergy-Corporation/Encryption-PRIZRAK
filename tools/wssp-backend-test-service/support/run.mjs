import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { listenFixture } from './fixture.mjs';

const mode = process.argv[2] ?? 'Off';
const fullRoster = mode === '--roster-pipe';
if (fullRoster || mode === '--private-pipe' || mode === '--jvm-pipe') {
  // Only the local client harness can ask for a synthetic transport identity.
  // These credentials are never used as message signing or decryption keys.
  if (process.stdin.isTTY || process.stdout.isTTY ||
      (await once(process.stdin, 'data'))[0].toString().trim() !== 'WSSP-TEST') {
    throw new Error('private test pipe required');
  }
  const fixture = await listenFixture({ diagnosticEcho: mode === '--jvm-pipe', fullRoster, durable: fullRoster });
  try {
    const port = Buffer.alloc(2);
    port.writeUInt16BE(fixture.port);
    process.stdout.write(Buffer.concat([port, fixture.provision()]));
    await once(process.stdin, 'end');
  } finally {
    await fixture.close();
  }
} else {
  if (!['off', 'future', 'recent'].includes(mode.toLowerCase())) throw new Error('Use Off, Future or Recent');
  const windows = process.platform === 'win32';
  const cmd = windows ? 'powershell.exe' : 'sh';
  const args = windows ? ['-NoProfile', '-File', './check.ps1', '-Demo', mode] :
    ['./gradlew', '--no-daemon', '-q', ':app:privateDemo', '-PsyncMode=' + mode];
  const child = spawn(cmd, args, {
    cwd: fileURLToPath(new URL('../../../', import.meta.url)), stdio: 'inherit', windowsHide: true
  });
  const [status] = await once(child, 'close');
  process.exitCode = status ?? 1;
}
