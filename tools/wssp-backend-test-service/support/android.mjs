// Both isolated APKs must already be installed. Never select a default device.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { listenFixture } from './fixture.mjs';

const serial = process.argv[2] ?? '';
if (!/^emulator-[0-9]+$/.test(serial)) throw new Error('Pass an explicit emulator serial');
const flags = process.argv.slice(3);
if (flags.some(flag => !['--composite', '--prepare-reboot'].includes(flag))) throw new Error('Unknown test option');
const version = flags.includes('--composite') ? '3' : '2';
const sdk = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT;
const adb = sdk ? join(sdk, 'platform-tools', process.platform === 'win32' ? 'adb.exe' : 'adb') : 'adb';
const suite = 'dev.wirepost.prizrak.';
const runner = 'dev.prizrak.wssp.review.test/androidx.test.runner.AndroidJUnitRunner';

function command(args, stdin = '') {
  return new Promise((resolve, reject) => {
    const child = spawn(adb, ['-s', serial, ...args], { windowsHide: true, timeout: 180000 });
    let output = '';
    child.stdout.on('data', chunk => { output += chunk; });
    child.stderr.on('data', chunk => { output += chunk; });
    child.on('error', reject);
    child.stdin.on('error', reject);
    child.on('close', status => status === 0 ? resolve(output.trim()) : reject(new Error('adb ' + args[0] + ' failed')));
    child.stdin.end(stdin);
  });
}

async function instrument(cases, expected, options = '', profile = '', exitPhase = '') {
  const selection = cases.map(name => suite + name).join(',');
  const args = profile ? options + ' -e wsspTestProfile ' + profile : options;
  const script = 'am instrument -w -r -e class ' + selection + ' ' + args + ' ' + runner + '\n';
  const result = await command(['shell', '-T', 'sh'], script);
  if (profile && result.includes(profile)) throw new Error('Instrumentation echoed the synthetic profile');
  if (exitPhase) {
    // The test deliberately terminates its own process only after reaching the requested receipt boundary.
    const checkpoint = result.match(/^INSTRUMENTATION_STATUS: vaultCheckpoint=(before|after)-(\d+)\s*$/m);
    if (!checkpoint || checkpoint[1] !== exitPhase || /OK \(1 test\)|INSTRUMENTATION_STATUS: stack=/.test(result)) {
      const problem = result.match(/^INSTRUMENTATION_STATUS: stack=([\w.$]+)/m);
      throw new Error('Missing ' + exitPhase + ' receipt checkpoint: ' + (problem?.[1] ?? 'no signal'));
    }
    console.log('Vault process stopped ' + exitPhase + ' receipt acknowledgement.');
    return checkpoint[2];
  }
  const passed = result.match(/^INSTRUMENTATION_STATUS_CODE: 0\s*$/gm) ?? [];
  if (passed.length !== expected || !result.includes('OK (' + expected + ' test') || /INSTRUMENTATION_STATUS_CODE: -/.test(result)) {
    const lines = result.split('\n').filter(line => /^(INSTRUMENTATION_STATUS: (test|stack)=|INSTRUMENTATION_RESULT: shortMsg=|\s+at dev\.wirepost\.prizrak)/.test(line));
    console.error(lines.filter(line => !line.includes('wsspTestProfile')).slice(0, 24).join('\n'));
    throw new Error('Expected ' + expected + ' Android checks with no skips');
  }
  console.log([...new Set(result.split('\n').filter(line => /^INSTRUMENTATION_STATUS: (test|wsspPlatformOnly)=/.test(line)))].join('\n'));
  console.log('OK (' + expected + ' passed, 0 skipped)');
}

if (await command(['shell', 'getprop', 'ro.kernel.qemu']) !== '1') throw new Error('Emulator required');
if (await command(['shell', 'getprop', 'sys.boot_completed']) !== '1') throw new Error('Wait for emulator startup');
const fixture = await listenFixture({ diagnosticEcho: true });
let tunnel;
try {
  const endpoint = 'tcp:' + fixture.port;
  const mappings = await command(['reverse', '--list']);
  if (mappings.split(/\s+/).includes(endpoint)) throw new Error('Emulator port is already in use');
  await command(['reverse', endpoint, endpoint]);
  tunnel = endpoint;
  // Only throwaway synthetic credentials travel through the host's child stdin.
  // Never supply a real key in instrumentation arguments.
  await instrument(['WsspProviderDeviceMatrixTest'], 1);
  await instrument(['PairingPanelInstrumentedTest'], 5);
  await instrument(['WsspBackendHttpRoundTripInstrumentedTest'], 3,
    '-e wsspTestPort ' + fixture.port, fixture.provision().toString('base64'));
} finally {
  await fixture.close();
  if (tunnel) await command(['reverse', '--remove', tunnel]);
}

const journal = 'WsspRealSequenceStoreInstrumentedTest#';
const cases = [
  'durableAdvanceBeforeSendSurvivesStoreRecreation',
  'simultaneousReservationsAcrossInstancesAreUnique',
  'encryptedJournalDoesNotStoreSequenceNumbersInPlaintext',
  'corruptJournalForcesSessionDiscardAndRehandshake',
  'journalRollbackForcesSessionDiscardAndRehandshake',
  'uncertainCommitStateForcesSessionDiscardAndRehandshake',
  'logoutCleanupMakesExistingSessionStateUnavailable'
];
await instrument(cases.map(name => journal + name), cases.length);
const restart = [journal + 'rebootOrInstrumentationProcessDeathPhasePreservesSequenceSafety'];
for (const phase of ['prepare', 'verify']) {
  await instrument(restart, 1, '-e wsspRebootPhase ' + phase);
}
console.log('Sequence 1 reserved, separate process reserved exactly 2.');

// Repeat with freshly opened relay storage and fresh transports. Only the first process gets credentials.
const devices = await listenFixture({ durable: true });
const slot = 'review_' + randomBytes(12).toString('hex');
const keep = flags.includes('--prepare-reboot');
const deviceCase = ['AndroidVaultInstrumentedTest#deviceVaultLifecycle'];
const phase = (value, name = slot) => '-e messageVersion ' + version + ' -e vaultSlot ' + name + ' -e vaultPhase ' + value + ' -e wsspTestPort ' + devices.port;
let privateTunnel;
try {
  const endpoint = 'tcp:' + devices.port;
  if ((await command(['reverse', '--list'])).split(/\s+/).includes(endpoint)) throw new Error('Emulator port is busy');
  await command(['reverse', endpoint, endpoint]);
  privateTunnel = endpoint;
  const credentials = devices.provision();
  try {
    await instrument(deviceCase, 1, phase('prepare'), credentials.subarray(0, 288).toString('base64'));
  } finally {
    credentials.fill(0);
  }
  const pids = new Set();
  for (const point of ['before', 'after']) {
    pids.add(await instrument(deviceCase, 0, phase(point) + ' -e allowTestProcessExit true', '', point));
    await devices.restart();
  }
  if (pids.size !== 2) throw new Error('Expected separate Android processes');
  await instrument(deviceCase, 1, phase('verify') + (keep ? ' -e keepForReboot true' : ''));
  await instrument(deviceCase, 1, phase('tamper'));
  const pair = devices.provision();
  try {
    const fresh = 'review_' + randomBytes(12).toString('hex');
    await instrument(deviceCase, 1, phase('unlink', fresh), pair.subarray(288, 576).toString('base64'));
  } finally {
    pair.fill(0);
  }
  console.log('Vault message profile v' + version);
  console.log('Verified offline identity, unique delivery across two relay restarts, rollback rejection and signed removal.');
  if (keep) {
    const boot = await command(['shell', 'settings', 'get', 'global', 'boot_count']);
    if (!/^\d+$/.test(boot)) throw new Error('No boot counter');
    console.log('Vault reboot flags: -e vaultSlot ' + slot + ' -e previousBoot ' + boot + ' -e messageVersion ' + version);
  }
} finally {
  await devices.close();
  if (privateTunnel) await command(['reverse', '--remove', privateTunnel]);
}
