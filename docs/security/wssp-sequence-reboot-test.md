# Android sequence journal checks

Use a disposable emulator with the isolated review application. The journal
uses Android Keystore, an encrypted file under the no-backup directory, and a
separate preferences counter. The HTTP client deliberately keeps its traffic
keys in memory and starts a fresh session after process loss.

## Process restart

Run `.\check.ps1 -Offline -Emulator emulator-5584` from the repository root,
using the serial of the running test emulator. The runner checks seven journal
cases, including concurrent reservations through four distinct store objects.
It then runs the prepare and verify phases in separate instrumentation
processes. It requires a different process ID and a next reservation of
exactly 2. All phases must report success without skips.

## Full reboot on a dedicated emulator

For this additional check, install the two test APKs once using the command
above. Keep the installation and its app data between the following phases.
Both commands target only the review package. Replace the serial with your
test emulator's serial and check the printed AVD name.

```powershell
$adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe"
$serial = 'emulator-5584'
& $adb -s $serial emu avd name
if ((& $adb -s $serial shell getprop ro.kernel.qemu) -ne '1') { throw 'Emulator required' }
$case = 'dev.wirepost.prizrak.WsspRealSequenceStoreInstrumentedTest#rebootOrInstrumentationProcessDeathPhasePreservesSequenceSafety'
$runner = 'dev.prizrak.wssp.review.test/androidx.test.runner.AndroidJUnitRunner'
& $adb -s $serial shell settings get global boot_count
& $adb -s $serial shell am instrument -w -r -e class $case -e wsspRebootPhase prepare $runner
```

Confirm one test passed. Restart only the dedicated test emulator without
resetting its data. Once it has booted, run the next block in the same shell.
Check the boot count increased and verify reports one passing test.

```powershell
& $adb -s $serial shell getprop sys.boot_completed
& $adb -s $serial shell settings get global boot_count
& $adb -s $serial shell am instrument -w -r -e class $case -e wsspRebootPhase verify $runner
```

## Limits

The test covers one writer process at a time. The lock coordinates concurrent
instances within that process. The preferences counter detects rollback of the
journal alone. Rolling both the preferences and the journal back together may
still evade detection. Neither a hardware monotonic counter nor an external
trusted checkpoint is present. Any uncertain session must be discarded.
