# Local test runner. Pass an emulator serial explicitly to install the isolated debug APKs.
[CmdletBinding()]
param(
    [ValidatePattern('^emulator-\d+$')][string]$Emulator,
    [ValidateSet('Off', 'Future', 'Recent')][string]$Demo,
    [switch]$GoInterop,
    [switch]$Composite,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$priorJava = $env:JAVA_HOME
$priorAndroid = $env:ANDROID_HOME
Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not $env:JAVA_HOME) {
        $studio = Get-ChildItem -Path "$env:ProgramFiles\Android\Android Studio*\jbr\bin\java.exe" -File |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($studio) { $env:JAVA_HOME = $studio.Directory.Parent.FullName }
    }
    if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk" }
    if (-not (Test-Path -LiteralPath "$env:ANDROID_HOME\platforms\android-35\android.jar")) {
        throw 'Set ANDROID_HOME to an SDK with platform android-35.'
    }

    $service = 'tools\wssp-backend-test-service'
    $messageProfile = if ($Composite) { 'v3' } else { 'v2' }
    if ($Demo) {
        if ($GoInterop) { throw 'Run -GoInterop with the full checks, separately from -Demo.' }
        $demoArgs = @('--no-daemon', '-q', ':app:privateDemo', "-PsyncMode=$Demo", "-PmessageProfile=$messageProfile")
        if ($Offline) { $demoArgs += '--offline' }
        & .\gradlew.bat @demoArgs
        if ($LASTEXITCODE -ne 0) { throw 'Private messaging demo failed' }
        return
    }
    node --test --test-reporter=spec "$service\test\*.test.mjs"
    if ($LASTEXITCODE -ne 0) { throw 'Node tests failed' }

    $options = @('--no-daemon', '--console=plain', ':app:testDebugUnitTest', '--rerun', ':app:assembleDebug',
        ':app:assembleDebugAndroidTest', ':app:assembleRelease', ':app:reviewOutput')
    if ($Offline) { $options += '--offline' }
    $output = $null
    & .\gradlew.bat @options | ForEach-Object {
        if ($_ -match '^PRIZRAK_OUTPUT=(.+)$') { $output = $Matches[1] }
        elseif ($_ -notmatch ' UP-TO-DATE$| NO-SOURCE$') { Write-Host $_ }
    }
    if ($LASTEXITCODE -ne 0 -or -not $output) { throw 'Gradle checks failed' }

    $xml = Get-ChildItem -Path "$output\test-results\testDebugUnitTest\TEST-*.xml" | ForEach-Object {
        ([xml](Get-Content -LiteralPath $_.FullName -Raw)).testsuite
    }
    $passed = ($xml | Measure-Object -Property tests -Sum).Sum
    foreach ($suite in @('WsspNodeInteropTest', 'PrivateMessengerTest', 'PrivateHpkeTest', 'DeviceVaultTest', 'SignatureCandidateTest', 'CompositeIdentityTest', 'CompositeDeliveryTest')) {
        if (-not ($xml | Where-Object { $_.name -eq "dev.wirepost.prizrak.$suite" -and [int]$_.tests -gt 0 })) {
            throw "Missing JVM suite $suite"
        }
    }
    if (-not $passed -or ($xml | Where-Object { [int]$_.failures + [int]$_.errors + [int]$_.skipped -gt 0 })) {
        throw 'Missing, skipped or failing JVM tests'
    }
    Write-Host "$passed JVM checks passed, including Kotlin and Node interoperability."

    $release = "$output\outputs\apk\release\app-release-unsigned.apk"
    $permissions = & "$env:ANDROID_HOME\build-tools\35.0.0\aapt.exe" dump permissions $release
    if ($LASTEXITCODE -ne 0 -or $permissions -match 'android.permission.INTERNET') {
        throw 'Release permission check failed'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($release)
    try {
        foreach ($entry in $archive.Entries) {
            if ($entry.FullName -match 'review_network|wssp-cross-language-vectors') { throw 'Test asset in release' }
            if ($entry.FullName -notmatch '^classes\d*\.dex$') { continue }
            $stream = [System.IO.StreamReader]::new($entry.Open(), [System.Text.Encoding]::ASCII)
            try {
                if ($stream.ReadToEnd() -match 'dev/wirepost/prizrak|WIREPOST-DEVICE-v1|org/bouncycastle/|com/google/zxing/') {
                    throw 'Test code in release'
                }
            } finally { $stream.Dispose() }
        }
    } finally { $archive.Dispose() }
    Write-Host 'Release APK boundary check passed.'
    Write-Host "Build output: $output"

    if ($GoInterop) {
        $peer = Join-Path $output 'hybrid-interop.exe'
        & go build -trimpath -o $peer .\tools\interop\hybrid.go
        if ($LASTEXITCODE -ne 0) { throw 'Go peer build failed. Use Go 1.27 or newer with crypto/hpke and crypto/mldsa.' }
        & "$env:JAVA_HOME\bin\java.exe" "@$output\review.args" dev.wirepost.prizrak.HybridInterop $peer
        if ($LASTEXITCODE -ne 0) { throw 'Independent hybrid exchange failed' }
    }

    if ($Composite -and -not $Emulator) {
        & "$env:JAVA_HOME\bin\java.exe" "@$output\review.args" dev.wirepost.prizrak.PrivateDemo Recent v3
        if ($LASTEXITCODE -ne 0) { throw 'Composite desktop exchange failed' }
    }

    if ($Emulator) {
        $adb = "$env:ANDROID_HOME\platform-tools\adb.exe"
        if ((& $adb -s $Emulator shell getprop ro.kernel.qemu) -ne '1' -or
            (& $adb -s $Emulator shell getprop sys.boot_completed) -ne '1') {
            throw 'An explicitly selected, fully booted Android emulator is required.'
        }
        foreach ($file in @('debug\app-debug.apk','androidTest\debug\app-debug-androidTest.apk')) {
            & $adb -s $Emulator install -r -t "$output\outputs\apk\$file"
            if ($LASTEXITCODE -ne 0) { throw "Install failed for $file" }
        }
        $androidArgs = @("$service\support\android.mjs", $Emulator)
        if ($Composite) { $androidArgs += '--composite' }
        node @androidArgs
        if ($LASTEXITCODE -ne 0) { throw 'Android checks failed' }
        & "$env:JAVA_HOME\bin\java.exe" "@$output\review.args" dev.wirepost.prizrak.PrivateDemo Android $Emulator $messageProfile
        if ($LASTEXITCODE -ne 0) { throw 'Android and desktop message exchange failed' }
    }
} finally {
    Pop-Location
    $env:JAVA_HOME = $priorJava
    $env:ANDROID_HOME = $priorAndroid
}
