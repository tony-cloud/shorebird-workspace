# Check protected Windows SDK fixture bytes with the managed PowerShell verifier.
# The fake PE payload is inert and does not establish native Windows dispatch.
param([Parameter(Mandatory)][string]$Fixtures)

$ErrorActionPreference = 'Stop'
$work = Join-Path ([IO.Path]::GetTempPath()) "shorebird-managed-powershell-$([Guid]::NewGuid())"
$powerShell = (Get-Process -Id $PID).Path
$env:SHOREBIRD_ARTIFACT_OFFLINE = '1'
$env:PROCESSOR_ARCHITEW6432 = ''
$env:PROCESSOR_ARCHITECTURE = 'ARM64'

function Invoke-Verify([string]$Launcher, [int]$Status) {
    $out = & $powerShell -NoProfile -NonInteractive -File $Launcher
    if ($LASTEXITCODE -ne $Status) { throw "Expected bootstrap exit $Status; got $LASTEXITCODE. $out" }
}

try {
    $test = Join-Path $PSScriptRoot 'test_install_toolchain.py'
    $root = & python3 $test $Fixtures --prepare $work --host windows-arm64
    if ($LASTEXITCODE -ne 0) { throw 'Controlled installer fixture preparation failed.' }
    $launcher = Join-Path $root 'flutter/bin/internal/shorebird_flutter_bootstrap.ps1'
    Invoke-Verify $launcher 0
    $dart = Join-Path $root 'flutter/bin/cache/dart-sdk/bin/dart.exe'
    if (![IO.File]::ReadAllText($dart).Contains('fixture hardened windows-arm64 dart')) {
        throw 'Wrong selected SDK bytes.'
    }
    foreach ($name in @('flutter/bin/cache/dart-sdk/bin/dart.exe',
        'flutter/bin/cache/dart-sdk/bin/snapshots/dart2bytecode.dart.snapshot',
        'flutter/packages/flutter_tools/.dart_tool/package_config.json')) {
        $path = Join-Path $root $name
        $original = [IO.File]::ReadAllBytes($path)
        [IO.File]::WriteAllText($path, 'tampered')
        Invoke-Verify $launcher 2
        [IO.File]::WriteAllBytes($path, $original)
    }
    $env:SHOREBIRD_TOOLCHAIN_ID = 'wrong'
    Invoke-Verify $launcher 2
    Remove-Item Env:SHOREBIRD_TOOLCHAIN_ID
    Invoke-Verify $launcher 0
    Write-Output "P2 PowerShell managed Windows ARM64 fixture passed ($($PSVersionTable.PSVersion), $([Environment]::OSVersion.Platform))."
} finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
