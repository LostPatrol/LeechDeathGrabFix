# Build and package the x64 UE4SS Lite module with the local MSVC toolchain.
[CmdletBinding()]
param(
    [string]$MinHookRoot = (Join-Path $PSScriptRoot '../../EnemyWaveIndicator/third_party/MinHook'),
    [string]$BindingRoot = (Join-Path $PSScriptRoot '../../EnemyWaveIndicator/mods/EnemyWaveNativeProbe'),
    [string]$BuildDirectory = (Join-Path $PSScriptRoot ('../../agent/codex/LeechDeathGrabFix/leech-death-grab-fix-build-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff')))
)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$source = Join-Path $project 'src/main.cpp'
$verifier = Join-Path $PSScriptRoot 'VerifyBindings.cpp'
$sourceRoot = Join-Path $project 'src'
$modVersion = '1.0.0'
$modTitle = 'LeechDeathGrabFix'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vsPath = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vsPath) { throw 'Install Visual Studio Desktop development with C++ and a Windows SDK.' }
& (Join-Path $vsPath 'Common7/Tools/Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Host

$dependency = (Resolve-Path -LiteralPath $MinHookRoot).Path
$bindings = (Resolve-Path -LiteralPath $BindingRoot).Path
$include = Join-Path $dependency 'include'
$minHookSources = @('src/buffer.c','src/hook.c','src/trampoline.c','src/hde/hde64.c') | ForEach-Object { Join-Path $dependency $_ }
$minHookObjects = @('buffer.obj','hook.obj','trampoline.obj','hde64.obj')
$build = (New-Item -ItemType Directory -Path $BuildDirectory -Force).FullName
$dist = (New-Item -ItemType Directory -Path (Join-Path $project 'dist') -Force).FullName

Push-Location -LiteralPath $build
try {
    & cl.exe /nologo /O2 /MT /W3 /c @minHookSources 2>&1 | Tee-Object build-minhook.log | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "MinHook compilation failed. See $build\build-minhook.log" }

    & cl.exe /nologo /std:c++17 /O2 /MT /EHsc /W4 /WX /utf-8 /LD "/I$include" "/I$bindings" $source @minHookObjects /link /OUT:main.dll /INCREMENTAL:NO 2>&1 |
        Tee-Object build-mod.log | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Mod compilation failed. See $build\build-mod.log" }

    & cl.exe /nologo /std:c++17 /O2 /MT /EHsc /W4 /WX /utf-8 "/I$sourceRoot" "/I$bindings" $verifier /link /OUT:verify-bindings.exe /INCREMENTAL:NO 2>&1 |
        Tee-Object build-verifier.log | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Binding verifier compilation failed. See $build\build-verifier.log" }

    & dumpbin.exe /headers /exports /dependents main.dll | Set-Content -LiteralPath pe-inspection.txt -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw 'Failed to inspect the module PE and loader exports.' }

    # Keep loader payload at the ZIP root and include both dependencies' license notices.
    $license = Join-Path $build 'LICENSES.txt'
    $minHookLicense = Get-Content -LiteralPath (Join-Path $dependency 'LICENSE.txt') -Raw
    $bindingLicense = Get-Content -LiteralPath (Join-Path $project 'licenses/EnemyWaveIndicator.txt') -Raw
    Set-Content -LiteralPath $license -Value ($minHookLicense.TrimEnd() + "`r`n`r`n" + $bindingLicense) -Encoding utf8
    $zip = Join-Path $dist "$modTitle-$modVersion.zip"
    $payload = @((Join-Path $build 'main.dll'), $license, (Join-Path $project 'README.md'))
    Compress-Archive -LiteralPath $payload -DestinationPath $zip -Force

    [ordered]@{
        Version = $modVersion
        DllSHA256 = (Get-FileHash -LiteralPath $payload[0]).Hash
        ZipSHA256 = (Get-FileHash -LiteralPath $zip).Hash
        SourceSHA256 = (Get-FileHash -LiteralPath $source).Hash
        ProfileSHA256 = (Get-FileHash -LiteralPath (Join-Path $sourceRoot 'LeechBindingProfile.h')).Hash
        MatcherSHA256 = (Get-FileHash -LiteralPath (Join-Path $sourceRoot 'LeechBindings.h')).Hash
        Compiler = (Get-Command cl.exe).Source
        WindowsSDK = $env:WindowsSDKVersion
        Package = $zip
    } | ConvertTo-Json | Set-Content -LiteralPath build-receipt.json -Encoding utf8
    Write-Output "Package $zip"
    Write-Output "Binding verifier $build\verify-bindings.exe"
    Write-Output "Build evidence $build"
} finally {
    Pop-Location
}
