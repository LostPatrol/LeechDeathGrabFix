<!-- Dependency checkout and local build instructions for the released source. -->
# Build from source

Install PowerShell 7 and Visual Studio with the Desktop development with C++ workload and a Windows SDK. Place the [Enemy Wave Indicator checkout](https://github.com/LostPatrol/EnemyWaveIndicator/tree/518b10875f77d29ed198d85e5ba160fe70e3758b) next to `LeechDeathGrabFix`. That revision contains the MinHook sources and `GameBindingResolver.h` used for 1.0.0.

```powershell
git clone https://github.com/LostPatrol/LeechDeathGrabFix.git
git clone https://github.com/LostPatrol/EnemyWaveIndicator.git
git -C EnemyWaveIndicator checkout 518b10875f77d29ed198d85e5ba160fe70e3758b
Set-Location LeechDeathGrabFix
git checkout v1.0.0
pwsh -File .\scripts\Build.ps1
```

`Build.ps1` writes the installation ZIP under `dist` and prints the location of `verify-bindings.exe`. Use `-MinHookRoot`, `-BindingRoot`, and `-BuildDirectory` to override the default dependency and build paths.
