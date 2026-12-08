<!-- Installation and build notes for Leech Death Grab Fix. -->
# Leech Death Grab Fix

A host-side Deep Rock Galactic mod that prevents a dying Cave Leech from pulling in a player it has only targeted. A leech killed while it is holding a player still lowers and releases them as usual.

## Install

Requires the Windows Steam edition of Deep Rock Galactic and UE4SS Lite. Install it on the host for multiplayer or locally for solo play.

1. Exit the game and extract `main.dll` from `LeechDeathGrabFix-1.0.0.zip`.
2. Put it at `FSD\Binaries\Win64\ue4ss\mods\LeechDeathGrabFix\main.dll` in the host's game installation.
3. Start the game. `LeechDeathGrabFix.log` appears beside the DLL and reports whether the hook installed. The mod checks the game's native code and reflection layout at startup. It skips installation and records the failed check when the layout differs.

To uninstall, exit the game and remove the DLL from that folder.

## Build

Run `pwsh -File .\scripts\Build.ps1` from the mod directory with x64 MSVC and the Windows SDK installed. The script uses the local MinHook sources and PE binding helpers shared with EnemyWaveIndicator. Use `-MinHookRoot` and `-BindingRoot` to point to alternate copies of those dependencies. The ZIP goes into `dist`.

Run the build's `verify-bindings.exe` with the path to a game EXE to check its layout offline. Its checks are shared with the DLL. Steam builds `27111607`, `26107973`, and `24903151` passed offline inspection.
