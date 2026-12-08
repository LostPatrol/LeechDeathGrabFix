// Clear an ungrabbed Cave Leech target before the stock death state starts.
#include <windows.h>
#include <psapi.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>

#include <MinHook.h>

#include "LeechBindings.h"

namespace {
// UE class ancestry chain verified by the stock Tick cast in the binding profile.
constexpr std::size_t kObjectClass = 0x10;
constexpr std::size_t kClassBaseChain = 0x30;
constexpr std::size_t kClassLastBaseIndex = 0x38;

// Native enum values used in the guards below.
constexpr std::uint8_t kAuthority = 3;
constexpr std::uint8_t kDying = 4;
constexpr std::uint8_t kDead = 5;
constexpr std::uint8_t kParalyzed = 4;

using Died = void (*)(void*, void*);
using SetTarget = void (*)(void*, void*);
using ResolveWeak = void* (*)(const void*);
using GetPlayerClass = const void* (*)();

// Loader state and resolved functions remain valid until the process exits.
HINSTANCE modModule = nullptr;
void* hookTarget = nullptr;
Died originalDied = nullptr;
SetTarget setTarget = nullptr;
ResolveWeak resolveWeak = nullptr;
GetPlayerClass getPlayerClass = nullptr;
leech::Binding bindings{};
std::atomic_bool enabled{false};
HANDLE logFile = INVALID_HANDLE_VALUE;
SRWLOCK logLock = SRWLOCK_INIT;

// Read the audited UE field representation without assuming alignment.
template <typename T>
T ReadField(const void* object, std::size_t offset) noexcept {
    T value{};
    std::memcpy(&value, static_cast<const unsigned char*>(object) + offset, sizeof(value));
    return value;
}

// Keep the current session's diagnostics beside the mod binary.
void OpenLog() noexcept {
    wchar_t path[MAX_PATH]{};
    const DWORD count = GetModuleFileNameW(modModule, path, MAX_PATH);
    if (count == 0 || count >= MAX_PATH) return;
    wchar_t* const separator = std::wcsrchr(path, L'\\');
    if (separator == nullptr) return;
    const wchar_t filename[] = L"LeechDeathGrabFix.log";
    if (static_cast<std::size_t>(path + MAX_PATH - separator - 1) < _countof(filename)) return;
    std::memcpy(separator + 1, filename, sizeof(filename));
    logFile = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
}

// Write timestamped binding diagnostics and Cave Leech death decisions.
void Log(const char* format, ...) noexcept {
    char event[332]{};
    va_list args;
    va_start(args, format);
    const int rendered = std::vsnprintf(event, sizeof(event), format, args);
    va_end(args);
    if (rendered <= 0 || rendered >= static_cast<int>(sizeof(event))) return;

    char line[360]{};
    const int count = std::snprintf(line, sizeof(line), "%llu %s\r\n", GetTickCount64(), event);
    if (count <= 0 || count >= static_cast<int>(sizeof(line))) return;
    AcquireSRWLockExclusive(&logLock);
    if (logFile != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(logFile, line, static_cast<DWORD>(count), &written, nullptr);
    }
    ReleaseSRWLockExclusive(&logLock);
    OutputDebugStringA(line);
}

// Preserve numerically searchable decisions and loader error codes in the log.
void Record(const char* event, int detail = -1) noexcept {
    Log("%s %d", event, detail);
}

// Determine whether the target uses the stock player character layout.
bool IsPlayerCharacter(const void* target) noexcept {
    const auto* actual = ReadField<const unsigned char*>(target, kObjectClass);
    const auto* expected = static_cast<const unsigned char*>(getPlayerClass());
    const auto index = ReadField<int>(expected, kClassLastBaseIndex);
    if (index > ReadField<int>(actual, kClassLastBaseIndex)) return false;
    const auto bases = ReadField<const void* const*>(actual, kClassBaseChain);
    return bases[index] == expected + kClassBaseChain;
}

// Detect the exact leech as the source of a current or queued paralysis.
bool IsParalyzedBy(const void* state, const void* leech) noexcept {
    return state != nullptr && ReadField<std::uint8_t>(state, bindings.stateId) == kParalyzed &&
        resolveWeak(static_cast<const unsigned char*>(state) + bindings.paralyzer) == leech;
}

// Let stock death run with no target when this leech only acquired one.
void OnDied(void* leech, void* health) noexcept {
    if (enabled.load(std::memory_order_acquire) && ReadField<std::uint8_t>(leech, bindings.role) == kAuthority) {
        const auto state = ReadField<std::uint8_t>(leech, bindings.state);
        const auto* targetField = static_cast<const unsigned char*>(leech) + bindings.target;
        if (state != kDying && state != kDead) {
            const auto* target = resolveWeak(targetField);
            if (target != nullptr) {
                if (ReadField<std::uint8_t>(leech, bindings.held) != 0) {
                    Record("preserved_held_target", state);
                } else if (IsPlayerCharacter(target) &&
                    (IsParalyzedBy(ReadField<const void*>(target, bindings.activeState), leech) ||
                     IsParalyzedBy(ReadField<const void*>(target, bindings.queuedState), leech))) {
                    // Paralyze can broadcast before the leech commits its held flag.
                    Record("preserved_same_frame_grab", state);
                } else {
                    setTarget(leech, nullptr);
                    Record(resolveWeak(targetField) == nullptr ? "cleared_ungrabbed_target" : "target_clear_failed", state);
                }
            }
        }
    }
    originalDied(leech, health);
}

// Install one local-process detour and retain the trampoline for in-flight calls.
void InstallHook() noexcept {
    if (hookTarget != nullptr) return;
    const HMODULE game = GetModuleHandleW(nullptr);
    MODULEINFO module{};
    leech::Image image;
    if (!game || !K32GetModuleInformation(GetCurrentProcess(), game, &module, sizeof(module)) ||
        !leech::pe::openImage(module.lpBaseOfDll, module.SizeOfImage, image)) {
        Record("binding_skipped_invalid_pe");
        return;
    }
    auto* base = static_cast<unsigned char*>(module.lpBaseOfDll);
    const auto pointerBase = reinterpret_cast<uintptr_t>(base);
    if (!leech::Resolve(image, pointerBase, bindings)) {
        Log("binding_skipped %s detail=%d", bindings.failed, bindings.detail);
        return;
    }

    MH_STATUS status = MH_Initialize();
    if (status != MH_OK) {
        Record("minhook_initialize_failed", status);
        return;
    }
    void* trampoline = nullptr;
    void* const target = base + bindings.died;
    status = MH_CreateHook(target, reinterpret_cast<void*>(&OnDied), &trampoline);
    if (status != MH_OK) {
        Record("create_hook_failed", status);
        MH_Uninitialize();
        return;
    }
    if (!leech::Revalidate(image, pointerBase, bindings)) {
        Log("binding_skipped_preinstall %s detail=%d", bindings.failed, bindings.detail);
        MH_RemoveHook(target);
        MH_Uninitialize();
        return;
    }
    HMODULE pinned = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        reinterpret_cast<LPCWSTR>(&modModule), &pinned)) {
        Record("module_pin_failed");
        MH_RemoveHook(target);
        MH_Uninitialize();
        return;
    }
    setTarget = reinterpret_cast<SetTarget>(base + bindings.setTarget);
    resolveWeak = reinterpret_cast<ResolveWeak>(base + bindings.weakResolve);
    getPlayerClass = reinterpret_cast<GetPlayerClass>(base + bindings.playerClass);
    originalDied = reinterpret_cast<Died>(trampoline);
    status = MH_EnableHook(target);
    if (status != MH_OK) {
        Record("enable_hook_failed", status);
        MH_RemoveHook(target);
        MH_Uninitialize();
        return;
    }
    hookTarget = target;
    enabled.store(true, std::memory_order_release);
    Log("hook_active died=%08X exec=%08X set_target=%08X tick=%08X state=%X target=%X held=%X",
        bindings.died, bindings.diedExec, bindings.setTarget, bindings.tick, bindings.state, bindings.target, bindings.held);
}
} // namespace

// Remember the module handle while the loader lock is held.
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) modModule = instance;
    return TRUE;
}

// Start the versioned UE4SS Lite native module.
extern "C" __declspec(dllexport) void* ue4ssl_mod_start_v1(const void*) noexcept {
    OpenLog();
    Record("start");
    return &modModule;
}

// Install after UE4SS Lite has initialized Unreal.
extern "C" __declspec(dllexport) void ue4ssl_mod_on_unreal_init_v1(void* instance) noexcept {
    if (instance == &modModule) InstallHook();
}

// Disable the mod while preserving a safe return path for any executing detour.
extern "C" __declspec(dllexport) void ue4ssl_mod_uninstall_v1(void* instance) noexcept {
    if (instance != &modModule) return;
    enabled.store(false, std::memory_order_release);
    if (hookTarget != nullptr) Record("disabled_hook", MH_DisableHook(hookTarget));
    Record("uninstall");
    AcquireSRWLockExclusive(&logLock);
    if (logFile != INVALID_HANDLE_VALUE) CloseHandle(logFile);
    logFile = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&logLock);
}
