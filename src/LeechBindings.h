// Resolve and revalidate the CaveLeech bindings in a mapped Shipping EXE.
#pragma once

#include <cwchar>

#include "GameBindingResolver.h"
#include "LeechBindingProfile.h"

namespace leech {
namespace pe = ewi::bindings;
using pe::Image;

// Copy the original entries once so pre-install verification detects later rewrites.
struct Binding {
    uint32_t died{}, setTarget{}, tick{}, nativeClass{}, classParams{}, diedExec{};
    uint32_t weakResolve{}, playerClass{};
    uint32_t role{}, state{}, target{}, held{}, activeState{}, queuedState{}, stateId{}, paralyzer{};
    std::array<std::array<unsigned char, 24>, 3> originalEntries{};
    const char* failed{};
    int detail = -1;
};

// Match one anchored instruction window in an executable section.
inline bool Code(const Image& image, uint32_t address, const char* pattern) noexcept {
    pe::Bytes bytes;
    return pe::parseBytes(pattern, bytes, true) && pe::sectionSpan(image, address, bytes.size, pe::Executable) &&
        pe::matches(image, address, bytes);
}

// Match the fixed bytes, then resolve each candidate's independent relationships.
template <typename Check>
int Scan(const Image& image, uint32_t begin, uint32_t end, const char* pattern, Check check, uint32_t& result) noexcept {
    pe::Bytes bytes;
    if (end < begin || !pe::parseBytes(pattern, bytes, true) || !bytes.fixed[0] || bytes.size > end - begin ||
        !pe::sectionSpan(image, begin, end - begin, pe::Executable)) return 0;
    const auto* last = image.base + end - bytes.size + 1;
    const auto* cursor = image.base + begin;
    int found = 0;
    while (cursor < last) {
        const auto* hit = static_cast<const unsigned char*>(std::memchr(cursor, bytes.values[0], last - cursor));
        if (!hit) break;
        const auto rva = static_cast<uint32_t>(hit - image.base);
        if (pe::matches(image, rva, bytes) && check(rva)) {
            result = rva;
            ++found;
        }
        cursor = hit + 1;
    }
    return found;
}

// Search all executable sections and retain the number of surviving matches.
template <typename Check>
int FindCode(const Image& image, const char* pattern, Check check, uint32_t& result) noexcept {
    int found = 0;
    for (size_t i = 0; i < image.sectionCount; ++i) {
        const auto& section = image.sections[i];
        if (section.flags & pe::Executable) {
            found += Scan(image, section.rva, section.rva + section.size, pattern, check, result);
        }
    }
    return found;
}

// Follow a RIP-relative operand or E8 call, checking the resulting section.
inline bool Relative(const Image& image, uint32_t operand, uint32_t flags, uint32_t& to) noexcept {
    int32_t displacement{};
    return pe::read(image, operand, displacement) && pe::relative(operand + 4, displacement, to) &&
        pe::sectionSpan(image, to, 1, flags);
}

// Check the call opcode before looking up its actual destination.
inline bool Call(const Image& image, uint32_t at, uint32_t& to) noexcept {
    return Code(image, at, "E8????????") && Relative(image, at + 1, pe::Executable, to);
}

// Resolve absolute UHT pointers under ASLR or from an offline preferred-base image.
inline bool Pointer(const Image& image, uintptr_t pointerBase, uint32_t at, uint32_t& rva) noexcept {
    uint64_t value{};
    if (!pe::read(image, at, value) || value < pointerBase || value - pointerBase >= image.size) return false;
    rva = static_cast<uint32_t>(value - pointerBase);
    return true;
}

// Compare the class and script package passed to GetPrivateStaticClassBody.
inline bool HasClassName(const Image& image, uint32_t at, const wchar_t* className) noexcept {
    uint32_t name{}, package{};
    constexpr wchar_t expectedPackage[] = L"/Script/FSD";
    const size_t classSize = (std::wcslen(className) + 1) * sizeof(wchar_t);
    return Code(image, at, profile::Class) && Code(image, at + 0x3D, profile::ClassName) &&
        Code(image, at + 0x7F, profile::ClassPackage) &&
        Relative(image, at + 0x40, pe::Readable, name) && Relative(image, at + 0x82, pe::Readable, package) &&
        pe::sectionSpan(image, name, classSize, pe::Readable) && std::memcmp(image.base + name, className, classSize) == 0 &&
        pe::sectionSpan(image, package, sizeof(expectedPackage), pe::Readable) &&
        std::memcmp(image.base + package, expectedPackage, sizeof(expectedPackage)) == 0;
}

// Find a named native property in UE's generated FPropertyParams pointer array.
inline bool Property(const Image& image, uintptr_t base, uint32_t list, uint32_t count,
    const char* expected, uint32_t type, uint32_t& descriptor, uint32_t& offset) noexcept {
    bool found = false;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t candidate{}, name{}, flags{};
        if (!Pointer(image, base, list + i * 8, candidate) || !Pointer(image, base, candidate, name) ||
            !pe::named(image, name, expected)) continue;
        if (found || !pe::read(image, candidate + 0x18, flags) || (flags & 31) != type ||
            !pe::read(image, candidate + 0x24, offset) || offset >= 0x10000) return false;
        found = true;
        descriptor = candidate;
    }
    return found;
}

// Resolve fields and Died's parameter ABI from FClassParams and FFunctionParams.
inline bool CaveMetadata(const Image& image, uintptr_t base, uint32_t at, uint32_t owner,
    uint32_t& state, uint32_t& target) noexcept {
    uint32_t type{}, funcs{}, fields{}, funcCount{}, fieldCount{};
    if (!Pointer(image, base, at, type) || type != owner || !Pointer(image, base, at + 0x20, funcs) ||
        !Pointer(image, base, at + 0x28, fields) || !pe::read(image, at + 0x3C, funcCount) || !funcCount || funcCount > 64 ||
        !pe::read(image, at + 0x40, fieldCount) || !fieldCount || fieldCount > 128) return false;
    uint32_t stateRecord{}, targetRecord{}, notify{};
    uint64_t stateFlags{}, targetFlags{};
    if (!Property(image, base, fields, fieldCount, "State", 30, stateRecord, state) ||
        !Property(image, base, fields, fieldCount, "Target", 14, targetRecord, target) ||
        !Pointer(image, base, stateRecord + 8, notify) || !pe::named(image, notify, "OnRep_State") ||
        !pe::read(image, stateRecord + 16, stateFlags) || !pe::read(image, targetRecord + 16, targetFlags) ||
        ((stateFlags & targetFlags & 0x20) != 0x20)) return false;

    int found = 0;
    for (uint32_t i = 0; i < funcCount; ++i) {
        uint32_t name{}, builder{}, params{}, parent{}, classParams{}, paramName{}, propertyList{};
        uint32_t paramCount{}, flags{}, offset{}, descriptor{};
        uint64_t paramSize{};
        if (!Pointer(image, base, funcs + i * 16 + 8, name) || !pe::named(image, name, "Died")) continue;
        if (!Pointer(image, base, funcs + i * 16, builder) || !Code(image, builder, profile::ConstructFunction) ||
            !Relative(image, builder + 0x13, pe::Readable, params) || !Pointer(image, base, params, parent) ||
            !Code(image, parent, profile::ConstructFunction) || !Relative(image, parent + 0x13, pe::Readable, classParams) ||
            classParams != at || !Pointer(image, base, params + 0x10, paramName) || !pe::named(image, paramName, "Died") ||
            !pe::read(image, params + 0x28, paramSize) || paramSize != sizeof(void*) ||
            !Pointer(image, base, params + 0x30, propertyList) || !pe::read(image, params + 0x38, paramCount) || paramCount != 1 ||
            !pe::read(image, params + 0x40, flags) || !(flags & 0x400) || (flags & 0x100000) ||
            !Property(image, base, propertyList, paramCount, "HealthComponent", 18, descriptor, offset) || offset != 0) return false;
        ++found;
    }
    return found == 1;
}

// Find the metadata table whose ClassNoRegisterFunc belongs to the named native class.
inline int FindCaveMetadata(const Image& image, uintptr_t base, Binding& result) noexcept {
    constexpr uint32_t nonConstantSection = 0x82000000; // Discardable or writable data is not a FClassParams table.
    const uint64_t classPtr = base + result.nativeClass;
    int found = 0;
    for (size_t i = 0; i < image.sectionCount; ++i) {
        const auto& section = image.sections[i];
        if ((section.flags & (pe::Readable | pe::Executable)) != pe::Readable || section.flags & nonConstantSection) continue;
        for (uint32_t at = section.rva; at + 0x48 <= section.rva + section.size; at += 8) {
            uint64_t pointer{};
            uint32_t state{}, target{};
            if (pe::read(image, at, pointer) && pointer == classPtr &&
                CaveMetadata(image, base, at, result.nativeClass, state, target)) {
                result.classParams = at;
                result.state = state;
                result.target = target;
                ++found;
            }
        }
    }
    return found;
}

// Trace /Script/FSD.CaveLeech:Died from its native function registration to the body.
inline bool VerifyDied(const Image& image, uintptr_t base, Binding& result) noexcept {
    uint32_t registration{}, owner{}, table{}, count{};
    if (!HasClassName(image, result.nativeClass, L"CaveLeech") ||
        !Relative(image, result.nativeClass + 0x2A, pe::Executable, registration) ||
        !Code(image, registration, profile::RegisterFunctions) || !Call(image, registration + 4, owner) ||
        owner != result.nativeClass || !Relative(image, registration + 0x12, pe::Readable, table) ||
        !pe::read(image, registration + 0x0B, count) || !count || count > 64) return false;
    uint32_t thunk{};
    int found = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t name{};
        if (Pointer(image, base, table + i * 16, name) && pe::named(image, name, "Died")) {
            if (!Pointer(image, base, table + i * 16 + 8, thunk)) return false;
            ++found;
        }
    }
    uint32_t body{};
    if (found != 1 || !Code(image, thunk, profile::DiedExecStart) || !Code(image, thunk + 0x3A, profile::DiedExecMiddle) ||
        !Code(image, thunk + 0x56, profile::DiedExecEnd) ||
        !Call(image, thunk + 0x70, body) || body != result.died || !Code(image, body, profile::Died) ||
        !Code(image, body + 0x3B, profile::DiedEnd)) return false;
    result.diedExec = thunk;
    return true;
}

// Validate the same-frame state fields from the stock Paralyze and ChangeState routes.
inline bool VerifyPlayer(const Image& image, uint32_t grip, Binding& result) noexcept {
    const auto any = [](uint32_t) { return true; };
    uint32_t paralyze{}, source{}, setState{}, changeState{}, queue{}, apply{}, member{};
    if (!Call(image, grip + 6, paralyze) ||
        (!Code(image, paralyze, profile::ParalyzeStart) && !Code(image, paralyze, profile::ParalyzeStartOld)) ||
        !pe::read(image, paralyze + 0x0C, member) || member != result.role ||
        Scan(image, paralyze, paralyze + 0x40, profile::ParalyzeSource, any, source) != 1 ||
        Scan(image, paralyze, paralyze + profile::PlayerParalyzeLimit, profile::ParalyzeState, any, setState) != 1 ||
        !Call(image, setState + 0x22, changeState)) return false;
    const uint32_t end = changeState + profile::PlayerChangeStateLimit;
    int queues = Scan(image, changeState, end, profile::QueuePlayerState, any, queue);
    queues += Scan(image, changeState, end, profile::QueuePlayerStateOld, any, queue);
    if (queues != 1 || !pe::read(image, source + 0x0D, result.paralyzer) ||
        !pe::read(image, setState + 3, result.activeState) || !pe::read(image, setState + 0x0F, result.stateId) ||
        !pe::read(image, queue + 0x0E, result.queuedState)) return false;

    // Confirm the reentrant state queue is the field drained into ActiveCharacterState.
    int applies = Scan(image, queue, end, profile::ApplyQueuedState, any, apply);
    applies += Scan(image, queue, end, profile::ApplyQueuedStateOld, any, apply);
    return applies == 1 && pe::read(image, apply + 3, member) && member == result.queuedState &&
        pe::read(image, apply + 0x0A, member) && member == result.activeState &&
        pe::read(image, apply + 0x11, member) && member == result.queuedState;
}

// Verify the complete decision path at specific addresses without accepting a replacement match.
inline bool Verify(const Image& image, uintptr_t base, Binding& result) noexcept {
    const auto fail = [&](const char* stage) { result.failed = stage; return false; };
    const auto any = [](uint32_t) { return true; };
    if (!CaveMetadata(image, base, result.classParams, result.nativeClass, result.state, result.target))
        return fail("cave_leech_reflection_fields_or_died_abi");
    if (!VerifyDied(image, base, result)) return fail("died_reflected_exec_call");
    if (!Code(image, result.setTarget, profile::SetTarget)) return fail("set_target_abi");
    if (!Code(image, result.tick, profile::Tick) || !Code(image, result.tick + 0x3E, profile::TickEntryEnd))
        return fail("tick_abi");

    uint32_t offset{}, role{};
    if (!pe::read(image, result.died + 2, result.role) ||
        !pe::read(image, result.setTarget + 0x0C, role) || role != result.role) return fail("authority_offset_mismatch");
    if (!pe::read(image, result.died + 0x28, offset) || offset != result.state ||
        !pe::read(image, result.died + 0x36, offset) || offset != result.state) return fail("died_state_offset_mismatch");
    if (!pe::read(image, result.setTarget + 0x25, offset) || offset != result.target)
        return fail("set_target_reflection_offset_mismatch");

    const uint32_t scope = result.tick + profile::TickDiscoveryLimit;
    uint32_t tickTarget{}, tickState{}, jump{};
    int count = Scan(image, result.tick, scope, profile::TickTarget, any, tickTarget);
    if (count != 1 || !pe::read(image, tickTarget + 3, offset) || offset != result.target ||
        !Call(image, tickTarget + 0x12, result.weakResolve) || !Code(image, result.weakResolve, profile::WeakResolveStart))
        return fail("tick_target_or_weak_abi");
    if (!Code(image, tickTarget + 0x22, profile::TickPlayerCast) ||
        !Call(image, tickTarget + 0x22, result.playerClass) || !Code(image, result.playerClass, profile::PlayerClassStart) ||
        !HasClassName(image, result.playerClass, L"PlayerCharacter")) return fail("tick_player_class_cast");
    if (Scan(image, tickTarget, scope, profile::TickState, any, tickState) != 1 ||
        !pe::read(image, tickState + 3, offset) || offset != result.state) return fail("tick_state_offset_mismatch");
    if (Scan(image, tickState, scope, profile::TickTable, any, jump) != 1) return fail("tick_state_dispatch");

    uint32_t table{}, dying{}, dead{};
    if (!pe::read(image, jump + 3, table) || table <= jump || table - result.tick > profile::MaxTickSpan ||
        !pe::read(image, table + 16, dying) || !pe::read(image, table + 20, dead) || dying <= jump || dead <= dying ||
        dead >= table || !Code(image, dying, profile::TickDying) || !Code(image, dead, profile::TickDead))
        return fail("tick_dying_dead_cases");
    uint32_t to{}, deadWeak{}, dyingWeak{};
    if (!Call(image, dead + 0x11, to) || to != result.setTarget || !Call(image, dead + 3, deadWeak) ||
        !Call(image, dying + 3, dyingWeak) || deadWeak != dyingWeak) return fail("tick_set_target_null_call");
    bool clearCallMismatch = false;
    uint32_t lastClear{};
    const int clearCalls = Scan(image, jump, table, profile::TickClearTarget, [&](uint32_t at) {
        if (!Call(image, at + 5, to) || to != result.setTarget ||
            !pe::read(image, at + 0x0C, offset) || offset != result.role) clearCallMismatch = true;
        return true;
    }, lastClear);
    if (clearCalls != 2 || clearCallMismatch) return fail("tick_other_set_target_null_calls");

    uint32_t grip{}, release{};
    if (Scan(image, jump, dying, profile::TickGrip, any, grip) != 1 || !pe::read(image, grip + 0x24, result.held))
        return fail("tick_grab_commit");
    if (Scan(image, result.setTarget, result.setTarget + profile::SetTargetGripLimit,
        profile::ReleasedHeldCheck, any, release) != 1 || !pe::read(image, release + 0x16, offset) || offset != result.held)
        return fail("set_target_held_check_mismatch");
    uint32_t skipRelease{}, skipHeld{}, clear{};
    if (!Relative(image, release + 0x10, pe::Executable, skipRelease)) return fail("set_target_release_branch");
    const uint32_t branch = release + 0x1B;
    if (Code(image, branch, "74??")) {
        skipHeld = static_cast<uint32_t>(branch + 2 + static_cast<int8_t>(image.base[branch + 1]));
        clear = branch + 2;
    } else if (Code(image, branch, "0F84????????") && Relative(image, branch + 2, pe::Executable, skipHeld)) {
        clear = branch + 6;
    } else return fail("set_target_held_branch");
    if (skipHeld != skipRelease || !Code(image, clear, profile::ClearHeld) ||
        !pe::read(image, clear + 5, offset) || offset != result.held ||
        !Call(image, clear + 0x0A, to) || to != result.weakResolve) return fail("set_target_held_clear_mismatch");
    if (!VerifyPlayer(image, grip, result)) return fail("same_frame_paralyzer_or_player_state_abi");
    result.failed = nullptr;
    return true;
}

// Resolve a unique match for every binding group and snapshot their entry bytes.
inline bool Resolve(const Image& image, uintptr_t pointerBase, Binding& result) noexcept {
    result = {};
    const auto any = [](uint32_t) { return true; };
    const auto unique = [&](const char* pattern, const char* stage, uint32_t& value) {
        const int count = FindCode(image, pattern, any, value);
        if (count == 1) return true;
        result.failed = stage;
        result.detail = count;
        return false;
    };
    if (!unique(profile::Died, "died_pattern_count", result.died) ||
        !unique(profile::SetTarget, "set_target_pattern_count", result.setTarget) ||
        !unique(profile::Tick, "tick_pattern_count", result.tick)) return false;
    const int classCount = FindCode(image, profile::Class, [&](uint32_t at) {
        return HasClassName(image, at, L"CaveLeech");
    }, result.nativeClass);
    if (classCount != 1) { result.failed = "cave_leech_class_count"; result.detail = classCount; return false; }
    const int metadataCount = FindCaveMetadata(image, pointerBase, result);
    if (metadataCount != 1) { result.failed = "cave_leech_reflection_table_count"; result.detail = metadataCount; return false; }
    if (!Verify(image, pointerBase, result)) return false;
    const uint32_t entries[] = {result.died, result.setTarget, result.tick};
    for (size_t i = 0; i < result.originalEntries.size(); ++i) {
        auto& bytes = result.originalEntries[i];
        std::memcpy(bytes.data(), image.base + entries[i], bytes.size());
    }
    return true;
}

// Check immutable discovery snapshots and repeat the relations before enabling the detour.
inline bool Revalidate(const Image& image, uintptr_t pointerBase, Binding& result) noexcept {
    const uint32_t entries[] = {result.died, result.setTarget, result.tick};
    for (size_t i = 0; i < result.originalEntries.size(); ++i) {
        const auto& bytes = result.originalEntries[i];
        if (!pe::sectionSpan(image, entries[i], bytes.size(), pe::Executable) ||
            std::memcmp(image.base + entries[i], bytes.data(), bytes.size()) != 0) {
            result.failed = "preinstall_entry_changed";
            result.detail = static_cast<int>(i);
            return false;
        }
    }
    auto reviewed = result;
    if (!Verify(image, pointerBase, reviewed)) { result.failed = reviewed.failed; return false; }
    if (reviewed.diedExec != result.diedExec || reviewed.weakResolve != result.weakResolve || reviewed.playerClass != result.playerClass ||
        reviewed.role != result.role || reviewed.state != result.state || reviewed.target != result.target || reviewed.held != result.held ||
        reviewed.activeState != result.activeState || reviewed.queuedState != result.queuedState || reviewed.stateId != result.stateId ||
        reviewed.paralyzer != result.paralyzer) {
        result.failed = "preinstall_resolved_contract_changed";
        return false;
    }
    return true;
}
} // namespace leech
