// Inspect an on-disk game EXE with the same structural checks used by the DLL.
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <vector>

#include "LeechBindings.h"

// Map sections for RVA reads, leaving UHT pointers at their preferred image base.
bool MapImage(const wchar_t* path, std::vector<unsigned char>& mapped, uintptr_t& pointerBase) {
    std::ifstream file(std::filesystem::path(path), std::ios::binary | std::ios::ate);
    const auto length = file.tellg();
    if (length < static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) return false;
    std::vector<unsigned char> bytes(static_cast<size_t>(length));
    if (!file.seekg(0).read(reinterpret_cast<char*>(bytes.data()), length)) return false;

    leech::Image raw;
    raw.base = bytes.data();
    raw.size = bytes.size();
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!leech::pe::read(raw, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
        !leech::pe::read(raw, static_cast<size_t>(dos.e_lfanew), nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) return false;

    const size_t headers = nt.OptionalHeader.SizeOfHeaders;
    const size_t size = nt.OptionalHeader.SizeOfImage;
    if (headers > bytes.size() || headers > size || nt.FileHeader.NumberOfSections > leech::pe::MaxSections) return false;
    mapped.resize(size);
    std::memcpy(mapped.data(), bytes.data(), headers);
    const size_t sections = static_cast<size_t>(dos.e_lfanew) + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
        nt.FileHeader.SizeOfOptionalHeader;
    for (unsigned i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        if (!leech::pe::read(raw, sections + i * sizeof(section), section)) return false;
        const size_t copy = std::min(section.Misc.VirtualSize, section.SizeOfRawData);
        if (copy == 0) continue;
        if (!leech::pe::range(section.VirtualAddress, copy, mapped.size()) ||
            !leech::pe::range(section.PointerToRawData, copy, bytes.size())) return false;
        std::memcpy(mapped.data() + section.VirtualAddress, bytes.data() + section.PointerToRawData, copy);
    }
    pointerBase = nt.OptionalHeader.ImageBase;
    return true;
}

// Report what passed discovery and the individual reason for an incompatible image.
int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "Usage: verify-bindings.exe <FSD-Win64-Shipping.exe>\n");
        return 2;
    }
    std::vector<unsigned char> mapped;
    uintptr_t base{};
    leech::Image image;
    if (!MapImage(argv[1], mapped, base) || !leech::pe::openImage(mapped.data(), mapped.size(), image)) {
        std::fprintf(stderr, "binding_skipped_invalid_pe\n");
        return 2;
    }
    leech::Binding result;
    if (!leech::Resolve(image, base, result) || !leech::Revalidate(image, base, result)) {
        std::fprintf(stderr, "binding_skipped %s detail=%d\n", result.failed, result.detail);
        return 1;
    }
    std::printf("hook_compatible preinstall=pass class=%08X reflection=%08X died_exec=%08X died=%08X "
        "set_target=%08X tick=%08X weak_resolve=%08X player_class=%08X\n",
        result.nativeClass, result.classParams, result.diedExec, result.died, result.setTarget,
        result.tick, result.weakResolve, result.playerClass);
    std::printf("fields role=%X state=%X target=%X held=%X active_state=%X queued_state=%X state_id=%X paralyzer=%X\n",
        result.role, result.state, result.target, result.held, result.activeState, result.queuedState, result.stateId, result.paralyzer);
    return 0;
}
