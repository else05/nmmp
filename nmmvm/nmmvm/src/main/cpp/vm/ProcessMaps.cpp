#include "ProcessMaps.h"
#include "Arm64Syscall.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace {
inline bool parseHex(const char *&p, const char *end, uint64_t limit, uint64_t *value) {
    const char *first = p;
    uint64_t result = 0;
    const uint64_t maxBeforeShift = limit >> 4u;
    while (p < end) {
        const unsigned c = static_cast<unsigned char>(*p);
        unsigned digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10u;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10u;
        else break;
        if (result > maxBeforeShift) return false;
        result = (result << 4u) | digit;
        ++p;
    }
    *value = result;
    return p != first;
}
inline bool parseDec(const char *&p, const char *end, uint64_t *value) {
    const char *first = p;
    uint64_t result = 0;
    static constexpr uint64_t kMaxDiv10 = UINT64_MAX / 10u;
    static constexpr uint64_t kMaxMod10 = UINT64_MAX % 10u;
    while (p < end) {
        const unsigned c = static_cast<unsigned char>(*p);
        if (c < '0' || c > '9') break;
        const unsigned digit = c - '0';
        if (result > kMaxDiv10 || (result == kMaxDiv10 && digit > kMaxMod10)) return false;
        result = result * 10u + digit;
        ++p;
    }
    *value = result;
    return p != first;
}
inline bool spaces(const char *&p, const char *end) {
    if (p >= end || (*p != ' ' && *p != '\t')) return false;
    do { ++p; } while (p < end && (*p == ' ' || *p == '\t'));
    return true;
}
NmmpMapsStatus append(NmmpMapsSnapshot *snapshot, const char *line, size_t lineLen,
                      uint32_t *emptyNameOff, uint32_t *lastNameOff, size_t *lastNameLen) {
    if (std::memchr(line, '\0', lineLen) != nullptr) return NMMP_MAPS_INVALID;
    if (snapshot->count == sizeof(snapshot->entries) / sizeof(snapshot->entries[0])) return NMMP_MAPS_LIMIT;
    const char *p = line;
    const char *const end = line + lineLen;
    uint64_t start, rangeEnd, offset, major, minor, inode;
    if (!parseHex(p, end, UINTPTR_MAX, &start) || p >= end || *p++ != '-'
            || !parseHex(p, end, UINTPTR_MAX, &rangeEnd) || start >= rangeEnd || !spaces(p, end)) {
        return NMMP_MAPS_INVALID;
    }
    if (static_cast<size_t>(end - p) < 4u
            || (p[0] != 'r' && p[0] != '-') || (p[1] != 'w' && p[1] != '-')
            || (p[2] != 'x' && p[2] != '-') || (p[3] != 'p' && p[3] != 's')) return NMMP_MAPS_INVALID;
    const uint32_t permissions = (p[0] == 'r' ? NMMP_MAP_READ : 0) | (p[1] == 'w' ? NMMP_MAP_WRITE : 0)
            | (p[2] == 'x' ? NMMP_MAP_EXEC : 0) | (p[3] == 'p' ? NMMP_MAP_PRIVATE : 0);
    p += 4;
    if (!spaces(p, end) || !parseHex(p, end, UINT64_MAX, &offset) || !spaces(p, end)
            || !parseHex(p, end, UINT32_MAX, &major) || p >= end || *p++ != ':'
            || !parseHex(p, end, UINT32_MAX, &minor) || !spaces(p, end)
            || !parseDec(p, end, &inode)) return NMMP_MAPS_INVALID;
    if (p < end && !spaces(p, end)) return NMMP_MAPS_INVALID;
    if (snapshot->count && start < snapshot->entries[snapshot->count - 1].end) return NMMP_MAPS_INVALID;
    const size_t nameLen = static_cast<size_t>(end - p);
    uint32_t nameOffset;
    if (nameLen == 0) {
        if (*emptyNameOff != UINT32_MAX) {
            nameOffset = *emptyNameOff;
        } else {
            if (1u > sizeof(snapshot->names) - snapshot->namesSize) return NMMP_MAPS_LIMIT;
            nameOffset = static_cast<uint32_t>(snapshot->namesSize);
            snapshot->names[snapshot->namesSize++] = '\0';
            *emptyNameOff = nameOffset;
        }
    } else if (*lastNameLen == nameLen
            && !std::memcmp(snapshot->names + *lastNameOff, p, nameLen)) {
        nameOffset = *lastNameOff;
    } else {
        const size_t length = nameLen + 1u;
        if (length > sizeof(snapshot->names) - snapshot->namesSize) return NMMP_MAPS_LIMIT;
        nameOffset = static_cast<uint32_t>(snapshot->namesSize);
        std::memcpy(snapshot->names + snapshot->namesSize, p, nameLen);
        snapshot->names[snapshot->namesSize + nameLen] = '\0';
        snapshot->namesSize += length;
        *lastNameOff = nameOffset;
        *lastNameLen = nameLen;
    }
    NmmpMapEntry &entry = snapshot->entries[snapshot->count++];
    entry = {static_cast<uintptr_t>(start), static_cast<uintptr_t>(rangeEnd), offset, inode,
             static_cast<uint32_t>(major), static_cast<uint32_t>(minor), permissions,
             nameOffset};
    return NMMP_MAPS_COMPLETE;
}
long readFd(void *context, void *buffer, size_t size) {
    return nmmpRawRead(*static_cast<int *>(context), buffer, size);
}
}

void nmmpParseMaps(NmmpMapsSnapshot *snapshot, NmmpMapsRead read, void *context) {
    if (!snapshot) return;
    snapshot->count = snapshot->namesSize = 0;
    snapshot->status = NMMP_MAPS_INVALID;
    if (!read) return;
    char buffer[16384], line[4096];
    size_t used = 0, total = 0;
    unsigned interruptions = 0;
    uint32_t emptyNameOff = UINT32_MAX;
    uint32_t lastNameOff = 0;
    size_t lastNameLen = 0;
    for (;;) {
        const long count = read(context, buffer, sizeof(buffer));
        if (count == -EINTR && ++interruptions <= 64) continue;
        if (count < 0 || static_cast<size_t>(count) > sizeof(buffer)) {
            snapshot->status = NMMP_MAPS_IO_ERROR;
            return;
        }
        if (!count) {
            // proc maps emits complete newline-terminated records. A trailing
            // partial line is not a valid clean observation.
            snapshot->status = used || !snapshot->count ? NMMP_MAPS_INVALID : NMMP_MAPS_COMPLETE;
            return;
        }
        total += static_cast<size_t>(count);
        if (total > 2U * 1024U * 1024U) { snapshot->status = NMMP_MAPS_LIMIT; return; }
        const char *cur = buffer;
        const char *const end = buffer + count;
        while (cur < end) {
            const char *nl = static_cast<const char *>(std::memchr(cur, '\n', static_cast<size_t>(end - cur)));
            if (nl) {
                const size_t seg = static_cast<size_t>(nl - cur);
                if (used == 0) {
                    if (seg >= sizeof(line)) {
                        if (std::memchr(cur, '\0', seg) != nullptr) { snapshot->status = NMMP_MAPS_INVALID; return; }
                        snapshot->status = NMMP_MAPS_LIMIT;
                        return;
                    }
                    snapshot->status = append(snapshot, cur, seg, &emptyNameOff, &lastNameOff, &lastNameLen);
                } else {
                    if (seg > sizeof(line) - 1u - used) {
                        if (std::memchr(cur, '\0', seg) != nullptr) { snapshot->status = NMMP_MAPS_INVALID; return; }
                        snapshot->status = NMMP_MAPS_LIMIT;
                        return;
                    }
                    if (seg) std::memcpy(line + used, cur, seg);
                    snapshot->status = append(snapshot, line, used + seg, &emptyNameOff, &lastNameOff, &lastNameLen);
                    used = 0;
                }
                if (snapshot->status != NMMP_MAPS_COMPLETE) return;
                cur = nl + 1;
            } else {
                const size_t seg = static_cast<size_t>(end - cur);
                if (std::memchr(cur, '\0', seg) != nullptr) { snapshot->status = NMMP_MAPS_INVALID; return; }
                if (seg > sizeof(line) - 1u - used) { snapshot->status = NMMP_MAPS_LIMIT; return; }
                std::memcpy(line + used, cur, seg);
                used += seg;
                break;
            }
        }
    }
}

void nmmpReadProcessMaps(NmmpMapsSnapshot *snapshot) {
    if (!snapshot) return;
    // XOR 0x5a: "/proc/self/maps"
    static const volatile uint8_t kMapsPath[] = {
            0x75,0x2a,0x28,0x35,0x39,0x75,0x29,0x3f,0x36,0x3c,0x75,0x37,0x3b,0x2a,0x29
    };
    char mapsPath[sizeof(kMapsPath) + 1];
    for (size_t i = 0; i < sizeof(kMapsPath); ++i) mapsPath[i] = static_cast<char>(kMapsPath[i] ^ 0x5a);
    mapsPath[sizeof(kMapsPath)] = '\0';
    const long descriptor = nmmpRawOpenAt(AT_FDCWD, mapsPath, O_RDONLY | O_CLOEXEC, 0);
    std::memset(mapsPath, 0, sizeof(mapsPath));
    if (descriptor < 0) {
        snapshot->count = snapshot->namesSize = 0;
        snapshot->status = NMMP_MAPS_IO_ERROR;
        return;
    }
    int fd = static_cast<int>(descriptor);
    nmmpParseMaps(snapshot, readFd, &fd);
    nmmpRawClose(fd);
}

const NmmpMapEntry *nmmpFindMapping(const NmmpMapsSnapshot *snapshot, uintptr_t address) {
    if (!snapshot || snapshot->status != NMMP_MAPS_COMPLETE) return nullptr;
    size_t low = 0, high = snapshot->count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        const NmmpMapEntry *entry = snapshot->entries + middle;
        if (address < entry->start) high = middle;
        else if (address >= entry->end) low = middle + 1;
        else return entry;
    }
    return nullptr;
}

const char *nmmpMappingName(const NmmpMapsSnapshot *snapshot, const NmmpMapEntry *entry) {
    if (!snapshot || !entry || snapshot->status != NMMP_MAPS_COMPLETE
            || entry->nameOffset >= snapshot->namesSize) return nullptr;
    return snapshot->names + entry->nameOffset;
}
