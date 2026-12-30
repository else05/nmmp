#include "ArtifactApk.h"
#include "Arm64Syscall.h"
#include "Sha256.h"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <zlib.h>

namespace {
uint8_t *allocLarge(size_t size) {
    if (!size) return nullptr;
    void *p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? nullptr : static_cast<uint8_t *>(p);
}
void freeLarge(void *p, size_t size) {
    if (p && size) munmap(p, size);
}
uint16_t u16(const uint8_t *p) { return uint16_t(p[0]) | uint16_t(p[1]) << 8; }
uint32_t u32(const uint8_t *p) { return uint32_t(u16(p)) | uint32_t(u16(p + 2)) << 16; }
bool read(int fd, uint64_t offset, void *buffer, size_t size) {
    uint8_t *p = static_cast<uint8_t *>(buffer);
    unsigned interrupted = 0;
    while (size) {
        long n = nmmpRawPread64(fd, p, size, offset);
        if (n == -EINTR && ++interrupted <= 64) continue;
        if (n <= 0 || static_cast<size_t>(n) > size) return false;
        p += n;
        size -= n;
        offset += n;
    }
    return true;
}

// Buffered reader for sequential scans over the ZIP Central Directory.
// Reduces O(entries) pread64 syscalls to O(CD_size / 64KiB).
struct CentralReader {
    static const size_t kCapacity = 65536;
    int fd;
    uint64_t end;
    uint64_t bufStart;
    size_t bufLen;
    uint8_t *buf;

    bool init(int descriptor, uint64_t directoryEnd) {
        fd = descriptor;
        end = directoryEnd;
        bufStart = 0;
        bufLen = 0;
        buf = allocLarge(kCapacity);
        return buf != nullptr;
    }
    void destroy() {
        freeLarge(buf, kCapacity);
        buf = nullptr;
        bufLen = 0;
    }
    const uint8_t *peek(uint64_t offset, size_t size) {
        if (!buf || size > kCapacity || offset > end || size > end - offset) return nullptr;
        if (bufLen && offset >= bufStart && offset - bufStart <= bufLen
                && size <= bufLen - (offset - bufStart)) {
            return buf + (offset - bufStart);
        }
        const uint64_t available = end - offset;
        const size_t chunk = available < kCapacity ? static_cast<size_t>(available) : kCapacity;
        if (!read(fd, offset, buf, chunk)) {
            bufLen = 0;
            return nullptr;
        }
        bufStart = offset;
        bufLen = chunk;
        return buf;
    }
};

uint64_t u64(const uint8_t *p) { return uint64_t(u32(p)) | uint64_t(u32(p + 4)) << 32; }
struct Directory { uint64_t start, size; uint32_t count; };
bool resolveZip64Directory(int fd, uint64_t eocdOffset, Directory *result) {
    if (eocdOffset < 20) return false;
    uint8_t locator[20];
    if (!read(fd, eocdOffset - 20, locator, sizeof(locator))
            || u32(locator) != 0x07064b50 || u32(locator + 4) != 0 || u32(locator + 16) != 1) return false;
    const uint64_t z64Offset = u64(locator + 8);
    if (z64Offset > eocdOffset - 20 || eocdOffset - 20 - z64Offset < 56) return false;
    uint8_t z64[56];
    if (!read(fd, z64Offset, z64, sizeof(z64)) || u32(z64) != 0x06064b50) return false;
    const uint64_t recordSize = u64(z64 + 4);
    if (recordSize < 44 || recordSize > eocdOffset - 20 - z64Offset - 12) return false;
    if (u32(z64 + 16) != 0 || u32(z64 + 20) != 0) return false;
    const uint64_t diskEntries = u64(z64 + 24);
    const uint64_t totalEntries = u64(z64 + 32);
    const uint64_t cdSize = u64(z64 + 40);
    const uint64_t cdOffset = u64(z64 + 48);
    if (diskEntries != totalEntries || !totalEntries || totalEntries > 1000000u
            || !cdSize || cdSize > 64u * 1024 * 1024 || cdOffset > z64Offset
            || cdSize != z64Offset - cdOffset) return false;
    result->start = cdOffset;
    result->size = cdSize;
    result->count = static_cast<uint32_t>(totalEntries);
    return true;
}
bool directory(int fd, uint64_t size, Directory *result) {
    if (size < 22) return false;
    const size_t length = size < 65557 ? static_cast<size_t>(size) : 65557;
    auto *tail = allocLarge(length);
    if (!tail) return false;
    if (!read(fd, size - length, tail, length)) { freeLarge(tail, length); return false; }
    unsigned found = 0;
    for (size_t i = length - 22;; --i) {
        const uint8_t *p = tail + i;
        if (u32(p) == 0x06054b50 && i + 22 + u16(p + 20) == length) {
            const uint64_t eocdOffset = size - length + i;
            const bool zip64 = u16(p + 10) == UINT16_MAX || u32(p + 12) == UINT32_MAX || u32(p + 16) == UINT32_MAX;
            if (zip64) {
                Directory candidate = {};
                if (resolveZip64Directory(fd, eocdOffset, &candidate)) {
                    *result = candidate;
                    ++found;
                }
            } else if (!u16(p + 4) && !u16(p + 6) && u16(p + 8) == u16(p + 10)
                    && uint64_t(u32(p + 12)) + u32(p + 16) == eocdOffset) {
                result->start = u32(p + 16);
                result->size = u32(p + 12);
                result->count = u16(p + 10);
                ++found;
            }
        }
        if (!i) break;
    }
    freeLarge(tail, length);
    return found == 1 && result->count && result->size <= 64u * 1024 * 1024;
}

bool validateExtrasBytes(const uint8_t *data, uint16_t size, bool localAlignment) {
    size_t offset = 0;
    while (size) {
        if (size < 4) {
            // zipflinger pads local headers with 1..3 zero bytes for align(4).
            // Accept only this bounded padding; central extras remain strict.
            if (!localAlignment) return false;
            for (uint16_t i = 0; i < size; ++i) if (data[offset + i]) return false;
            return true;
        }
        const uint16_t tag = u16(data + offset);
        const uint16_t length = u16(data + offset + 2);
        if (tag == 1 || length > size - 4) return false; // ZIP64 unsupported
        size -= 4 + length;
        offset += 4 + length;
    }
    return true;
}

bool extrasCentral(CentralReader &reader, uint64_t offset, uint16_t size) {
    if (!size) return true;
    const uint8_t *p = reader.peek(offset, size);
    if (!p) return false;
    return validateExtrasBytes(p, size, false);
}

bool extrasLocal(int fd, uint64_t offset, uint16_t size) {
    if (!size) return true;
    if (size <= 256) {
        uint8_t stackBuf[256];
        return read(fd, offset, stackBuf, size) && validateExtrasBytes(stackBuf, size, true);
    }
    auto *heapBuf = static_cast<uint8_t *>(std::malloc(size));
    if (!heapBuf) return false;
    const bool ok = read(fd, offset, heapBuf, size) && validateExtrasBytes(heapBuf, size, true);
    std::free(heapBuf);
    return ok;
}

bool dex(const uint8_t *name, size_t size) {
    if (size < 11 || std::memcmp(name, "classes", 7) || std::memcmp(name + size - 4, ".dex", 4)) return false;
    for (size_t i = 7; i < size - 4; ++i) if (name[i] < '0' || name[i] > '9') return false;
    return true;
}
size_t lookup(const NmmpArtifactEntry *entries, size_t count, const uint8_t *name, size_t size) {
    size_t begin = 0, end = count;
    while (begin < end) {
        const size_t middle = begin + (end - begin) / 2;
        const NmmpArtifactEntry &entry = entries[middle];
        const size_t common = entry.name_size < size ? entry.name_size : size;
        int order = std::memcmp(entry.name, name, common);
        if (!order) order = entry.name_size < size ? -1 : entry.name_size > size ? 1 : 0;
        if (!order) return middle;
        if (order < 0) begin = middle + 1; else end = middle;
    }
    return count;
}

static const size_t kContentChunkBytes = 65536u;

bool content(int fd, uint64_t offset, uint32_t compressed, uint16_t method,
             uint32_t expected_crc, const NmmpArtifactEntry &entry,
             uint8_t *ioScratch, uint8_t *copy = nullptr) {
    uint8_t *input = ioScratch;
    uint8_t *output = ioScratch + kContentChunkBytes;
    const size_t inputCap = kContentChunkBytes;
    const size_t outputCap = kContentChunkBytes;
    NmmpSha256Context hash;
    nmmpSha256Init(&hash);
    uLong crc = crc32(0, Z_NULL, 0);
    uint64_t total = 0;
    z_stream stream = {};
    if (method == 8 && inflateInit2(&stream, -MAX_WBITS) != Z_OK) return false;
    bool ok = true, ended = method == 0;
    uint32_t remaining = compressed;
    while (remaining || (method == 8 && !ended)) {
        if (method == 0 || !stream.avail_in) {
            const size_t amount = remaining < inputCap ? remaining : inputCap;
            if (amount && !read(fd, offset, input, amount)) { ok = false; break; }
            offset += amount;
            remaining -= amount;
            stream.next_in = input;
            stream.avail_in = static_cast<uInt>(amount);
        }
        size_t produced;
        const uint8_t *bytes;
        if (method == 0) {
            produced = stream.avail_in;
            bytes = input;
        } else {
            stream.next_out = output;
            stream.avail_out = static_cast<uInt>(outputCap);
            const uInt before = stream.avail_in;
            const int status = inflate(&stream, Z_NO_FLUSH);
            produced = outputCap - stream.avail_out;
            bytes = output;
            ended = status == Z_STREAM_END;
            if ((status != Z_OK && !ended) || (!ended && !produced && before == stream.avail_in)) { ok = false; break; }
        }
        if (produced > entry.size - total) { ok = false; break; }
        if (copy) std::memcpy(copy + total, bytes, produced);
        total += produced;
        nmmpSha256Update(&hash, bytes, produced);
        crc = crc32(crc, bytes, static_cast<uInt>(produced));
        if (method == 8 && ended) { if (remaining || stream.avail_in) ok = false; break; }
    }
    if (method == 8) inflateEnd(&stream);
    if (!ok || !ended || total != entry.size || crc != expected_crc) return false;
    uint8_t digest[32], difference = 0;
    nmmpSha256Final(&hash, digest);
    for (size_t i = 0; i < 32; ++i) difference |= digest[i] ^ entry.sha256[i];
    return difference == 0;
}

struct Range { uint64_t start, end; };
bool verify(int fd, const Directory &directory, const NmmpArtifactEntry *entries, size_t count,
            bool requireDexSet, size_t captureIndex, uint8_t **capturedOut, uint8_t *directCopy) {
    if (directCopy && count != 1) return false;
    Range ranges[NMMP_ARTIFACT_MAX_ENTRIES] = {};
    uint8_t name[NMMP_ARTIFACT_MAX_NAME], local_name[NMMP_ARTIFACT_MAX_NAME];
    size_t found = 0;
    const uint64_t end = directory.start + directory.size;
    CentralReader reader = {};
    if (!reader.init(fd, end)) return false;
    auto *ioScratch = allocLarge(kContentChunkBytes * 2u);
    if (!ioScratch) {
        reader.destroy();
        return false;
    }
    uint8_t *captured = nullptr;
    size_t capturedSize = 0;
    uint64_t position = directory.start;
    bool ok = true;
    for (uint32_t i = 0; i < directory.count; ++i) {
        const uint8_t *centralPtr = end - position >= 46 ? reader.peek(position, 46) : nullptr;
        if (!centralPtr || u32(centralPtr) != 0x02014b50) { ok = false; break; }
        uint8_t central[46];
        std::memcpy(central, centralPtr, sizeof(central));
        const uint16_t length = u16(central + 28), extra = u16(central + 30), comment = u16(central + 32);
        const uint64_t next = position + sizeof(central) + length + extra + comment;
        if (next > end || !length || u16(central + 34)) { ok = false; break; }
        if (length > sizeof(name)) {
            // Unrelated resource/asset entries with long paths cannot match any
            // inventory target or classesN.dex; skip them without failing startup.
            position = next;
            continue;
        }
        const uint8_t *namePtr = reader.peek(position + sizeof(central), length);
        if (!namePtr || std::memchr(namePtr, 0, length)) { ok = false; break; }
        std::memcpy(name, namePtr, length);
        const uint64_t extraPos = position + sizeof(central) + length;
        position = next;
        const size_t index = lookup(entries, count, name, length);
        if (index == count) {
            if (requireDexSet && dex(name, length)) { ok = false; break; }
            continue;
        }
        if (u32(central + 20) == UINT32_MAX || u32(central + 24) == UINT32_MAX
                || u32(central + 42) == UINT32_MAX
                || !extrasCentral(reader, extraPos, extra)) { ok = false; break; }
        if (ranges[index].end) { ok = false; break; }
        const NmmpArtifactEntry &entry = entries[index];
        const uint16_t flags = u16(central + 8), method = u16(central + 10);
        const uint32_t crc = u32(central + 16), compressed = u32(central + 20), size = u32(central + 24);
        const uint64_t start = u32(central + 42);
        if ((flags & ~0x080eu) || (method != 0 && method != 8) || entry.size != size
                || compressed > NMMP_ARTIFACT_MAX_ENTRY_BYTES + 1024 * 1024
                || (method == 0 && compressed != size) || start > directory.start || directory.start - start < 30) {
            ok = false; break;
        }
        uint8_t local[30];
        if (!read(fd, start, local, sizeof(local)) || u32(local) != 0x04034b50
                || u16(local + 6) != flags || u16(local + 8) != method || u16(local + 26) != length) {
            ok = false; break;
        }
        const uint16_t local_extra = u16(local + 28);
        const uint64_t data = start + 30 + length + local_extra, data_end = data + compressed;
        if (data_end > directory.start || !read(fd, start + 30, local_name, length)
                || std::memcmp(name, local_name, length)
                || !extrasLocal(fd, start + 30 + length, local_extra)) {
            ok = false; break;
        }
        const uint32_t expected[] = {crc, compressed, size};
        bool localFieldsOk = true;
        for (size_t field = 0; field < 3; ++field) {
            uint32_t value = u32(local + 14 + field * 4);
            if (value != expected[field] && (!(flags & 8) || value != 0)) localFieldsOk = false;
        }
        if (!localFieldsOk) { ok = false; break; }
        uint64_t range_end = data_end;
        if (flags & 8) {
            uint8_t descriptor[16];
            if (directory.start - data_end < 12 || !read(fd, data_end, descriptor, 12)) { ok = false; break; }
            const size_t skip = u32(descriptor) == 0x08074b50 ? 4 : 0;
            if (skip && (directory.start - data_end < 16 || !read(fd, data_end + 12, descriptor + 12, 4))) {
                ok = false; break;
            }
            bool descOk = true;
            for (size_t field = 0; field < 3; ++field)
                if (u32(descriptor + skip + field * 4) != expected[field]) descOk = false;
            if (!descOk) { ok = false; break; }
            range_end += 12 + skip;
        }
        bool overlapDetected = false;
        for (size_t previous = 0; previous < count; ++previous) {
            if (ranges[previous].end && start < ranges[previous].end && ranges[previous].start < range_end) {
                overlapDetected = true;
                break;
            }
        }
        if (overlapDetected) { ok = false; break; }
        ranges[index] = {start, range_end};
        uint8_t *copyTarget = directCopy;
        if (!copyTarget && capturedOut && index == captureIndex) {
            if (entry.size > 64u * 1024 * 1024) { ok = false; break; }
            capturedSize = static_cast<size_t>(entry.size);
            captured = allocLarge(capturedSize);
            if (!captured) { ok = false; break; }
            copyTarget = captured;
        }
        if (!content(fd, data, compressed, method, crc, entry, ioScratch, copyTarget)) { ok = false; break; }
        ++found;
    }
    freeLarge(ioScratch, kContentChunkBytes * 2u);
    reader.destroy();
    if (!ok || position != end || found != count || (capturedOut && captureIndex < count && !captured)) {
        freeLarge(captured, capturedSize);
        return false;
    }
    if (capturedOut) *capturedOut = captured;
    return true;
}
}

void nmmpFreeArtifactBuffer(void *data, size_t size) {
    freeLarge(data, size);
}

bool nmmpVerifyArtifactApkCapture(int fd, const NmmpArtifactEntry *entries, size_t count,
                                  size_t captureIndex, uint8_t **capturedImage) {
    if (capturedImage) *capturedImage = nullptr;
    if (fd < 0 || !entries || !count || count > NMMP_ARTIFACT_MAX_ENTRIES) return false;
    if (capturedImage && captureIndex >= count) return false;
    uint64_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!entries[i].name || !entries[i].name_size || entries[i].name_size > NMMP_ARTIFACT_MAX_NAME
                || !entries[i].sha256 || !entries[i].size || entries[i].size > NMMP_ARTIFACT_MAX_ENTRY_BYTES
                || entries[i].size > NMMP_ARTIFACT_MAX_TOTAL_BYTES - total) return false;
        total += entries[i].size;
    }
    struct stat before = {}, after = {};
    Directory central = {};
    uint8_t *captured = nullptr;
    const size_t capturedSize = (capturedImage && captureIndex < count)
            ? static_cast<size_t>(entries[captureIndex].size) : 0;
    if (nmmpRawFstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 0
            || !directory(fd, static_cast<uint64_t>(before.st_size), &central)
            || !verify(fd, central, entries, count, true, captureIndex,
                       capturedImage ? &captured : nullptr, nullptr)
            || nmmpRawFstat(fd, &after)) {
        freeLarge(captured, capturedSize);
        return false;
    }
    const bool stable = before.st_dev == after.st_dev && before.st_ino == after.st_ino
            && before.st_size == after.st_size
            && before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec
            && before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
    if (!stable) {
        freeLarge(captured, capturedSize);
        return false;
    }
    if (capturedImage) *capturedImage = captured;
    return true;
}

bool nmmpVerifyArtifactApk(int fd, const NmmpArtifactEntry *entries, size_t count) {
    return nmmpVerifyArtifactApkCapture(fd, entries, count, count, nullptr);
}

bool nmmpReadArtifactImage(int fd, const NmmpArtifactEntry *entry, uint8_t **image) {
    if (!image) return false;
    *image = nullptr;
    if (fd < 0 || !entry || !entry->name || !entry->name_size || entry->name_size > NMMP_ARTIFACT_MAX_NAME
            || !entry->sha256 || !entry->size || entry->size > 64u * 1024 * 1024) return false;
    struct stat status = {};
    Directory central = {};
    if (nmmpRawFstat(fd, &status) || !S_ISREG(status.st_mode) || status.st_size < 0
            || !directory(fd, static_cast<uint64_t>(status.st_size), &central)) return false;
    const size_t imageSize = static_cast<size_t>(entry->size);
    auto *bytes = allocLarge(imageSize);
    if (!bytes) return false;
    if (!verify(fd, central, entry, 1, false, 1, nullptr, bytes)) { freeLarge(bytes, imageSize); return false; }
    *image = bytes;
    return true;
}

bool nmmpReadArtifactEnvelope(int fd, uint8_t **envelope, size_t *size) {
    if (!envelope || !size) return false;
    *envelope = nullptr;
    *size = 0;
    struct stat status = {};
    Directory central = {};
    if (fd < 0 || nmmpRawFstat(fd, &status) || !S_ISREG(status.st_mode) || status.st_size < 0
            || !directory(fd, static_cast<uint64_t>(status.st_size), &central)) return false;
    const uint8_t name[] = NMMP_ARTIFACT_APK_ENTRY;
    const size_t targetLen = sizeof(name) - 1;
    const uint64_t end = central.start + central.size;
    CentralReader reader = {};
    if (!reader.init(fd, end)) return false;
    uint64_t position = central.start;
    uint64_t dataOffset = 0;
    uint32_t length = 0;
    uint32_t expectedCrc = 0;
    bool ok = true;
    for (unsigned i = 0; i < central.count; ++i) {
        const uint8_t *headerPtr = end - position >= 46 ? reader.peek(position, 46) : nullptr;
        if (!headerPtr || u32(headerPtr) != 0x02014b50) { ok = false; break; }
        uint8_t header[46];
        std::memcpy(header, headerPtr, sizeof(header));
        const uint16_t name_size = u16(header + 28), extra = u16(header + 30), comment = u16(header + 32);
        const uint64_t next = position + 46 + name_size + extra + comment;
        if (next > end || !name_size || u16(header + 34)) { ok = false; break; }
        if (name_size == targetLen) {
            const uint8_t *candidate = reader.peek(position + 46, targetLen);
            if (!candidate) { ok = false; break; }
            if (!std::memcmp(candidate, name, targetLen)) {
                const uint16_t flags = u16(header + 8), method = u16(header + 10);
                const uint32_t crc = u32(header + 16), compressed = u32(header + 20), uncompressed = u32(header + 24);
                const uint64_t start = u32(header + 42);
                if (length || method != 0 || (flags & ~0x080eu)
                        || compressed == UINT32_MAX || uncompressed == UINT32_MAX || start == UINT32_MAX
                        || !extrasCentral(reader, position + 46 + targetLen, extra)
                        || uncompressed < 80 || uncompressed > NMMP_ARTIFACT_MAX_BODY + 80u
                        || compressed != uncompressed || start > central.start || central.start - start < 30) {
                    ok = false; break;
                }
                uint8_t local[30], localName[sizeof(name)];
                if (!read(fd, start, local, sizeof(local)) || u32(local) != 0x04034b50
                        || u16(local + 6) != flags || u16(local + 8) != method
                        || u16(local + 26) != targetLen) {
                    ok = false; break;
                }
                const uint16_t localExtra = u16(local + 28);
                const uint64_t data = start + 30 + targetLen + localExtra;
                const uint64_t dataEnd = data + compressed;
                if (dataEnd > central.start || !read(fd, start + 30, localName, targetLen)
                        || std::memcmp(localName, name, targetLen)
                        || !extrasLocal(fd, start + 30 + targetLen, localExtra)) {
                    ok = false; break;
                }
                const uint32_t expected[] = {crc, compressed, uncompressed};
                bool localFieldsOk = true;
                for (size_t field = 0; field < 3; ++field) {
                    uint32_t value = u32(local + 14 + field * 4);
                    if (value != expected[field] && (!(flags & 8) || value != 0)) localFieldsOk = false;
                }
                if (!localFieldsOk) { ok = false; break; }
                if (flags & 8) {
                    uint8_t descriptor[16];
                    if (central.start - dataEnd < 12 || !read(fd, dataEnd, descriptor, 12)) { ok = false; break; }
                    const size_t skip = u32(descriptor) == 0x08074b50 ? 4 : 0;
                    if (skip && (central.start - dataEnd < 16 || !read(fd, dataEnd + 12, descriptor + 12, 4))) {
                        ok = false; break;
                    }
                    bool descOk = true;
                    for (size_t field = 0; field < 3; ++field)
                        if (u32(descriptor + skip + field * 4) != expected[field]) descOk = false;
                    if (!descOk) { ok = false; break; }
                }
                dataOffset = data;
                length = uncompressed;
                expectedCrc = crc;
            }
        }
        position = next;
    }
    reader.destroy();
    if (!ok || position != end || !length) return false;
    auto *bytes = static_cast<uint8_t *>(std::malloc(length));
    if (!bytes) return false;
    const bool valid = read(fd, dataOffset, bytes, length)
            && crc32(0, bytes, length) == expectedCrc;
    if (!valid) { std::free(bytes); return false; }
    *envelope = bytes;
    *size = length;
    return true;
}
