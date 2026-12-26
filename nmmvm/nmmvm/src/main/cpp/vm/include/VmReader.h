#ifndef NMMP_VM_READER_H
#define NMMP_VM_READER_H

#include <stdint.h>
#include <stddef.h>
#include "VmReaderFormats.h"

// All positions are offsets, never pointers into executable instructions.
class VmReader {
public:
    VmReader(const uint8_t *code, uint32_t codeBytes,
             const uint8_t *tries = nullptr, uint32_t triesBytes = 0)
            : code_(code), codeBytes_(codeBytes), tries_(tries),
              triesBytes_(triesBytes), failed_(false) {}

    VmReader(const uint8_t *code, uint32_t codeBytes, const uint8_t *tries,
             uint32_t triesBytes, const uint8_t *boundaries, uint64_t seed,
             const uint8_t *row = nullptr)
            : VmReader(code, codeBytes, tries, triesBytes) {
        boundaries_ = boundaries; seed_ = seed; row_ = row;
    }
    VmReader(const VmReader &) = delete;
    VmReader &operator=(const VmReader &) = delete;
    ~VmReader() {
        for (unsigned domain = 0; domain < CACHE_DOMAIN_COUNT; ++domain) {
            uint16_t valid = cacheValid_[domain];
            if (!valid) continue;
            volatile uint64_t *wipe = cache_[domain];
            while (valid) {
                const unsigned slot = static_cast<unsigned>(__builtin_ctz(valid));
                wipe[slot] = 0;
                valid &= static_cast<uint16_t>(valid - 1);
            }
            cacheValid_[domain] = 0;
        }
        volatile uint64_t *seed = &seed_; *seed = 0;
    }

    bool failed() const { return failed_; }
    void fail() { failed_ = true; }
    uint32_t codeUnits() const { return codeBytes_ / 2; }
    uint32_t triesBytes() const { return triesBytes_; }
    bool range(uint64_t offset, uint64_t size, uint64_t length) {
        if (offset > length || size > length - offset) { fail(); return false; }
        return true;
    }
    bool target(int64_t pc) {
        if (pc < 0 || uint64_t(pc) >= codeUnits()
                || (boundaries_ && kind(uint32_t(pc)) != NMMP_READER_FETCH)) { fail(); return false; }
        return true;
    }
    bool fetchAt(int64_t pc, uint16_t *out) {
        if (pc < 0 || uint64_t(pc) >= codeUnits() || !code_
                || (boundaries_ && kind(uint32_t(pc)) != NMMP_READER_FETCH)) { fail(); return false; }
        const uint16_t result = wordChecked(uint32_t(pc), NMMP_READER_FETCH);
        *out = row_ ? uint16_t((result & 0xff00u) | row_[result & 255u]) : result;
        return true;
    }
    uint16_t instruction(int64_t pc) {
        uint16_t result = 0;
        return fetchAt(pc, &result) ? result : 0;
    }
    uint16_t operand(uint32_t pc, uint32_t delta) {
        if (boundaries_) {
            if (!delta || delta > 4 || uint64_t(pc) + delta >= codeUnits() || !code_) { fail(); return 0; }
            if (delta == 1) {
                const unsigned domain = kind(pc + 1);
                if (domain != NMMP_READER_OPERAND && domain != NMMP_READER_WIDE) { fail(); return 0; }
                return wordChecked(pc + 1, domain);
            }
            unsigned targetDomain = 0;
            for (uint32_t i = 1; i <= delta; ++i) {
                const unsigned domain = kind(pc + i);
                if (domain != NMMP_READER_OPERAND && domain != NMMP_READER_WIDE) { fail(); return 0; }
                targetDomain = domain;
            }
            return wordChecked(pc + delta, targetDomain);
        }
        return word(uint64_t(pc) + delta, NMMP_READER_OPERAND);
    }
    uint16_t payload16(int64_t pc) {
        if (boundaries_ && (pc < 0 || uint64_t(pc) >= codeUnits()
                || kind(uint32_t(pc)) != NMMP_READER_PAYLOAD)) { fail(); return 0; }
        return word(pc, NMMP_READER_PAYLOAD);
    }
    uint32_t payload32(int64_t pc) {
        if (!payloadRange(pc, 4)) return 0;
        uint32_t low = payload16(pc);
        return low | (uint32_t(payload16(pc + 1)) << 16);
    }
    uint8_t payloadByte(uint64_t offset) {
        if (!code_ || !range(offset, 1, codeBytes_)) { fail(); return 0; }
        if (boundaries_ && kind(uint32_t(offset / 2)) != NMMP_READER_PAYLOAD) { fail(); return 0; }
        return decode(code_[offset], uint32_t(offset), NMMP_READER_PAYLOAD);
    }
    bool payloadBytes(uint64_t offset, uint8_t *dst, size_t count) {
        if (!count) return true;
        if (!code_ || !dst || !range(offset, count, codeBytes_)) { fail(); return false; }
        if (!boundaries_) {
            for (size_t i = 0; i < count; ++i) dst[i] = code_[offset + i];
            return true;
        }
        const uint32_t firstUnit = uint32_t(offset / 2);
        const uint32_t lastUnit = uint32_t((offset + count - 1) / 2);
        for (uint32_t u = firstUnit; u <= lastUnit; ++u) {
            if (kind(u) != NMMP_READER_PAYLOAD) { fail(); return false; }
        }
        size_t i = 0;
        while (i < count) {
            const uint32_t pos = uint32_t(offset + i);
            const uint64_t ks = keyBlock(pos, NMMP_READER_PAYLOAD);
            for (unsigned lane = pos & 7u; lane < 8u && i < count; ++lane, ++i) {
                dst[i] = code_[offset + i] ^ uint8_t(ks >> (lane * 8u));
            }
        }
        return true;
    }
    bool payloadRange(int64_t pc, uint64_t bytes) {
        if (pc < 0) { fail(); return false; }
        return range(uint64_t(pc) * 2, bytes, codeBytes_);
    }
    uint8_t tryByte(uint64_t offset) {
        if (!tries_ || !range(offset, 1, triesBytes_)) { fail(); return 0; }
        return decode(tries_[offset], uint32_t(offset), NMMP_READER_TRIES);
    }
    uint16_t try16(uint64_t offset) {
        uint16_t low = tryByte(offset);
        return low | (uint16_t(tryByte(offset + 1)) << 8);
    }
    uint32_t try32(uint64_t offset) {
        uint32_t low = try16(offset);
        return low | (uint32_t(try16(offset + 2)) << 16);
    }
    uint32_t uleb(uint32_t &cursor) { return leb(cursor, false); }
    int32_t sleb(uint32_t &cursor) { return int32_t(leb(cursor, true)); }
#if defined(NMMP_VM_READER_TEST)
    uint32_t cacheMisses() const { return cacheMisses_; }
#endif

private:
    static const unsigned CACHE_DOMAIN_COUNT = NMMP_READER_TRIES;
    static const unsigned CACHE_SLOTS = 16;

    unsigned kind(uint32_t pc) const { return (boundaries_[pc / 2] >> ((pc & 1) * 4)) & 15; }
    static uint64_t mix(uint64_t x) {
        x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
        return x ^ (x >> 31);
    }
    uint64_t keyBlock(uint32_t pos, uint32_t domain) {
        const unsigned cacheDomain = domain - NMMP_READER_FETCH;
        const uint32_t block = pos >> 3;
        const unsigned slot = block & (CACHE_SLOTS - 1);
        const uint32_t tag = block >> 4;
        const uint16_t bit = static_cast<uint16_t>(1u << slot);
        if (!(cacheValid_[cacheDomain] & bit) || cacheTag_[cacheDomain][slot] != tag) {
#if defined(NMMP_VM_READER_TEST)
            ++cacheMisses_;
#endif
            const uint64_t input = seed_ ^ (uint64_t(domain) * UINT64_C(0xd6e8feb86659fd93));
            cache_[cacheDomain][slot] = mix(input ^ block);
            cacheTag_[cacheDomain][slot] = tag;
            cacheValid_[cacheDomain] |= bit;
        }
        return cache_[cacheDomain][slot];
    }
    uint8_t decode(uint8_t byte, uint32_t pos, uint32_t domain) {
        if (!boundaries_) return byte;
        return byte ^ uint8_t(keyBlock(pos, domain) >> ((pos & 7u) * 8u));
    }
    uint16_t wordChecked(uint32_t pc, uint32_t domain) {
        const uint32_t pos = pc * 2;
        const uint16_t raw = uint16_t(code_[pos]) | (uint16_t(code_[pos + 1]) << 8);
        if (!boundaries_) return raw;
        const uint64_t ks = keyBlock(pos, domain);
        return raw ^ uint16_t(ks >> ((pos & 7u) * 8u));
    }
    uint16_t word(int64_t pc, uint32_t domain) {
        if (pc < 0 || !code_ || !range(uint64_t(pc) * 2, 2, codeBytes_)) {
            fail(); return 0;
        }
        return wordChecked(uint32_t(pc), domain);
    }
    uint32_t leb(uint32_t &cursor, bool isSigned) {
        uint32_t value = 0;
        for (unsigned i = 0; i < 5; ++i) {
            uint8_t byte = tryByte(cursor);
            if (failed_) return 0;
            ++cursor;
            if (i == 4 && (isSigned ? ((byte & 0xf8) != 0 && (byte & 0xf8) != 0x78)
                                   : (byte & 0xf0) != 0)) { fail(); return 0; }
            value |= uint32_t(byte & 0x7f) << (7 * i);
            if (!(byte & 0x80)) {
                if (isSigned && i < 4 && (byte & 0x40)) value |= ~uint32_t(0) << (7 * (i + 1));
                return value;
            }
        }
        fail(); return 0;
    }
    const uint8_t *code_;
    uint32_t codeBytes_;
    const uint8_t *tries_;
    uint32_t triesBytes_;
    bool failed_;
    const uint8_t *boundaries_ = nullptr;
    const uint8_t *row_ = nullptr;
    uint64_t seed_ = 0;
    uint16_t cacheValid_[CACHE_DOMAIN_COUNT] = {};
    uint32_t cacheTag_[CACHE_DOMAIN_COUNT][CACHE_SLOTS];
    uint64_t cache_[CACHE_DOMAIN_COUNT][CACHE_SLOTS];
#if defined(NMMP_VM_READER_TEST)
    uint32_t cacheMisses_ = 0;
#endif
};

#endif
