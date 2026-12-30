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
              triesBytes_(triesBytes), failed_(false), encoded_(false) {}

    VmReader(const uint8_t *code, uint32_t codeBytes, const uint8_t *tries,
             uint32_t triesBytes, uint64_t seed, const uint8_t *row = nullptr)
            : code_(code), codeBytes_(codeBytes), tries_(tries),
              triesBytes_(triesBytes), failed_(false), encoded_(true),
              row_(row), seed_(seed) {}
    VmReader(const VmReader &) = delete;
    VmReader &operator=(const VmReader &) = delete;
    ~VmReader() {
        if (fetchValid_) {
            uint64_t valid = fetchValid_;
            volatile uint64_t *wipe = fetchCache_;
            while (valid) {
                const unsigned slot = static_cast<unsigned>(__builtin_ctzll(valid));
                wipe[slot] = 0;
                valid &= valid - 1u;
            }
            fetchValid_ = 0;
        }
        if (opValid_) {
            uint64_t valid = opValid_;
            volatile uint64_t *wipe = opCache_;
            while (valid) {
                const unsigned slot = static_cast<unsigned>(__builtin_ctzll(valid));
                wipe[slot] = 0;
                valid &= valid - 1u;
            }
            opValid_ = 0;
        }
        for (unsigned d = 0; d < SMALL_DOMAIN_COUNT; ++d) {
            uint8_t valid = smallValid_[d];
            if (!valid) continue;
            volatile uint64_t *wipe = smallCache_[d];
            while (valid) {
                const unsigned slot = static_cast<unsigned>(__builtin_ctz(valid));
                wipe[slot] = 0;
                valid = static_cast<uint8_t>(valid & (valid - 1u));
            }
            smallValid_[d] = 0;
        }
        volatile uint64_t *seed = &seed_; *seed = 0;
    }

    bool failed() const { return failed_; }
    void fail() { failed_ = true; }
    uint32_t codeUnits() const { return codeBytes_ / 2; }
    uint32_t triesBytes() const { return triesBytes_; }
    bool range(uint64_t offset, uint64_t size, uint64_t length) {
        if (__builtin_expect(offset > length || size > length - offset, 0)) { fail(); return false; }
        return true;
    }
    bool target(int64_t pc) {
        if (__builtin_expect(pc < 0 || uint64_t(pc) >= codeUnits(), 0)) { fail(); return false; }
        return true;
    }
    __attribute__((noinline)) bool fetchAt(int64_t pc, uint16_t *out) {
        if (__builtin_expect(pc < 0 || uint64_t(pc) >= codeUnits() || !code_, 0)) { fail(); return false; }
        const uint32_t pos = uint32_t(pc) * 2u;
        uint16_t result = uint16_t(code_[pos]) | (uint16_t(code_[pos + 1u]) << 8u);
        if (__builtin_expect(encoded_, 1)) {
            const uint64_t ks = fetchKeyBlock(pos);
            result ^= uint16_t(ks >> ((pos & 7u) * 8u));
        }
        *out = row_ ? uint16_t((result & 0xff00u) | row_[result & 255u]) : result;
        return true;
    }
    uint16_t instruction(int64_t pc) {
        uint16_t result = 0;
        return fetchAt(pc, &result) ? result : 0;
    }
    __attribute__((noinline)) uint16_t operand(uint32_t pc, uint32_t delta) {
        if (__builtin_expect(!delta || delta > 4 || uint64_t(pc) + delta >= codeUnits() || !code_, 0)) { fail(); return 0; }
        const uint32_t pos = (pc + delta) * 2u;
        const uint16_t raw = uint16_t(code_[pos]) | (uint16_t(code_[pos + 1u]) << 8u);
        if (__builtin_expect(!encoded_, 0)) return raw;
        const uint64_t ks = operandKeyBlock(pos);
        return raw ^ uint16_t(ks >> ((pos & 7u) * 8u));
    }
    uint16_t wideOperand(uint32_t pc, uint32_t delta) {
        if (__builtin_expect(!delta || delta > 4 || uint64_t(pc) + delta >= codeUnits() || !code_, 0)) { fail(); return 0; }
        return wordChecked(pc + delta, NMMP_READER_WIDE);
    }
    uint16_t payload16(int64_t pc) {
        return word(pc, NMMP_READER_PAYLOAD);
    }
    uint32_t payload32(int64_t pc) {
        if (!payloadRange(pc, 4)) return 0;
        uint32_t low = payload16(pc);
        return low | (uint32_t(payload16(pc + 1)) << 16);
    }
    uint8_t payloadByte(uint64_t offset) {
        if (!code_ || !range(offset, 1, codeBytes_)) { fail(); return 0; }
        return decode(code_[offset], uint32_t(offset), NMMP_READER_PAYLOAD);
    }
    bool payloadBytes(uint64_t offset, uint8_t *dst, size_t count) {
        if (!count) return true;
        if (!code_ || !dst || !range(offset, count, codeBytes_)) { fail(); return false; }
        if (!encoded_) {
            for (size_t i = 0; i < count; ++i) dst[i] = code_[offset + i];
            return true;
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
    static const unsigned FETCH_SLOTS = 64;
    static const unsigned OP_SLOTS = 64;
    static const unsigned SMALL_SLOTS = 8;
    static const unsigned SMALL_DOMAIN_COUNT = 3; // WIDE, PAYLOAD, TRIES

    static uint64_t rotl64(uint64_t x, unsigned r) {
        return (x << r) | (x >> (64u - r));
    }
    static uint32_t rotl32(uint32_t x, unsigned r) {
        return (x << r) | (x >> (32u - r));
    }
    static inline uint64_t fetchBlockCompute(uint64_t seed, uint32_t block) {
        // Twisted rotate-multiply mix (distinct from textbook SplitMix64).
        uint64_t x = seed ^ (uint64_t(block) * UINT64_C(0x9fb21c651e98df25))
                ^ UINT64_C(0x2545f4914f6cdd1d);
        x ^= rotl64(x, 49u) ^ rotl64(x, 24u);
        x *= UINT64_C(0x9fb21c651e98df25);
        x ^= x >> 28u;
        x *= UINT64_C(0x9fb21c651e98df25);
        return x ^ (x >> 28u);
    }
    static inline uint64_t operandBlockCompute(uint64_t seed, uint32_t block) {
        // 3-round 32-bit ARX quarter-mix (zero 64-bit multiplies).
        uint32_t a = uint32_t(seed) ^ block ^ UINT32_C(0x61707865);
        uint32_t b = uint32_t(seed >> 32u) ^ (block * UINT32_C(0x9e3779b1))
                ^ UINT32_C(0x3320646e);
        for (unsigned r = 0; r < 3u; ++r) {
            a += b; b = rotl32(b ^ a, 16u);
            b += a ^ UINT32_C(0x79622d32); a = rotl32(a ^ b, 12u);
            a += b; b = rotl32(b ^ a, 8u);
            b += a ^ UINT32_C(0x6b206574); a = rotl32(a ^ b, 7u);
        }
        return uint64_t(a) | (uint64_t(b) << 32u);
    }
    static uint64_t readerKeyBlock(uint64_t seed, uint32_t domain, uint32_t block) {
        switch (domain) {
            case NMMP_READER_FETCH:
                return fetchBlockCompute(seed, block);
            case NMMP_READER_OPERAND:
                return operandBlockCompute(seed, block);
            case NMMP_READER_WIDE: {
                // 4-round 32-bit Feistel mix.
                uint32_t l = uint32_t(seed ^ UINT64_C(0xa0761d6478bd642f)) + block;
                uint32_t r = uint32_t((seed >> 32u) ^ UINT64_C(0xe7037ed1a0b428db)) ^ (block << 7u);
                for (unsigned i = 0; i < 4u; ++i) {
                    uint32_t f = (r ^ UINT32_C(0x85ebca6b)) * UINT32_C(0xc2b2ae35);
                    f = rotl32(f ^ (f >> 15u), 13u) + (i * UINT32_C(0x27d4eb2d));
                    const uint32_t next = l ^ f;
                    l = r; r = next;
                }
                return uint64_t(l) | (uint64_t(r) << 32u);
            }
            case NMMP_READER_PAYLOAD: {
                // Nonlinear 4-bit PRESENT S-box + diffuse rotation.
                static const uint8_t kSbox[16] = {
                        0x0cu, 0x05u, 0x06u, 0x0bu, 0x09u, 0x00u, 0x0au, 0x0du,
                        0x03u, 0x0eu, 0x0fu, 0x08u, 0x04u, 0x07u, 0x01u, 0x02u
                };
                uint64_t x = seed ^ (uint64_t(block) * UINT64_C(0xd6e8feb86659fd93))
                        ^ UINT64_C(0x517cc1b727220a95);
                for (unsigned round = 0; round < 2u; ++round) {
                    uint64_t s = 0;
                    for (unsigned n = 0; n < 16u; ++n) {
                        s |= uint64_t(kSbox[(x >> (n * 4u)) & 0xfu]) << (n * 4u);
                    }
                    x = rotl64(s, 19u) ^ (s * UINT64_C(0x9e3779b185ebca87));
                    x ^= x >> 29u;
                }
                return x;
            }
            case NMMP_READER_TRIES:
            default: {
                // Xorshift64* + Weyl-rotate hybrid.
                uint64_t x = (seed + UINT64_C(0x9e3779b97f4a7c15))
                        ^ (uint64_t(block) * UINT64_C(0x6c8e9cf570932bd5));
                x ^= x >> 12u; x ^= x << 25u; x ^= x >> 27u;
                x *= UINT64_C(0x2545f4914f6cdd1d);
                x = rotl64(x, 31u) + seed;
                return x ^ (x >> 32u);
            }
        }
    }
    __attribute__((noinline)) uint64_t fetchBlockMiss(uint32_t block, unsigned slot, uint32_t tag, uint64_t bit) {
#if defined(NMMP_VM_READER_TEST)
        ++cacheMisses_;
#endif
        const uint64_t val = fetchBlockCompute(seed_, block);
        fetchCache_[slot] = val;
        fetchTag_[slot] = tag;
        fetchValid_ |= bit;
        return val;
    }
    __attribute__((noinline)) uint64_t operandBlockMiss(uint32_t block, unsigned slot, uint32_t tag, uint64_t bit) {
#if defined(NMMP_VM_READER_TEST)
        ++cacheMisses_;
#endif
        const uint64_t val = operandBlockCompute(seed_, block);
        opCache_[slot] = val;
        opTag_[slot] = tag;
        opValid_ |= bit;
        return val;
    }
    inline uint64_t fetchKeyBlock(uint32_t pos) {
        const uint32_t block = pos >> 3u;
        const unsigned slot = block & (FETCH_SLOTS - 1u);
        const uint32_t tag = block >> 6u;
        const uint64_t bit = UINT64_C(1) << slot;
        if (__builtin_expect(!(fetchValid_ & bit) || fetchTag_[slot] != tag, 0)) {
            return fetchBlockMiss(block, slot, tag, bit);
        }
        return fetchCache_[slot];
    }
    inline uint64_t operandKeyBlock(uint32_t pos) {
        const uint32_t block = pos >> 3u;
        const unsigned slot = block & (OP_SLOTS - 1u);
        const uint32_t tag = block >> 6u;
        const uint64_t bit = UINT64_C(1) << slot;
        if (__builtin_expect(!(opValid_ & bit) || opTag_[slot] != tag, 0)) {
            return operandBlockMiss(block, slot, tag, bit);
        }
        return opCache_[slot];
    }
    __attribute__((noinline)) uint64_t keyBlock(uint32_t pos, uint32_t domain) {
        if (domain == NMMP_READER_FETCH) return fetchKeyBlock(pos);
        if (domain == NMMP_READER_OPERAND) return operandKeyBlock(pos);
        const unsigned smallDomain = domain - NMMP_READER_WIDE;
        const uint32_t block = pos >> 3u;
        const unsigned slot = block & (SMALL_SLOTS - 1u);
        const uint32_t tag = block >> 3u;
        const uint8_t bit = static_cast<uint8_t>(1u << slot);
        if (__builtin_expect(!(smallValid_[smallDomain] & bit) || smallTag_[smallDomain][slot] != tag, 0)) {
#if defined(NMMP_VM_READER_TEST)
            ++cacheMisses_;
#endif
            smallCache_[smallDomain][slot] = readerKeyBlock(seed_, domain, block);
            smallTag_[smallDomain][slot] = tag;
            smallValid_[smallDomain] |= bit;
        }
        return smallCache_[smallDomain][slot];
    }
    uint8_t decode(uint8_t byte, uint32_t pos, uint32_t domain) {
        if (!encoded_) return byte;
        return byte ^ uint8_t(keyBlock(pos, domain) >> ((pos & 7u) * 8u));
    }
    uint16_t wordChecked(uint32_t pc, uint32_t domain) {
        const uint32_t pos = pc * 2;
        const uint16_t raw = uint16_t(code_[pos]) | (uint16_t(code_[pos + 1]) << 8);
        if (!encoded_) return raw;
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
    bool encoded_;
    const uint8_t *row_ = nullptr;
    uint64_t seed_ = 0;
    uint64_t fetchValid_ = 0;
    uint64_t opValid_ = 0;
    uint8_t smallValid_[SMALL_DOMAIN_COUNT] = {};
    uint32_t fetchTag_[FETCH_SLOTS];
    uint32_t opTag_[OP_SLOTS];
    uint32_t smallTag_[SMALL_DOMAIN_COUNT][SMALL_SLOTS];
    uint64_t fetchCache_[FETCH_SLOTS];
    uint64_t opCache_[OP_SLOTS];
    uint64_t smallCache_[SMALL_DOMAIN_COUNT][SMALL_SLOTS];
#if defined(NMMP_VM_READER_TEST)
    uint32_t cacheMisses_ = 0;
#endif
};

#endif
