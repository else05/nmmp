#include "ProtectionMarker.h"

#include "Arm64Syscall.h"
#include "Sha256.h"
#include "VmCodecConfig.h"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif

namespace {

static const size_t kPathCapacity = 768;
static const size_t kMaximumPackageLength = 255;
static const uint8_t kMask = UINT8_C(0xa5);

// Volatile encoded bytes prevent the compiler from folding storage paths back
// into searchable string literals.
static const volatile uint8_t kStorageRoot[] = {
        0x8a, 0xd6, 0xc1, 0xc6, 0xc4, 0xd7, 0xc1
};
// Encoded internal app-private storage root.
static const volatile uint8_t kInternalStorageRoot[] = {
        0x8a, 0xc1, 0xc4, 0xd1, 0xc4, 0x8a, 0xd0, 0xd6, 0xc0, 0xd7, 0x8a, 0x95
};
static const volatile uint8_t kAndroidSegment[] = {
        0xe4, 0xcb, 0xc1, 0xd7, 0xca, 0xcc, 0xc1
};
static const volatile uint8_t kDataSegment[] = {
        0xc1, 0xc4, 0xd1, 0xc4
};
static const volatile uint8_t kFilesSegment[] = {
        0xc3, 0xcc, 0xc9, 0xc0, 0xd6
};
static const volatile uint8_t kDerivationDomain[] = {
        0xcb, 0xc8, 0xc8, 0xd5, 0x88, 0xc4, 0xc1, 0x88,
        0xc9, 0xc4, 0xd1, 0xc6, 0xcd, 0x88, 0x95, 0x94
};
#if defined(__ANDROID__)
// XOR 0xa5: "ro.boot.serialno", "ro.serialno", "unknown"
static const volatile uint8_t kPropBootSerial[] = {
        0xd7, 0xca, 0x8b, 0xc7, 0xca, 0xca, 0xd1, 0x8b,
        0xd6, 0xc0, 0xd7, 0xcc, 0xc4, 0xc9, 0xcb, 0xca
};
static const volatile uint8_t kPropSerial[] = {
        0xd7, 0xca, 0x8b, 0xd6, 0xc0, 0xd7, 0xcc, 0xc4, 0xc9, 0xcb, 0xca
};
static const volatile uint8_t kUnknownSerial[] = {
        0xd0, 0xcb, 0xce, 0xcb, 0xca, 0xd2, 0xcb
};
#endif

struct MarkerPaths {
    char primary[kPathCapacity];
    char fallback[kPathCapacity];
    char internal[kPathCapacity];
    size_t internalEnsureRootLength;
};

class PathBuilder {
public:
    PathBuilder(char *buffer, size_t capacity) : buffer_(buffer), capacity_(capacity), size_(0) {
        if (capacity_) buffer_[0] = '\0';
    }

    bool append(const char *data, size_t size) {
        if (!data || size_ >= capacity_ || size > capacity_ - size_ - 1) return false;
        memcpy(buffer_ + size_, data, size);
        size_ += size;
        buffer_[size_] = '\0';
        return true;
    }

    bool append(char value) {
        return append(&value, 1);
    }

    bool appendDecoded(const volatile uint8_t *encoded, size_t size) {
        for (size_t i = 0; i < size; ++i) {
            if (!append(static_cast<char>(encoded[i] ^ kMask))) return false;
        }
        return true;
    }

    bool appendHex(const uint8_t *bytes, size_t size) {
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < size; ++i) {
            if (!append(hex[bytes[i] >> 4]) || !append(hex[bytes[i] & 0x0f])) return false;
        }
        return true;
    }

private:
    char *buffer_;
    size_t capacity_;
    size_t size_;
};

static size_t boundedLength(const char *value, size_t maximum) {
    if (!value) return 0;
    size_t length = 0;
    while (length <= maximum && value[length]) ++length;
    return length;
}

static size_t normalizedRootLength(const char *root) {
    size_t length = boundedLength(root, kPathCapacity - 1);
    while (length > 1 && root[length - 1] == '/') --length;
    return length;
}

static bool validInputs(const char *root, const char *packageName,
                        size_t *rootLength, size_t *packageLength) {
    const size_t rootSize = normalizedRootLength(root);
    const size_t packageSize = boundedLength(packageName, kMaximumPackageLength);
    if (!rootSize || rootSize >= kPathCapacity || !packageSize
            || packageSize > kMaximumPackageLength) return false;
    for (size_t i = 0; i < packageSize; ++i) {
        if (packageName[i] == '/' || packageName[i] == '\\') return false;
    }
    *rootLength = rootSize;
    *packageLength = packageSize;
    return true;
}

static void deriveName(const char *packageName, size_t packageLength,
                       const char *deviceSalt, size_t deviceSaltLength,
                       uint8_t digest[32]) {
    uint8_t domain[sizeof(kDerivationDomain)];
    for (size_t i = 0; i < sizeof(domain); ++i) {
        domain[i] = static_cast<uint8_t>(kDerivationDomain[i] ^ kMask);
    }
    NmmpSha256Context hash;
    nmmpSha256Init(&hash);
    nmmpSha256Update(&hash, reinterpret_cast<const uint8_t *>(packageName), packageLength);
    nmmpSha256Update(&hash, domain, sizeof(domain));
    if (deviceSalt && deviceSaltLength) {
        const uint8_t sep = ':';
        nmmpSha256Update(&hash, &sep, 1);
        nmmpSha256Update(&hash, reinterpret_cast<const uint8_t *>(deviceSalt), deviceSaltLength);
    }
    nmmpSha256Final(&hash, digest);
    memset(domain, 0, sizeof(domain));
}

#if defined(__ANDROID__)
static bool isUnknownSerial(const char *value, size_t length) {
    if (length != sizeof(kUnknownSerial)) return false;
    for (size_t i = 0; i < length; ++i) {
        char c = value[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        if ((static_cast<uint8_t>(c) ^ kMask) != kUnknownSerial[i]) return false;
    }
    return true;
}

static size_t readDeviceSalt(char *out, size_t capacity) {
    if (!out || capacity < 2) return 0;
    out[0] = '\0';
    struct EncProp { const volatile uint8_t *bytes; size_t size; };
    static const EncProp props[] = {
            {kPropBootSerial, sizeof(kPropBootSerial)},
            {kPropSerial, sizeof(kPropSerial)}
    };
    char key[24];
    char propVal[PROP_VALUE_MAX + 1];
    for (const auto &prop : props) {
        for (size_t i = 0; i < prop.size; ++i) key[i] = static_cast<char>(prop.bytes[i] ^ kMask);
        key[prop.size] = '\0';
        memset(propVal, 0, sizeof(propVal));
        const int len = __system_property_get(key, propVal);
        memset(key, 0, sizeof(key));
        if (len > 0 && static_cast<size_t>(len) < capacity
                && !isUnknownSerial(propVal, static_cast<size_t>(len))) {
            memcpy(out, propVal, static_cast<size_t>(len) + 1);
            memset(propVal, 0, sizeof(propVal));
            return static_cast<size_t>(len);
        }
        memset(propVal, 0, sizeof(propVal));
    }
    return 0;
}
#endif

static bool appendDerivedLeaf(PathBuilder *path, const uint8_t digest[32]) {
    return path->append('/') && path->append('.') && path->appendHex(digest, 8)
            && path->append('/') && path->append('.') && path->appendHex(digest + 8, 16);
}

static bool buildPaths(const char *root, const char *internalRoot,
                       const char *packageName, const char *deviceSalt,
                       MarkerPaths *paths) {
    size_t rootLength;
    size_t packageLength;
    if (!paths || !validInputs(root, packageName, &rootLength, &packageLength)) return false;

    const size_t saltLength = (deviceSalt && deviceSalt[0]) ? boundedLength(deviceSalt, 128) : 0;
    uint8_t digest[32];
    deriveName(packageName, packageLength, deviceSalt, saltLength, digest);

    PathBuilder primary(paths->primary, sizeof(paths->primary));
    PathBuilder fallback(paths->fallback, sizeof(paths->fallback));
    bool ok = primary.append(root, rootLength) && appendDerivedLeaf(&primary, digest)
            && fallback.append(root, rootLength) && fallback.append('/')
            && fallback.appendDecoded(kAndroidSegment, sizeof(kAndroidSegment))
            && fallback.append('/') && fallback.appendDecoded(kDataSegment, sizeof(kDataSegment))
            && fallback.append('/') && fallback.append(packageName, packageLength)
            && fallback.append('/') && fallback.appendDecoded(kFilesSegment, sizeof(kFilesSegment))
            && appendDerivedLeaf(&fallback, digest);
    paths->internal[0] = '\0';
    paths->internalEnsureRootLength = 0;
    if (ok && internalRoot && internalRoot[0]) {
        const size_t internalRootLen = normalizedRootLength(internalRoot);
        if (!internalRootLen || internalRootLen >= kPathCapacity) {
            ok = false;
        } else {
            PathBuilder internal(paths->internal, sizeof(paths->internal));
            // Start mkdir traversal inside <internalRoot>/<packageName> so Android 8.x SELinux
            // never rejects stat/mkdir attempts on parent system directories.
            ok = internal.append(internalRoot, internalRootLen) && internal.append('/')
                    && internal.append(packageName, packageLength);
            paths->internalEnsureRootLength = internalRootLen + 1 + packageLength;
            ok = ok && internal.append('/')
                    && internal.appendDecoded(kFilesSegment, sizeof(kFilesSegment))
                    && appendDerivedLeaf(&internal, digest);
        }
    }
    memset(digest, 0, sizeof(digest));
    return ok;
}

static void decodeStorageRoots(char root[sizeof(kStorageRoot) + 1],
                               char internalRoot[sizeof(kInternalStorageRoot) + 1]) {
    for (size_t i = 0; i < sizeof(kStorageRoot); ++i) {
        root[i] = static_cast<char>(kStorageRoot[i] ^ kMask);
    }
    root[sizeof(kStorageRoot)] = '\0';
    for (size_t i = 0; i < sizeof(kInternalStorageRoot); ++i) {
        internalRoot[i] = static_cast<char>(kInternalStorageRoot[i] ^ kMask);
    }
    internalRoot[sizeof(kInternalStorageRoot)] = '\0';
}

static bool regularFile(const char *path) {
    if (!path || !path[0]) return false;
#if defined(__aarch64__)
    const long fdLong = nmmpRawOpenAt(AT_FDCWD, path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0);
    if (fdLong < 0) return false;
    struct stat status = {};
    const bool result = nmmpRawFstat(static_cast<int>(fdLong), &status) == 0 && S_ISREG(status.st_mode);
    nmmpRawClose(static_cast<int>(fdLong));
    return result;
#else
    const int descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) return false;
    struct stat status = {};
    const bool result = fstat(descriptor, &status) == 0 && S_ISREG(status.st_mode);
    close(descriptor);
    return result;
#endif
}

static bool directory(const char *path) {
#if defined(__aarch64__)
    const long fdLong = nmmpRawOpenAt(AT_FDCWD, path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW, 0);
    if (fdLong < 0) return false;
    struct stat status = {};
    const bool result = nmmpRawFstat(static_cast<int>(fdLong), &status) == 0 && S_ISDIR(status.st_mode);
    nmmpRawClose(static_cast<int>(fdLong));
    return result;
#else
    const int descriptor = open(path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (descriptor < 0) return false;
    struct stat status = {};
    const bool result = fstat(descriptor, &status) == 0 && S_ISDIR(status.st_mode);
    close(descriptor);
    return result;
#endif
}

static bool createDirectory(const char *path) {
#if defined(__aarch64__)
    const long result = nmmpRawMkdirAt(AT_FDCWD, path, 0700);
    if (result == 0) return true;
    return result == -EEXIST && directory(path);
#else
    if (mkdir(path, 0700) == 0) return true;
    return errno == EEXIST && directory(path);
#endif
}

static bool ensureParents(char *path, size_t rootLength) {
    const size_t length = boundedLength(path, kPathCapacity - 1);
    if (length <= rootLength || length >= kPathCapacity) return false;
    for (size_t i = rootLength + 1; i < length; ++i) {
        if (path[i] != '/') continue;
        path[i] = '\0';
        const bool created = createDirectory(path);
        path[i] = '/';
        if (!created) return false;
    }
    return true;
}

static bool writeAll(int descriptor, const uint8_t *data, size_t size) {
    size_t written = 0;
    while (written < size) {
#if defined(__aarch64__)
        const long result = nmmpRawWrite(descriptor, data + written, size - written);
        if (result > 0) {
            written += static_cast<size_t>(result);
        } else if (result == -EINTR) {
            continue;
        } else {
            return false;
        }
#else
        const ssize_t result = write(descriptor, data + written, size - written);
        if (result > 0) {
            written += static_cast<size_t>(result);
        } else if (result < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
#endif
    }
    return true;
}

static bool persistOne(char *path, size_t rootLength) {
    if (!path || !path[0]) return false;
    if (!ensureParents(path, rootLength)) return false;
#if defined(__aarch64__)
    const long fdLong = nmmpRawOpenAt(AT_FDCWD, path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fdLong < 0) return fdLong == -EEXIST && regularFile(path);
    const int descriptor = static_cast<int>(fdLong);
#else
    const int descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (descriptor < 0) return errno == EEXIST && regularFile(path);
#endif

    uint8_t content[32];
    nmmpSha256(reinterpret_cast<const uint8_t *>(path), strlen(path), content);
    const bool complete = writeAll(descriptor, content, sizeof(content));
    memset(content, 0, sizeof(content));
#if defined(__aarch64__)
    if (complete) nmmpRawFsync(descriptor);
    nmmpRawClose(descriptor);
#else
    if (complete) fsync(descriptor);
    close(descriptor);
#endif
    // File existence is the marker contract, including a short write caused by
    // storage exhaustion after the inode was created.
    return regularFile(path);
}

static bool present(const MarkerPaths &paths) {
    return regularFile(paths.primary)
            || regularFile(paths.fallback)
            || regularFile(paths.internal);
}

static bool persistPaths(MarkerPaths *paths, size_t rootLength) {
    const bool wroteExternal = persistOne(paths->primary, rootLength)
            || persistOne(paths->fallback, rootLength);
    // Also persist inside app-private storage so permanent blacklisting succeeds even when
    // external storage permission is not granted at cold start, and survives external wipes.
    const bool wroteInternal = paths->internal[0]
            && persistOne(paths->internal, paths->internalEnsureRootLength);
    return wroteExternal || wroteInternal;
}

static bool persist(const char *root, const char *internalRoot,
                    const char *packageName, const char *deviceSalt) {
    MarkerPaths paths = {};
    size_t rootLength;
    size_t packageLength;
    if (!validInputs(root, packageName, &rootLength, &packageLength)
            || !buildPaths(root, internalRoot, packageName, deviceSalt, &paths)) return false;
    return persistPaths(&paths, rootLength);
}

static bool presentAndSelfHeal(const char *root, const char *internalRoot,
                               const char *packageName, const char *deviceSalt) {
    size_t rootLength;
    size_t packageLength;
    if (!validInputs(root, packageName, &rootLength, &packageLength)) return false;
    MarkerPaths activePaths = {};
    if (!buildPaths(root, internalRoot, packageName, deviceSalt, &activePaths)) return false;
    bool found = present(activePaths);
    if (!found && deviceSalt && deviceSalt[0]) {
        MarkerPaths legacyPaths = {};
        if (buildPaths(root, internalRoot, packageName, nullptr, &legacyPaths)) {
            found = present(legacyPaths);
        }
    }
    if (found) {
        // Self-heal: if any surviving marker copy is found, resurrect any deleted copies.
        (void)persistPaths(&activePaths, rootLength);
    }
    return found;
}

}  // namespace

bool nmmpProtectionMarkerPresent() {
    char root[sizeof(kStorageRoot) + 1];
    char internalRoot[sizeof(kInternalStorageRoot) + 1];
    decodeStorageRoots(root, internalRoot);
    char deviceSalt[128] = {};
#if defined(__ANDROID__)
    (void)readDeviceSalt(deviceSalt, sizeof(deviceSalt));
#endif
    const bool result = presentAndSelfHeal(
            root, internalRoot, NMMP_VM_PACKAGE_NAME, deviceSalt[0] ? deviceSalt : nullptr);
    memset(deviceSalt, 0, sizeof(deviceSalt));
    memset(root, 0, sizeof(root));
    memset(internalRoot, 0, sizeof(internalRoot));
    return result;
}

bool nmmpProtectionMarkerPersist() {
    char root[sizeof(kStorageRoot) + 1];
    char internalRoot[sizeof(kInternalStorageRoot) + 1];
    decodeStorageRoots(root, internalRoot);
    char deviceSalt[128] = {};
#if defined(__ANDROID__)
    (void)readDeviceSalt(deviceSalt, sizeof(deviceSalt));
#endif
    const bool result = persist(
            root, internalRoot, NMMP_VM_PACKAGE_NAME, deviceSalt[0] ? deviceSalt : nullptr);
    memset(deviceSalt, 0, sizeof(deviceSalt));
    memset(root, 0, sizeof(root));
    memset(internalRoot, 0, sizeof(internalRoot));
    return result;
}

#if defined(NMMP_PROTECTION_MARKER_TEST)
bool nmmpProtectionMarkerBuildPathsForTest(const char *root,
                                           const char *packageName,
                                           char *primary,
                                           size_t primaryCapacity,
                                           char *fallback,
                                           size_t fallbackCapacity) {
    MarkerPaths paths = {};
    if (!primary || !fallback || !buildPaths(root, nullptr, packageName, nullptr, &paths)) return false;
    const size_t primaryLength = strlen(paths.primary);
    const size_t fallbackLength = strlen(paths.fallback);
    if (primaryLength + 1 > primaryCapacity || fallbackLength + 1 > fallbackCapacity) return false;
    memcpy(primary, paths.primary, primaryLength + 1);
    memcpy(fallback, paths.fallback, fallbackLength + 1);
    return true;
}

bool nmmpProtectionMarkerPresentForTest(const char *root, const char *packageName) {
    MarkerPaths paths = {};
    return buildPaths(root, nullptr, packageName, nullptr, &paths) && present(paths);
}

bool nmmpProtectionMarkerPersistForTest(const char *root, const char *packageName) {
    return persist(root, nullptr, packageName, nullptr);
}

bool nmmpProtectionMarkerPresentWithInternalForTest(const char *root,
                                                    const char *internalRoot,
                                                    const char *packageName) {
    return presentAndSelfHeal(root, internalRoot, packageName, nullptr);
}

bool nmmpProtectionMarkerPersistWithInternalForTest(const char *root,
                                                    const char *internalRoot,
                                                    const char *packageName) {
    return persist(root, internalRoot, packageName, nullptr);
}

bool nmmpProtectionMarkerPresentWithDeviceSaltForTest(const char *root,
                                                      const char *internalRoot,
                                                      const char *packageName,
                                                      const char *deviceSalt) {
    return presentAndSelfHeal(root, internalRoot, packageName, deviceSalt);
}

bool nmmpProtectionMarkerPersistWithDeviceSaltForTest(const char *root,
                                                      const char *internalRoot,
                                                      const char *packageName,
                                                      const char *deviceSalt) {
    return persist(root, internalRoot, packageName, deviceSalt);
}
#endif
