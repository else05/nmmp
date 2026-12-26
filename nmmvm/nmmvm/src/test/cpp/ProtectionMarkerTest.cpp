#define _XOPEN_SOURCE 500

#include "ProtectionMarker.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <ftw.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

static int removeEntry(const char *path, const struct stat *, int, struct FTW *) {
    return remove(path);
}

static bool exists(const char *path) {
    struct stat status = {};
    return stat(path, &status) == 0 && S_ISREG(status.st_mode);
}

static bool blockPrimaryDirectory(const char *primary) {
    char parent[768];
    strcpy(parent, primary);
    char *separator = strrchr(parent, '/');
    if (!separator) return false;
    *separator = '\0';
    const int descriptor = open(parent, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) return false;
    close(descriptor);
    return true;
}

}  // namespace

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

int main() {
    char primary[768];
    char fallback[768];
    const char *packageName = "com.example.marker";

    char primaryRootTemplate[] = "/tmp/nmmp-marker-primary-XXXXXX";
    const char *primaryRoot = mkdtemp(primaryRootTemplate);
    CHECK(primaryRoot);
    CHECK(nmmpProtectionMarkerBuildPathsForTest(
            primaryRoot, packageName, primary, sizeof(primary), fallback, sizeof(fallback)));
    CHECK(nmmpProtectionMarkerPersistForTest(primaryRoot, packageName));
    CHECK(exists(primary));
    CHECK(!exists(fallback));
    CHECK(nmmpProtectionMarkerPresentForTest(primaryRoot, packageName));
    CHECK(nftw(primaryRoot, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);

    char fallbackRootTemplate[] = "/tmp/nmmp-marker-fallback-XXXXXX";
    const char *fallbackRoot = mkdtemp(fallbackRootTemplate);
    CHECK(fallbackRoot);
    CHECK(nmmpProtectionMarkerBuildPathsForTest(
            fallbackRoot, packageName, primary, sizeof(primary), fallback, sizeof(fallback)));
    CHECK(strncmp(primary, fallbackRoot, strlen(fallbackRoot)) == 0);
    CHECK(strstr(fallback, "/Android/data/com.example.marker/files/") != nullptr);
    CHECK(strcmp(primary, fallback) != 0);
    CHECK(!nmmpProtectionMarkerPresentForTest(fallbackRoot, packageName));

    CHECK(blockPrimaryDirectory(primary));
    CHECK(nmmpProtectionMarkerPersistForTest(fallbackRoot, packageName));
    CHECK(!exists(primary));
    CHECK(exists(fallback));
    CHECK(nmmpProtectionMarkerPresentForTest(fallbackRoot, packageName));
    CHECK(!nmmpProtectionMarkerPresentForTest(fallbackRoot, "com.example.other"));

    CHECK(nftw(fallbackRoot, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);

    // When both external primary and external app fallback are unwritable (e.g., no storage permission),
    // internal app-private storage (/data/user/0/<pkg>/files) must still persist the permanent blacklist.
    char blockedRootTemplate[] = "/tmp/nmmp-marker-blocked-XXXXXX";
    const char *blockedRoot = mkdtemp(blockedRootTemplate);
    char internalRootTemplate[] = "/tmp/nmmp-marker-internal-XXXXXX";
    const char *internalRoot = mkdtemp(internalRootTemplate);
    CHECK(blockedRoot && internalRoot);
    char pkgDir[768];
    snprintf(pkgDir, sizeof(pkgDir), "%s/%s", internalRoot, packageName);
    CHECK(mkdir(pkgDir, 0700) == 0);
    CHECK(chmod(blockedRoot, 0500) == 0);
    CHECK(!nmmpProtectionMarkerPresentWithInternalForTest(blockedRoot, internalRoot, packageName));
    CHECK(nmmpProtectionMarkerPersistWithInternalForTest(blockedRoot, internalRoot, packageName));
    CHECK(nmmpProtectionMarkerPresentWithInternalForTest(blockedRoot, internalRoot, packageName));
    CHECK(!nmmpProtectionMarkerPresentWithInternalForTest(blockedRoot, internalRoot, "com.example.other"));
    CHECK(chmod(blockedRoot, 0700) == 0);
    CHECK(nftw(blockedRoot, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);
    CHECK(nftw(internalRoot, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);

    // Self-heal + per-device unique paths:
    // 1. Deleting external copy while internal copy remains -> present() returns true AND resurrects external copy.
    // 2. Different device salts produce completely distinct hidden filenames.
    char healExtTemplate[] = "/tmp/nmmp-marker-heal-ext-XXXXXX";
    char healIntTemplate[] = "/tmp/nmmp-marker-heal-int-XXXXXX";
    const char *healExt = mkdtemp(healExtTemplate);
    const char *healInt = mkdtemp(healIntTemplate);
    CHECK(healExt && healInt);
    snprintf(pkgDir, sizeof(pkgDir), "%s/%s", healInt, packageName);
    CHECK(mkdir(pkgDir, 0700) == 0);
    CHECK(nmmpProtectionMarkerPersistWithDeviceSaltForTest(healExt, healInt, packageName, "CAR-SN-001"));
    CHECK(nmmpProtectionMarkerPresentWithDeviceSaltForTest(healExt, healInt, packageName, "CAR-SN-001"));
    // Another headunit with a different serial must NOT match CAR-SN-001's marker.
    CHECK(!nmmpProtectionMarkerPresentWithDeviceSaltForTest(healExt, healInt, packageName, "CAR-SN-002"));
    // Wipe external storage completely; internal copy survives and present() must resurrect external copy.
    CHECK(nftw(healExt, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);
    CHECK(mkdir(healExt, 0700) == 0);
    CHECK(nmmpProtectionMarkerPresentWithDeviceSaltForTest(healExt, healInt, packageName, "CAR-SN-001"));
    // Now wipe internal storage; the resurrected external copy must keep the ban active and re-create internal copy.
    CHECK(nftw(pkgDir, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);
    CHECK(mkdir(pkgDir, 0700) == 0);
    CHECK(nmmpProtectionMarkerPresentWithDeviceSaltForTest(healExt, healInt, packageName, "CAR-SN-001"));
    CHECK(nftw(healExt, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);
    CHECK(nftw(healInt, removeEntry, 16, FTW_DEPTH | FTW_PHYS) == 0);
    return 0;
}
