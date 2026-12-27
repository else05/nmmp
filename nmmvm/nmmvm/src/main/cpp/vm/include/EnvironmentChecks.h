#ifndef NMMP_ENVIRONMENT_CHECKS_H
#define NMMP_ENVIRONMENT_CHECKS_H
#include <stdint.h>

enum NmmpCheckStatus { NMMP_CHECK_PASS, NMMP_CHECK_SIGNAL, NMMP_CHECK_UNKNOWN, NMMP_CHECK_NOT_APPLICABLE };
NmmpCheckStatus nmmpCheckThreadNames();
// Runtime callers probe only the two configured default loopback ports.
NmmpCheckStatus nmmpProbeLoopbackPort(uint16_t port);
// Scans /proc/net/tcp and /proc/net/tcp6 for a listening socket on the given port (e.g. 23946 / 0x5D8A).
NmmpCheckStatus nmmpCheckProcNetTcpPort(uint16_t port);
// Starts an Android API<=28 inotify watcher on /proc/<pid>/mem, pagemap, task/*/mem and auxv.
// mem/pagemap access invokes onTamper; auxv access sets *auxvFlag without terminating the watcher.
void nmmpStartProcMemWatcher(void (*onTamper)(void), volatile uint32_t *auxvFlag = nullptr);
void nmmpStopProcMemWatcher(void);
#endif
