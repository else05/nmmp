#ifndef NMMP_ARM64_SYSCALL_H
#define NMMP_ARM64_SYSCALL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

struct pollfd;
struct timespec;

long nmmpRawOpenAt(int dirFd, const char *path, int flags, unsigned int mode);
long nmmpRawRead(int fd, void *buffer, size_t size);
long nmmpRawWrite(int fd, const void *buffer, size_t size);
long nmmpRawPread64(int fd, void *buffer, size_t size, uint64_t offset);
long nmmpRawFstat(int fd, struct stat *status);
long nmmpRawMkdirAt(int dirFd, const char *path, unsigned int mode);
long nmmpRawFsync(int fd);
long nmmpRawGetdents64(int fd, void *dirp, size_t count);
long nmmpRawGetpid(void);
long nmmpRawGettid(void);
long nmmpRawGetuid(void);
long nmmpRawInotifyInit1(int flags);
long nmmpRawInotifyAddWatch(int fd, const char *path, uint32_t mask);
long nmmpRawInotifyRmWatch(int fd, int wd);
long nmmpRawPipe2(int fds[2], int flags);
long nmmpRawPpoll(struct pollfd *fds, unsigned long nfds,
                  const struct timespec *timeout, const void *sigmask, size_t sigsetsize);
long nmmpRawMmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset);
long nmmpRawMunmap(void *addr, size_t length);
long nmmpRawClose(int fd);

bool nmmpFindMappedBaseApk(const char *packageName, char *path, size_t pathSize);

#endif
