#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef KSU_IOCTL_GRANT_ROOT
#define KSU_IOCTL_GRANT_ROOT _IOC(_IOC_NONE, 'K', 1, 0)
#endif
#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE

int main(void) {
    int fd = -1;
    errno = 0;
    long r = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1,
                     (long)KSU_INSTALL_MAGIC2, 0L, &fd);
    int e1 = errno;
    dprintf(1, "magic r=%ld errno=%d fd=%d\n", r, e1, fd);
    if (fd < 0) return 10;
    errno = 0;
    int rc = ioctl(fd, (unsigned long)KSU_IOCTL_GRANT_ROOT, 0);
    int e2 = errno;
    dprintf(1, "grant rc=%d errno=%d uid=%d euid=%d\n", rc, e2, getuid(), geteuid());
    if (rc != 0) return 11;
    if (getuid() != 0 || geteuid() != 0) return 12;
    mkdir("/data/adb", 0755);
    mkdir("/data/adb/ksu", 0755);
    int w = open("/data/adb/ksu/dfdeploy_ok", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (w < 0) return 13;
    const char msg[] = "dfdeploy ok uid=0\n";
    ssize_t n = write(w, msg, sizeof(msg) - 1);
    close(w);
    if (n != (ssize_t)(sizeof(msg) - 1)) return 14;
    int c = open("/proc/self/attr/current", O_RDONLY);
    if (c >= 0) {
        char b[128];
        ssize_t k = read(c, b, sizeof(b) - 1);
        if (k > 0) { b[k] = 0; dprintf(1, "ctx=%s\n", b); }
        close(c);
    }
    return 0;
}
