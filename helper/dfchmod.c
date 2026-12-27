#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef KSU_IOCTL_GRANT_ROOT
#define KSU_IOCTL_GRANT_ROOT _IOC(_IOC_NONE, 'K', 1, 0)
#endif
#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE
#define STATUS_PATH "/data/media/0/dfchmod1.txt"

static int ndirs = 0, nfiles = 0, nerr = 0;

static void fix_tree(const char *path)
{
    DIR *d = opendir(path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.' &&
                (de->d_name[1] == 0 ||
                 (de->d_name[1] == '.' && de->d_name[2] == 0)))
                continue;
            char child[1024];
            int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
            if (n < 0 || (size_t)n >= sizeof(child))
                continue;
            struct stat st;
            if (lstat(child, &st) != 0)
                continue;
            if (S_ISLNK(st.st_mode))
                continue;
            if (S_ISDIR(st.st_mode)) {
                if (chmod(child, 0755) != 0)
                    nerr++;
                ndirs++;
                fix_tree(child);
            } else if (S_ISREG(st.st_mode)) {
                mode_t m = (st.st_mode & 0111) ? 0755 : 0644;
                if (chmod(child, m) != 0)
                    nerr++;
                nfiles++;
            }
        }
        closedir(d);
    }
    if (chmod(path, 0755) != 0)
        nerr++;
    else
        ndirs++;
}

static int addf(int fd, const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return 0;
    if (n > (int)sizeof(buf))
        n = sizeof(buf);
    return write(fd, buf, n) == n ? n : -1;
}

int main(void)
{
    int fd = -1;
    long r = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1,
                     (long)KSU_INSTALL_MAGIC2, 0L, &fd);
    dprintf(1, "dfchmod: magic r=%ld errno=%d fd=%d\n", r, errno, fd);
    if (fd < 0)
        return 10;
    if (ioctl(fd, (unsigned long)KSU_IOCTL_GRANT_ROOT, 0) != 0)
        return 11;
    if (getuid() != 0 || geteuid() != 0)
        return 12;
    if (getgid() != 0 || getegid() != 0) {
        setgid(0);
        setegid(0);
    }

    mkdir("/data/adb/ksu/lib", 0755);
    mkdir("/data/adb/ksu/log", 0755);
    mkdir("/data/adb/modules", 0755);
    mkdir("/data/adb/mirror", 0755);
    chmod("/data/adb", 0755);
    chmod("/data/adb/ksu", 0755);
    fix_tree("/data/adb");

    int s = open(STATUS_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (s < 0)
        return 13;
    addf(s, "dfchmod1 uid=%d euid=%d ndirs=%d nfiles=%d nerr=%d\n",
         getuid(), geteuid(), ndirs, nfiles, nerr);
    const char *paths[] = {
        "/data/adb", "/data/adb/ksu", "/data/adb/ksu/bin",
        "/data/adb/ksu/bin/ksud", "/data/adb/ksu/bin/su",
        "/data/adb/ksu/bin/ksudrain", "/data/adb/ksu/bin/ksuev",
        "/data/adb/ksu/bin/busybox", "/data/adb/ksu/bin/dfnsenter",
        "/data/adb/ksu/mrun.sh",
        "/data/adb/ksu/ksudshim.sh", "/data/adb/ksud",
        "/data/adb/ksu/lib",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat st;
        int rc = lstat(paths[i], &st);
        if (rc == 0)
            addf(s, "%s MODE=0%o UID=%u GID=%u TYPE=%s SIZE=%lld\n",
                 paths[i], (unsigned)(st.st_mode & 07777),
                 (unsigned)st.st_uid, (unsigned)st.st_gid,
                 S_ISLNK(st.st_mode) ? "lnk" :
                 S_ISDIR(st.st_mode) ? "dir" : "file",
                 (long long)st.st_size);
        else
            addf(s, "%s ERR=%d\n", paths[i], errno);
    }
    DIR *d = opendir("/data/adb/ksu");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.')
                continue;
            char p[512];
            snprintf(p, sizeof(p), "/data/adb/ksu/%s", de->d_name);
            struct stat st;
            if (lstat(p, &st) == 0)
                addf(s, "child %s MODE=0%o TYPE=%s SIZE=%lld\n", de->d_name,
                     (unsigned)(st.st_mode & 07777),
                     S_ISLNK(st.st_mode) ? "lnk" :
                     S_ISDIR(st.st_mode) ? "dir" : "file",
                     (long long)st.st_size);
        }
        closedir(d);
    }
    addf(s, "DONE\n");
    close(s);
    return nerr ? 14 : 0;
}
