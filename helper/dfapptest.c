#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef KSU_IOCTL_GRANT_ROOT
#define KSU_IOCTL_GRANT_ROOT _IOC(_IOC_NONE, 'K', 1, 0)
#endif
#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE

struct sbuf { char *p; size_t len; size_t cap; };

static void sb_printf(struct sbuf *s, const char *fmt, ...)
{
    if (s->len >= s->cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(s->p + s->len, s->cap - s->len, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n >= s->cap - s->len) s->len = s->cap - 1;
    else s->len += (size_t)n;
}

static void read_sid(char *buf, size_t cap)
{
    buf[0] = 0;
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\0' || buf[n-1] == ' '))
        buf[--n] = 0;
}

static int write_file(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    size_t done = 0;
    const char *p = buf;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            return -e;
        }
        if (n == 0) { close(fd); return -EIO; }
        done += (size_t)n;
    }
    fchmod(fd, mode);
    close(fd);
    return 0;
}

static void stat_report(struct sbuf *sb, const char *path)
{
    struct stat st;
    errno = 0;
    int r = stat(path, &st);
    sb_printf(sb, "stat %s rc=%d errno=%d", path, r, r ? errno : 0);
    if (r == 0) {
        sb_printf(sb, " mode=%o uid=%d gid=%d size=%lld",
                  (unsigned)(st.st_mode & 07777), (int)st.st_uid, (int)st.st_gid,
                  (long long)st.st_size);
    }
    sb_printf(sb, "\n");
}

int main(int argc, char **argv)
{
    const char *tag = argc > 1 ? argv[1] : "1";
    const char *mainjar = "/data/user_de/0/me.weishu.kernelsu/cache/main.jar";
    char sid_before[128], sid_after[128];
    read_sid(sid_before, sizeof(sid_before));

    int fd = -1;
    errno = 0;
    long mr = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1, (long)KSU_INSTALL_MAGIC2, 0L, &fd);
    int me1 = errno;
    dprintf(1, "dfapptest: magic r=%ld errno=%d fd=%d\n", mr, me1, fd);
    if (fd < 0) return 10;
    errno = 0;
    int grc = ioctl(fd, (unsigned long)KSU_IOCTL_GRANT_ROOT, 0);
    int ge = errno;
    if (grc != 0) {
        dprintf(1, "dfapptest: grant rc=%d errno=%d\n", grc, ge);
        return 11;
    }
    if (getuid() != 0 || geteuid() != 0) return 12;
    read_sid(sid_after, sizeof(sid_after));

    char out[65536];
    struct sbuf sb = { out, 0, sizeof(out) };
    sb_printf(&sb, "dfapptest tag=%s\n", tag);
    sb_printf(&sb, "sid_before=%s\nsid_after=%s\n", sid_before, sid_after);
    sb_printf(&sb, "uid=%d euid=%d gid=%d egid=%d\n", getuid(), geteuid(), getgid(), getegid());
    sb_printf(&sb, "magic1 r=%ld errno=%d fd=%d grant_rc=%d grant_errno=%d\n", mr, me1, fd, grc, ge);

    stat_report(&sb, mainjar);
    stat_report(&sb, "/data/user_de/0/me.weishu.kernelsu/cache");
    stat_report(&sb, "/data/user_de/0/me.weishu.kernelsu");
    stat_report(&sb, "/data/user_de/0");
    stat_report(&sb, "/data/user_de");
    stat_report(&sb, "/system/bin/app_process64");

    char xbuf[256];
    errno = 0;
    ssize_t xr = getxattr(mainjar, "security.selinux", xbuf, sizeof(xbuf) - 1);
    int xe = errno;
    sb_printf(&sb, "xattr_selinux mainjar rc=%zd errno=%d", xr, xe);
    if (xr > 0) {
        xbuf[xr] = 0;
        for (ssize_t i = 0; i < xr; i++) if (xbuf[i] == '\n') xbuf[i] = 0;
        sb_printf(&sb, " val=%s", xbuf);
    }
    sb_printf(&sb, "\n");

    errno = 0;
    int mfd = open(mainjar, O_RDONLY | O_CLOEXEC);
    int me2 = errno;
    sb_printf(&sb, "open_mainjar fd=%d errno=%d\n", mfd, me2);
    if (mfd >= 0) {
        unsigned char magic[16];
        errno = 0;
        ssize_t n = read(mfd, magic, sizeof(magic));
        sb_printf(&sb, "read_mainjar n=%zd errno=%d bytes=", n, n < 0 ? errno : 0);
        for (ssize_t i = 0; i < n && i < 16; i++) sb_printf(&sb, "%02x", magic[i]);
        sb_printf(&sb, "\n");
        close(mfd);
    }

    /* Run the exact libsu RootServiceManager command (without shell redirection),
     * capturing child stdout/stderr through a pipe. */
    int pfd[2];
    if (pipe(pfd) != 0) {
        sb_printf(&sb, "pipe failed errno=%d\n", errno);
    } else {
        pid_t pid = fork();
        if (pid == 0) {
            close(pfd[0]);
            dup2(pfd[1], 1);
            dup2(pfd[1], 2);
            if (pfd[1] > 2) close(pfd[1]);
            setenv("CLASSPATH", mainjar, 1);
            execl("/system/bin/app_process64", "app_process64",
                  "-Xnoimage-dex2oat", "/system/bin",
                  "com.topjohnwu.superuser.internal.RootServerMain",
                  "me.weishu.kernelsu/me.weishu.kernelsu.ui.KsuService",
                  "10473", "start", (char *)NULL);
            int ee = errno;
            dprintf(2, "EXECFAIL errno=%d\n", ee);
            _exit(127);
        }
        close(pfd[1]);
        if (pid < 0) {
            sb_printf(&sb, "fork failed errno=%d\n", errno);
            close(pfd[0]);
        } else {
            fcntl(pfd[0], F_SETFL, O_NONBLOCK);
            char childout[16384];
            size_t childlen = 0;
            int status = 0, exited = 0, killed = 0, eof = 0;
            for (int iter = 0; iter < 150; iter++) {
                for (;;) {
                    char tmp[1024];
                    ssize_t r = read(pfd[0], tmp, sizeof(tmp));
                    if (r > 0) {
                        size_t take = (size_t)r;
                        if (childlen + take > sizeof(childout)) take = sizeof(childout) - childlen;
                        if (take) { memcpy(childout + childlen, tmp, take); childlen += take; }
                        continue;
                    }
                    if (r == 0) { eof = 1; break; }
                    if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
                    break;
                }
                if (!exited) {
                    pid_t wr = waitpid(pid, &status, WNOHANG);
                    if (wr == pid) exited = 1;
                }
                if (eof && exited) break;
                usleep(20000);
                if (iter == 149) break;
            }
            if (!exited) {
                kill(pid, SIGKILL);
                killed = 1;
                waitpid(pid, &status, 0);
                exited = 1;
                /* final drain */
                for (;;) {
                    char tmp[1024];
                    ssize_t r = read(pfd[0], tmp, sizeof(tmp));
                    if (r > 0) {
                        size_t take = (size_t)r;
                        if (childlen + take > sizeof(childout)) take = sizeof(childout) - childlen;
                        if (take) { memcpy(childout + childlen, tmp, take); childlen += take; }
                        continue;
                    }
                    break;
                }
            }
            close(pfd[0]);
            if (WIFEXITED(status))
                sb_printf(&sb, "child exited status=%d killed=%d\n", WEXITSTATUS(status), killed);
            else if (WIFSIGNALED(status))
                sb_printf(&sb, "child signaled sig=%d killed=%d\n", WTERMSIG(status), killed);
            else
                sb_printf(&sb, "child status=0x%x killed=%d\n", status, killed);
            sb_printf(&sb, "child_output_len=%zu\n---child_output_begin---\n", childlen);
            if (childlen) {
                if (sb.len + childlen >= sb.cap) childlen = sb.cap - sb.len - 1;
                memcpy(sb.p + sb.len, childout, childlen);
                sb.len += childlen;
            }
            sb_printf(&sb, "\n---child_output_end---\n");
        }
    }
    sb_printf(&sb, "DONE\n");

    char status_path[256];
    snprintf(status_path, sizeof(status_path), "/data/media/0/dfapptest_%s.txt", tag);
    int w = write_file(status_path, sb.p, sb.len, 0644);
    if (w != 0) {
        dprintf(1, "dfapptest: status write failed %d\n", w);
        return 13;
    }
    return 0;
}
