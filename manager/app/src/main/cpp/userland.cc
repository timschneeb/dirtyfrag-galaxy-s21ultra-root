// DFRoot manager self-deployment helper.
// KernelSU's systemless userland is embedded in manager APK assets and
// installed here before any root shell/libsu use. The manager UID is
// recognized by KKO, so a forked child can call KSU_IOCTL_GRANT_ROOT on the
// injected driver fd, become uid 0 / init, and write /data/adb/ksu directly.

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ksu.h"

namespace {

constexpr int kDeployFileCount = 9;

const char *const kDeployDirs[] = {
    "/data/adb",
    "/data/adb/ksu",
    "/data/adb/ksu/bin",
    "/data/adb/ksu/lib",
    "/data/adb/ksu/log",
    "/data/adb/ksu/profile",
    "/data/adb/ksu/profile/selinux",
    "/data/adb/ksu/profile/templates",
    "/data/adb/ksu/module_configs",
    "/data/adb/modules",
    "/data/adb/modules_update",
    "/data/adb/mirror",
};

// Order must match the asset order in ManagerBootstrap.kt.
const char *const kDeployDest[kDeployFileCount] = {
    "/data/adb/ksu/bin/ksud",
    "/data/adb/ksu/bin/su",
    "/data/adb/ksu/bin/ksudrain",
    "/data/adb/ksu/bin/ksuev",
    "/data/adb/ksu/bin/busybox",
    "/data/adb/ksu/bin/dfnsenter",
    "/data/adb/ksu/mrun.sh",
    "/data/adb/ksu/ksudshim.sh",
    "/data/adb/ksu/lib/libadbroot.so",
};

const char *const kKsudSymlink = "/data/adb/ksud";
const char *const kKsudTarget = "/data/adb/ksu/bin/ksud";

int mkdir_p(const char *path, mode_t mode) {
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) {
        return -EINVAL;
    }
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p != '/') {
            continue;
        }
        *p = '\0';
        if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
            return -errno;
        }
        *p = '/';
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        return -errno;
    }
    if (chmod(tmp, mode) != 0) {
        return -errno;
    }
    return 0;
}

int write_entire(const char *path, const uint8_t *buf, size_t len, mode_t mode) {
    int wfd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (wfd < 0) {
        return -errno;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(wfd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(wfd);
            return err;
        }
        if (n == 0) {
            close(wfd);
            return -EIO;
        }
        off += (size_t)n;
    }
    if (fchmod(wfd, mode) != 0) {
        int err = -errno;
        close(wfd);
        return err;
    }
    if (close(wfd) != 0) {
        return -errno;
    }
    return 0;
}

int do_deploy(const uint8_t *const *data, const size_t *lens) {
    for (const char *dir : kDeployDirs) {
        int rc = mkdir_p(dir, 0755);
        if (rc != 0) {
            return rc;
        }
    }
    for (int i = 0; i < kDeployFileCount; ++i) {
        int rc = write_entire(kDeployDest[i], data[i], lens[i], 0755);
        if (rc != 0) {
            return rc;
        }
        struct stat st{};
        if (stat(kDeployDest[i], &st) != 0 || (size_t)st.st_size != lens[i] ||
            (st.st_mode & 0777) != 0755) {
            return -EIO;
        }
    }
    unlink(kKsudSymlink);
    if (symlink(kKsudTarget, kKsudSymlink) != 0) {
        return -errno;
    }
    char linkbuf[256];
    ssize_t n = readlink(kKsudSymlink, linkbuf, sizeof(linkbuf) - 1);
    if (n < 0 || (size_t)n != strlen(kKsudTarget) ||
        memcmp(linkbuf, kKsudTarget, (size_t)n) != 0) {
        return -EIO;
    }
    return 0;
}

} // namespace

int deploy_userland_files(const uint8_t *const *data, const size_t *lens, int count) {
    if (data == nullptr || lens == nullptr || count != kDeployFileCount) {
        return -EINVAL;
    }
    int driver_fd = get_ksu_driver_fd();
    if (driver_fd < 0) {
        return -ENOENT;
    }

    pid_t pid = fork();
    if (pid < 0) {
        return -errno;
    }
    if (pid == 0) {
        // Child: only raw syscalls until _exit. Do not return to JNI.
        errno = 0;
        int grant_rc = ioctl(driver_fd, KSU_IOCTL_GRANT_ROOT, 0);
        if (grant_rc != 0 || getuid() != 0 || geteuid() != 0) {
            _exit(11);
        }
        if (getgid() != 0) {
            setgid(0);
        }
        if (getegid() != 0) {
            setegid(0);
        }
        umask(0);
        int rc = do_deploy(data, lens);
        if (rc == 0) {
            _exit(0);
        }
        int code = (-rc) & 0x7f;
        if (code == 0) {
            code = 1;
        }
        _exit(100 + code);
    }

    int status = 0;
    for (;;) {
        pid_t w = waitpid(pid, &status, 0);
        if (w == pid) {
            break;
        }
        if (w < 0 && errno == EINTR) {
            continue;
        }
        return -errno;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return -EINTR;
    }
    return -EIO;
}
