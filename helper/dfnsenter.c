// Minimal mount-namespace enter helper for mrun.sh.
// The stock Android 14 toybox nsenter on this firmware misparses -t and
// always opens /proc/0/ns/mnt; the bundled busybox has no nsenter applet.
//
// Usage: dfnsenter -m -t PID [--] PROG [ARGS...]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(void)
{
    fprintf(stderr, "usage: dfnsenter -m -t PID [--] PROG [ARGS...]\n");
}

int main(int argc, char **argv)
{
    int mount_ns = 0;
    long pid = -1;
    int i = 1;

    for (; i < argc; i++) {
        const char *arg = argv[i];
        if (!strcmp(arg, "--")) {
            i++;
            break;
        }
        if (!strcmp(arg, "-m") || !strcmp(arg, "--mount")) {
            mount_ns = 1;
            continue;
        }
        if (!strcmp(arg, "-t") || !strcmp(arg, "--target")) {
            if (++i >= argc) {
                fprintf(stderr, "dfnsenter: missing PID after %s\n", arg);
                return 1;
            }
            pid = strtol(argv[i], NULL, 10);
            continue;
        }
        if (!strncmp(arg, "--target=", 9)) {
            pid = strtol(arg + 9, NULL, 10);
            continue;
        }
        if (arg[0] == '-' && arg[1]) {
            fprintf(stderr, "dfnsenter: unsupported option: %s\n", arg);
            return 1;
        }
        break;
    }

    if (!mount_ns || pid <= 0 || i >= argc) {
        usage();
        return 1;
    }

    char path[64];
    int n = snprintf(path, sizeof(path), "/proc/%ld/ns/mnt", pid);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        fprintf(stderr, "dfnsenter: bad pid: %ld\n", pid);
        return 1;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "dfnsenter: open %s: %s\n", path, strerror(errno));
        return 1;
    }
    if (setns(fd, CLONE_NEWNS) != 0) {
        fprintf(stderr, "dfnsenter: setns %s: %s\n", path, strerror(errno));
        close(fd);
        return 1;
    }
    close(fd);

    execvp(argv[i], &argv[i]);
    fprintf(stderr, "dfnsenter: exec %s: %s\n", argv[i], strerror(errno));
    return errno == ENOENT ? 127 : 126;
}
