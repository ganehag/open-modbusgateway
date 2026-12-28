/*
 * This file is part of Open MQTT Modbus Gateway (openmmg)
 * https://github.com/ganehag/open-modbusgateway.
 *
 * Copyright (c) 2023 Mikael Ganehag Brorsson.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <libgen.h>
#include <limits.h>
#include <modbus/modbus.h>
#include <mosquitto.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "automation.h"
#include "config_parser.h"
#include "filters.h"
#include "log.h"
#include "mqtt_client.h"
#include "request.h"

static volatile sig_atomic_t run = 1;
static volatile sig_atomic_t reopen_log_requested = 0;

const char logfile_path[] = "/var/log/openmmg.log";
const char pidfile_path[] = "/var/run/openmmg.pid";

#define SHUTDOWN_GRACE_PERIOD_MS 10000U
#define SHUTDOWN_WAIT_SLICE_MS 1000U
#define DAEMON_STARTUP_TIMEOUT_MS 10000U
#define DAEMON_TERMINATE_TIMEOUT_MS 5000U
#define DAEMON_TERMINATE_SLICE_MS 50U

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int daemon_pidfile_fd = -1;
static int daemon_pidfile_active = 0;
static int daemon_status_fd = -1;
static int config_lock_fd = -1;

typedef struct {
    int drop_user;
    int drop_group;
    uid_t uid;
    gid_t gid;
    char username[64];
} privilege_target_t;

static void
usage(FILE *stream) {
    fprintf(stream, "Usage:\n\topenmmg -c <configfile> [-D] [-d] [-v] [-h]\n");
    fprintf(stream, "Options:\n");
    fprintf(stream, "\t-c <configfile>\t\tPath to configuration file.\n");
    fprintf(stream, "\t-D\t\t\tRun as daemon.\n");
    fprintf(stream, "\t-d\t\t\tEnable debug mode.\n");
    fprintf(stream, "\t-v\t\t\tEnable verbose mode.\n");
    fprintf(stream, "\t-h\t\t\tShow this help.\n");
}

static void
handle_signal(int s) {
    (void)s;
    run = 0;
}

static void
handle_sighup(int s) {
    (void)s;
    // Only set a flag; logging and reopening happen in the main loop. Use an
    // atomic store so a concurrent clear in the main thread cannot lose it.
    __atomic_store_n(&reopen_log_requested, 1, __ATOMIC_RELAXED);
}

static void
process_log_reopen_request(void) {
    if (__atomic_exchange_n(&reopen_log_requested, 0, __ATOMIC_SEQ_CST) == 0) {
        return;
    }

    (void)log_reopen();
}

static int
install_signal_handlers(void) {
    struct sigaction ignore;
    memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    ignore.sa_flags = 0;
    if (sigaction(SIGPIPE, &ignore, NULL) != 0) {
        flog(NULL, "unable to ignore SIGPIPE: %s\n", strerror(errno));
        return -1;
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    // Do not set SA_RESTART so blocking waits observe shutdown promptly.
    action.sa_flags = 0;
    if (sigaction(SIGINT, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0) {
        flog(NULL, "unable to install signal handlers: %s\n", strerror(errno));
        return -1;
    }

    struct sigaction hup_action;
    memset(&hup_action, 0, sizeof(hup_action));
    hup_action.sa_handler = handle_sighup;
    sigemptyset(&hup_action.sa_mask);
    hup_action.sa_flags = 0;
    if (sigaction(SIGHUP, &hup_action, NULL) != 0) {
        flog(NULL, "unable to install SIGHUP handler: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

static int
sleep_interruptible_seconds(unsigned int seconds) {
    struct timespec remaining = {(time_t)seconds, 0};
    while (run && (remaining.tv_sec > 0 || remaining.tv_nsec > 0)) {
        // Sleep in bounded slices so shutdown and SIGHUP handling stay
        // responsive even if a signal is not delivered to this thread.
        struct timespec slice = remaining;
        if (slice.tv_sec > 1) {
            slice.tv_sec = 1;
            slice.tv_nsec = 0;
        }
        struct timespec left = {0, 0};
        if (nanosleep(&slice, &left) != 0) {
            if (errno != EINTR) {
                return -1;
            }
            remaining = left;
        } else {
            remaining.tv_sec -= slice.tv_sec;
            remaining.tv_nsec -= slice.tv_nsec;
            if (remaining.tv_nsec < 0) {
                remaining.tv_sec--;
                remaining.tv_nsec += 1000000000L;
            }
        }
        process_log_reopen_request();
    }
    return run ? 0 : -1;
}

static int
mqtt_connect_error_is_transient(int rc) {
    switch (rc) {
    case MOSQ_ERR_ERRNO:
        switch (errno) {
        case EINPROGRESS:
        case EALREADY:
        case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
        case EWOULDBLOCK:
#endif
        case ECONNREFUSED:
        case ECONNRESET:
        case ECONNABORTED:
        case ETIMEDOUT:
        case ENETDOWN:
        case ENETUNREACH:
        case ENETRESET:
        case EHOSTDOWN:
        case EHOSTUNREACH:
        case EPIPE:
        case ENOTCONN:
        case EADDRNOTAVAIL:
            return 1;
        default:
            return 0;
        }
    case MOSQ_ERR_EAI:
    case MOSQ_ERR_NO_CONN:
    case MOSQ_ERR_CONN_REFUSED:
    case MOSQ_ERR_CONN_LOST:
        return 1;
    default:
        return 0;
    }
}

static int
resolve_relative_path(const char *config_dir,
                      char *path,
                      size_t path_size,
                      const char *label) {
    if (path[0] == '\0' || path[0] == '/') {
        return 0;
    }

    char joined[PATH_MAX];
    int written = snprintf(joined, sizeof(joined), "%s/%s", config_dir, path);
    if (written < 0 || (size_t)written >= sizeof(joined)) {
        flog(NULL,
             "unable to resolve %s path '%s': path too long\n",
             label,
             path);
        return -1;
    }

    char resolved[PATH_MAX];
    if (realpath(joined, resolved) == NULL) {
        flog(NULL,
             "unable to resolve %s path '%s': %s\n",
             label,
             path,
             strerror(errno));
        return -1;
    }

    size_t length = strlen(resolved);
    if (length >= path_size) {
        flog(NULL,
             "unable to resolve %s path '%s': resolved path too long\n",
             label,
             path);
        return -1;
    }
    memcpy(path, resolved, length + 1);
    return 0;
}

static int
resolve_config_relative_paths(const char *config_path, config_t *config) {
    char config_dir[PATH_MAX];
    char config_resolved[PATH_MAX];
    char *directory = NULL;
    if (realpath(config_path, config_resolved) != NULL) {
        int written =
            snprintf(config_dir, sizeof(config_dir), "%s", config_resolved);
        if (written < 0 || (size_t)written >= sizeof(config_dir)) {
            flog(NULL, "unable to determine config directory\n");
            return -1;
        }
        directory = dirname(config_dir);
        if (directory == NULL) {
            flog(NULL, "unable to determine config directory\n");
            return -1;
        }
    } else {
        int saved_errno = errno;
        struct stat info;
        // Pipe-backed configuration sources such as /dev/stdin and /dev/fd/N
        // cannot be canonicalized because their target is not a filesystem
        // path. Resolve relative paths against the working directory in that
        // case; regular files still require a successful realpath above.
        if (stat(config_path, &info) != 0 || S_ISREG(info.st_mode)) {
            flog(NULL,
                 "unable to resolve config file '%s': %s\n",
                 config_path,
                 strerror(saved_errno));
            return -1;
        }
        if (getcwd(config_dir, sizeof(config_dir)) == NULL) {
            flog(NULL,
                 "unable to determine working directory for config '%s': %s\n",
                 config_path,
                 strerror(errno));
            return -1;
        }
        directory = config_dir;
    }

    if (resolve_relative_path(directory,
                              config->automation_script,
                              sizeof(config->automation_script),
                              "automation script") != 0 ||
        resolve_relative_path(directory,
                              config->ca_cert_path,
                              sizeof(config->ca_cert_path),
                              "TLS CA certificate") != 0 ||
        resolve_relative_path(directory,
                              config->cert_path,
                              sizeof(config->cert_path),
                              "TLS client certificate") != 0 ||
        resolve_relative_path(directory,
                              config->key_path,
                              sizeof(config->key_path),
                              "TLS client key") != 0) {
        return -1;
    }
    return 0;
}

static void
unlink_locked_pidfile_fd(int fd) {
    if (fd < 0) {
        return;
    }

    // Only unlink the path if it still refers to the regular file we locked;
    // never remove a replacement PID file created by a new instance.
    struct stat fd_stat;
    struct stat path_stat;
    if (fstat(fd, &fd_stat) != 0 || !S_ISREG(fd_stat.st_mode) ||
        lstat(pidfile_path, &path_stat) != 0 || !S_ISREG(path_stat.st_mode) ||
        fd_stat.st_dev != path_stat.st_dev ||
        fd_stat.st_ino != path_stat.st_ino) {
        return;
    }
    // Unlink while the lock is still held so a new instance cannot create and
    // lock a new file before this path is removed.
    if (unlink(pidfile_path) != 0 && errno != ENOENT) {
        flog(NULL, "unable to remove PID file: %s\n", strerror(errno));
    }
}

static void
unlink_pidfile(void) {
    if (!daemon_pidfile_active) {
        return;
    }

    daemon_pidfile_active = 0;
    if (daemon_pidfile_fd >= 0) {
        unlink_locked_pidfile_fd(daemon_pidfile_fd);
        close(daemon_pidfile_fd);
        daemon_pidfile_fd = -1;
    }
}

static void
notify_daemon_parent(int fd, unsigned char status) {
    if (fd < 0) {
        return;
    }
    ssize_t written;
    do {
        written = write(fd, &status, 1);
    } while (written < 0 && errno == EINTR);
    close(fd);
}

static void
notify_daemon_status(unsigned char status) {
    int fd = daemon_status_fd;
    daemon_status_fd = -1;
    notify_daemon_parent(fd, status);
}

static int
move_fd_above_stderr(int fd) {
    if (fd > STDERR_FILENO) {
        return fd;
    }
    int newfd;
    do {
        newfd = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    } while (newfd < 0 && errno == EINTR);
    if (newfd < 0) {
        return -1;
    }
    close(fd);
    return newfd;
}

static int
config_path_is_fd_alias(const char *path) {
    return strcmp(path, "/dev/stdin") == 0 ||
           strncmp(path, "/dev/fd/", 7) == 0 ||
           strncmp(path, "/proc/self/fd/", 14) == 0 ||
           strncmp(path, "/proc/thread-self/fd/", 21) == 0;
}

static void
hash_config_lock_key(const char *canonical_path, char *out, size_t out_size) {
    uint64_t first = 1469598103934665603ULL;
    uint64_t second = 0x9e3779b97f4a7c15ULL;
    for (const unsigned char *cursor = (const unsigned char *)canonical_path;
         *cursor != '\0';
         cursor++) {
        first ^= *cursor;
        first *= 1099511628211ULL;
        second += (uint64_t)*cursor + 0x9e3779b97f4a7c15ULL;
        second ^= first >> 7;
        second *= 0x100000001b3ULL;
    }
    snprintf(out,
             out_size,
             "%016llx%016llx",
             (unsigned long long)first,
             (unsigned long long)second);
}

static int
resolve_config_lock_key(int fd,
                        const char *config_path,
                        char *key,
                        size_t key_size) {
    char resolved[PATH_MAX];

    if (config_path_is_fd_alias(config_path)) {
        char proc_path[64];
        snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
        ssize_t length = readlink(proc_path, resolved, sizeof(resolved) - 1);
        if (length > 0) {
            resolved[length] = '\0';
            char canonical[PATH_MAX];
            if (realpath(resolved, canonical) != NULL) {
                if (strlen(canonical) >= key_size) {
                    return -1;
                }
                strcpy(key, canonical);
                return 0;
            }
            if (strlen(resolved) >= key_size) {
                return -1;
            }
            strcpy(key, resolved);
            return 0;
        }
        // No usable /proc link; fall back to hashing the given alias path.
        if (strlen(config_path) >= key_size) {
            return -1;
        }
        strcpy(key, config_path);
        return 0;
    }

    if (realpath(config_path, resolved) != NULL) {
        if (strlen(resolved) >= key_size) {
            return -1;
        }
        strcpy(key, resolved);
        return 0;
    }

    // If the final component vanished between open and resolution, canonicalize
    // the parent directory and keep the basename so the lock key remains stable
    // when the same path is later recreated.
    char lexical[PATH_MAX];
    if (strlen(config_path) < sizeof(lexical)) {
        strcpy(lexical, config_path);
        char *slash = strrchr(lexical, '/');
        const char *base = NULL;
        char parent[PATH_MAX];
        if (slash == NULL) {
            strcpy(parent, ".");
            base = lexical;
        } else if (slash == lexical) {
            strcpy(parent, "/");
            base = slash + 1;
        } else {
            *slash = '\0';
            strcpy(parent, lexical);
            base = slash + 1;
        }
        if (base[0] != '\0') {
            char resolved_parent[PATH_MAX];
            if (realpath(parent, resolved_parent) != NULL) {
                int written;
                if (strcmp(resolved_parent, "/") == 0) {
                    written = snprintf(resolved, sizeof(resolved), "/%s", base);
                } else {
                    written = snprintf(resolved,
                                       sizeof(resolved),
                                       "%s/%s",
                                       resolved_parent,
                                       base);
                }
                if (written > 0 && (size_t)written < sizeof(resolved)) {
                    if (strlen(resolved) >= key_size) {
                        return -1;
                    }
                    strcpy(key, resolved);
                    return 0;
                }
            }
        }
    }

    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    ssize_t length = readlink(proc_path, resolved, sizeof(resolved) - 1);
    if (length > 0) {
        resolved[length] = '\0';
        if (strlen(resolved) >= key_size) {
            return -1;
        }
        strcpy(key, resolved);
        return 0;
    }

    if (strlen(config_path) >= key_size) {
        return -1;
    }
    strcpy(key, config_path);
    return 0;
}

static int
open_config_lock_directory(char *path_out, size_t path_out_size) {
    char first[PATH_MAX];
    char fallback[PATH_MAX];
    uid_t euid = geteuid();

    if (euid == 0) {
        snprintf(first, sizeof(first), "/run/openmmg");
    } else {
        snprintf(first, sizeof(first), "/tmp/openmmg-locks-%u", (unsigned)euid);
    }
    snprintf(
        fallback, sizeof(fallback), "/tmp/openmmg-locks-%u", (unsigned)euid);

    const char *candidates[2] = {first, fallback};
    int candidate_count = strcmp(first, fallback) == 0 ? 1 : 2;
    for (int i = 0; i < candidate_count; i++) {
        const char *dir = candidates[i];
        struct stat info;
        if (lstat(dir, &info) != 0) {
            if (errno != ENOENT) {
                if (i + 1 < candidate_count &&
                    (errno == EACCES || errno == EROFS || errno == EPERM)) {
                    continue;
                }
                flog(
                    NULL,
                    "unable to inspect configuration lock directory '%s': %s\n",
                    dir,
                    strerror(errno));
                return -1;
            }
            if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
                if (i + 1 < candidate_count &&
                    (errno == EACCES || errno == EROFS || errno == EPERM ||
                     errno == ENOENT)) {
                    continue;
                }
                flog(NULL,
                     "unable to create configuration lock directory '%s': %s\n",
                     dir,
                     strerror(errno));
                return -1;
            }
            if (lstat(dir, &info) != 0) {
                flog(
                    NULL,
                    "unable to inspect configuration lock directory '%s': %s\n",
                    dir,
                    strerror(errno));
                return -1;
            }
        }
        if (!S_ISDIR(info.st_mode) || info.st_uid != euid ||
            (info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            flog(NULL,
                 "refusing unsafe configuration lock directory '%s'\n",
                 dir);
            return -1;
        }
        int fd;
        do {
            fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            if (i + 1 < candidate_count &&
                (errno == EACCES || errno == EROFS || errno == EPERM)) {
                continue;
            }
            flog(NULL,
                 "unable to open configuration lock directory '%s': %s\n",
                 dir,
                 strerror(errno));
            return -1;
        }
        struct stat fd_info;
        if (fstat(fd, &fd_info) != 0 || !S_ISDIR(fd_info.st_mode) ||
            fd_info.st_uid != euid ||
            (fd_info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            close(fd);
            flog(NULL,
                 "configuration lock directory '%s' changed unexpectedly\n",
                 dir);
            return -1;
        }
        if (strlen(dir) >= path_out_size) {
            close(fd);
            flog(NULL, "configuration lock directory path is too long\n");
            return -1;
        }
        strcpy(path_out, dir);
        return fd;
    }
    return -1;
}

static int
acquire_config_lock_fd(int config_fd, const char *config_path) {
    struct stat info;

    if (config_lock_fd >= 0) {
        return 0;
    }

    if (fstat(config_fd, &info) != 0) {
        flog(NULL,
             "unable to inspect configuration '%s': %s\n",
             config_path,
             strerror(errno));
        return -1;
    }
    if (!S_ISREG(info.st_mode)) {
        flog(NULL,
             "warning: configuration '%s' is not a regular file; skipping "
             "single-instance lock\n",
             config_path);
        return 0;
    }

    char key[PATH_MAX];
    if (resolve_config_lock_key(config_fd, config_path, key, sizeof(key)) !=
        0) {
        flog(NULL,
             "unable to resolve configuration '%s' for locking\n",
             config_path);
        return -1;
    }

    char lock_dir[PATH_MAX];
    int dir_fd = open_config_lock_directory(lock_dir, sizeof(lock_dir));
    if (dir_fd < 0) {
        return -1;
    }

    char hash[33];
    hash_config_lock_key(key, hash, sizeof(hash));
    char lock_name[64];
    snprintf(lock_name, sizeof(lock_name), "config-%s.lock", hash);

    int lock_fd;
    do {
        lock_fd = openat(
            dir_fd, lock_name, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    } while (lock_fd < 0 && errno == EINTR);
    if (lock_fd < 0) {
        int saved_errno = errno;
        close(dir_fd);
        flog(NULL,
             "unable to open configuration lock file in '%s': %s\n",
             lock_dir,
             strerror(saved_errno));
        return -1;
    }
    close(dir_fd);

    struct stat lock_info;
    if (fstat(lock_fd, &lock_info) != 0 || !S_ISREG(lock_info.st_mode) ||
        lock_info.st_nlink != 1 || lock_info.st_uid != geteuid()) {
        close(lock_fd);
        flog(NULL, "refusing unsafe configuration lock file for '%s'\n", key);
        return -1;
    }
    if ((lock_info.st_mode & 0077) != 0 && fchmod(lock_fd, 0600) != 0) {
        int saved_errno = errno;
        close(lock_fd);
        flog(NULL,
             "unable to secure configuration lock file for '%s': %s\n",
             key,
             strerror(saved_errno));
        return -1;
    }

    int lock_result;
    do {
        lock_result = flock(lock_fd, LOCK_EX | LOCK_NB);
    } while (lock_result < 0 && errno == EINTR);
    if (lock_result != 0) {
        int saved_errno = errno;
        close(lock_fd);
        if (saved_errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
            || saved_errno == EWOULDBLOCK
#endif
        ) {
            flog(NULL, "another instance is using this configuration\n");
        } else {
            flog(NULL,
                 "unable to lock configuration '%s': %s\n",
                 config_path,
                 strerror(saved_errno));
        }
        return -1;
    }

    if (lock_fd <= STDERR_FILENO) {
        int moved = move_fd_above_stderr(lock_fd);
        if (moved < 0) {
            int saved_errno = errno;
            close(lock_fd);
            flog(NULL,
                 "unable to configure configuration lock descriptor: %s\n",
                 strerror(saved_errno));
            return -1;
        }
        lock_fd = moved;
    }

    config_lock_fd = lock_fd;
    return 0;
}

static int
load_config_from_path(const char *path, config_t *config) {
    int fd;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return CONFIG_PARSER_ERROR_FILE_NOT_FOUND;
        }
        flog(NULL,
             "unable to open config file '%s': %s\n",
             path,
             strerror(errno));
        return CONFIG_PARSER_ERROR;
    }

    struct stat info;
    if (fstat(fd, &info) != 0) {
        int saved_errno = errno;
        close(fd);
        flog(NULL,
             "unable to inspect config file '%s': %s\n",
             path,
             strerror(saved_errno));
        return CONFIG_PARSER_ERROR;
    }
    if (S_ISREG(info.st_mode) && acquire_config_lock_fd(fd, path) != 0) {
        close(fd);
        return CONFIG_PARSER_ERROR;
    }
    if (!S_ISREG(info.st_mode)) {
        flog(NULL,
             "warning: configuration '%s' is not a regular file; skipping "
             "single-instance lock\n",
             path);
    }

    if (S_ISREG(info.st_mode) && lseek(fd, 0, SEEK_SET) < 0) {
        int saved_errno = errno;
        close(fd);
        flog(NULL,
             "unable to seek config file '%s': %s\n",
             path,
             strerror(saved_errno));
        return CONFIG_PARSER_ERROR;
    }
    FILE *file = fdopen(fd, "r");
    if (file == NULL) {
        int saved_errno = errno;
        close(fd);
        flog(NULL,
             "unable to read config file '%s': %s\n",
             path,
             strerror(saved_errno));
        return CONFIG_PARSER_ERROR;
    }
    int parse_result = config_parse_file(file, config);
    fclose(file);
    return parse_result;
}

static int
resolve_privilege_target(const config_t *config, privilege_target_t *target) {
    memset(target, 0, sizeof(*target));

    if (config->run_as_user[0] != '\0') {
        errno = 0;
        struct passwd *pw = getpwnam(config->run_as_user);
        if (pw == NULL) {
            int saved_errno = errno;
            flog(NULL,
                 "unable to resolve run_as_user '%s': %s\n",
                 config->run_as_user,
                 saved_errno != 0 ? strerror(saved_errno) : "user not found");
            return -1;
        }
        int written = snprintf(target->username,
                               sizeof(target->username),
                               "%s",
                               config->run_as_user);
        if (written < 0 || (size_t)written >= sizeof(target->username)) {
            flog(NULL,
                 "run_as_user '%s' name is too long\n",
                 config->run_as_user);
            return -1;
        }
        target->drop_user = 1;
        target->uid = pw->pw_uid;
        target->gid = pw->pw_gid;
    }

    if (config->run_as_group[0] != '\0') {
        errno = 0;
        struct group *gr = getgrnam(config->run_as_group);
        if (gr == NULL) {
            int saved_errno = errno;
            flog(NULL,
                 "unable to resolve run_as_group '%s': %s\n",
                 config->run_as_group,
                 saved_errno != 0 ? strerror(saved_errno) : "group not found");
            return -1;
        }
        target->drop_group = 1;
        target->gid = gr->gr_gid;
    }

    return 0;
}

static void
adjust_daemon_logfile_ownership(const privilege_target_t *target) {
    if (geteuid() != 0 || (!target->drop_user && !target->drop_group)) {
        return;
    }

    // The log file was opened while privileged; hand the already-open
    // descriptor to the runtime user so SIGHUP log reopening continues to work
    // after the privilege drop without a pathname TOCTOU.
    uid_t owner = target->drop_user ? target->uid : (uid_t)-1;
    if (log_chown(owner, target->gid) != 0) {
        flog(NULL,
             "warning: unable to change ownership of log file '%s': %s\n",
             logfile_path,
             strerror(errno));
    }
}

static int
drop_privileges(const privilege_target_t *target) {
    if (!target->drop_user && !target->drop_group) {
        return 0;
    }

    if (geteuid() != 0) {
        int uid_ok = !target->drop_user || target->uid == geteuid();
        int gid_ok = !target->drop_group || target->gid == getegid();
        if (uid_ok && gid_ok) {
            // Already running as the requested identity; unprivileged callers
            // cannot adjust supplementary groups, but no drop is required.
            return 0;
        }
        flog(NULL,
             "unable to drop privileges without root privileges "
             "(current uid %u, gid %u)\n",
             (unsigned int)geteuid(),
             (unsigned int)getegid());
        return -1;
    }

    if (target->drop_user) {
        if (initgroups(target->username, target->gid) != 0) {
            flog(NULL,
                 "unable to initialize supplementary groups for '%s': %s\n",
                 target->username,
                 strerror(errno));
            return -1;
        }
    } else if (setgroups(0, NULL) != 0) {
        flog(NULL,
             "unable to clear supplementary groups: %s\n",
             strerror(errno));
        return -1;
    }

    if (setgid(target->gid) != 0) {
        flog(NULL,
             "unable to setgid to %u: %s\n",
             (unsigned int)target->gid,
             strerror(errno));
        return -1;
    }

    if (target->drop_user && setuid(target->uid) != 0) {
        flog(NULL,
             "unable to setuid to %u: %s\n",
             (unsigned int)target->uid,
             strerror(errno));
        return -1;
    }

    if ((target->drop_user &&
         (getuid() != target->uid || geteuid() != target->uid)) ||
        getgid() != target->gid || getegid() != target->gid) {
        flog(NULL, "privilege drop verification failed\n");
        return -1;
    }

    return 0;
}

static int
ensure_standard_fds_open(void) {
    for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; fd++) {
        int flags;
        do {
            flags = fcntl(fd, F_GETFD);
        } while (flags < 0 && errno == EINTR);
        if (flags >= 0 || errno != EBADF) {
            continue;
        }
        FILE *stream = fd == STDIN_FILENO
                           ? stdin
                           : (fd == STDOUT_FILENO ? stdout : stderr);
        if (freopen("/dev/null", "r+", stream) == NULL) {
            return -1;
        }
        if (fileno(stream) != fd) {
            errno = EBADF;
            return -1;
        }
    }
    return 0;
}

static int
redirect_standard_fds_to_devnull(void) {
    if (freopen("/dev/null", "r+", stdin) == NULL ||
        freopen("/dev/null", "r+", stdout) == NULL ||
        freopen("/dev/null", "r+", stderr) == NULL) {
        return -1;
    }
    return 0;
}

static int
daemon_remaining_timeout_ms(const struct timespec *deadline) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    long long remaining_ms =
        ((long long)deadline->tv_sec - now.tv_sec) * 1000LL +
        ((long long)deadline->tv_nsec - now.tv_nsec) / 1000000LL;
    if (remaining_ms <= 0) {
        return 0;
    }
    if (remaining_ms > INT_MAX) {
        return INT_MAX;
    }
    return (int)remaining_ms;
}

static int
wait_for_daemon_status(int fd) {
    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        flog(NULL,
             "unable to read daemon startup status: %s\n",
             strerror(errno));
        return -1;
    }
    deadline.tv_sec += DAEMON_STARTUP_TIMEOUT_MS / 1000U;
    deadline.tv_nsec += (long)(DAEMON_STARTUP_TIMEOUT_MS % 1000U) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }

    for (;;) {
        int timeout_ms = daemon_remaining_timeout_ms(&deadline);
        if (timeout_ms < 0) {
            flog(NULL,
                 "unable to read daemon startup status: %s\n",
                 strerror(errno));
            return -1;
        }
        if (timeout_ms == 0) {
            flog(NULL, "timed out waiting for daemon startup\n");
            return -1;
        }

        struct pollfd pfd = {
            .fd = fd,
            .events = POLLIN,
            .revents = 0,
        };
        int ready = poll(&pfd, 1, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) {
                if (!run) {
                    flog(NULL, "daemon startup interrupted\n");
                    return -1;
                }
                continue;
            }
            flog(NULL,
                 "unable to read daemon startup status: %s\n",
                 strerror(errno));
            return -1;
        }
        if (ready == 0) {
            flog(NULL, "timed out waiting for daemon startup\n");
            return -1;
        }

        unsigned char status = 1;
        ssize_t bytes;
        do {
            bytes = read(fd, &status, 1);
        } while (bytes < 0 && errno == EINTR && run);
        if (bytes == 1 && status == 0) {
            return 0;
        }
        if (bytes < 0) {
            flog(NULL,
                 "unable to read daemon startup status: %s\n",
                 strerror(errno));
        } else {
            flog(NULL, "daemon failed to start\n");
        }
        return -1;
    }
}

static int
wait_for_daemon_child_exit(pid_t pid, unsigned int timeout_ms) {
    unsigned int waited_ms = 0;
    for (;;) {
        pid_t result = waitpid(pid, NULL, WNOHANG);
        if (result == pid) {
            return 0;
        }
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ECHILD) {
                return 0;
            }
            return -1;
        }
        if (waited_ms >= timeout_ms) {
            return -1;
        }
        unsigned int slice_ms = timeout_ms - waited_ms;
        if (slice_ms > DAEMON_TERMINATE_SLICE_MS) {
            slice_ms = DAEMON_TERMINATE_SLICE_MS;
        }
        struct timespec pause = {slice_ms / 1000U,
                                 (long)(slice_ms % 1000U) * 1000000L};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {
        }
        waited_ms += slice_ms;
    }
}

static void
terminate_daemon_child(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    kill(pid, SIGTERM);
    if (wait_for_daemon_child_exit(pid, DAEMON_TERMINATE_TIMEOUT_MS) == 0) {
        return;
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {
    }
}

static void
disable_core_dumps_and_dumpability(void) {
    struct rlimit core_limit;
    core_limit.rlim_cur = 0;
    core_limit.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &core_limit) != 0) {
        flog(NULL,
             "warning: unable to disable core dumps: %s\n",
             strerror(errno));
    }
#if defined(__linux__) && defined(PR_SET_DUMPABLE)
    if (prctl(PR_SET_DUMPABLE, 0) != 0) {
        flog(NULL,
             "warning: unable to disable process dumpability: %s\n",
             strerror(errno));
    }
#if defined(PR_GET_DUMPABLE)
    int dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    if (dumpable != 0) {
        flog(NULL,
             "warning: process is still dumpable (PR_GET_DUMPABLE=%d)\n",
             dumpable);
    }
#endif
#endif
}

static int
parse_proc_fd_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long value = strtol(name, &end, 10);
    if (errno != 0 || end == name || *end != '\0' || value < 0 ||
        value > INT_MAX) {
        return -1;
    }
    return (int)value;
}

static void
close_inherited_fds(int keep_fd1, int keep_fd2) {
    DIR *dir = opendir("/proc/self/fd");
    if (dir != NULL) {
        int dir_fd = dirfd(dir);
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL) {
            int fd = parse_proc_fd_name(entry->d_name);
            if (fd < 3 || fd == dir_fd || fd == keep_fd1 || fd == keep_fd2) {
                continue;
            }
            while (close(fd) < 0 && errno == EINTR) {
            }
        }
        closedir(dir);
        return;
    }

    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 65536) {
        max_fd = 65536;
    }
    for (int fd = 3; fd < (int)max_fd; fd++) {
        if (fd == keep_fd1 || fd == keep_fd2) {
            continue;
        }
        close(fd);
    }
}

static void
log_security_warnings(const config_t *config) {
    // clean_session=false is rejected by config validation, so only warn for
    // settings that are still accepted at startup.
    if ((config->username[0] != '\0' || config->password[0] != '\0') &&
        config->ca_cert_path[0] == '\0') {
        flog(NULL,
             "warning: MQTT credentials are configured without TLS; "
             "credentials may be sent in plaintext\n");
    }
    if (config->ca_cert_path[0] != '\0' && !config->verify_ca_cert) {
        flog(NULL,
             "warning: TLS certificate verification is disabled "
             "(verify_ca_cert is false)\n");
    }
    if (config->max_inflight_requests > 100U) {
        flog(NULL,
             "warning: max_inflight_requests is above 100; high limits "
             "increase resource exposure to untrusted publishers\n");
    }
}

static int
daemonize(void) {
    int status_pipe[2];
    if (pipe(status_pipe) != 0) {
        flog(NULL,
             "unable to create daemon startup pipe: %s\n",
             strerror(errno));
        return -1;
    }

    int read_fd = move_fd_above_stderr(status_pipe[0]);
    if (read_fd < 0) {
        flog(NULL,
             "unable to configure daemon startup pipe: %s\n",
             strerror(errno));
        close(status_pipe[0]);
        close(status_pipe[1]);
        return -1;
    }
    status_pipe[0] = read_fd;
    int write_fd = move_fd_above_stderr(status_pipe[1]);
    if (write_fd < 0) {
        flog(NULL,
             "unable to configure daemon startup pipe: %s\n",
             strerror(errno));
        close(status_pipe[0]);
        close(status_pipe[1]);
        return -1;
    }
    status_pipe[1] = write_fd;

    if (fcntl(status_pipe[0], F_SETFD, FD_CLOEXEC) == -1 ||
        fcntl(status_pipe[1], F_SETFD, FD_CLOEXEC) == -1) {
        flog(NULL,
             "unable to configure daemon startup pipe: %s\n",
             strerror(errno));
        close(status_pipe[0]);
        close(status_pipe[1]);
        return -1;
    }

    // fork off the parent process
    pid_t pid = fork();
    if (pid < 0) {
        flog(NULL, "unable to fork daemon process: %s\n", strerror(errno));
        close(status_pipe[0]);
        close(status_pipe[1]);
        return -1;
    }

    // if we got a good PID, wait for the child startup status before exiting
    if (pid > 0) {
        close(status_pipe[1]);
        int status_ok = wait_for_daemon_status(status_pipe[0]);
        close(status_pipe[0]);
        if (status_ok != 0) {
            terminate_daemon_child(pid);
            exit(EXIT_FAILURE);
        }
        exit(EXIT_SUCCESS);
    }

    // child process
    close(status_pipe[0]);
    int status_fd = status_pipe[1];
    close_inherited_fds(config_lock_fd, status_fd);

    if (ensure_standard_fds_open() != 0) {
        flog(NULL,
             "unable to prepare standard file descriptors: %s\n",
             strerror(errno));
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    // change the file mode mask
    umask(077);

    int fd =
        open(pidfile_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        flog(NULL, "unable to open PID file\n");
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        flog(NULL, "process already running\n");
        close(fd);
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    char pidbuf[16] = {0};
    if (fchmod(fd, 0600) != 0 || ftruncate(fd, 0) != 0 ||
        lseek(fd, 0, SEEK_SET) < 0 ||
        snprintf(pidbuf, sizeof(pidbuf), "%d", getpid()) < 0 ||
        write(fd, pidbuf, strlen(pidbuf)) != (ssize_t)strlen(pidbuf)) {
        flog(NULL, "unable to write PID file\n");
        unlink_locked_pidfile_fd(fd);
        close(fd);
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    daemon_pidfile_fd = fd;
    daemon_pidfile_active = 1;

    if (set_logfile(logfile_path) != 0) {
        flog(NULL, "unable to open log file '%s'\n", logfile_path);
        unlink_pidfile();
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    disable_core_dumps_and_dumpability();

    // create a new SID for the child process
    if (setsid() < 0) {
        flog(NULL, "unable to create new SID for child process\n");
        unlink_pidfile();
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    // change the current working directory
    if ((chdir("/")) < 0) {
        flog(NULL, "unable to change working directory to '/'\n");
        unlink_pidfile();
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    if (redirect_standard_fds_to_devnull() != 0) {
        flog(NULL,
             "unable to redirect standard file descriptors: %s\n",
             strerror(errno));
        unlink_pidfile();
        notify_daemon_parent(status_fd, 1);
        exit(EXIT_FAILURE);
    }

    daemon_status_fd = status_fd;
    return 0;
}

static int
wait_for_active_requests(void) {
    unsigned int waited_ms = 0;
    int logged_wait = 0;

    while (waited_ms < SHUTDOWN_GRACE_PERIOD_MS) {
        unsigned int slice_ms = SHUTDOWN_GRACE_PERIOD_MS - waited_ms;
        if (slice_ms > SHUTDOWN_WAIT_SLICE_MS) {
            slice_ms = SHUTDOWN_WAIT_SLICE_MS;
        }
        if (request_wait_for_completion(slice_ms) == 0) {
            return 0;
        }
        waited_ms += slice_ms;
        if (!logged_wait && waited_ms >= 5000U) {
            flog(NULL, "waiting for active Modbus requests to finish\n");
            logged_wait = 1;
        }
    }
    return -1;
}

int
main(int argc, char *argv[]) {
    logfile = stderr;
    // Protect secrets in the configuration and daemon parent as early as
    // possible; foreground behavior follows the same hardening.
    disable_core_dumps_and_dumpability();

    config_t config;
    memset(&config, 0, sizeof(config_t));
    privilege_target_t privilege_target;
    memset(&privilege_target, 0, sizeof(privilege_target));

    int rc = 0;
    int mqtt_initialized = 0;
    struct mosquitto *mosq = NULL;

    // Handle signals
    if (install_signal_handlers() != 0) {
        return EXIT_FAILURE;
    }

    // Parse command line arguments
    // -c <configfile> [-d] [-v] [-h]
    char *configfile = NULL;
    int debug = 0;
    int verbose = 0;
    int daemon = 0;
    int generated_client_id = 0;
    int err = 0;

    int c;
    while ((c = getopt(argc, argv, "c:Ddhv")) != -1) {
        switch (c) {
        case 'c':
            configfile = optarg;
            break;
        case 'D':
            daemon = true;
            break;
        case 'd':
            debug = 1;
            break;
        case 'v':
            verbose = 1;
            break;
        case 'h':
            usage(stdout);
            return 0;
        default:
            usage(stderr);
            return 1;
        }
    }
    if (optind != argc) {
        usage(stderr);
        return 1;
    }
    (void)debug;

    // Default values for config
    config.mqtt_protocol_version = MQTT_PROTOCOL_V311;
    config.qos = 0;
    config.retain = 0;
    config.clean_session = 1;
    config.keepalive = 60;
    config.port = 1883;
    config.timeout = 10;
    config.reconnect_delay = 5;
    config.max_inflight_requests = DEFAULT_MAX_INFLIGHT_REQUESTS;
    config.verify_ca_cert = 1; // verify broker certificate chain and hostname
    strncpy(config.host, "localhost", sizeof(config.host) - 1);
    strncpy(config.request_topic, "request", sizeof(config.request_topic) - 1);
    strncpy(
        config.response_topic, "response", sizeof(config.response_topic) - 1);
    strncpy(config.tls_version, "tlsv1.2", sizeof(config.tls_version) - 1);
    const char *selected_config = NULL;
    if (configfile == NULL) {
        // load config from default locations (never from the current directory)
        const char *config_files[] = {
            "/etc/openmmg/openmmg.conf", "/etc/openmmg/settings.conf", NULL};

        int i = 0;
        while (config_files[i] != NULL) {
            int parse_result = load_config_from_path(config_files[i], &config);
            if (parse_result == 0) {
                selected_config = config_files[i];
                break;
            }
            if (parse_result != CONFIG_PARSER_ERROR_FILE_NOT_FOUND) {
                flog(
                    NULL, "unable to load config file '%s'\n", config_files[i]);
                exit(EXIT_FAILURE);
            }
            i++;
        }

        if (selected_config == NULL) {
            flog(NULL, "unable to load config file\n");
            exit(EXIT_FAILURE);
        }
    } else {
        if (load_config_from_path(configfile, &config) != 0) {
            flog(NULL, "unable to load config file\n");
            exit(EXIT_FAILURE);
        }
        selected_config = configfile;
    }

    if (config.client_id[0] == '\0') {
        generated_client_id = 1;
        snprintf(config.client_id,
                 sizeof(config.client_id),
                 "openmmg_client_%ld",
                 (long)getpid());
    }

    // validate config
    err = validate_config(&config);
    if (err != 0) {
        flog(NULL, "invalid format of config file (%d)\n", err);
        exit(EXIT_FAILURE);
    }
    if (resolve_config_relative_paths(selected_config, &config) != 0) {
        exit(EXIT_FAILURE);
    }
    if (resolve_privilege_target(&config, &privilege_target) != 0) {
        exit(EXIT_FAILURE);
    }
    if (!run) {
        goto early_shutdown;
    }
    request_set_inflight_limit(config.max_inflight_requests);

    if (daemon) {
        if (daemonize() != 0) {
            flog(NULL, "unable to start as daemon\n");
            exit(EXIT_FAILURE);
        }
        if (generated_client_id) {
            snprintf(config.client_id,
                     sizeof(config.client_id),
                     "openmmg_client_%ld",
                     (long)getpid());
        }
        adjust_daemon_logfile_ownership(&privilege_target);
    }
    if (!run) {
        goto early_shutdown;
    }

    if (geteuid() == 0 &&
        (!privilege_target.drop_user || privilege_target.uid == 0)) {
        flog(NULL,
             "warning: running with root privileges; configure run_as_user "
             "to drop privileges\n");
    }

    // Drop privileges before loading the Lua automation script or touching
    // MQTT/TLS state so untrusted scripts and network code run unprivileged in
    // both foreground and daemon modes.
    if (drop_privileges(&privilege_target) != 0) {
        flog(NULL, "unable to drop privileges\n");
        goto startup_failure;
    }
    // A uid transition may reset the dumpable flag; reapply and verify it.
    disable_core_dumps_and_dumpability();

    log_security_warnings(&config);

    if (verbose) {
        // print the loaded rules
        flog_filter(NULL, config.head);
    }
    if (!run) {
        goto early_shutdown;
    }

    if (automation_init(config.automation_script) != 0) {
        flog(NULL, "unable to initialize automation\n");
        goto startup_failure;
    }
    automation_set_config(&config);
    if (!run) {
        goto early_shutdown;
    }

    flog(NULL, "starting Open MQTT Modbus Gateway\n");
    automation_emit_gateway_started();

    // Initialize the mosquitto library
    rc = mosquitto_lib_init();
    if (rc != MOSQ_ERR_SUCCESS) {
        flog(NULL,
             "Unable to initialize MQTT library: %s\n",
             mosquitto_strerror(rc));
        goto shutdown;
    }
    mqtt_initialized = 1;

    // Create a new mosquitto client instance
    mosq = mosquitto_new(config.client_id, config.clean_session != 0, &config);
    if (mosq) {
        rc = mosquitto_threaded_set(mosq, 1); // Enable threading
        if (rc != MOSQ_ERR_SUCCESS) {
            flog(NULL, "Unable to enable MQTT threading\n");
            goto terminate;
        }

        // Set callbacks
        mosquitto_connect_callback_set(mosq, mqtt_connect_callback);
        mosquitto_subscribe_callback_set(mosq, mqtt_subscribe_callback);
        mosquitto_message_callback_set(mosq, mqtt_message_callback);
        if (mqtt_register_publish_callbacks(
                mosq, config.mqtt_protocol_version) != 0) {
            flog(NULL, "Unable to register MQTT publish callbacks\n");
            goto terminate;
        }

        // A username may be used with or without a password.
        if (config.username[0] != '\0') {
            const char *password =
                config.password[0] != '\0' ? config.password : NULL;
            rc = mosquitto_username_pw_set(mosq, config.username, password);
            if (rc != MOSQ_ERR_SUCCESS) {
                flog(NULL, "Unable to set username and password\n");
                goto terminate;
            }
        }

        // Set TLS options if not null in config
        if (strlen(config.ca_cert_path) > 0) {
            char *ca_cert = config.ca_cert_path;
            char *cert = NULL;
            char *key = NULL;

            // Check if cert and key are provided
            if (strlen(config.cert_path) > 0 || strlen(config.key_path) > 0) {
                if (strlen(config.cert_path) > 0 &&
                    strlen(config.key_path) > 0) {
                    cert = config.cert_path;
                    key = config.key_path;
                } else {
                    flog(NULL,
                         "Unable to set TLS options: cert and key must be "
                         "provided together\n");
                    goto terminate;
                }
            }

            rc = mosquitto_tls_set(mosq, ca_cert, NULL, cert, key, NULL);
            if (rc != MOSQ_ERR_SUCCESS) {
                flog(NULL, "Unable to set TLS options\n");
                goto terminate;
            }

            // verify_ca_cert=true verifies the certificate chain and
            // hostname. Setting it to false disables both checks consistently.
            int cert_reqs = config.verify_ca_cert ? 1 : 0;
            const char *tls_version =
                strlen(config.tls_version) > 0 ? config.tls_version : NULL;
            rc = mosquitto_tls_opts_set(mosq, cert_reqs, tls_version, NULL);
            if (rc != MOSQ_ERR_SUCCESS) {
                flog(NULL, "Unable to set TLS options\n");
                goto terminate;
            }

            rc = mosquitto_tls_insecure_set(mosq, !config.verify_ca_cert);
            if (rc != MOSQ_ERR_SUCCESS) {
                flog(NULL, "Unable to set TLS certificate verification\n");
                goto terminate;
            }
        }

        // MQTT protocol version
        rc = mosquitto_opts_set(
            mosq, MOSQ_OPT_PROTOCOL_VERSION, &config.mqtt_protocol_version);
        if (rc != MOSQ_ERR_SUCCESS) {
            flog(NULL, "Unable to set MQTT protocol version\n");
            goto terminate;
        }

        if (config.keepalive != 0 && config.keepalive < 5) {
            flog(NULL,
                 "invalid MQTT keepalive %u\n",
                 (unsigned int)config.keepalive);
            rc = MOSQ_ERR_INVAL;
            goto terminate;
        }
        if (!run) {
            rc = MOSQ_ERR_SUCCESS;
            goto terminate;
        }

        // libmosquitto documents connect_async for loop_start rather than a
        // manual loop, but the manual loop path is retained for compatibility
        // with existing deployments on 2.x. Older releases fall back to the
        // blocking connect API, where signal delivery may be delayed while
        // the connection attempt is in progress.
#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 2000000
        rc = mosquitto_connect_async(
            mosq, config.host, config.port, config.keepalive);
#else
        rc =
            mosquitto_connect(mosq, config.host, config.port, config.keepalive);
#endif
        if (rc != MOSQ_ERR_SUCCESS && !mqtt_connect_error_is_transient(rc)) {
            flog(NULL,
                 "Unable to connect to MQTT broker: %s\n",
                 mosquitto_strerror(rc));
            goto terminate;
        }
        if (!run) {
            rc = MOSQ_ERR_SUCCESS;
            goto terminate;
        }
        if (daemon_status_fd >= 0) {
            notify_daemon_status(0);
        }

        // Start the main loop
        while (run) {
            process_log_reopen_request();
            if (!run) {
                break;
            }
            if (rc == MOSQ_ERR_SUCCESS) {
                errno = 0;
                rc = mosquitto_loop(mosq, 1000, 1);
                int loop_errno = errno;
                process_log_reopen_request();
                if (!run) {
                    break;
                }
                // A SIGHUP may interrupt the poll inside mosquitto_loop;
                // retry without treating it as a broker connection failure.
                if (rc == MOSQ_ERR_ERRNO && loop_errno == EINTR) {
                    rc = MOSQ_ERR_SUCCESS;
                }
            }
            automation_dispatch_pending();
            if (!run) {
                break;
            }
            automation_emit_timer();
            if (!run) {
                break;
            }
            if (rc != MOSQ_ERR_SUCCESS) {
                flog(NULL, "connection error: %s\n", mosquitto_strerror(rc));
                automation_emit_mqtt_disconnected(mosquitto_strerror(rc));
                if (!run ||
                    sleep_interruptible_seconds(config.reconnect_delay) != 0) {
                    break;
                }
#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 2000000
                rc = mosquitto_reconnect_async(mosq);
#else
                rc = mosquitto_reconnect(mosq);
#endif
                if (rc != MOSQ_ERR_SUCCESS) {
                    flog(NULL, "reconnect error: %s\n", mosquitto_strerror(rc));
                }
            }
        }
        if (!run) {
            rc = MOSQ_ERR_SUCCESS;
        }
    terminate:;
    } else {
        rc = MOSQ_ERR_NOMEM;
        flog(NULL, "Unable to create MQTT client: out of memory\n");
    }

shutdown:
    // Any pending readiness notification means startup failed before the
    // local MQTT/TLS setup completed.
    if (daemon_status_fd >= 0) {
        notify_daemon_status(1);
    }
    // Block new requests before draining so shutdown callbacks cannot spawn
    // workers after the wait and race with config/log lifetime teardown.
    request_begin_shutdown();
    if (wait_for_active_requests() != 0) {
        flog(NULL,
             "shutdown grace period expired with active Modbus requests; "
             "terminating\n");
        unlink_pidfile();
        _exit(EXIT_FAILURE);
    }
    automation_dispatch_pending();
    if (mosq != NULL) {
        mosquitto_destroy(mosq);
    }
    if (mqtt_initialized) {
        mosquitto_lib_cleanup();
    }
    automation_emit_gateway_stopping();
    automation_shutdown();
    filter_free(&config.head);
    serial_gateway_free(&config.serial_head);

    unlink_pidfile();
    close_logfile();

    return rc;

startup_failure:
    if (daemon_status_fd >= 0) {
        notify_daemon_status(1);
    }
    unlink_pidfile();
    automation_shutdown();
    filter_free(&config.head);
    serial_gateway_free(&config.serial_head);
    close_logfile();
    return EXIT_FAILURE;

early_shutdown:
    if (daemon_status_fd >= 0) {
        notify_daemon_status(1);
    }
    unlink_pidfile();
    automation_shutdown();
    filter_free(&config.head);
    serial_gateway_free(&config.serial_head);
    close_logfile();
    return EXIT_SUCCESS;
}
