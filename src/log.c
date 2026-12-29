/*
 * This file is part of Open MQTT Modbus Gateway (ommg)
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

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "filters.h"
#include "log.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

FILE *logfile = NULL;

static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;
static char configured_log_path[PATH_MAX];

static int
open_retry(const char *path, int flags) {
    int fd;
    do {
        fd = open(path, flags);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

static int
openat_retry(int dirfd, const char *path, int flags, mode_t mode) {
    int fd;
    do {
        fd = openat(dirfd, path, flags, mode);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

static void
report_logfile_error(const char *path, int error) {
    const char *name = path != NULL ? path : "(null)";
    if (error != 0) {
        fprintf(
            stderr, "Failed to open logfile: %s: %s\n", name, strerror(error));
    } else {
        fprintf(stderr, "Failed to open logfile: %s\n", name);
    }
}

static int
open_logfile_parent(const char *path,
                    int *dir_fd_out,
                    char *base,
                    size_t base_size,
                    struct stat *dir_info) {
    char dir[PATH_MAX];
    size_t length = strlen(path);
    if (length == 0 || base_size == 0) {
        errno = EINVAL;
        return -1;
    }
    if (length >= sizeof(dir)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    const char *slash = strrchr(path, '/');
    const char *base_part = NULL;
    if (slash == NULL) {
        strcpy(dir, ".");
        base_part = path;
    } else if (slash == path) {
        strcpy(dir, "/");
        base_part = slash + 1;
    } else {
        size_t dir_length = (size_t)(slash - path);
        memcpy(dir, path, dir_length);
        dir[dir_length] = '\0';
        base_part = slash + 1;
    }
    if (base_part[0] == '\0' || strcmp(base_part, ".") == 0 ||
        strcmp(base_part, "..") == 0 || strlen(base_part) >= base_size) {
        errno = EINVAL;
        return -1;
    }

    char resolved[PATH_MAX];
    if (realpath(dir, resolved) == NULL) {
        return -1;
    }
    int dir_fd =
        open_retry(resolved, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        return -1;
    }
    if (fstat(dir_fd, dir_info) != 0 || !S_ISDIR(dir_info->st_mode)) {
        int saved_errno = errno != 0 ? errno : ENOTDIR;
        close(dir_fd);
        errno = saved_errno;
        return -1;
    }
    memcpy(base, base_part, strlen(base_part) + 1);
    *dir_fd_out = dir_fd;
    return 0;
}

static int
log_parent_directory_is_safe(const struct stat *info, int *is_sticky) {
    *is_sticky = 0;
    if (!S_ISDIR(info->st_mode)) {
        return 0;
    }
    // Sticky directories such as /tmp protect against other users replacing
    // entries, but only when owned by root or the current effective user. A
    // non-sticky parent is only trusted when root owns it and it is not
    // group/world writable.
    if ((info->st_mode & S_ISVTX) != 0) {
        *is_sticky = 1;
        return info->st_uid == 0 || info->st_uid == geteuid();
    }
    return info->st_uid == 0 && (info->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static int
log_path_is_dev_null(const char *path, const struct stat *info) {
    if (strcmp(path, "/dev/null") != 0 || !S_ISCHR(info->st_mode)) {
        return 0;
    }
    struct stat null_info;
    if (stat("/dev/null", &null_info) != 0 || !S_ISCHR(null_info.st_mode)) {
        return 0;
    }
    return info->st_rdev == null_info.st_rdev;
}

static int
validate_logfile_fd(const char *path,
                    int fd,
                    const struct stat *info,
                    const struct stat *parent_info) {
    if (S_ISCHR(info->st_mode)) {
        return log_path_is_dev_null(path, info) ? 0 : EINVAL;
    }
    if (!S_ISREG(info->st_mode) || info->st_nlink != 1) {
        return EINVAL;
    }

    uid_t euid = geteuid();
    if (euid != 0 && info->st_uid != euid) {
        return EPERM;
    }
    if (euid == 0) {
        int parent_is_sticky = 0;
        if (!log_parent_directory_is_safe(parent_info, &parent_is_sticky)) {
            return EPERM;
        }
        // Root may manage a log handed over to the runtime user, but only in a
        // trusted root-owned non-sticky directory. Sticky directories let
        // unprivileged users pre-create files that root would otherwise adopt.
        if (info->st_uid != 0 &&
            (parent_is_sticky || (info->st_mode & (S_IWGRP | S_IWOTH)) != 0)) {
            return EPERM;
        }
    }

    if (fchmod(fd, 0600) != 0) {
        int saved_errno = errno;
        // Rotation may hand over ownership; an owner mismatch can make chmod
        // fail with EPERM. Continue when the file is already private.
        if (!(saved_errno == EPERM && info->st_uid != euid &&
              (info->st_mode & 0077) == 0)) {
            return saved_errno;
        }
    }
    return 0;
}

static FILE *
open_logfile_stream(const char *path, int *error_out) {
    int error = 0;
    int fd = -1;
    int dir_fd = -1;
    FILE *stream = NULL;
    if (path == NULL) {
        error = EINVAL;
        goto fail;
    }

    char base[NAME_MAX + 1] = {0};
    struct stat parent_info;
    if (open_logfile_parent(path, &dir_fd, base, sizeof(base), &parent_info) !=
        0) {
        error = errno;
        goto fail;
    }

    // O_NOFOLLOW rejects symlink targets; O_NONBLOCK avoids blocking on a FIFO
    // before the type check, and O_APPEND keeps concurrent writers safe. The
    // final component is opened relative to the verified parent directory fd.
    fd = openat_retry(dir_fd,
                      base,
                      O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC |
                          O_NONBLOCK,
                      0600);
    if (fd < 0) {
        error = errno;
        goto fail;
    }
    close(dir_fd);
    dir_fd = -1;

    struct stat info;
    if (fstat(fd, &info) != 0) {
        error = errno;
        goto fail;
    }
    error = validate_logfile_fd(path, fd, &info, &parent_info);
    if (error != 0) {
        goto fail;
    }

    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        error = errno;
        goto fail;
    }
    if ((flags & O_APPEND) == 0) {
        error = EINVAL;
        goto fail;
    }
    if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        error = errno;
        goto fail;
    }

    stream = fdopen(fd, "a");
    if (stream == NULL) {
        error = errno;
        goto fail;
    }
    fd = -1;
    setbuf(stream, NULL); // disable buffering
    *error_out = 0;
    return stream;

fail:
    if (dir_fd >= 0) {
        close(dir_fd);
    }
    if (fd >= 0) {
        close(fd);
    }
    *error_out = error;
    return NULL;
}

static int
is_standard_stream(FILE *stream) {
    return stream == stderr || stream == stdout || stream == stdin;
}

static void
close_stream_locked(FILE *stream) {
    if (stream == NULL || is_standard_stream(stream)) {
        return;
    }
    fclose(stream);
}

static void
replace_logfile_locked(FILE *stream) {
    FILE *old = logfile;
    logfile = stream;
    close_stream_locked(old);
}

static void
reset_logfile_locked(void) {
    close_stream_locked(logfile);
    logfile = stderr;
    configured_log_path[0] = '\0';
}

static FILE *
resolve_stream_locked(FILE *stream) {
    // Only the standard streams are honored as explicit targets. Any other
    // argument (the global logfile, a stale pointer captured before rotation,
    // or an unrelated FILE*) is ignored and redirected to the current managed
    // logfile. This avoids dereferencing closed or reused FILE* instances.
    if (is_standard_stream(stream)) {
        return stream;
    }
    return logfile != NULL ? logfile : stderr;
}

static void
format_log_timestamp(char *buffer, size_t size) {
    time_t now = time(NULL);
    struct tm timestamp = {0};
    localtime_r(&now, &timestamp);
    if (strftime(buffer, size, "%FT%T%z", &timestamp) == 0 && size > 0) {
        buffer[0] = '\0';
    }
}

static void
vwrite_log_locked(FILE *stream, const char *format, va_list args) {
    // prefix the output with timestamp
    char timebuf[64];
    format_log_timestamp(timebuf, sizeof(timebuf));

    flockfile(stream);
    fprintf(stream, "[%s] ", timebuf);
    // format is forwarded from the logging wrapper's va_list.
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif
    vfprintf(stream, format, args);
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    funlockfile(stream);
}

static void
flog_stream_locked(FILE *stream, const char *format, ...) {
    if (stream == NULL || format == NULL) {
        return;
    }
    va_list args;
    va_start(args, format);
    vwrite_log_locked(stream, format, args);
    va_end(args);
}

int
set_logfile(const char *path) {
    pthread_mutex_lock(&log_mutex);
    int error = 0;
    FILE *stream = open_logfile_stream(path, &error);
    if (stream == NULL) {
        reset_logfile_locked();
        report_logfile_error(path, error);
        pthread_mutex_unlock(&log_mutex);
        return -1;
    }

    replace_logfile_locked(stream);
    memcpy(configured_log_path, path, strlen(path) + 1);
    pthread_mutex_unlock(&log_mutex);
    return 0;
}

int
log_reopen(void) {
    pthread_mutex_lock(&log_mutex);
    if (configured_log_path[0] == '\0') {
        // Logging to stderr has no managed file to rotate.
        pthread_mutex_unlock(&log_mutex);
        return 0;
    }

    int error = 0;
    FILE *stream = open_logfile_stream(configured_log_path, &error);
    if (stream == NULL) {
        report_logfile_error(configured_log_path, error);
        if (logfile != NULL && logfile != stderr) {
            flog_stream_locked(logfile,
                               "Failed to reopen logfile: %s: %s\n",
                               configured_log_path,
                               error != 0 ? strerror(error) : "unknown error");
        }
        pthread_mutex_unlock(&log_mutex);
        return -1;
    }

    replace_logfile_locked(stream);
    pthread_mutex_unlock(&log_mutex);
    return 0;
}

void
close_logfile(void) {
    pthread_mutex_lock(&log_mutex);
    reset_logfile_locked();
    pthread_mutex_unlock(&log_mutex);
}

int
log_chown(uid_t uid, gid_t gid) {
    pthread_mutex_lock(&log_mutex);
    if (configured_log_path[0] == '\0' || logfile == NULL ||
        is_standard_stream(logfile)) {
        pthread_mutex_unlock(&log_mutex);
        errno = EINVAL;
        return -1;
    }
    int fd = fileno(logfile);
    if (fd < 0) {
        int saved_errno = errno != 0 ? errno : EBADF;
        pthread_mutex_unlock(&log_mutex);
        errno = saved_errno;
        return -1;
    }
    int result = fchown(fd, uid, gid);
    int saved_errno = errno;
    pthread_mutex_unlock(&log_mutex);
    errno = saved_errno;
    return result;
}

void
flog(FILE *stream, const char *format, ...) {
    if (format == NULL) {
        return;
    }
    pthread_mutex_lock(&log_mutex);
    FILE *target = resolve_stream_locked(stream);
    va_list args;
    va_start(args, format);
    vwrite_log_locked(target, format, args);
    va_end(args);
    pthread_mutex_unlock(&log_mutex);
}

void
flog_filter(FILE *stream, filter_t *head) {
    pthread_mutex_lock(&log_mutex);
    FILE *target = resolve_stream_locked(stream);
    flockfile(target);
    filter_t *current = head;
    while (current != NULL) {
        // prefix the output with timestamp
        char timebuf[64];
        format_log_timestamp(timebuf, sizeof(timebuf));

        // convert iprange.ipaddr to string
        char ipaddr[INET6_ADDRSTRLEN];
        memset(ipaddr, 0, INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &current->iprange.ipaddr, ipaddr, INET6_ADDRSTRLEN);

        fprintf(target, "[%s] allow rule {", timebuf);
        if (current->applies_tcp && current->has_hostname) {
            fprintf(target, "%s", current->hostname);
        } else if (current->applies_tcp && current->has_ip_range) {
            fprintf(target,
                    "%s/%d",
                    ipaddr,
                    in6_to_cidr_netmask(&current->iprange.netmask));
        } else if (current->applies_serial) {
            fprintf(target, "serial:%s", current->serial_id);
        }
        if (current->has_port_range) {
            fprintf(target, ":%d-%d", current->port_min, current->port_max);
        }
        fprintf(target,
                ", slave_id: %d, function_code: %d, register_address: %u-%u}"
                "\n",
                current->slave_id,
                current->function_code,
                current->register_address_min,
                current->register_address_max);

        current = current->next;
    }
    funlockfile(target);
    pthread_mutex_unlock(&log_mutex);
}
