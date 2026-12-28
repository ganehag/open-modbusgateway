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
log_parent_directory_is_safe(const char *path) {
    char dir[PATH_MAX];
    size_t length = strlen(path);
    if (length == 0 || length >= sizeof(dir)) {
        return 0;
    }
    memcpy(dir, path, length + 1);

    char *slash = strrchr(dir, '/');
    if (slash == NULL) {
        strcpy(dir, ".");
    } else if (slash == dir) {
        slash[1] = '\0';
    } else {
        *slash = '\0';
    }

    struct stat info;
    if (stat(dir, &info) != 0 || !S_ISDIR(info.st_mode)) {
        return 0;
    }
    // Sticky directories such as /tmp protect against other users replacing
    // entries. A non-sticky parent is only trusted when root owns it and it is
    // not group/world writable.
    if ((info.st_mode & S_ISVTX) != 0) {
        return 1;
    }
    return info.st_uid == 0 && (info.st_mode & (S_IWGRP | S_IWOTH)) == 0;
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
                    int *error_out) {
    if (S_ISCHR(info->st_mode)) {
        if (!log_path_is_dev_null(path, info)) {
            *error_out = EINVAL;
            return -1;
        }
        return 0;
    }
    if (!S_ISREG(info->st_mode)) {
        *error_out = EINVAL;
        return -1;
    }
    if (info->st_nlink != 1) {
        *error_out = EINVAL;
        return -1;
    }

    uid_t euid = geteuid();
    if (euid != 0 && info->st_uid != euid) {
        *error_out = EPERM;
        return -1;
    }
    if (euid == 0 && info->st_uid != 0) {
        // Root may manage a log handed over to the runtime user, but only in a
        // trusted root-owned directory or a sticky directory such as /tmp.
        if (!log_parent_directory_is_safe(path) ||
            (info->st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            *error_out = EPERM;
            return -1;
        }
    }

    if (fchmod(fd, 0600) != 0) {
        int saved_errno = errno;
        // Rotation may hand over ownership; an owner mismatch can make chmod
        // fail with EPERM. Continue when the file is already private.
        if (!(saved_errno == EPERM && info->st_uid != euid &&
              (info->st_mode & 0077) == 0)) {
            *error_out = saved_errno;
            return -1;
        }
    }
    return 0;
}

static FILE *
open_logfile_stream(const char *path, int *error_out) {
    if (error_out != NULL) {
        *error_out = 0;
    }
    if (path == NULL || path[0] == '\0') {
        if (error_out != NULL) {
            *error_out = EINVAL;
        }
        return NULL;
    }
    if (strlen(path) >= PATH_MAX) {
        if (error_out != NULL) {
            *error_out = ENAMETOOLONG;
        }
        return NULL;
    }

    // O_NOFOLLOW rejects symlink targets; O_NONBLOCK avoids blocking on a FIFO
    // before the type check, and O_APPEND keeps concurrent writers safe.
    int fd = open(path,
                  O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC |
                      O_NONBLOCK,
                  0600);
    if (fd < 0) {
        if (error_out != NULL) {
            *error_out = errno;
        }
        return NULL;
    }

    struct stat info;
    if (fstat(fd, &info) != 0) {
        int saved_errno = errno;
        close(fd);
        if (error_out != NULL) {
            *error_out = saved_errno;
        }
        return NULL;
    }
    int validation_error = 0;
    if (validate_logfile_fd(path, fd, &info, &validation_error) != 0) {
        close(fd);
        if (error_out != NULL) {
            *error_out = validation_error;
        }
        return NULL;
    }

    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        int saved_errno = errno;
        close(fd);
        if (error_out != NULL) {
            *error_out = saved_errno;
        }
        return NULL;
    }
    if ((flags & O_APPEND) == 0) {
        close(fd);
        if (error_out != NULL) {
            *error_out = EINVAL;
        }
        return NULL;
    }
    if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        int saved_errno = errno;
        close(fd);
        if (error_out != NULL) {
            *error_out = saved_errno;
        }
        return NULL;
    }

    FILE *stream = fdopen(fd, "a");
    if (stream == NULL) {
        int saved_errno = errno;
        close(fd);
        if (error_out != NULL) {
            *error_out = saved_errno;
        }
        return NULL;
    }
    setbuf(stream, NULL); // disable buffering
    return stream;
}

static void
close_stream_locked(FILE *stream) {
    if (stream == NULL || stream == stderr || stream == stdout ||
        stream == stdin) {
        return;
    }
    fclose(stream);
}

static FILE *
resolve_stream_locked(FILE *stream) {
    // Only the standard streams are honored as explicit targets. Any other
    // argument (the global logfile, a stale pointer captured before rotation,
    // or an unrelated FILE*) is ignored and redirected to the current managed
    // logfile. This avoids dereferencing closed or reused FILE* instances.
    if (stream == stderr || stream == stdout || stream == stdin) {
        return stream;
    }
    return logfile != NULL ? logfile : stderr;
}

static void
vwrite_log_locked(FILE *stream, const char *format, va_list args) {
    // prefix the output with timestamp
    time_t now = time(NULL);
    struct tm timestamp = {0};
    localtime_r(&now, &timestamp);

    // time in rf3339 format
    char timebuf[64];
    strftime(timebuf, sizeof(timebuf), "%FT%T%z", &timestamp);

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
        close_stream_locked(logfile);
        logfile = stderr;
        configured_log_path[0] = '\0';
        report_logfile_error(path, error);
        pthread_mutex_unlock(&log_mutex);
        return -1;
    }

    FILE *old = logfile;
    logfile = stream;
    memcpy(configured_log_path, path, strlen(path) + 1);
    close_stream_locked(old);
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

    char path[PATH_MAX];
    memcpy(path, configured_log_path, sizeof(path));
    int error = 0;
    FILE *stream = open_logfile_stream(path, &error);
    if (stream == NULL) {
        report_logfile_error(path, error);
        if (logfile != NULL && logfile != stderr) {
            flog_stream_locked(logfile,
                               "Failed to reopen logfile: %s: %s\n",
                               path,
                               error != 0 ? strerror(error) : "unknown error");
        }
        pthread_mutex_unlock(&log_mutex);
        return -1;
    }

    FILE *old = logfile;
    logfile = stream;
    close_stream_locked(old);
    pthread_mutex_unlock(&log_mutex);
    return 0;
}

void
close_logfile(void) {
    pthread_mutex_lock(&log_mutex);
    close_stream_locked(logfile);
    logfile = stderr;
    configured_log_path[0] = '\0';
    pthread_mutex_unlock(&log_mutex);
}

int
log_chown(uid_t uid, gid_t gid) {
    pthread_mutex_lock(&log_mutex);
    if (configured_log_path[0] == '\0' || logfile == NULL ||
        logfile == stderr || logfile == stdout || logfile == stdin) {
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
    if (target != NULL) {
        va_list args;
        va_start(args, format);
        vwrite_log_locked(target, format, args);
        va_end(args);
    }
    pthread_mutex_unlock(&log_mutex);
}

void
flog_filter(FILE *stream, filter_t *head) {
    pthread_mutex_lock(&log_mutex);
    FILE *target = resolve_stream_locked(stream);
    if (target == NULL) {
        pthread_mutex_unlock(&log_mutex);
        return;
    }
    flockfile(target);
    filter_t *current = head;
    while (current != NULL) {
        // prefix the output with timestamp
        time_t now = time(NULL);
        struct tm timestamp = {0};
        localtime_r(&now, &timestamp);

        // time in rf3339 format
        char timebuf[64];
        strftime(timebuf, sizeof(timebuf), "%FT%T%z", &timestamp);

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
