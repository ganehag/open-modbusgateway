#ifndef __LOG_H__
#define __LOG_H__

#include <stdio.h>
#include <sys/types.h>

#include "filters.h"

extern FILE *logfile;

/*
 * Logging writes to the current managed logfile (falling back to stderr when
 * no managed logfile is available). Only stdin/stdout/stderr are accepted as
 * explicit stream targets; any other stream argument, including logfile,
 * stale rotated stream pointers, or unrelated FILE* values, is redirected to
 * the current managed logfile.
 */
void flog(FILE *stream, const char *format, ...);
void flog_filter(FILE *stream, filter_t *head);
int set_logfile(const char *path);
int log_reopen(void);
int log_chown(uid_t uid, gid_t gid);
void close_logfile(void);

#endif
