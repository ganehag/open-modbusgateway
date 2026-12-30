#ifndef CANONICAL_UINT_H
#define CANONICAL_UINT_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

// Canonical unsigned integer parser for the requested base: digits only, no
// signs or whitespace, and no leading zeros (except "0"). Sets errno to
// EINVAL/ERANGE on failure.
uint32_t strto_uint32(const char *str, const char **endptr, int base);

static inline int
parse_canonical_uint32(const char *text,
                       uint32_t minimum,
                       uint32_t maximum,
                       uint32_t *parsed) {
    if (text == NULL || parsed == NULL) {
        return -1;
    }
    const char *end = NULL;
    errno = 0;
    uint32_t value = strto_uint32(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < minimum ||
        value > maximum) {
        return -1;
    }
    *parsed = value;
    return 0;
}

#endif
