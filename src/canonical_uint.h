#ifndef CANONICAL_UINT_H
#define CANONICAL_UINT_H

#include <stdint.h>

// Canonical unsigned integer parser for the requested base: digits only, no
// signs or whitespace, and no leading zeros (except "0"). Sets errno to
// EINVAL/ERANGE on failure.
uint32_t strto_uint32(const char *str, const char **endptr, int base);

#endif
