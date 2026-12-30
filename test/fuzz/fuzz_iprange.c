#include <stdint.h>
#include <string.h>

#include "iprange.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 512) {
        return 0;
    }

    char text[513];
    if (size > 0) {
        memcpy(text, data, size);
    }
    text[size] = '\0';

    iprange_t range;
    if (ip_cidr_to_in6(text, &range) == IP_CIDR_OK) {
        (void)iprange_validate(&range);
        (void)in6_to_cidr_netmask(&range.netmask);

        // Also exercise ip_in_range with the address portion of the CIDR.
        char *slash = strchr(text, '/');
        if (slash != NULL) {
            *slash = '\0';
        }
        (void)ip_in_range(text, &range);
    }

    return 0;
}
