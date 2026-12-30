#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config_parser.h"
#include "filters.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536) {
        return 0;
    }

    char *buffer = malloc(size);
    if (buffer == NULL) {
        return 0;
    }
    memcpy(buffer, data, size);

    FILE *file = fmemopen(buffer, size, "r");
    if (file == NULL) {
        free(buffer);
        return 0;
    }

    config_t config;
    memset(&config, 0, sizeof(config));
    (void)config_parse_file(file, &config);

    fclose(file);
    filter_free(&config.head);
    serial_gateway_free(&config.serial_head);
    free(buffer);
    return 0;
}
