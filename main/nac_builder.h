/* SPDX-License-Identifier: GPL-2.0-only */
/* open-my-nac blob builder API */
#ifndef NAC_BUILDER_H
#define NAC_BUILDER_H

#include <stdint.h>
#include <stddef.h>

#define NAC_BLOB_MAX 1024          /* output buffer for the whole blob file */

typedef struct {
    const uint8_t *file;           /* u32(0) pad + config descriptor + dev  */
    size_t         file_len;
    const uint8_t *cfg;            /* file + 4, len - 22                    */
    size_t         cfg_len;
    const uint8_t *dev;            /* 18 bytes at file end                  */
} nac_blob_t;

/* Build the complete blob file into out (NAC_BLOB_MAX).
 * cmd: payload CMD (<= 143 bytes, no NUL / 0x04 / 0x05).
 * helper: call_usermodehelper address (car: 0x8003e7c0).
 * Returns NULL on success, else a static error string. */
const char *nac_build(const char *cmd, uint32_t helper,
                      uint8_t *out, size_t outmax);

/* Split a built blob file into cfg/dev views. */
void nac_view(nac_blob_t *v, const uint8_t *file, size_t file_len);


#endif /* NAC_BUILDER_H */
