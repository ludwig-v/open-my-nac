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
 * cmd: payload CMD (<= 96 bytes, no NUL / 0x04 / 0x05).
 * helper: call_usermodehelper address (3.10.53-rt56 std: 0x8003e7c0,
 *         3.10.17-rt12 wave2 ko: 0x40037f64).
 * n_bulk_in: endpoint count for the routed type (3.10.17-rt12/int: 18,
 *            3.10.53-rt56/bulk: 26; valid 10..64; 0 selects the combo default).
 * chunk_type: 3 = Interrupt-IN chunks (kernel 3.10.17-rt12 ko, INT-IN table
 *             sp+136, LR slot 17)
 *             2 = bulk-IN chunks     (kernel 3.10.53-rt56 ko, bulk-IN table
 *             sp+104, LR slot 25)
 * Returns NULL on success, else a static error string. */
const char *nac_build(const char *cmd, uint32_t helper, unsigned n_bulk_in,
                      unsigned chunk_type, uint8_t *out, size_t outmax);

/* Split a built blob file into cfg/dev views. */
void nac_view(nac_blob_t *v, const uint8_t *file, size_t file_len);


#endif /* NAC_BUILDER_H */
