/* open-my-nac tinyusb config: device stack only, ZERO class drivers - the
 * attack config is never claimed by a driver (see tools/patch_tusb.py). */
#ifndef _TUSB_CONFIG_H_
#define _TUSB_CONFIG_H_

#ifdef __cplusplus
 extern "C" {
#endif

//--------------------------------------------------------------------+
// COMMON
//--------------------------------------------------------------------+
#ifndef CFG_TUSB_MCU
#error CFG_TUSB_MCU must be defined (set by the tinyusb component)
#endif

#ifndef CFG_TUSB_OS
#define CFG_TUSB_OS           OPT_OS_FREERTOS
#endif

/* Espressif IDF requires the "freertos/" include prefix */
#define CFG_TUSB_OS_INC_PATH  freertos/

#ifndef CFG_TUSB_DEBUG
#define CFG_TUSB_DEBUG        0
#endif

/* rhport 0: full-speed device only (S3 OTG / dwc2) */
#ifndef CFG_TUSB_RHPORT0_MODE
#define CFG_TUSB_RHPORT0_MODE OPT_MODE_DEVICE
#endif

/* Device stack */
#define CFG_TUD_ENABLED       1
#define CFG_TUD_MAX_SPEED     OPT_MODE_DEFAULT_SPEED

#ifndef CFG_TUSB_MEM_SECTION
#define CFG_TUSB_MEM_SECTION
#endif

#ifndef CFG_TUSB_MEM_ALIGN
#define CFG_TUSB_MEM_ALIGN    __attribute__((aligned(4)))
#endif

//--------------------------------------------------------------------+
// DEVICE
//--------------------------------------------------------------------+
/* FS spec caps EP0 maxpacket at 64 - keep SIZE=64. But the internal EP0 buffer
 * (this fork's CFG_TUD_ENDPOINT0_BUFSIZE, default = SIZE) decides how much rides
 * per arm: with 64, tinyusb re-arms EP0 per packet from the (WiFi-busy) task
 * loop every ~10 ms and the NAC ci_hdrc URB completes short (~165 B). 512 lets
 * DWC2 stream the whole config as ONE multi-packet DMA transfer. */
#define CFG_TUD_ENDPOINT0_SIZE    64
#define CFG_TUD_ENDPOINT0_BUFSIZE 512

/* No class drivers - nothing to claim our 18-endpoint PL2303 config. */
#define CFG_TUD_CDC            0
#define CFG_TUD_MSC            0
#define CFG_TUD_HID            0
#define CFG_TUD_MIDI           0
#define CFG_TUD_VENDOR         0

#ifdef __cplusplus
 }
#endif

#endif /* _TUSB_CONFIG_H_ */
