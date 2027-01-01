# open-my-nac

**All you need is a 10€ ESP32-S3 to jailbreak your NAC.**

<img src="assets/ESP32.gif" alt="The ESP32-S3 board plugged into the car USB port" width="480">

The **NAC** (*Navigation Audio Connectée*) is the infotainment head unit
built into many Peugeot / Citroën / DS / Fiat vehicles: navigation, wired
CarPlay/Android Auto, Wi-Fi hotspot and connected services, all running a locked
down Linux (i.MX6) box. That box still runs the vendor BSP Linux 3.10 it was
born with around 2014 - builds never refreshed since the first NAC (Wave 1)
units in 2015, spanning at least two kernel series (3.10.53-rt56 and 3.10.17-rt12,
see [How the exploit works](#how-the-exploit-works)). The upstream usb-serial
fix that closed this bug in 2014 (d979e9f9ecab) never reached any of them, so
the bug below is still alive everywhere. This project turns a
cheap ESP32-S3 into a USB gadget that exploits it, gets **root**, installs an SSH
server, and gives you a browser terminal into your own car head unit. No soldering, no Raspberry Pi, no command line needed
for the happy path, but read **[Read this first](#%EF%B8%8F-read-this-first-responsibility--security)**
before plugging anything in.

---

## What you need

| item | notes |
|---|---|
| an **ESP32-S3** dev board with **16 MB flash**, ~8-15 € | must be **S3** (not a plain ESP32, not C3/C6). Recommended: **DevKitC-1 N16R8** or any NodeMCU/AlienWire S3 with 16 MB - the `prebuilt/` images are partitioned for it (two ~7.9 MB OTA slots reaching 15.5 MB). Smaller-flash boards can work but need a source build with an adjusted `partitions.csv`. |
| a **USB data cable** | micro-USB or USB-C per the board. A charge-only cable is the #1 cause of "it doesn't work". |
| a PC (Windows/Mac/Linux) | to flash the board, once, ever. |

Later firmware updates go over Wi-Fi (OTA). No cable again.

## Step 1 - Install Python (2 minutes)

1. Go to **https://www.python.org/downloads/** and click *Download Python*.
2. Run the installer. On the FIRST screen tick ✅ **"Add python.exe to PATH"**,
   then *Install Now*.
3. Verify: press the Windows key, type `cmd`, Enter, then:

       python --version

   You should see `Python 3.x.y`. If not, re-run the installer and tick that box.

## Step 2 - Install the flasher (30 seconds)

    python -m pip install esptool

## Step 3 - Find your COM port

Plug the board in, then right-click Start, open **Device Manager**, expand
**Ports (COM & LTP)** and find e.g. *Silicon Labs CP210x (COM5)* or
*USB-JTAG/Serial (COM3)*. We call it `COM5` below. Nothing listed? Try another
cable (data!), then a driver search for "CP210x" or "CH340".

## Step 4 - Download mode (only if needed)

Many S3 boards skip this, so try Step 5 first. If esptool says "Connecting…"
and fails: **hold BOOT, tap RESET, release BOOT**. That is it.

## Step 5 - Flash (one copy-paste)

Unzip / clone `open-my-nac`, cd into it, then:

    python -m esptool --chip esp32s3 -p COM5 -b 460800 --before default_reset --after watchdog_reset write_flash 0x0 prebuilt/bootloader.bin 0x8000 prebuilt/partition-table.bin 0xf000 prebuilt/ota_data_initial.bin 0x20000 prebuilt/open-my-nac.bin

Success = four `Hash of data verified.` lines and a reboot.
(`--after watchdog_reset` matters on boards flashed over native USB: the classic
RTS reset is a no-op there, so the board would stay in its ROM.)

## Step 6 - Jailbreak the NAC

1. Plug the flashed ESP32-S3 into a **USB port of the car** (it powers from it;
   after ~10 s the Wi-Fi network appears).
2. On the head unit's own Internet/Wi-Fi settings, join this network once:
   **`OPEN-MY-NAC`**, password **`openmynac`**.
3. That is all. The board detects the NAC joining (MAC/OUI match) and runs the
   whole install by itself: fire, upload, sshd setup, restart. The status LED
   tells the story (orange blink = installing, solid green = done), and
   **http://192.168.4.1** on any device of that network shows live progress and
   then a real terminal into your car module (black screen, green text, root).
   The default card works on Wave 2, Wave 3 and Wave 4 without configuration
   (it serves 3.10.17 first - inert on 3.10.53 units - then retries 3.10.53
   on the same contact); AIO Wave 2 and Wave 1 ship dedicated presets with
   their helper addresses. After install the status page also shows the NAC's
   kernel version.

Future updates: **⬆ UPDATE FW** on the same page. No cable, ever again.

---

## How the exploit works

The NAC exposes a USB host port. The ESP32-S3 enumerates there as a fake PL2303
serial adapter (`067b:2303`) whose **configuration descriptor** is crafted: it
declares more endpoints than the driver can track. When the vendor `usbserial`
driver probes the device, its per-type endpoint-pointer arrays overflow on the
stack just far enough to overwrite saved registers - the last written slot lands
on the saved **LR**, so when probe returns, execution jumps into a small block of
ARM code embedded in that same descriptor. The block calls `call_usermodehelper`
and root runs the payload: firewall opened and a shell listener on port **31337**.
The card then streams the SSH kit to that shell over Wi-Fi.

The driver's stack frame differs slightly per kernel build, so there are two
effective geometries ("combos"). The card serves 3.10.17 first on every
contact: Wave 2 units fire at once, and on the 3.10.53 units that blob is
inert, so the install retries 3.10.53 seconds later on the same contact - one
card covers both families automatically:

| Unit | kernel (`uname -r`) | overflowing table | saved LR at | endpoints streamed (`eps`) | call_usermodehelper |
|---|---|---|---|---|---|
| NAC Wave 3, NAC Wave 4, NAC CN Wave 4, RCC CN Wave 3 | `3.10.53-rt56…` | bulk-IN @ sp+104 | slot 25 | 26 × bulk-IN | `0x8003e7c0` |
| NAC AIO Wave 2, RCC CN Wave 2 | `3.10.53-rt56…` | bulk-IN @ sp+104 | slot 25 | 26 × bulk-IN | `0x4003e7a0` |
| NAC Wave 2, NAC AIO Wave 1, NAC CN Wave 2 | `3.10.17-rt12…` | interrupt-IN @ sp+136 | slot 17 | 18 × int-IN | `0x40037f64` |
| NAC Wave 1 | `3.10.17-rt12… (ps-111011)` | interrupt-IN @ sp+148 | slot 18 | 19 × int-IN | `0x40041114` |

The last column is the `call_usermodehelper` address each unit needs - it depends on
the kernel build (load base + symbol offset), which is why the AIO Wave 2 (loads at
0x40008000) differs from the other 3.10.53 units. The firmware defaults are
`0x40037f64` for the 3.10.17 combo (the Wave 2 kernel) and `0x8003e7c0` for the
3.10.53 combo (Wave 3/4); other builds need their measured value.

Wave 2, Wave 3 and Wave 4 are automatic with the default card: the two baked-in
defaults cover them and the fixed 3.10.17-first cycle needs no setting - the same
holds for the Chinese NAC CN Wave 2, NAC CN Wave 4 and RCC CN Wave 3. AIO Wave 2,
Wave 1 and **RCC CN Wave 2** differ only by a constant - flash their preset
(`open-my-nac-aio2.bin`, `open-my-nac-wave1.bin`), or set the constants once on any
card with `family`, `helper` and `eps`. The NAC AIO Wave 1 shares the NAC Wave 2
geometry and helper.

The NAC Wave 1 geometry is derived, not yet field-tested; the
`open-my-nac-wave1.bin` preset ships it (int-IN/19, helper `0x40041114`).

The card serves 3_10_17 first: int-IN/18 is inert on 3.10.53 units, so the
cycle retries 3_10_53 on the same contact. Serving 3_10_53 first
(`family 3_10_53`) is the dangerous direction: on a Wave 2 unit it can wedge
the NAC's USB until the NAC is rebooted.

One operational quirk: the overflow wedges the host's hub thread afterwards, so
there is **one exploit shot per NAC boot**. If you want to fire the exploit again
you must power cycle the NAC (with the card plugged in): each boot gives one shot.

---

## After install: how to reach your NAC

Once SSH is installed you have two doors into the box, and you can use both at
the same time:

- **The web interface**: stay connected to the ESP32's Wi-Fi and open
  **http://192.168.4.1** - terminal in the browser, root, nothing to install.
- **Real SSH**: connect your PC to the ESP32's Wi-Fi as well and run
  `ssh root@<the IP the NAC got>` (the board's status page shows it); or skip
  the ESP32 entirely by joining the NAC to **your own Wi-Fi** (your home or
  router access point) from the head unit settings - it then sits on your local
  network and anything on that network can reach it.

One caveat: the NAC's built-in Wi-Fi module is very poor (old, low-power,
2.4 GHz only). If your access point is far away or behind thick walls, expect a
weak and flaky link - the ESP32 sitting in the USB port right next to the head
unit is usually the better connection of the two.

---

## What becomes possible after rooting

Beyond diagnostics, root unlocks well-known upgrades in the NAC community:

- **CarPlay and/or Android Auto full screen** on vehicles whose factory UI crops it :
	- [NAC Unchained *by Omelnyk55*](https://github.com/Omelnyk55/nac_unchained) (including native Wireless Android Auto)
	- [CarPlay / Android Auto Fullscreen *by Justin (DS Taiwan)*](https://github.com/afu1986/NAC-Carplay-AndroidAuto-fullscreen)
	- [AugmentedNacWave4 *by smeukinou*](https://github.com/smeukinou/AugmentedNacWave4)
- **Entirely new HMI**:
	- [NACHMI *by RWL-Dittrich*](https://github.com/RWL-Dittrich/nachmi)
- **Others**
	- [Wave 2 tweaks *by kevinbioj*](https://github.com/kevinbioj/psa-nac-wave2-system-tweaks)
	- [NAC Garage *by bogdancraciun67*](https://github.com/bogdancraciun67/nac-garage)
	- [DOOM *by rootedetc*](https://github.com/rootedetc/doom-psa-nac)
- **Custom carline**: the vehicle's own graphics, personalized. Not just the startup
  animation but also the car shown in the menus, the reverse / rear-view camera
  display and guidance lines, and so on.

These are deliberately NOT covered by this project: they mean patching
proprietary apps inside the NAC, and proprietary content stays out of scope here.
For going further, it is worth checking [f-io/LIVI](https://github.com/f-io/LIVI),
an open-source CarPlay / Android Auto head unit stack that replaces the factory
infotainment software entirely instead of patching it.

---

## Firmware updates, recovery & revert root

Community mods often target **one specific firmware build**, and a patch applied to the wrong
one can leave the head unit misbehaving - there is no downgrade path, so check which update
your NAC runs before installing anything.

[**psa-nac-firmware-reverse-engineering**](https://github.com/ludwig-v/psa-nac-firmware-reverse-engineering)
indexes every official PSA package (Wave 1-4, AIO, Chinese NAC / RCC): update ID, download
link, signing-certificate validity and signature verdict. Pick a line marked ✅ - the head unit
rejects a package whose certificate has expired.

**Revert root** is done with a firmware update: pick the official package matching your unit's
hardware reference from that list, install it, and the NAC comes back stock.

## ⚠️ Read this first (responsibility & security)

- **Your vehicle, your responsibility.** Unofficial hobbyist tool, not
  affiliated with Stellantis, Peugeot, Citroën, or AUMOVIO (the new name of
  Continental's automotive infotainment division). It reboots the NAC and **adds software** to it (it does not rewrite
  Continental's applications); use it to **fix installation issues on your own
  device**. No warranty of any kind, only source code and good intentions.
- **Do not touch the bootloader or the kernel.** They are cryptographically
  signed: flashing a modified one can leave you with a soft-bricked NAC that
  refuses to boot. The rootfs is NOT signed, and that is precisely what this kit
  modifies (ssh.service, configs, tools). Keep it that way.
- **Aging NAND: limit writes.** Most NACs store their rootfs on plain NAND flash
  that is already dying of old age in the fleet (only the newest "NAC Wave 4" moved
  to eMMC for the rootfs and the maps). Flash wear is the main killer: run the
  install once, keep logs off the flash where you can (mount overlays, redirect
  noisy log files), and never use a rooted NAC as a data sink.
- **Do not distribute proprietary binaries.** Everything shipped here is
  open-source (kernel modules, OpenSSH, busybox) or written for this project.
  What you find INSIDE the NAC belongs to its authors: keep firmware dumps,
  apps and configs private, do not post them online.
- **After install your NAC is an open Linux box.** It serves SSH on **:22 with
  no password**. Anyone who can reach that network gets a root shell. You should
  know how to manage and secure a Linux system: set a root password or switch to
  key-only (`PermitRootLogin prohibit-password` + `ssh-copy-id`), keep the
  firewall sensible, update OpenSSH now and then. If that scared you, make those
  five minutes of learning part of the project.

---

## Build from source (optional)

ESP-IDF ≥ 5.x (`idf.py set-target esp32s3 && idf.py build`); components come
from `main/idf_component.yml`. Run `python tools/patch_tusb.py` once after any
managed_components update: it makes tinyusb's control callbacks weak so the
gadget's own descriptors win. `sdkconfig.defaults` carries the essentials:
16 MB flash, dual-OTA partition table, system-event task stack 4096.

### Fleet preset builds

`prebuilt/` ships three app bins - the same firmware with different
compile-time defaults for a fresh card (empty NVS). Once a card is configured
the NVS wins and reflash does not clear it: erase the nvs partition to go back
to the preset. All three serve 3_10_17 first (the safe first probe on every
generation).

| bin | fw label | defaults to |
|---|---|---|
| `open-my-nac.bin` | `1.6.0` | Wave 2 + Wave 3/4 automatic: helpers `0x40037f64` / `0x8003e7c0` |
| `open-my-nac-aio2.bin` | `1.6.0-aio2` | AIO Wave 2 and RCC CN Wave 2: helper4 `0x4003e7a0` |
| `open-my-nac-wave1.bin` | `1.6.0-w1` | Wave 1 ps-111011: int-IN/19, helper `0x40041114` |

The fw label shows in the web UI. Rebuild one preset by setting `NAC_PRESET`
(0..2) in the environment before `idf.py build`; `tools/build_presets.cmd`
builds all three into `out\presets\`.

## Troubleshooting quick hits

| symptom | fix |
|---|---|
| `python is not recognized` | reinstall Python, tick "Add python.exe to PATH" |
| esptool stuck on "Connecting…" | download mode (Step 4), different cable/port |
| board seems dead after flash | it stayed in ROM: re-flash with `--after watchdog_reset` |
| no `OPEN-MY-NAC` network | give the board 10 s; check the USB port powers it |
| install never starts | the NAC must join the AP first (Step 6.2), one shot per NAC boot: restart the car and replug |
| terminal shows nothing | press ENTER once, the shell prompt waits for you |
| head unit misbehaves after a mod | reinstall your official build: [Firmware updates, recovery & revert root](#firmware-updates-recovery--revert-root) |

## Credits & license

- Original idea and first exploit write-up, targeting the 3.10.53-rt56 series:
  **jcmfernandes**,
  [psa-nac-usbserial-overflow](https://github.com/jcmfernandes/psa-nac-usbserial-overflow).
  This repo is the all-in-one ESP32-S3 + Wi-Fi follow-up of that work.
- Entire project **assisted by AI**: code, debugging and docs.
- License: **GPL-2.0-only**, see [LICENSE](LICENSE). Binaries in `prebuilt/` are
  distributed under the same terms; nothing here claims any right over the NAC's
  own firmware.
