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
   Works on every NAC generation without configuration: the board auto-detects
   which exploit geometry the unit needs and the installer picks the matching
   binaries; after install the status page also shows the NAC's kernel version.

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
effective geometries ("combos"). The card tries them automatically at each
contact and remembers which one wins:

| NAC generation | kernel (`uname -r`) | overflowing table | saved LR at | endpoints streamed |
|---|---|---|---|---|
| NAC Wave 3, NAC Wave 4 | `3.10.53-rt56…` | bulk-IN @ sp+104 | slot 25 | 26 × bulk-IN |
| NAC Wave 2, NAC AIO Wave 1, NAC AIO Wave 2 | `3.10.17-rt12…` | interrupt-IN @ sp+136 | slot 17 | 18 × int-IN |
| NAC Wave 1 | to be confirmed | TBC | TBC | TBC |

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

- **CarPlay and/or Android Auto full screen** on vehicles whose factory UI crops it.
- **Custom carline**: the vehicle's own graphics, personalized. Not just the startup
  animation but also the car shown in the menus, the reverse / rear-view camera
  display and guidance lines, and so on.

These are deliberately NOT covered by this project: they mean patching
proprietary apps inside the NAC, and proprietary content stays out of scope here.
For going further, it is worth checking [f-io/LIVI](https://github.com/f-io/LIVI),
an open-source CarPlay / Android Auto head unit stack that replaces the factory
infotainment software entirely instead of patching it.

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

## Troubleshooting quick hits

| symptom | fix |
|---|---|
| `python is not recognized` | reinstall Python, tick "Add python.exe to PATH" |
| esptool stuck on "Connecting…" | download mode (Step 4), different cable/port |
| board seems dead after flash | it stayed in ROM: re-flash with `--after watchdog_reset` |
| no `OPEN-MY-NAC` network | give the board 10 s; check the USB port powers it |
| install never starts | the NAC must join the AP first (Step 6.2), one shot per NAC boot: restart the car and replug |
| terminal shows nothing | press ENTER once, the shell prompt waits for you |

## Credits & license

- Original idea and first exploit write-up, targeting the 3.10.53-rt56 series:
  **jcmfernandes**,
  [psa-nac-usbserial-overflow](https://github.com/jcmfernandes/psa-nac-usbserial-overflow).
  This repo is the all-in-one ESP32-S3 + Wi-Fi follow-up of that work.
- Entire project **assisted by AI**: code, debugging and docs.
- License: **GPL-2.0-only**, see [LICENSE](LICENSE). Binaries in `prebuilt/` are
  distributed under the same terms; nothing here claims any right over the NAC's
  own firmware.
