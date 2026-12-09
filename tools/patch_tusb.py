#!/usr/bin/env python3
"""One-line patch to the TinyUSB component so that a FAILING
process_set_config() still ACKs the SET_CONFIGURATION status stage.

Why: the open-my-nac config descriptor (26 bulk-IN endpoints, class 0xff) is
never claimed by any class driver - that is the point. Stock TinyUSB does
    TU_ASSERT( process_set_config(...) )          (v0.15.x)
    if (!process_set_config(...)) { ... TU_ASSERT(false); }   (master/0.17+)
BEFORE the status stage, so a parse failure means no ACK -> the host's
SET_CONFIGURATION fails -> interfaces never register -> probe never runs.
With the patch the request falls through and gets ACKed; the host does the
rest host-side. The device needs no endpoints, so nothing else matters.

Usage (from the project root, AFTER one build has fetched the managed
component):
    python tools/patch_tusb.py            # find + patch + .orig backup
    python tools/patch_tusb.py <usbd.c>   # explicit path
Idempotent. Then: idf.py build flash
"""
import glob
import os
import re
import sys

MARKER = "OPEN-MY-NAC PATCH"

SHAPE_A = re.compile(
    r"if \( cfg_num \) TU_ASSERT\( process_set_config\(rhport, cfg_num\) \);")
SHAPE_B = re.compile(
    r"(if \(!process_set_config\(rhport, cfg_num\)\) \{\s*\n"
    r"\s*_usbd_dev\.cfg_num = 0;\s*\n"
    r"\s*)TU_ASSERT\(false\);")


def find_usbd():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    if len(sys.argv) > 1:
        return sys.argv[1]
    # espressif/esp_tinyusb bundles tinyusb at <comp>/tinyusb/src/device/;
    # bare espressif/tinyusb has it at <comp>/src/device/.
    cands = (sorted(glob.glob(os.path.join(
                   root, "managed_components", "*", "tinyusb", "src", "device", "usbd.c"))) +
             sorted(glob.glob(os.path.join(
                   root, "managed_components", "*", "src", "device", "usbd.c"))))
    if not cands:
        sys.exit("usbd.c not found - run 'idf.py build' once first "
                 "or pass the path explicitly")
    return cands[0]


def patch_descriptors_weak(usbd_path):
    """esp_tinyusb's descriptors_control.c defines tud_descriptor_{device,
    configuration,string}_cb as STRONG symbols. The app (main.c) provides its
    own - attack/benign config-cb switching - so the component's copies must
    become TU_ATTR_WEAK or the link gets a multiple definition."""
    comp_dir = os.path.dirname(os.path.dirname(os.path.dirname(usbd_path)))
    # comp_dir: .../managed_components/<comp>[/tinyusb]
    cands = [os.path.join(comp_dir, "descriptors_control.c"),
             os.path.join(os.path.dirname(comp_dir), "descriptors_control.c")]
    path = next((p for p in cands if os.path.exists(p)), None)
    if not path:
        print("descriptors_control.c not found - skip weak patch")
        return
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        t = f.read()
    if "OPEN-MY-NAC WEAK" in t:
        print(f"descriptors already weak: {path}")
        return
    n = 0
    for sig in ("uint8_t const *tud_descriptor_device_cb",
                "uint8_t const *tud_descriptor_configuration_cb",
                "uint16_t const *tud_descriptor_string_cb"):
        if sig in t and "TU_ATTR_WEAK " + sig not in t:
            t = t.replace(sig, "TU_ATTR_WEAK " + sig + "  /* OPEN-MY-NAC WEAK */",
                          1)
            n += 1
    if n:
        with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write(t)
        print(f"descriptors: {n} cbs made weak: {path}")
    else:
        print("descriptors: nothing to patch")

    # same treatment for the mount/umount/suspend/resume event cbs in
    # tinyusb.c (the app defines its own for logging)
    evt = os.path.join(os.path.dirname(path), "tinyusb.c")
    if os.path.exists(evt):
        with open(evt, "r", encoding="utf-8", errors="surrogateescape") as f:
            t2 = f.read()
        if "OPEN-MY-NAC WEAK" not in t2:
            m = 0
            for sig in ("void tud_mount_cb", "void tud_umount_cb",
                        "void tud_suspend_cb", "void tud_resume_cb"):
                if sig in t2 and "TU_ATTR_WEAK " + sig not in t2:
                    t2 = t2.replace(sig, "TU_ATTR_WEAK " + sig +
                                    "  /* OPEN-MY-NAC WEAK */", 1)
                    m += 1
            if m:
                with open(evt, "w", encoding="utf-8",
                          errors="surrogateescape") as f:
                    f.write(t2)
                print(f"event cbs: {m} made weak: {evt}")
        else:
            print("event cbs: already weak")


def main():
    global root
    path = find_usbd()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        t = f.read()

    # also expose the app's tusb_config.h to the component: its compile line
    # only searches the component's own src/, not the app's include dirs
    cfg_src = os.path.join(root, "main", "tusb_config.h")
    cfg_dst = os.path.join(os.path.dirname(path), "tusb_config.h")
    if os.path.exists(cfg_src):
        if not (os.path.exists(cfg_dst) and
                open(cfg_src, 'rb').read() == open(cfg_dst, 'rb').read()):
            with open(cfg_src, "rb") as fsrc, open(cfg_dst, "wb") as fdst:
                fdst.write(fsrc.read())
            print(f"tusb_config.h -> {cfg_dst}")

    if MARKER in t:
        print(f"already patched: {path}")
        patch_descriptors_weak(path)
        return

    kind = None
    if SHAPE_A.search(t):
        new = SHAPE_A.sub(
            "if ( cfg_num ) (void) process_set_config(rhport, cfg_num); "
            f"/* {MARKER}: no driver will ever claim our config - ACK anyway */",
            t, count=1)
        kind = "A"
    elif SHAPE_B.search(t):
        new = SHAPE_B.sub(
            r"\1; /* " + MARKER +
            ": no driver will ever claim our config - ACK anyway */",
            t, count=1)
        kind = "B"
    else:
        sys.exit(f"unknown set-config shape in {path} - patch manually: "
                 "make the process_set_config failure fall through to "
                 "tud_control_status()")

    bak = path + ".orig"
    if not os.path.exists(bak):
        with open(bak, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write(t)
        print(f"backup: {bak}")
    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(new)
    print(f"patched (shape {kind}): {path}")
    patch_descriptors_weak(path)


if __name__ == "__main__":
    main()
