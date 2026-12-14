#!/usr/bin/env python3
"""Generate checks.json (exactly 5,000 checks) for kernel 7.3.7-natalie-pc
from REAL source data in the build tree on usiso. No filler: every check
names a distinct config symbol, module file, syscall, exported symbol,
PC hardware item, inventory file, hardening symbol, live-CVE item,
artifact, or boot/filesystem requirement found in the source data.

Deterministic selection rule (also in README.md):
  1. Take each natural full set below, sorted by subject name.
  2. After all natural sets, take exported kernel symbols (__ksymtab_*
     in System.map) in alphabetical order until the total is exactly 5,000.

v2 (2026-12-04): baseline regenerated from the build #3 (hardening-fix
rebuild) final .config. Two hardening checks were redesigned because the
v1 forms were unpassable -- see README.md "v2 baseline changes" for the
Kconfig / runner evidence. No other expectation was weakened.

v3 (2026-12-11): new `requirement` natural set, see section 11 below --
symbols a known runtime consumer needs regardless of what this build
enabled. The kernel-config set can only ever list symbols the build DID
enable, so a symbol dropped from .config vanished from the suite instead
of failing it (issue #1).
"""
import argparse, json, re, sys
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=str(Path.home() / "builds/kernel-pc"))
    ap.add_argument("--out", default="checks.json")
    args = ap.parse_args()
    base = Path(args.base)
    cfg_text = (base / "dist/config-7.3.7-natalie-pc.txt").read_text()
    checks = []
    def add(category, title, target, method, expected, subject):
        checks.append({"id": "", "category": category, "title": title,
                       "target": target, "method": method,
                       "expected": expected, "subject": subject})

    # 1. kernel-config: every ENABLED symbol in the final .config (y or m)
    cfg = {}
    cfg_entries = 0
    for line in cfg_text.splitlines():
        m = re.match(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$", line)
        if m: cfg[m.group(1)] = m.group(2); cfg_entries += 1; continue
        if re.match(r"^# (CONFIG_[A-Za-z0-9_]+) is not set", line): cfg_entries += 1
    for sym in sorted(s for s, v in cfg.items() if v in ("y", "m")):
        add("kernel-config",
            f"Config symbol {sym} is set to {cfg[sym]} in the final .config",
            "kernel-config", "config-state: parse dist/config-7.3.7-natalie-pc.txt and compare the symbol's value",
            f"{sym}={cfg[sym]}", sym)

    # 2. module: every .ko in the staging tree (distinct relative paths)
    staging = base / "staging"
    kos = sorted(str(p.relative_to(staging)) for p in staging.rglob("*.ko"))
    for rel in kos:
        add("module", f"Module file {rel} exists in the staging tree and is a valid ELF object",
            "kernel-artifact", "module-file: file exists under staging/ and starts with ELF magic",
            "present, ELF", rel)

    # 3. syscall: every entry in arch/x86/entry/syscalls/syscall_64.tbl
    tbl = base / "linux-7.3.7/arch/x86/entry/syscalls/syscall_64.tbl"
    syscalls = []
    for line in tbl.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit():
            syscalls.append((int(parts[0]), parts[1], parts[2]))
    for num, abi, name in sorted(syscalls, key=lambda t: t[0]):
        add("syscall", f"Syscall {num} ({name}, abi {abi}) has a handler in the built kernel",
            "kernel-artifact", "syscall-handler: the entry-point symbol named in this syscall_64.tbl row (or the sys_ni_syscall stub for not-implemented rows), a handler symbol (__x64_sys_/__ia32_sys_/sys_ prefix), or a cond_syscall entry in kernel/sys_ni.c is present in System.map / source",
            "handler present", f"{num}:{abi}:{name}")

    # 4. host-pc-module: every module loaded on her PC at inventory time (lsmod)
    lsmod = (base / "PC-INVENTORY/lsmod.txt").read_text().splitlines()[1:]
    pc_mods = sorted({l.split()[0] for l in lsmod if l.strip()})
    for mod in pc_mods:
        add("host-pc-module",
            f"Module {mod}, loaded on her PC under the running kernel, is accounted for in the new kernel (built-in or staged .ko)",
            "host-pc", "pc-pending: runtime confirmation on her PC is pending; static evidence (matching staged .ko or config symbol) is recorded in the results file",
            "present at runtime on PC (pending)", mod)

    # 5. host-pc-device: every PCI device (lspci) and USB device (lsusb) on her PC
    pci = [l.strip() for l in (base / "PC-INVENTORY/lspci.txt").read_text().splitlines()
           if re.match(r"^[0-9a-f]{2}:[0-9a-f]{2}\.", l.strip())]
    for dev in sorted(pci):
        add("host-pc-device", f"PCI device on her PC is supported by the new kernel: {dev}",
            "host-pc", "pc-pending: runtime confirmation on her PC is pending; the driver named in lspci-nnk for this device is the static evidence recorded in the results file",
            "device works at runtime on PC (pending)", dev)
    usb = [l.strip() for l in (base / "PC-INVENTORY/lsusb.txt").read_text().splitlines()
           if l.strip().startswith("Bus ")]
    for dev in sorted(usb):
        add("host-pc-device", f"USB device on her PC is supported by the new kernel: {dev}",
            "host-pc", "pc-pending: runtime confirmation on her PC is pending; USB class/driver support in the final config is the static evidence recorded in the results file",
            "device works at runtime on PC (pending)", dev)

    # 6. inventory: every file in PC-INVENTORY (35)
    inv = sorted(p.name for p in (base / "PC-INVENTORY").iterdir() if p.is_file())
    for name in inv:
        add("inventory", f"PC inventory evidence file {name} exists and is non-empty",
            "host-pc", "inventory-file: file exists and has size > 0 in PC-INVENTORY/ (evidence was collected on her PC through a visible terminal)",
            "present, non-empty", name)

    # 7. hardening: the 58 symbols from Section C of ~/kernel-checks.log
    log = (Path.home() / "kernel-checks.log").read_text()
    sec = log.split("SECTION C")[1].split("SECTION D")[0]
    hard = []
    for line in sec.splitlines():
        m = re.match(r"HARDENING (PASS|OFF|ABSENT-IN-CONFIG)\s+(\S+)(.*?)\((.*)\)\s*$", line.strip())
        if not m: continue
        state, sym, _mid, desc = m.groups()
        sym = sym.split("=")[0]
        sym = sym.replace("CONFIG_", "") if sym.startswith("CONFIG_") else sym
        hard.append((sym, state, desc))
    seen = set(); hard_u = []
    for sym, state, desc in hard:
        if sym in seen: continue
        seen.add(sym); hard_u.append((sym, state, desc))
    OFF_OK = {"BPF_SYSCALL", "USER_NS", "ZERO_CALL_USED_REGS"}
    for sym, state, desc in hard_u:
        # v2 redesign (a): IO_STRICT_DEVMEM is unpassable as a plain =y
        # expectation alongside DEVMEM=n -- lib/Kconfig.debug: STRICT_DEVMEM
        # depends on DEVMEM, and IO_STRICT_DEVMEM depends on STRICT_DEVMEM.
        # Compound check preserving the security property (no unfiltered
        # /dev/mem access). See README "v2 baseline changes".
        if sym == "IO_STRICT_DEVMEM":
            add("hardening",
                f"Hardening/mitigation posture: CONFIG_{sym} ({desc}) -- v2 compound check: no unfiltered /dev/mem access (CONFIG_DEVMEM not set OR CONFIG_IO_STRICT_DEVMEM=y)",
                "hardening",
                "hardening-compound: PASS iff CONFIG_DEVMEM is not set in the final .config (no /dev/mem device at all, strictly stronger than filtering it) OR CONFIG_IO_STRICT_DEVMEM=y; FAIL otherwise (e.g. the pre-fix config with CONFIG_DEVMEM=y and IO_STRICT_DEVMEM not set)",
                "no unfiltered /dev/mem access: CONFIG_DEVMEM not set OR CONFIG_IO_STRICT_DEVMEM=y",
                f"CONFIG_{sym}")
            continue
        # v2 redesign (b): MODULE_SIG_FORCE -- v1 expected the symbol to be
        # ABSENT and the runner counted mere presence of its config line as
        # FAIL; once CONFIG_MODULE_SIG=y the line necessarily appears, so
        # the v1 check was unpassable. v2 checks the symbol's actual value:
        # an explicit not-set line must be recorded (absence also fails).
        if sym == "MODULE_SIG_FORCE":
            add("hardening",
                f"Hardening/mitigation posture: CONFIG_{sym} ({desc}) -- v2 value check: the symbol's actual recorded value in the final .config (explicit not-set line required; mere absence fails)",
                "hardening",
                "hardening-state-explicit: read CONFIG_MODULE_SIG_FORCE in the final .config and require an explicit '# CONFIG_MODULE_SIG_FORCE is not set' line; a set value or the total absence of any line both fail",
                "not set (explicitly recorded in .config)",
                f"CONFIG_{sym}")
            continue
        if state == "ABSENT-IN-CONFIG":
            exp, want = "absent from this kernel's config namespace", "absent"
        elif "(off expected)" in desc:
            exp, want = "not set (off expected)", "off"
        elif state == "PASS":
            exp, want = "=y", "on"
        elif state == "OFF":
            exp, want = ("not set" if sym in OFF_OK else "=y"), ("off" if sym in OFF_OK else "on")
        else:
            exp, want = "absent from this kernel's config namespace", "absent"
        add("hardening", f"Hardening/mitigation posture: CONFIG_{sym} ({desc})",
            "hardening", f"hardening-state: read CONFIG_{sym} in the final .config and compare with the desirable posture ({want}) from the Section C audit",
            exp, f"CONFIG_{sym}")

    # 8. cve-live: 12 checks, all verdicts fetched live at run time
    cve_items = [
        ("CISA KEV feed is reachable over HTTPS at run time", "kev-fetch: HTTPS GET of the CISA KEV JSON feed returns 200"),
        ("CISA KEV feed parses and contains at least 1000 entries at run time", "kev-parse: parse the live KEV JSON and count vulnerabilities"),
        ("CISA KEV feed carries a catalog version and datePublished at run time", "kev-meta: read catalogVersion/datePublished from the live KEV JSON"),
        ("acreetboot cve-scan.py runs clean against the live CISA KEV feed (exit 0)", "kev-tool: run checks/cve-scan.py from the earlier checks tree; it exits 2 if CISA is unreachable"),
        ("kernel.org security vulns repo (kernel CNA) is reachable at run time", "cna-fetch: git ls-remote of git.kernel.org linux/security/vulns.git returns a HEAD"),
        ("kernel.org CNA published corpus, pulled live, contains at least 20000 records", "cna-corpus: git pull the vulns repo and count published CVE record files"),
        ("NVD API 2.0 is reachable at run time for kernel 7.3.7 lookups", "nvd-fetch: HTTPS GET of the NVD API for cpe linux_kernel 7.3.7 returns 200 with totalResults"),
        ("Arch security tracker page for package linux is reachable at run time", "arch-tracker: HTTPS GET security.archlinux.org/package/linux returns 200"),
        ("CVE-2026-98941 (ext4 encrypted inodes) is not reachable as configured: CONFIG_FS_ENCRYPTION is not set", "cve-disposition: live NVD fetch of this CVE plus config-state check of CONFIG_FS_ENCRYPTION"),
        ("CVE-2026-68086 (khugepaged) is not reachable as configured: CONFIG_TRANSPARENT_HUGEPAGE is not set", "cve-disposition: live NVD fetch of this CVE plus config-state check of CONFIG_TRANSPARENT_HUGEPAGE"),
        ("CVE-2026-98938 (Rust irq) is not reachable as configured: CONFIG_RUST is not enabled (no CONFIG_RUST line in the config)", "cve-disposition: live NVD fetch of this CVE plus config-state check of CONFIG_RUST"),
        ("CVE-2021-47645 (zoran staging driver) is not reachable as configured: no ZORAN driver in config or staging", "cve-disposition: live NVD fetch of this CVE plus config/module search for ZORAN"),
    ]
    for title, method in cve_items:
        add("cve-live", title, "cve-live", method, "as stated in the title, verified live at run time", title)

    # 9. artifact-integrity: 10 checks
    art_items = [
        ("bzImage sha256 matches dist/SHA256SUMS", "sha256sum -c against dist/SHA256SUMS"),
        ("kernel tarball sha256 matches dist/SHA256SUMS", "sha256sum -c against dist/SHA256SUMS"),
        ("bzImage is a Linux kernel x86 boot executable for 7.3.7-natalie-pc", "file-type: `file` output on the bzImage"),
        ("bzImage version string reports clang version 23.1.5 and LLD 23.1.5", "version-string: scripts/extract-vmlinux on the bzImage, then strings (the compressed bzImage does not expose the string directly)"),
        ("System.map contains more than 100000 symbol lines", "count lines in dist/System.map"),
        (f"final .config contains exactly {cfg_entries} symbol entries (set plus not-set)", "count CONFIG_ entries (set and '# CONFIG_ ... is not set') in the final .config"),
        ("kernel tarball lists the bzImage among its members", "tar -tzf member listing"),
        ("kernel tarball contains the same number of .ko modules as the staging tree", "tar -tzf .ko count vs staging .ko count"),
        ("vmlinux was linked by LLD 23.1.5 from clang 23.1.5 objects", "readelf -p .comment on linux-7.3.7/vmlinux"),
        ("bzImage embeds its config (CONFIG_IKCONFIG) so the config can be extracted from the image", "extract-ikconfig: scripts/extract-ikconfig on the bzImage yields a non-empty config"),
    ]
    for title, method in art_items:
        add("artifact-integrity", title, "kernel-artifact", f"artifact: {method}", "as stated in the title", title)

    # 10. boot-filesystem: 10 requirements traced to fstab / cmdline / boot-mode inventory
    boot_items = [
        ("CONFIG_EXT4_FS", "root filesystem is ext4 per PC fstab (/)"),
        ("CONFIG_VFAT_FS", "/boot/efi is vfat per PC fstab"),
        ("CONFIG_EFI", "PC boots in EFI mode per boot-mode inventory"),
        ("CONFIG_BLK_DEV_SD", "root disk is a SCSI/SATA disk per lsblk inventory"),
        ("CONFIG_SATA_AHCI", "storage controller is AHCI (8086:282a) per lspci inventory"),
        ("CONFIG_USB_XHCI_HCD", "USB host controller is xHCI per lsusb -t inventory"),
        ("CONFIG_USB_HID", "USB HID input devices per input-devices inventory"),
        ("CONFIG_DRM_I915", "display GPU is Intel (8086:9b41) per lspci inventory"),
        ("CONFIG_TMPFS", "/tmp is tmpfs per PC fstab"),
        ("CONFIG_SWAP", "PC has a swapfile per PC fstab"),
    ]
    for sym, why in boot_items:
        add("boot-filesystem", f"Boot/filesystem requirement {sym} is enabled (=y or =m): {why}",
            "boot", f"config-state: read {sym} in the final .config; requirement source: {why}",
            f"{sym} enabled", sym)

    # 11. requirement: symbols a known runtime consumer needs regardless of
    # what this build decided. Section 1 only ever lists symbols the build
    # ENABLED, so a symbol dropped from .config disappears from the suite
    # rather than failing it -- build #6 shipped without CONFIG_NFT_CT and
    # Mullvad VPN could not connect, while the suite reported ~4,900 PASS
    # (issue #1). Each entry names the consumer that needs it so the list
    # stays auditable instead of drifting into "probably needed". Emitted as
    # a natural set, so the exported-symbol fill below absorbs it and the
    # total stays exactly 5,000.
    requirement_items = [
        ("CONFIG_NFT_CT",
         "Mullvad VPN 2026.5 firewall: talpid check_ct_established() emits nft_expr!(ct state) on every policy, including Blocked"),
        ("CONFIG_NFT_SOCKET",
         "Mullvad VPN 2026.5 firewall: split tunnelling emits socket cgroupv2 level 1"),
        ("CONFIG_NFT_MASQ",
         "Mullvad VPN 2026.5 firewall: split tunnelling emits masquerade to fix the source IP of rerouted packets"),
    ]
    # Sorted by subject like every other natural set above -- the selection
    # rule in this file's docstring states each set is subject-sorted, and
    # the hand-written CT/SOCKET/MASQ order contradicted that for this set.
    for sym, why in sorted(requirement_items):
        add("requirement",
            f"Required config symbol {sym} is enabled (=y or =m): {why}",
            "requirement",
            f"config-state: read {sym} in the final .config and require =y or =m; requirement source: {why}",
            f"{sym} enabled", sym)

    natural = len(checks)
    # 12. exported-symbol fill: alphabetical __ksymtab_ symbols until exactly 5000
    exported = sorted(set(re.findall(r"__ksymtab_([A-Za-z0-9_]+)",
                      (base / "dist/System.map").read_text())))
    need = 5000 - natural
    if need < 0: sys.exit(f"natural sets already exceed 5000: {natural}")
    if need > len(exported): sys.exit("not enough exported symbols to fill")
    for sym in exported[:need]:
        add("exported-symbol", f"Exported kernel symbol {sym} is present in System.map (__ksymtab_{sym})",
            "kernel-artifact", "system-map: search dist/System.map for the __ksymtab_ entry",
            "present", sym)

    for i, c in enumerate(checks, 1):
        c["id"] = f"KHC-{i:04d}"
    counts = {}
    for c in checks: counts[c["category"]] = counts.get(c["category"], 0) + 1
    doc = {"suite": "kernel-host-checks", "kernel": "7.3.7-natalie-pc",
           "total": len(checks), "category_counts": counts,
           "selection_rule": "Natural full sets (config, modules, syscalls, PC lsmod, PCI/USB devices, inventory files, hardening audit, live-CVE items, artifact items, boot/filesystem requirements, required config symbols), each sorted by subject; then exported __ksymtab symbols in alphabetical order until the total is exactly 5000.",
           "checks": checks}
    Path(args.out).write_text(json.dumps(doc, indent=1) + "\n")
    print(f"total={len(checks)} counts={counts} natural={natural} exported_fill={need}")

if __name__ == "__main__":
    main()
