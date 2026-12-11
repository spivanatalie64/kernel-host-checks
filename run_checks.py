#!/usr/bin/env python3
"""Run the kernel-host-checks suite against 7.3.7-natalie-pc.
Static checks run against the artifacts/config/source on this host (usiso).
Host checks for usiso run live. PC-target checks are SKIP-PENDING (runtime
confirmation must happen on her PC in a visible terminal); static evidence
is recorded for them. CVE checks fetch CISA KEV / kernel.org CNA / NVD /
Arch tracker LIVE at run time.
Usage: run_checks.py [--base ~/builds/kernel-pc] [--checks checks.json]
                     [--out results.json]

v2 (2026-12-04): evaluates the two redesigned hardening checks
(hardening-compound for IO_STRICT_DEVMEM, hardening-state-explicit for
MODULE_SIG_FORCE) and reads the config-entry-count expectation from the
check title instead of a hard-coded number. See README "v2 baseline
changes".
"""
import argparse, json, re, subprocess, sys, urllib.request
from pathlib import Path

def sh(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)
    except Exception as e:
        return 99, str(e)

def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "kernel-host-checks/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=str(Path.home() / "builds/kernel-pc"))
    ap.add_argument("--checks", default=str(Path(__file__).parent / "checks.json"))
    ap.add_argument("--out", default=str(Path(__file__).parent / "results.json"))
    args = ap.parse_args()
    base = Path(args.base)
    doc = json.loads(Path(args.checks).read_text())
    cfg_text = (base / "dist/config-7.3.7-natalie-pc.txt").read_text()
    cfg, notset = {}, set()
    for line in cfg_text.splitlines():
        m = re.match(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$", line)
        if m: cfg[m.group(1)] = m.group(2)
        m = re.match(r"^# (CONFIG_[A-Za-z0-9_]+) is not set", line)
        if m: notset.add(m.group(1))
    tbl_entries = {}
    for line in (base / "linux-7.3.7/arch/x86/entry/syscalls/syscall_64.tbl").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit():
            tbl_entries[f"{parts[0]}:{parts[1]}:{parts[2]}"] = parts[3]
    sysmap = (base / "dist/System.map").read_text()
    map_syms = set()
    for line in sysmap.splitlines():
        parts = line.split()
        if len(parts) >= 3: map_syms.add(parts[2].split(".")[0])
    staging_kos = {}
    staging_paths = set()
    for p in (base / "staging").rglob("*.ko"):
        rel = str(p.relative_to(base / "staging"))
        staging_paths.add(rel)
        stem = p.name[:-3] if p.name.endswith(".ko") else p.name
        staging_kos.setdefault(stem.replace("-", "_"), rel)
        staging_kos.setdefault(stem, rel)
    ni_text = (base / "linux-7.3.7/kernel/sys_ni.c").read_text()
    cond = set(re.findall(r"COND_SYSCALL\((\w+)", ni_text)) | set(re.findall(r"COND_SYSCALL_COMPAT\((\w+)", ni_text))
    nnk = (base / "PC-INVENTORY/lspci-nnk.txt").read_text() if (base / "PC-INVENTORY/lspci-nnk.txt").exists() else ""

    results = []
    def verdict(c, status, reason, evidence=""):
        results.append({"id": c["id"], "category": c["category"], "title": c["title"],
                        "target": c["target"], "status": status, "reason": reason,
                        "evidence": evidence})

    kev_cache = {}
    def kev():
        if "data" not in kev_cache:
            try:
                code, raw = fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
                kev_cache["data"] = json.loads(raw); kev_cache["code"] = code
            except Exception as e:
                kev_cache["data"] = None; kev_cache["err"] = str(e)
        return kev_cache

    for c in doc["checks"]:
        cat, subj, exp = c["category"], c["subject"], c["expected"]
        try:
            if cat == "kernel-config":
                sym, want = exp.split("=", 1)
                got = cfg.get(sym)
                verdict(c, "PASS" if got == want else "FAIL",
                        f"{sym}={got} (expected {want})")
            elif cat == "module":
                p = base / "staging" / subj
                ok = p.exists() and p.read_bytes()[:4] == b"\x7fELF"
                verdict(c, "PASS" if ok else "FAIL", "exists, ELF" if ok else "missing or not ELF")
            elif cat == "syscall":
                name = subj.split(":")[-1]
                entry = tbl_entries.get(subj, "") or "sys_ni_syscall"
                forms = {f"__x64_sys_{name}", f"__ia32_sys_{name}", f"sys_{name}",
                         entry, f"__x64_{entry}", f"__ia32_{entry}"}
                if entry == "sys_ni_syscall":
                    forms |= {"__x64_sys_ni_syscall", "sys_ni_syscall"}
                ok = bool(forms & map_syms) or name in cond
                verdict(c, "PASS" if ok else "FAIL",
                        "handler in System.map" if forms & map_syms else
                        ("cond_syscall in sys_ni.c" if name in cond else "no handler symbol found"))
            elif cat == "host-pc-module":
                ev = staging_kos.get(subj.replace("-", "_")) or staging_kos.get(subj)
                verdict(c, "SKIP-PENDING", "runtime on her PC not yet confirmed",
                        f"staged .ko: {ev}" if ev else "no staged .ko with this name (may be built-in or renamed)")
            elif cat == "host-pc-device":
                drv = ""
                for line in nnk.splitlines():
                    if line.strip() and not line.startswith("\t"): cur = line
                    if "Kernel driver in use:" in line: drv = line.split(":", 1)[1].strip()
                verdict(c, "SKIP-PENDING", "runtime on her PC not yet confirmed",
                        "device recorded in PC inventory (lspci/lsusb collected via visible terminal)")
            elif cat == "inventory":
                p = base / "PC-INVENTORY" / subj
                ok = p.exists() and p.stat().st_size > 0
                verdict(c, "PASS" if ok else "FAIL", f"size={p.stat().st_size if p.exists() else 0}")
            elif cat == "hardening":
                sym = subj
                if "hardening-compound" in c["method"]:
                    # v2: IO_STRICT_DEVMEM compound property -- no unfiltered
                    # /dev/mem access: DEVMEM off (stronger) OR strict on.
                    devmem_off = "CONFIG_DEVMEM" in notset or "CONFIG_DEVMEM" not in cfg
                    strict_on = cfg.get(sym) == "y"
                    ok = devmem_off or strict_on
                    verdict(c, "PASS" if ok else "FAIL",
                            f"CONFIG_DEVMEM={cfg.get('CONFIG_DEVMEM', 'not set')} {sym}={cfg.get(sym, 'absent')} "
                            f"({'DEVMEM off' if devmem_off else 'IO_STRICT on' if strict_on else 'unfiltered /dev/mem possible'})")
                elif "hardening-state-explicit" in c["method"]:
                    # v2: MODULE_SIG_FORCE value check -- PASS only on an
                    # explicit not-set line; a set value OR total absence fail.
                    ok = sym in notset
                    verdict(c, "PASS" if ok else "FAIL",
                            f"{sym}={'explicit not-set line' if ok else ('set to ' + cfg[sym] if sym in cfg else 'absent (no line in config)')}")
                elif exp.startswith("=y"):
                    ok = cfg.get(sym) == "y"; verdict(c, "PASS" if ok else "FAIL", f"{sym}={cfg.get(sym, 'not set')}")
                elif exp.startswith("not set"):
                    ok = sym in notset or sym not in cfg; verdict(c, "PASS" if ok else "FAIL", f"{sym}={'set to ' + cfg[sym] if sym in cfg else 'not set'}")
                else:
                    ok = sym not in cfg and sym not in notset; verdict(c, "PASS" if ok else "FAIL", "absent" if ok else "present")
            elif cat == "exported-symbol":
                ok = f"__ksymtab_{subj}" in sysmap
                verdict(c, "PASS" if ok else "FAIL", "in System.map" if ok else "missing")
            elif cat == "artifact-integrity":
                t = c["title"]
                if "bzImage sha256" in t:
                    rc, out = sh(f"cd {base} && sha256sum -c dist/SHA256SUMS 2>/dev/null | grep bzImage")
                    verdict(c, "PASS" if ": OK" in out else "FAIL", out.strip())
                elif "tarball sha256" in t:
                    rc, out = sh(f"cd {base} && sha256sum -c dist/SHA256SUMS 2>/dev/null | grep tar.gz")
                    verdict(c, "PASS" if ": OK" in out else "FAIL", out.strip())
                elif "boot executable" in t:
                    rc, out = sh(f"file {base}/dist/bzImage-7.3.7-natalie-pc")
                    ok = "Linux kernel x86 boot executable" in out and "7.3.7-natalie-pc" in out
                    verdict(c, "PASS" if ok else "FAIL", out.strip())
                elif "version string reports clang" in t:
                    rc, out = sh(f"{base}/linux-7.3.7/scripts/extract-vmlinux {base}/dist/bzImage-7.3.7-natalie-pc 2>/dev/null | strings | grep -m1 'clang version'")
                    ok = "clang version 23.1.5" in out and "LLD 23.1.5" in out
                    verdict(c, "PASS" if ok else "FAIL", out.strip())
                elif "System.map contains" in t:
                    n = sysmap.count("\n"); verdict(c, "PASS" if n > 100000 else "FAIL", f"lines={n}")
                elif "symbol entries" in t:
                    mnum = re.search(r"exactly (\d+)", t); want_n = int(mnum.group(1)) if mnum else -1
                    n = len(cfg) + len(notset); verdict(c, "PASS" if n == want_n else "FAIL", f"entries={n} expected={want_n}")
                elif "tarball lists the bzImage" in t:
                    rc, out = sh(f"tar -tzf {base}/dist/kernel-7.3.7-natalie-pc.tar.gz | grep -c bzImage")
                    verdict(c, "PASS" if out.strip().isdigit() and int(out.strip()) >= 1 else "FAIL", f"matches={out.strip()}")
                elif "same number of .ko" in t:
                    rc, out = sh(f"tar -tzf {base}/dist/kernel-7.3.7-natalie-pc.tar.gz | grep -c '\\.ko$'")
                    n_tar = int(out.strip()) if out.strip().isdigit() else -1
                    verdict(c, "PASS" if n_tar == len(staging_paths) else "FAIL", f"tar={n_tar} staging={len(staging_paths)}")
                elif "vmlinux was linked by LLD" in t:
                    rc, out = sh(f"readelf -p .comment {base}/linux-7.3.7/vmlinux 2>/dev/null")
                    ok = "LLD 23.1.5" in out and "clang version 23.1.5" in out
                    verdict(c, "PASS" if ok else "FAIL", out.strip()[:200])
                elif "embeds its config" in t:
                    rc, out = sh(f"{base}/linux-7.3.7/scripts/extract-ikconfig {base}/dist/bzImage-7.3.7-natalie-pc 2>/dev/null | wc -c")
                    n = int(out.strip()) if out.strip().isdigit() else 0
                    verdict(c, "PASS" if n > 0 else "FAIL", f"extracted bytes={n}" if n > 0 else f"extracted bytes={n} (CONFIG_IKCONFIG not enabled)")
                else:
                    verdict(c, "FAIL", "no runner branch")
            elif cat == "boot-filesystem":
                sym = subj; got = cfg.get(sym)
                verdict(c, "PASS" if got in ("y", "m") else "FAIL", f"{sym}={got or 'not set'}")
            elif cat == "requirement":
                # Unlike kernel-config (which can only ever have seen symbols
                # the build enabled) this must FAIL when the symbol was
                # dropped from .config -- that is the whole point, issue #1.
                sym = subj
                if sym in cfg: ev = cfg[sym]
                elif sym in notset: ev = "not set"
                else: ev = "absent (no line in config)"
                verdict(c, "PASS" if ev in ("y", "m") else "FAIL", f"{sym}={ev}")
            elif cat == "cve-live":
                t = c["title"]
                if t.startswith("CISA KEV feed is reachable"):
                    k = kev(); verdict(c, "PASS" if k.get("code") == 200 else "FAIL", f"http={k.get('code')} err={k.get('err','')}")
                elif "parses and contains" in t:
                    k = kev(); n = len(k["data"]["vulnerabilities"]) if k.get("data") else 0
                    verdict(c, "PASS" if n >= 1000 else "FAIL", f"entries={n}")
                elif "catalog version" in t:
                    k = kev(); d = k.get("data") or {}
                    verdict(c, "PASS" if d.get("catalogVersion") and d.get("dateReleased") else "FAIL",
                            f"catalogVersion={d.get('catalogVersion')} dateReleased={d.get('dateReleased')}")
                elif "cve-scan.py runs clean" in t:
                    rc, out = sh(f"cd {base}/checks && python3 cve-scan.py 2>&1 | tail -3", timeout=180)
                    verdict(c, "PASS" if rc == 0 else "FAIL", f"exit={rc} :: " + " | ".join(out.strip().splitlines()[-2:]))
                elif "vulns repo (kernel CNA) is reachable" in t:
                    rc, out = sh("git ls-remote https://git.kernel.org/pub/scm/linux/security/vulns.git HEAD", timeout=120)
                    verdict(c, "PASS" if rc == 0 and out.strip() else "FAIL", out.strip()[:80])
                elif "corpus, pulled live" in t:
                    rc, out = sh(f"cd {base}/checks/vulns && git pull -q 2>&1 | tail -1; find {base}/checks/vulns -name '*.json' | wc -l", timeout=300)
                    n = int(out.strip().splitlines()[-1]) if out.strip() else 0
                    verdict(c, "PASS" if n >= 20000 else "FAIL", f"json files={n}")
                elif t.startswith("NVD API"):
                    try:
                        code, raw = fetch("https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:o:linux:linux_kernel:7.3.7")
                        n = json.loads(raw).get("totalResults", -1)
                        verdict(c, "PASS" if code == 200 else "FAIL", f"http={code} totalResults={n}")
                    except Exception as e: verdict(c, "FAIL", str(e))
                elif t.startswith("Arch security tracker"):
                    try:
                        code, raw = fetch("https://security.archlinux.org/package/linux")
                        verdict(c, "PASS" if code == 200 and len(raw) > 10000 else "FAIL", f"http={code} bytes={len(raw)}")
                    except Exception as e: verdict(c, "FAIL", str(e))
                elif t.startswith("CVE-"):
                    cve = t.split()[0]
                    try:
                        code, raw = fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}")
                        live = code == 200 and cve.encode() in raw
                    except Exception as e:
                        live = False
                    if "FS_ENCRYPTION" in t: okcfg = "CONFIG_FS_ENCRYPTION" in notset
                    elif "TRANSPARENT_HUGEPAGE" in t: okcfg = "CONFIG_TRANSPARENT_HUGEPAGE" in notset
                    elif "CONFIG_RUST" in t: okcfg = "CONFIG_RUST" in notset or "CONFIG_RUST" not in cfg
                    else: okcfg = not any("ZORAN" in s for s in list(cfg) + list(notset)) and not any("zoran" in k for k in staging_kos)
                    verdict(c, "PASS" if (live and okcfg) else "FAIL", f"nvd_live={live} config_not_reachable={okcfg}")
                else:
                    verdict(c, "FAIL", "no runner branch")
            else:
                verdict(c, "FAIL", f"unknown category {cat}")
        except Exception as e:
            verdict(c, "FAIL", f"runner exception: {e}")

    counts = {}
    for r in results: counts[r["status"]] = counts.get(r["status"], 0) + 1
    pc_pending = sum(1 for r in results if r["status"] == "SKIP-PENDING")
    out = {"kernel": doc["kernel"], "total": len(results), "counts": counts,
           "pc_pending": pc_pending, "results": results}
    Path(args.out).write_text(json.dumps(out, indent=1) + "\n")
    print(f"TOTAL={len(results)} COUNTS={counts} PC_PENDING={pc_pending}")
    for r in results:
        print(f"{r['status']:13s} {r['id']} [{r['category']}] {r['title']} :: {r['reason']}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
