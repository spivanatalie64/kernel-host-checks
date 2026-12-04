# kernel-host-checks

A 5,000-item stability / host check suite for a specific built kernel:
**Linux 7.3.7-natalie-pc** (Clang/LLVM 23.1.5 + ThinLTO + ld.lld, built on
the AcreetionOS US server for a Dell Inspiron 5490 AIO, i5-10210U).

Created 2026-12-04 at Natalie Spiva's direction ("5000 list is one you
make. Tests.. Scripts..."). Apache-2.0.

## What's in here

- `checks.json` — the canonical suite: exactly **5,000 checks**, each with
  a unique id (`KHC-0001` … `KHC-5000`), category, title, target, method
  (how the verdict is derived), and expected result.
- `generate_checks.py` — the generator. It reads the real build tree
  (final `.config`, staging modules, syscall table, `System.map`,
  PC inventory, the earlier hardening audit log) and emits `checks.json`.
  No check is invented filler: every check names a distinct config
  symbol, module file, syscall, exported symbol, PC hardware item,
  inventory file, hardening symbol, live-CVE item, artifact, or
  boot/filesystem requirement found in that source data.
- `run_checks.py` / `run_checks.sh` — the runner. Executes the runnable
  subset against the kernel artifacts/config/source and the build host,
  fetches the CVE sources **live** at run time (CISA KEV, kernel.org CNA,
  NVD, Arch security tracker — never a stale embedded snapshot), and
  writes per-check `PASS` / `FAIL` / `SKIP-PENDING` verdicts plus a
  machine-readable `results.json`, tee'd to `~/kernel-5000-checks.log`.
- `results.json` — the results of the run against 7.3.7-natalie-pc
  (regenerated every run; the copy in this repo is the 2026-12-04 run).

## How the 5,000 were generated (sources + counts)

Natural full sets first, each sorted by subject; then exported kernel
symbols (`__ksymtab_*` in `System.map`) in alphabetical order until the
total reaches exactly 5,000. That fill rule is deterministic: re-running
the generator on the same build tree produces the identical file.

| Category | Count | Source data |
|---|---|---|
| kernel-config | 1,848 | every enabled (`=y`/`=m`) symbol in the final .config |
| exported-symbol | 2,280 | `__ksymtab_*` entries in System.map, alphabetical fill to 5,000 |
| syscall | 422 | every row of `arch/x86/entry/syscalls/syscall_64.tbl` |
| host-pc-module | 208 | every module in the PC's `lsmod` inventory |
| module | 94 | every `.ko` in the staging tree |
| hardening | 58 | the 58-symbol mitigation/hardening audit (Section C of the earlier checks log) |
| inventory | 35 | every file in the PC inventory (35 files) |
| host-pc-device | 23 | 15 PCI + 8 USB devices from the PC inventory |
| cve-live | 12 | live-feed reachability/parse checks + the 4 kernel-CNA hits' config dispositions |
| artifact-integrity | 10 | sha256 sums, file type, version strings, tarball contents, embedded-config check |
| boot-filesystem | 10 | requirements traced to the PC's fstab / cmdline / boot-mode / device inventory |
| **Total** | **5,000** | |

## How to run

On the build host (usiso), with the kernel build tree in
`~/builds/kernel-pc/`:

```sh
./run_checks.sh            # writes results.json, logs to ~/kernel-5000-checks.log
```

`run_checks.py` options: `--base <build tree>`, `--checks <checks.json>`,
`--out <results.json>`.

## How to read results

- `PASS` — the check's expected result held, derived by the method named
  in the check.
- `FAIL` — it did not. Every FAIL is a real finding (e.g. hardening
  postures that are off, the bzImage carrying no embedded config), not a
  runner error; the reason string says exactly what was observed.
- `SKIP-PENDING` — the check targets her PC at runtime (target
  `host-pc`). Those are **not** claimed as run: runtime confirmation must
  happen on the PC itself in a visible terminal. Static evidence (a
  staged `.ko`, a config symbol, the inventory record) is recorded in
  the `evidence` field of `results.json` for each one.

## Verification

Before publishing, this suite passed Natalie's verification gate: one
maker plus two independent checkers using different methods
(recompute-from-source with an independent parser, and adversarial
sampling/falsification of sampled checks and executed verdicts), with
the source data as judge of disagreements. Rounds and results are
summarized in the release notes / commit history of this repo.
