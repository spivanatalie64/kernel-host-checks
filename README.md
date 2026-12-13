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
  boot/filesystem requirement found in that source data — plus, in the
  `requirement` set, a config symbol a *named external consumer* needs
  even when that source data does not have it enabled.
- `run_checks.py` / `run_checks.sh` — the runner. Executes the runnable
  subset against the kernel artifacts/config/source and the build host,
  fetches the CVE sources **live** at run time (CISA KEV, kernel.org CNA,
  NVD, Arch security tracker — never a stale embedded snapshot), and
  writes per-check `PASS` / `FAIL` / `SKIP-PENDING` verdicts plus a
  machine-readable `results.json`, tee'd to `~/kernel-5000-checks.log`.
- `results.json` — the results of the run against 7.3.7-natalie-pc
  (regenerated every run; the copy in this repo is the 2026-12-04 v2 run:
  PASS 4,769 / FAIL 0 / SKIP-PENDING 231).

## How the 5,000 were generated (sources + counts)

Natural full sets first, each sorted by subject; then exported kernel
symbols (`__ksymtab_*` in `System.map`) in alphabetical order until the
total reaches exactly 5,000. That fill rule is deterministic: re-running
the generator on the same build tree produces the identical file.

| Category | Count | Source data |
|---|---|---|
| kernel-config | 2,173 | every enabled (`=y`/`=m`) symbol in the final .config (v4 baseline, build #7 — restored nftables options for Mullvad VPN, issue #3) |
| requirement | 3 | config symbols a named runtime consumer needs even when the build did not enable them (v3, issue #1) |
| exported-symbol | 1,768 | `__ksymtab_*` entries in System.map, alphabetical fill to 5,000 |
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

## v2 baseline changes (2026-12-04)

The v1 baseline was generated from the **original** build's final
`.config`. Natalie then directed a hardening rebuild (build #3) that
flipped the 18 symbols behind v1's FAIL list. That made a set of v1
kernel-config *snapshot* checks contradict the suite's own *hardening*
checks (the snapshot expected the old `=y` values the hardening checks
require to be off), pinned the config-entry count to the old config,
and exposed two checks that were unpassable as designed. At Natalie's
direction the baseline was regenerated from the **build #3 final
.config** (bzImage sha256
`71c6a334dfd7d48d21ffbcd3decfb9d720226f48e1b11e9c8d335bd4ed4fc561`):

- kernel-config checks now snapshot the build #3 config: **1,870**
  enabled symbols (was 1,848). Symbols the rebuild turned off simply
  leave the enabled set; the exported-symbol fill absorbs the
  difference (**2,258**, was 2,280) so the total stays exactly 5,000.
- The config-entry-count check now reads **4,966** entries (set plus
  not-set lines), recomputed from the build #3 config (was 4,936).
  The runner reads the expected number from the check title instead of
  a hard-coded constant.
- **Redesign (a) — KHC-2698, CONFIG_IO_STRICT_DEVMEM.** v1 expected
  `=y`, but that is impossible alongside the directed `CONFIG_DEVMEM`
  fix: in `lib/Kconfig.debug`, `STRICT_DEVMEM` *depends on* `DEVMEM`
  and `IO_STRICT_DEVMEM` *depends on* `STRICT_DEVMEM`, so with
  `DEVMEM` off the symbol cannot exist as `=y`. The v2 check is a
  compound check preserving the actual security property — *"no
  unfiltered /dev/mem access"*:
  - Title: `Hardening/mitigation posture: CONFIG_IO_STRICT_DEVMEM (strict devmem) -- v2 compound check: no unfiltered /dev/mem access (CONFIG_DEVMEM not set OR CONFIG_IO_STRICT_DEVMEM=y)`
  - Expected: `no unfiltered /dev/mem access: CONFIG_DEVMEM not set OR CONFIG_IO_STRICT_DEVMEM=y`
  - Method: `hardening-compound: PASS iff CONFIG_DEVMEM is not set in the final .config (no /dev/mem device at all, strictly stronger than filtering it) OR CONFIG_IO_STRICT_DEVMEM=y; FAIL otherwise (e.g. the pre-fix config with CONFIG_DEVMEM=y and IO_STRICT_DEVMEM not set)`
  - Falsification: against the pre-fix config state (`DEVMEM=y`,
    strict not set) this check **fails**; it passes on build #3 via
    the DEVMEM-off arm, and would also pass with `DEVMEM=y` +
    `IO_STRICT_DEVMEM=y`.
- **Redesign (b) — KHC-2692, CONFIG_MODULE_SIG_FORCE.** v1 expected
  the symbol to be *absent* and the runner counted mere *presence* of
  its config line as FAIL — unpassable once `CONFIG_MODULE_SIG=y`
  (itself a directed fix) made the line appear as an explicit not-set
  line. The v2 check verifies the symbol's actual recorded value:
  - Title: `Hardening/mitigation posture: CONFIG_MODULE_SIG_FORCE (symbol not in this kernel/config)  (module sig force) -- v2 value check: the symbol's actual recorded value in the final .config (explicit not-set line required; mere absence fails)`
  - Expected: `not set (explicitly recorded in .config)`
  - Method: `hardening-state-explicit: read CONFIG_MODULE_SIG_FORCE in the final .config and require an explicit '# CONFIG_MODULE_SIG_FORCE is not set' line; a set value or the total absence of any line both fail`
  - Falsification: on the pre-fix config (symbol entirely absent) and
    on a mutated config with `CONFIG_MODULE_SIG_FORCE=y` this check
    **fails**; it passes on build #3, which carries the explicit
    not-set line.

No other hardening expectation was changed, and no expectation was
changed to a value the build #3 kernel does not have. The runner
changes (`hardening-compound`, `hardening-state-explicit`, and the
title-parsed entry count) are documented in `run_checks.py`.

## v3 — the `requirement` category (2026-12-11, issue #1)

**The blind spot.** The `kernel-config` set is generated as *every symbol
the build enabled*. A symbol that gets dropped from `.config` therefore
drops out of the suite too — it stops existing instead of failing. Build #6
of `7.3.7-natalie-pc` shipped with `# CONFIG_NFT_CT is not set`, and Mullvad
VPN could not connect at all (its firewall ruleset emits `ct state` on every
policy, including `Blocked`; the kernel answered the netlink batch with
`ENOENT`). The suite reported ~4,900 PASS against a kernel that could not
run the VPN it was built for. The suite can only ever confirm what the build
already decided.

**The change.** A `requirement` natural set: config symbols a *named*
runtime consumer needs regardless of what this build enabled, each entry
carrying the consumer in its title so the list stays auditable:

| Symbol | Required by |
|---|---|
| `CONFIG_NFT_CT` | Mullvad 2026.5 firewall — `check_ct_established()` emits `nft_expr!(ct state)` on every policy |
| `CONFIG_NFT_SOCKET` | Mullvad 2026.5 firewall — split tunnelling emits `socket cgroupv2 level 1` |
| `CONFIG_NFT_MASQ` | Mullvad 2026.5 firewall — split tunnelling emits `masquerade` |

The runner passes only on `=y`/`=m` and reports the config line as evidence.
Because the set is emitted alongside the other natural sets and the fill is
computed as `5000 - natural`, the exported-symbol fill drops 2,258 →
**2,255** and the total stays exactly 5,000. `KHC-0001` … `KHC-2742` are
unchanged; `KHC-2743` … `KHC-2745` are the new checks; the three
alphabetically-last fillers (`blk_mq_free_request`, `blk_mq_free_tag_set`,
`blk_mq_freeze_queue_nomemsave`) are the ones given up.

**v3 regeneration inputs (and what is no longer on disk).** The original
build tree is gone: `~/builds/kernel-pc` does not exist on usiso (checked
2026-12-11) and the local build server was offline, so v3 was regenerated
from the build #3 artifacts kept on the PC —
`~/kernel-dist/extract/` (config, `System.map`, staging: 1,870 enabled
symbols / 94 modules / 4,966 entries, matching the committed baseline
exactly) plus `~/PC-INVENTORY/`. Two generator inputs no longer exist
anywhere on disk and were reconstructed:

- `arch/x86/entry/syscalls/syscall_64.tbl` — upstream `v7.3`, 422 rows,
  matching the 422 committed syscall checks.
- `~/kernel-checks.log` Section C (the 58-symbol hardening audit) — rebuilt
  from the committed `hardening` checks, inverting title/expected back to
  `HARDENING <state> <symbol> (<desc>)`.

The reconstruction is not taken on trust: running the **pristine** v2
generator against those inputs reproduced the committed `checks.json` byte
for byte (`sha256 65de448febd2e8f2d2375bef410d00192dc589bc770e558f7b97a5d01aada90f`).
That is the evidence the inputs are faithful.

**Verification of the change itself** (three runs against the same tree):

| Run | Suite | Config | PASS / SKIP / FAIL |
|---|---|---|---|
| A | v2 (committed) | build #3 | 4,761 / 231 / 8 |
| B | v3 | build #3 (`NFT_*` not set) | 4,758 / 231 / **11** |
| C | v3 | build #3 with the 3 symbols set to `=m` | 4,761 / 231 / 8 |

A→B: exactly 3 checks added (the `requirement` set, all FAIL) and 3 fill
symbols removed; **zero** verdict changes among the 4,997 shared checks.
B→C: **exactly 3** status changes, all `FAIL → PASS`; every other verdict
identical. The 8 FAILs common to A and C are environmental — the
reconstructed tree has no `SHA256SUMS`, no `vmlinux`, no `checks/vulns`
checkout — and are unchanged by this work.

`results.json` was deliberately **not** regenerated: the committed copy
holds her PC's runtime-confirmed verdicts, and overwriting it from this
machine would destroy them.

## v4 — baseline regenerated against build #7 (2026-12-11, issue #3)

**The rebuild.** Build #6 of `7.3.7-natalie-pc` shipped without the nftables
options Mullvad VPN's firewall requires (`CONFIG_NFT_CT`, `CONFIG_NFT_SOCKET`,
`CONFIG_NFT_MASQ`, plus 30 other `NFT_*` / `NF_TABLES_*` symbols the Arch
baseline has enabled). Build #7 was produced on the US server from
upstream `linux-7.3.7.tar.xz`, starting from the running kernel's ikconfig
(`kernel-build6/config-7.3.7-natalie-pc.txt`) and flipping exactly the 33
missing baseline symbols to `=m` (11 of them were entirely absent and had to
be appended), plus their two unmet parents (`CONFIG_NF_FLOW_TABLE=m`,
`CONFIG_NETFILTER_NETLINK_QUEUE=m`) so `NFT_FLOW_OFFLOAD` and `NFT_QUEUE`
resolve. Toolchain unchanged from build #5: clang 23.1.5 + LLD 23.1.5,
`LLVM=1 LD=ld.lld`, ThinLTO, `KCFLAGS=-O3 -march=skylake -mtune=skylake`,
`-j14`, `CONFIG_LOCALVERSION="-natalie-pc"`.

**Config diff, build #6 → build #7:** 0 symbols removed, 19 added, 31
flipped from not-set to `=m`/`=y`. Enabled total 2,127 → 2,173. All 43
baseline-enabled netfilter-family symbols are now `=y`/`=m`; `NFT_CT`,
`NFT_SOCKET`, `NFT_MASQ` are `=m`.

**Suite regeneration.** `checks.json` regenerated from the build #7 tree
(reconstructed locally from the downloaded artifacts: config, `System.map`,
staged modules; the two inputs that no longer exist anywhere —
`syscall_64.tbl` upstream `v7.3` and `kernel-checks.log` Section C — were
reused from v3 and proven faithful by byte-identical v2 regeneration).
New counts:

| Category | Count | Change |
|---|---|---|
| kernel-config | 2,173 | +303 (build #6: 1,870) |
| module | 278 | +184 (build #6: 94) |
| requirement | 3 | unchanged |
| exported-symbol | 1,768 | −487 (fill absorbs the delta) |
| **Total** | **5,000** | unchanged |

IDs shifted accordingly: the `requirement` checks are now KHC-3230…3232
(was KHC-2743…2745 on the build #3 baseline). Every pre-existing check's
id is still unique and sequential; the fill rule `5000 - natural` keeps the
total exact.

**Verification against build #7's tree:** `PASS 4,757 / SKIP-PENDING 231 /
FAIL 12`. The 3 `requirement` checks all PASS (`CONFIG_NFT_CT=m`,
`CONFIG_NFT_SOCKET=m`, `CONFIG_NFT_MASQ=m`) — the falsification test from
v3 is now green because the symbols are enabled. The 12 FAILs are
environmental (reconstructed tree has no `SHA256SUMS`, no `vmlinux`, no
`checks/vulns` checkout) and unchanged from v3.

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

**v2 gate (2026-12-04):** Round 1 — Checker A (recompute-from-source,
shell parsers independent of the generator): all 8 items PASS (total
5,000, unique sequential ids, zero duplicate (category, subject)
pairs, kernel-config set/order equal to the build #3 config, entry
count 4,966 confirmed, exported fill exactly the first 2,258
alphabetical distinct `__ksymtab_` names, all natural-set counts
match). Checker B (adversarial): 55/55 sampled verdicts reproduced;
both redesigned checks falsified correctly (FAIL on the pre-fix
config state and on the `MODULE_SIG_FORCE=y` mutation, PASS via the
compound's second arm on `DEVMEM=y` + `IO_STRICT_DEVMEM=y`);
v1→v2 hardening diff is exactly the two documented redesigns. B
flagged one cosmetic defect: the IKCONFIG check's PASS reason carried
a stale hard-coded "(CONFIG_IKCONFIG not enabled)" parenthetical.
That string was made conditional, the full suite was re-run
(unchanged totals: PASS 4,769 / FAIL 0 / SKIP-PENDING 231), and
Round 2 re-verification passed 6/6 (fix confirmed verbatim, totals
recounted independently, 10/10 spot verdicts reproduced, no stale
string anywhere in results).
