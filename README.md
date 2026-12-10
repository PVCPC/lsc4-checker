# LSC4 checker

The tools LSC4 uses to check its Rust ports of GTA IV (Xbox 360, title update 8) against the original game code.
Each port is run side by side with the game's own PowerPC code on the same random inputs, and the two must make the
same calls, change the same memory and return the same result.

How it works, what it proves and what it doesn't: [docs/how-we-check.md](docs/how-we-check.md). Start with its
"Read this first" section.

## What's here

Paths match the main LSC4 repository, so the files work unchanged.

| File | What it is |
|---|---|
| `tools/xbox360-re/ppcrun.py` | The PowerPC interpreter. Instruction meanings come from Ghidra's SLEIGH specs (via `pypcode`); fused multiply-add, float-to-integer conversion, the estimate instructions and traps are done by hand. |
| `tools/xbox360-re/vmxpatch.py`, `vmx128dis.py` | The Xbox 360's VMX128 vector instructions, which SLEIGH doesn't cover. |
| `tools/xbox360-re/vmx_estimates.py`, `single_rounding.py` | The console's estimate tables and exact single-precision rounding. |
| `tools/xbox360-re/ppcguest.py` | The game-side runner: memory map, stack, thread block, call hooks, the instruction cap. |
| `tools/xbox360-re/snapseed.py` | Seeding memory from recorded game state. |
| `tools/xbox360-re/coverage.py`, `checks_scan.py` | Branch coverage ("strong" = every conditional branch went both ways) and the scan that decides which functions count as checked. |
| `tools/xbox360-re/checks/renderready_native.py`, `estkey.py`, `renderready_heldprop.py`, `renderready_physics_startup.py` | The harness that draws inputs, runs both sides and compares them. Reference only: it needs the main repo's Rust crates and specs to run. |
| `tools/xbox360-re/proved.py`, `check_proofs.py` | Proof lines: which functions passed under the checker as it is now. Each pass records the checker's hash, the spec's hash and the Rust it ran; a change to any of them un-proves the function until it runs again. |
| `tools/xbox360-re/mutate.py` | Mutation test for functions with no branches: changes one instruction of the game's own code at a time to a near miss and requires the check to notice, so a check that compares nothing can't pass. |
| `tools/xbox360-re/call_args.py`, `void_results.py`, `checks/*.csv`, `checks/stack_args.txt` | What each function returns and which arguments its calls read, taken from the game's own code, so a spec can't leave a result or an argument out of the compare. |
| `tools/xbox360-re/layout.py` | Reads the game image's own layout (sections, `.pdata`). |
| `tools/precheck_guards.py` | Refuses known shortcuts in a change (a spec loosened without a written reason, a harness name rebound, a checker change with no stated equivalence). |
| `tools/xbox360-re/test_*.py` | Tests for the interpreter, division, the vector NaN rules and the scan. |
| `tools/xbox360-re/checks/ppcrun_selftest.py` | Demo: runs hand-written instructions through the interpreter, no game files needed. |

## Try it

Python 3.14 or newer is required (older versions change signaling NaNs in float conversions, and `ppcrun.py`
refuses to run on them).

```
python3.14 -m venv venv
venv/bin/pip install -r tools/xbox360-re/requirements.txt
venv/bin/python tools/xbox360-re/checks/ppcrun_selftest.py
cd tools/xbox360-re && ../../venv/bin/python test_ppcguest.py && ../../venv/bin/python test_vmxpatch_nan.py && ../../venv/bin/python test_checks_scan.py && ../../venv/bin/python test_ppcrun_div.py
```

The self-test and the four tests need no game files.

## What's not here

- **The game.** Checking real functions needs your own copy of the TU8 `default.xex`. It is not included and never
  will be.
- **The ports and specs.** Those live in the main LSC4 repository (`rust/crates/gta4-data`,
  `tools/xbox360-re/checks/renderready_specs*.py`).

## Status

This is the checker as it is on LSC4's main branch (commit `83287e314f`, 2026-12-10), and it is updated here as fixes
land. Five audits so far. `docs/checker-audit.md` is the first one (2026-12-06); its items and most of what the later
audits found are fixed in the main repository. Still open:

- **Coverage counting** (audit 5, M16): a run got credit for code it ran but never compared. The fix counts only what
  a run compared and recounts every function (20,451); it is being checked now and comes here when it lands.
- **A full re-run** of every proven function under the current checker follows that fix, then a fresh audit.

`docs/how-we-check.md` still describes the checker as of 2026-12-06; the proof lines, the mutation test and the
result and argument tables in the list above came after it, and the doc will catch up.

Reports of new holes are welcome (open an issue).

## Licence

GPL-3.0, the same as the main LSC4 repository (see `LICENSE`). Authorship history is in the main repository.
