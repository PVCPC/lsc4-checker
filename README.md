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
| `tools/xbox360-re/checks/renderready_native.py`, `estkey.py` | The harness that draws inputs, runs both sides and compares them. Reference only: it needs the main repo's Rust crates and specs to run. |
| `tools/xbox360-re/test_*.py` | Tests for the interpreter, the vector NaN rules and the scan. |
| `tools/xbox360-re/checks/ppcrun_selftest.py` | Demo: runs hand-written instructions through the interpreter, no game files needed. |

## Try it

Python 3.14 or newer is required (older versions change signaling NaNs in float conversions, and `ppcrun.py`
refuses to run on them).

```
python3.14 -m venv venv
venv/bin/pip install -r tools/xbox360-re/requirements.txt
venv/bin/python tools/xbox360-re/checks/ppcrun_selftest.py
cd tools/xbox360-re && ../../venv/bin/python test_ppcguest.py && ../../venv/bin/python test_vmxpatch_nan.py && ../../venv/bin/python test_checks_scan.py
```

The self-test and the three tests need no game files.

## What's not here

- **The game.** Checking real functions needs your own copy of the TU8 `default.xex`. It is not included and never
  will be.
- **The ports and specs.** Those live in the main LSC4 repository (`rust/crates/gta4-data`,
  `tools/xbox360-re/checks/renderready_specs*.py`).

## Known gaps

The checker has known holes: results not compared when a spec names none, branch-coverage citations taken on trust,
"strong" on functions with no branches, and others. They're listed in `docs/checker-audit.md` and are being fixed in
the main repository. Reports of new ones are welcome.

## Licence

GPL-3.0, the same as the main LSC4 repository (see `LICENSE`). Authorship history is in the main repository.
