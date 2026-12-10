# LSC4 checker

LSC4 is a community rewrite of GTA IV (Xbox 360, title update 8) in Rust, one function at a time.
This repository is the tool that decides whether a rewritten function behaves like the original.
It runs the game's own PowerPC machine code in an interpreter, runs the Rust port on the same random inputs, and
requires both to make the same calls, change the same memory and return the same result.
It is public so that people outside the project can read the method and look for holes in it.

The ports themselves are in the main LSC4 repository (private). The game is not included.

## How it works

```mermaid
flowchart TD
    S["Spec for one function:<br/>arguments, callees to script, what to compare"] --> R["Random inputs<br/>(seeded: memory blocks, arguments, callee answers)"]
    R --> G["The game's own code,<br/>run in the PowerPC interpreter"]
    R --> P["The Rust port,<br/>given the same memory and answers"]
    G --> C{"Compare, case by case:<br/>calls made, memory changed, result"}
    P --> C
    C -->|any case differs| F["Fail"]
    C -->|every case matches| V["Branch coverage of the game's code:<br/>strong, weak or flat"]
    V --> L["Proof line: checker hash,<br/>spec hash, commit, date"]
    V -->|flat: no branch to measure| M["Mutation test: break the game's code<br/>one instruction at a time"]
```

1. **Spec.** Each function has a short spec: what arguments to pass, which of its callees to answer with scripted
   values instead of running them, and what to compare.
2. **Random inputs.** Each case fills memory blocks with random words (zeros, small numbers, floats, pointers to
   other blocks, addresses of fake functions) and draws the arguments and the callee answers. Cases come from fixed
   seeds, so a run can be repeated.
3. **The original.** The interpreter runs the function straight from the game's executable. It logs every call to
   a scripted callee and every byte of memory that changed.
4. **The port.** The same starting memory, arguments and callee answers go to the Rust port, which prints the same
   kind of log.
5. **Compare.** The two logs must agree for every compared case: the calls made and their arguments, the bytes
   changed, and the result (`r3`, or `f1` for a float).
6. **Coverage.** While the original runs, the interpreter records each instruction and which way each conditional
   branch went. `coverage.py` turns that into a label (see below).
7. **Proof line.** A full pass is written down with a hash of the checker, a hash of the spec, the commit and the
   date. If the checker, the spec or the port's Rust changes later, the line no longer counts and the function has
   to run again.
8. **Mutation test.** For a function with no conditional branch, coverage says nothing. `mutate.py` changes one
   instruction of the game's code at a time to a near miss (an add for a subtract, a load one field over, a store
   left out) and requires the check to notice. A check that compares nothing can't pass this.

The long explanation, with the limits spelled out, is [docs/how-we-check.md](docs/how-we-check.md). Start with its
"Read this first" section.

## What the labels mean

| Label | Meaning |
|---|---|
| **strong** | At least one conditional branch ran, every conditional branch that ran went both ways, and all the code the function can reach ran. A branch that provably can only go one way in the game may be listed with its reason instead. |
| **weak** | The cases matched, but some branch only ever went one way, or reachable code never ran. Part of the function was never compared. |
| **flat** | No conditional branch ran, so branch coverage has nothing to say. This is what the mutation test is for. |
| **proven** | A current proof line exists: a full pass on seed 1 (2,000 cases) and on seeds 11 to 26 (125 cases each), under the checker and the spec as they are now, with the port's Rust unchanged since that run. |

## What "proven" does not mean

This is testing with random inputs and branch coverage. It is not a formal proof. In particular:

- **Nothing runs on a real console.** The reference is the game's executable on our own interpreter. If the
  interpreter gets an instruction wrong, the original runs wrongly and a matching port inherits the mistake.
- **The spec decides what is compared.** A spec that compares too little gives a passing check. Specs are usually
  written by the same author as the port, and most authors are AI agents.
- **One function at a time.** Scripted callees are not run. A pass shows a function does what the original does
  given the same answers from its callees. It does not show that the functions work together.
- **Random memory is not real game state.** Cases cover inputs that never happen in play and can miss states that
  do.
- **The cases are fixed.** Every run draws the same seeds, so a port can be fitted to them.
- **Dropped cases are not compared.** When the original faults on an input or runs past the instruction cap, that
  case is dropped and replaced. What the port does there is unknown. A run fails if more than half its cases were
  dropped (unless the spec gives a reason), or if any case met an instruction the interpreter cannot run.
- **Branch coverage is not path coverage.** Every branch going both ways does not mean every combination was seen.
- **Floats are not bit-exact everywhere.** By default two NaNs compare equal whatever their bits, and some specs
  carry a named allowance.

`docs/how-we-check.md` (section 12) has the full list. [docs/checker-audit.md](docs/checker-audit.md) is the first
audit of the checker: a list of ways a wrong port could pass, each with the place in the code.

## What's here

Paths match the main LSC4 repository, so the files work there unchanged. Paths below are under
`tools/xbox360-re/` unless they start with `tools/`.

### Interpreter

| File | What it is |
|---|---|
| `ppcrun.py` | The PowerPC interpreter. Instruction meanings come from Ghidra's SLEIGH specs (via `pypcode`). Fused multiply-add, float-to-integer conversion, the integer record forms and traps are done by hand. |
| `vmxpatch.py`, `vmx128dis.py` | The Xbox 360's VMX128 vector instructions, which SLEIGH doesn't cover. An unknown vector instruction stops the run with its name. |
| `vmx_estimates.py`, `single_rounding.py` | The vector unit's log and exponent estimate tables, and exact rounding to single precision. |
| `ppcguest.py` | The game-side runner on top of the interpreter: memory map, stack, thread block, call hooks, write tracking, the instruction cap, and the console's `frsqrte` and `vrefp` estimates. |
| `layout.py` | Reads the game image's own layout (sections, `.pdata`) from its header. |

### Harness

Reference only: these need the main repository's Rust crates and specs to run.

| File | What it is |
|---|---|
| `checks/renderready_native.py` | The generic harness. Draws the cases, runs both sides and compares them. |
| `checks/estkey.py` | The rule for functions that use the console's square-root estimate: each case runs twice on the original, with and without the estimate, and the difference bounds what the port may differ by. |
| `checks/renderready_heldprop.py`, `checks/renderready_physics_startup.py` | Hand-built starting state for two specific functions. |
| `snapseed.py` | Seeds a case with real objects from a recorded memory snapshot. |

### Proof and coverage

| File | What it is |
|---|---|
| `coverage.py` | Turns the interpreter's branch records into strong, weak or flat. |
| `checks_scan.py` | Reads the check scripts (without running them) to list which functions each one checks. |
| `proved.py` | Proof lines for the harness: which functions passed under the checker as it is now. Also defines the checker hash. |
| `check_proofs.py` | The same proof lines for the hand-written checks that don't use the generic harness. |
| `mutate.py` | The mutation test described above. Lists every changed instruction the check failed to notice. |

### Guards

These stop a check from being weakened quietly.

| File | What it is |
|---|---|
| `void_results.py`, `checks/void_results.csv`, `checks/h5_ret.csv`, `checks/wide_results.csv` | Which functions return nothing, and which return a 64-bit value, worked out from the game's own code. A spec can't leave a result out of the compare just by not naming it. |
| `call_args.py`, `checks/call_args.csv`, `checks/stack_args.txt` | Which argument registers and stack words each scripted callee reads, from the game's own code. The harness logs them on both sides, so a call with a wrong argument shows. |
| `tools/precheck_guards.py` | Refuses known shortcuts in a change: a spec loosened without a written reason, a spec file that rebinds a harness name, a checker change with no stated reason. |

### Tests

| File | What it is |
|---|---|
| `checks/ppcrun_selftest.py` | Runs hand-written instructions through the interpreter: integer carry, rotate, divide and shift, compares and branches, float rounding and conversion, record forms. |
| `test_ppcguest.py` | The NaN rules of the fused multiply-add and of a plain float add. |
| `test_vmxpatch_nan.py` | Which NaN the vector multiply-adds return. |
| `test_checks_scan.py` | The scan, on made-up check files. |
| `test_ppcrun_div.py` | Signed divide and remainder are exact on 64-bit values. |

## Try it

Python 3.14 or newer is required. Older versions change signaling NaNs in float conversions, and `ppcrun.py`
refuses to run on them.

```
python3.14 -m venv venv
venv/bin/pip install -r tools/xbox360-re/requirements.txt
venv/bin/python tools/xbox360-re/checks/ppcrun_selftest.py
cd tools/xbox360-re && ../../venv/bin/python test_ppcguest.py && ../../venv/bin/python test_vmxpatch_nan.py && ../../venv/bin/python test_checks_scan.py && ../../venv/bin/python test_ppcrun_div.py
```

The self-test ends with `all passed`. The four tests print `ok` or `OK`.
On Windows, create the venv with `py -3.14 -m venv venv` and use `venv\Scripts\python` in place of
`venv/bin/python`.

The self-test and the four tests need no game files. They are the only parts that run from this repository alone.

## What's not here

- **The game.** Checking real functions needs your own copy of the TU8 `default.xex`. It is not included and never
  will be.
- **The ports and specs.** The Rust crates, the spec files and the function index live in the main LSC4 repository
  (private). Without them the harness, the coverage step, the proof lines and the mutation test can be read but not
  run.
- **A few helper modules.** Some files here import helpers that are still only in the main repository:
  `oneway_check.py` (used by `coverage.py` to confirm a one-way branch from the game's code), `mutequiv.py`
  (`mutate.py`) and `rust_reach.py` (`proved.py`). Those three files can't be imported here, even for their
  self-tests.
- **A few files that comments point to**, such as `tools/xbox360-re/README.md`, `test_hwvectors.py` and
  `hwvectors/`.

## Status

This is the checker as it is on LSC4's main branch (commit `83287e314f`, 2026-12-10 UTC). It is updated here as
fixes land.

There have been five audits so far. `docs/checker-audit.md` is the first. Its items, and most of what the later
audits found, are fixed in the main repository. Still open:

1. **Coverage counting** (audit 5, item M16). A run got credit for code it ran but never compared. The fix counts
   only what a run compared, and recounts every checked function. It is being checked now and comes here when it
   lands.
2. **A full re-run** of every proven function under the current checker follows that fix.
3. **A fresh audit** follows the re-run.

`docs/how-we-check.md` still describes the checker as of 2026-12-06. Where it and the code disagree, the code is
right. The known gaps:

- **strong** now also needs all reachable code to have run, and a function with no branch is **flat**, not strong.
- A branch listed as one-way counts only if it is marked as proven from the game's code and was seen going that way.
- **proven** needs recorded passes on seed 1 and seeds 11 to 26 under the current checker.
- `vlogefp` and `vexptefp` use the console's estimate tables, not exact values.
- An instruction the interpreter can't run fails the run instead of dropping the case.

The proof lines, the mutation test and the result and argument tables came after the doc. It will catch up.

Reports of new holes are welcome: open an issue.

## Licence

GPL-3.0, the same as the main LSC4 repository (see `LICENSE`). The vector estimate tables in `vmx_estimates.py`
come from Xenia under its BSD licence; see [tools/xbox360-re/NOTICE.md](tools/xbox360-re/NOTICE.md). Authorship
history is in the main repository.
