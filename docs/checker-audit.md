# Checker audit: ways a wrong port can pass, or a function can read "strong" when it should not

> **Since fixed.** The items below were fixed on LSC4 main after this audit. Line numbers are for the commit named
> below, not for the files in this repository. See the README's Status section for what is still open.

Read-only review of `origin/main` at `f83802f3f7` (2026-12-05) plus the repo manager's gate scripts.
Nothing was changed. Line numbers are for that commit.

**How to read "confirmed":** *read* = I read the code path end to end. *ran* = I also executed the harness function
or counted over the real specs / coverage.csv / game image. *plausible* = follows from the code but I did not prove
a real function is affected.

**Not reviewed (not reachable):** `rrok.sh`, `gatewt.sh` and the current `batch1995.sh` live on the Macs. The only
local copy of a Mac batch script is an old one (`scratchpad/batch1925.sh`). Findings about the Mac line are marked.
The 2 MB of Rust adapter arms (`examples/renderready_parts/*`) were sampled, not read in full.

Numbers used below (counted on main): 18,229 specs; coverage.csv has 18,159 rows, 15,945 strong, 2,214 weak;
one_way_branches.csv has 1,829 rows.

---

## HIGH

### H1. The gate only re-runs the rows a PR declares; a change to an existing port runs none of them
- **Where:** `gatebatch.sh:30,37`, `gatesplit.sh:11-12`, `gateq.sh:24`, `autochecks.py:23`.
- **What:** the rows to check are the lines the PR *adds* to `functions.csv` (first 12 only, `head -12`) plus rows
  it changes in `coverage.csv` / `covrr.csv`. If that list is empty the gate runs one fixed unrelated row,
  `828C60B0`. `autochecks.py` picks other python checks by name but skips `renderready_native.py` on purpose.
- **Scenario:** a PR edits the body of an already-merged port, or a shared helper used by hundreds of ports
  (`sharedhelpers.rs`), or loosens a spec, and touches no csv. Gate = unit tests + row `828C60B0`. The broken
  port's own check never runs. Second scenario: a PR adds 30 rows to functions.csv but no coverage rows; rows
  13-30 are never run.
- **Confirmed:** read.
- **Fix:** build the row list from the code, not from the PR's csv: every spec address whose arm/module/spec file
  the diff touches (the runner already maps address -> arm). Drop `head -12`; if more than N rows, split the gate,
  do not truncate. When the diff touches the harness, the runner core or a shared helper, run the full set.

### H2. Merge does not check the gate was green, or that the merged commit is the gated one
- **Where:** `mergeone.sh:9-13`, `gateq.sh` (records only the gated *main*, never the gated PR head).
- **What:** `mergeone.sh` runs `autosync.sh` (merges main into the PR and pushes), then merges whatever the PR head
  is now (`--match-head-commit $(git rev-parse pr$n)` is the head it just fetched). It never reads the gate result
  and never compares the head to the one the gate tested. `premerge.sh` only asks "did main touch the same files".
- **Scenario:** author pushes one more commit after the gate went green (or while it runs). `mergeone` merges it
  untested. Or: the operator runs `mergeone` on a PR whose gate was red or never finished; nothing stops it.
- **Confirmed:** read.
- **Fix:** `gateq.sh` writes `gatehost/<id>.head` (and per member for batches); the gate writes a one-word
  verdict file. `mergeone.sh` refuses unless verdict = PASS and the PR head (before its own autosync merge) equals
  the gated head.

### H3. The result is not compared when the spec names none - over half of all specs
- **Where:** `renderready_native.py:254` (`ret` defaults to None), `:1789-1790` (prints `-`),
  `renderready_cases.rs:15310-15314`.
- **What:** 9,491 of 18,229 specs have no `ret`. For those only calls and memory writes are compared.
- **Scenario (confirmed real):** `0x8290F1E8` (`renderready_specs.py:2955`): 14 instructions, returns one of three
  values in r3 (0, a fixed string address, or `+0x34 + r4`), makes no call, writes no memory. Its spec has no
  `ret`. So result, calls and writes are all empty on both sides: **any port passes**, including one that always
  returns 0. functions.csv says `checked`, coverage.csv says `strong`. Same shape: `8287FBC8`, `82A4F740`, and 96
  two-instruction functions (`li r3,<const>; blr`) whose constant is never compared (76 of the 99 are strong).
  A further lower bound: 64 result-less specs set r3 in the straight line before returning.
- **Confirmed:** ran (counts over specs + image; example read by hand).
- **Fix:** make `ret` mandatory: `'r3'`, `'f1'` or an explicit `'void'`. For `'void'`, have the harness fail the
  function if the exe's r3 at return ever differs from its r3 at entry *and* from the last hooked answer in a way
  that depends on inputs (cheap test: r3 at return takes 2+ values across the cases and is not the entry r3).
  Simpler first step: fail any spec where result, calls and writes are all empty for every case.

### H4. One-way citations are accepted by address alone
- **Where:** `coverage.py:33,41`; `autosync.sh` (conflicts in `one_way_branches.csv` resolved "PR's rows over
  main's"); `premerge.sh:10` (csv files never force a re-gate).
- **What:** any address listed in the csv counts as "went both ways". Nothing checks the reason, that the branch
  really went only one way, which way, or who added it. The PR author writes the row.
- **Numbers:** 893 strong functions rely on at least one citation; in 110 of them *every* branch that ran is a
  citation. 208 reasons name the checker itself as the cause, not the game - e.g. `82142230,82142374`: "the check
  stubs 0x82219AC0 ... so +0x169 stays non-zero", and the `mftb` rows: "ppcguest supplies a constant non-zero
  timebase". Those branches do go both ways in the real game; the label says tested.
- **Scenario:** a function is weak; the author adds a csv line with a plausible sentence; it reads strong on the
  map with no new case run.
- **Confirmed:** ran (counts), read.
- **Fix:** (1) coverage.py: a cited branch that *did* go both ways, or never ran, is an error (stale citation).
  (2) Add a `kind` column: `game` (provably one-way in the exe) or `harness` (the checker cannot drive it);
  `harness` rows count as **weak**. (3) Gate: any PR adding citation rows gets its rows listed for a human read.

### H5. "Strong" with nothing to measure: zero branches, switch arms, code never reached
- **Where:** `coverage.py:36-41`.
- **What:** verdict = "every conditional branch *that ran* went both ways". So:
  - 7,345 strong functions (46% of all strong) ran **zero** conditional branches. `both == len(br) == 0`. 2,034 of
    them are longer than 16 instructions; 502 contain a branch-free decision (`fsel`, `cntlzw`, shift masks) whose
    two outcomes are invisible to this measure.
  - Jump tables: `bctr` is not a conditional branch. 272 strong functions contain one and did not run all their
    instructions - switch arms never executed, still strong.
  - Branches that never ran are not counted at all: 63 strong functions have 457 conditional branches that no case
    reached (code behind a cited one-way branch or a jump table).
- **Scenario:** a 10-arm switch; the cases only hit arms 0 and 1; the bounds check went both ways. Arms 2-9 of the
  port can be anything. Verdict: strong.
- **Confirmed:** ran.
- **Fix:** in coverage.py, strong also requires `ran == instructions` unless the unreached range sits behind a
  `game`-kind citation; give zero-branch functions their own verdict (`flat`) instead of strong; for jump tables,
  require every table target to have run.

### H6. PC gate: the 16-seed line shows only the last seed, and no exit code is kept
- **Where:** `pcgate.sh:25-26`.
- **What:** `RR_SEEDS=11-26 ... > $a.s.out; tail -1` - the harness prints one line per seed; only seed 26's line
  reaches `checks<PR>.txt`. The harness's exit status (which is 1 if any seed missed, hung, or the runner crashed)
  is thrown away on both RR lines. A seed whose Rust runner crashes prints no line at all
  (`renderready_native.py:2783-2787, 3041-3043`).
- **Scenario:** seeds 11-25 miss or crash, seed 26 passes: the checks file shows `SEEDS <fn>: 125/125 cases match`.
- **Confirmed:** read.
- **Fix:** record `exit=$?` per row and per seed run, as the python checks already do on line 23; write
  `grep -c 'cases match'` and the count of full matches, not `tail -1`.

### H7. Mac gate: pass/fail by a text pattern that also matches empty and hung runs (verify on the Mac)
- **Where:** `scratchpad/batch1925.sh` (old local copy): `grep -cE '^[0-9A-F]{8}: ([0-9]+)/\1 cases match'`, exit
  code unused, stderr to `/dev/null`.
- **What the pattern also accepts:** `0/0 cases match` (every case dropped), `N/N ... ; 3 HUNG` (the harness fails
  these by exit code only, `:3098`), `...; short: 40 of 2000 compared` (top-up ran out; exit 1 only, `:3092`), and
  an early-stopped `RR_FAILFAST` line.
- **Confirmed:** read for the old copy; **plausible only** for today's `batch1995.sh` / `rrok.sh`.
- **Fix:** use the exit code. If a pattern must stay: require N > 0 and reject lines containing `HUNG`, `short:`
  or `stopped`.

---

## MED

### M1. The PR's own coverage.csv row is what lands; the gate's recount is not compared with it
- **Where:** `pcgate.sh:27-28` (coverage.py overwrites the file, then prints the gate's row), `autosync.sh`
  (coverage.csv conflicts: PR's rows win), `gateq.sh:24`.
- **Scenario:** PR commits `...,strong`; the gate computes `weak`; the checks file shows a `COV ...weak` line among
  many; nobody diffs it against the PR; the merged csv says strong.
- **Confirmed:** read (PC line). Mac line unknown.
- **Fix:** after coverage.py, `git diff --exit-code -- coverage.csv` for the gated rows; a difference is a fail.

### M2. Drops are reported, never gated - and they remove exactly the inputs the checker cannot run
- **Where:** `renderready_native.py:1715-1741` (any exe fault, unsupported instruction, 3M-instruction stall),
  `:1680-1685` (`drop_when`, a predicate written in the spec; 16 functions, 10 strong), `:3091-3098`.
- **What:** with `RR_TOPUP=10` a function passes if 1 case in 10 survives; without top-up it passes on a single
  surviving case (`n_all > 0`). An **unsupported instruction is a drop, not a failure**; the message goes to stderr
  once (`:1718`), which the gate scripts send to a side file or `/dev/null`.
- **Scenario:** one path of the function uses an instruction ppcrun cannot run. Every case that takes it is
  dropped and replaced. The port can be wrong on that whole path and reads `2000/2000`. (The branch into it stays
  one-way, so the label is weak - unless cited, see H4.)
- **Confirmed:** read.
- **Fix:** fail on any `Unsupported` drop; print and gate the drop share (fail above, say, 50% unless the spec
  carries `max_drop=` with a reason); list `drop_when` specs for human review like citations.

### M3. Two different integers can compare equal as "both NaN" in a call's shown bytes
- **Where:** `renderready_native.py:2084-2097` (`nan_equal`); same pattern in `ulp_scoped :2333-2338, :2363`.
- **What:** a call's `show_mem` bytes are cut into 4-byte words and any two words that look like NaN bit patterns
  agree. Integers -1 .. -8,388,607 and 0x7F800001.. all look like NaN.
- **Scenario:** the exe passes a struct holding -1, the port passes -2 (or 0x7F800001): match. I ran it:
  `nan_equal('0 | 82000000(1)[]<ffffffff> | ', '0 | 82000000(1)[]<fffffffe> | ', ...)` returns True. 795 specs
  use `show_mem`. On by default (off only with `nan_strict`, 18 specs).
- **Confirmed:** ran.
- **Fix:** apply NaN equality only to the `[...]` float arguments and vector lanes; shown bytes compare exactly
  unless the spec marks which words are floats.

### M4. Calls whose arguments are not compared
- **Where:** spec `calls={addr: (0, 0)}`; `renderready_native.py:1460`.
- **What:** 2,033 of 37,499 callee entries (in 1,145 specs) log no integer, float, vector or shown argument. Only
  "a call happened, in this order" is compared.
- **Scenario:** the port calls the right function with the wrong object or flag. Match.
- **Confirmed:** ran (count). Whether each callee truly takes no arguments: not checked.
- **Fix:** harness warning (then gate) for every `(0, 0)` callee without a `noargs` reason in the spec; cheap
  automatic test: fail if the exe's r3 at that call varies across cases while nothing is logged.

### M5. Only half of the result register is compared; doubles are rounded to single
- **Where:** `renderready_native.py:1790`; `renderready_cases.rs:15310-15314` (ours is `u32` / `f32`).
- **Scenario:** a function returning a 64-bit value, a double, or a vector (v1): the upper 32 bits / low double
  bits / all lanes are not compared. `ret` only knows `r3` and `f1`.
- **Confirmed:** read. Affected function count: not measured.
- **Fix:** add `ret='r3:64'`, `'f1:d'`, `'v1'`.

### M6. Coverage counts cases that were never compared when RR_TOPUP is off
- **Where:** `ppcguest.py:547-548` (coverage written at the end of every call, faults included);
  `renderready_native.py:910-919` (only discards them when `RR_TOPUP` is set); `:2700-2726` (the second,
  "plain-estimate" run of each est_sites case is kept too).
- **Scenario:** a branch goes the second way only in cases where the exe then faults (dropped), or only in the
  thrown-away warm-up run, or only in the altered plain run. Any coverage run without `RR_TOPUP` (an author's
  local run that produces the committed csv) counts it: strong. `pcgate.sh` exports `RR_TOPUP=10`, so the PC gate's
  own number is right for drops; see M1 for why that does not protect the committed row.
- **Confirmed:** read.
- **Fix:** make "keep coverage only for compared cases" unconditional under `PPCRUN_COVERAGE`; discard the plain
  run's records before the keep.

### M7. `flip_bound` excuses any mismatch near a boundary without checking what differed
- **Where:** `renderready_native.py:3000-3023`. 6 functions (`8231BA78 8231CD78 8231BE68 8231E688 82321C48
  82321F50`).
- **What:** a still-missing case is removed from the misses when the spec's own callable says some decision was
  within its bound. Ours is not required to equal the exe's other-side outcome (the est_sites key does require
  that; this older key does not).
- **Scenario:** in a near-boundary case the port writes a wrong word unrelated to the flip: counted as a flip.
- **Confirmed:** read.
- **Fix:** move these six to `est_sites` (twin run), or require ours to match the exe re-run with that one compare
  forced the other way.

### M8. `scaled_show` and the place tolerances treat integers as floats
- **Where:** `renderready_native.py:2325-2339` (every shown word of the call within the float tolerance, floor
  1e-5); `rel_floats` `:2355-2372` (1e-4 x the place's size: 0.5 m at 5 km).
- **Scenario:** in a `scaled_show` call the shown struct holds a count: 3 vs 7 are both tiny "floats" under 1e-5 ->
  match. 6 specs use `scaled_show`, 1 `rel_floats`.
- **Confirmed:** read.
- **Fix:** tolerance only for words that are normal floats on both sides (exponent field non-zero), else exact.

### M9. Many functions run on 60 cases, not 2000
- **Where:** spec `cases=`; `renderready_native.py:2657` (the spec's count beats `RR_CASES`).
- **Numbers:** 1,316 specs run 100 cases or fewer (1,284 at 60; the smallest is 4). 1,266 of them are strong.
- **Confirmed:** ran.
- **Fix:** floor of, say, 500 unless the spec gives a time reason; print the count in the result line check.

### M10. The spec is code written by the port's author, and the review list misses the dangerous knobs
- **Where:** `renderready_native.py:258-330` (`exec` of 89 spec files); `osp-precheck.sh:67-68`.
- **What:** every filter and allowance is set per function in the same PR as the port: `drop_when`, `flip_bound`,
  `skip_mem` (9), `skip_words` (5), `skip_answers` (8), `dead` (6), `queries` (11), `short_ok` (15, lets *ours*
  decide how many arguments are compared, `:226-239`), `word_bound` (26), `ret_bound`, `step_bound`, tolerance
  `inf` (word left out, `:2165`), `cases`, missing `ret`. The precheck's "knobs need a reason" scan looks at
  `renderready_specs.py` only (1 of 89 files) and its list has none of the above.
- **Scenario:** a port misses on 3 words; the author adds `skip_mem` for them with a comment; no tool flags it.
- **Confirmed:** read; counts ran.
- **Fix:** precheck scans all `renderready_specs*.py` and lists every compare-narrowing knob on added lines; the
  harness prints a per-function "narrowed by: ..." tail on the result line so the gate log shows it.

### M11. A timed-out multi-seed run can be scored as a pass
- **Where:** `renderready_native.py:2552-2556` (several functions in one run).
- **What:** on timeout, if *any* line reads `N/N cases match`, the function passes. With `RR_SEEDS` there is one
  line per seed.
- **Scenario:** seed 11 passes, seed 12 misses (its line is `124/125`), the process then hangs: pass.
- **Confirmed:** read.
- **Fix:** on timeout, pass only if the number of full-match lines equals the number of seeds and no other result
  line exists.

### M12. A harness or spec change on main does not force a re-gate
- **Where:** `premerge.sh:10-12, 22`.
- **What:** re-gate only when main and the PR touched the *same* non-skipped file. Spec files, the runner
  (`renderready_cases.rs`), `native.rs`, `lib.rs` and every csv are skipped; `renderready_native.py`, ppcrun and
  ppcguest are not skipped but a PR rarely touches them, so there is no overlap.
- **Scenario:** main lands a stricter compare; PR X, gated before it, would now fail; it merges. `mainbuild.sh`
  afterwards runs unit tests only.
- **Confirmed:** read.
- **Fix:** if `tools/xbox360-re/{ppcrun,ppcguest,vmxpatch,coverage}.py` or `renderready_native.py` changed on main
  since the gated sha: REGATE.

### M13. Interpreter fidelity: the reference shares its assumptions with the ports
- **Where / what (read; effect on real functions plausible only):**
  - `ppcguest.py:100-120` `frsqrte` is "Xenia's table"; `:87-98` `vrefp` is a table "measured on Cell" (the PS3
    CPU); `vmx_estimates.py:6-10` log2 / 2^x tables come from Xenia. The comments say the Rust side
    (`gta4_data::xenon`) uses the same tables. A table error is the same on both sides and cannot show.
  - `vmxpatch.py:247-253` the 3-lane dot product's summing order is taken from the port side's own model
    ("gta4-nm's `Vd`"). Circular for the same reason.
  - `vmxpatch.py:396-407` NaN choice for the VMX128 forms is assumed ("no public manual gives their order").
  - `vmxpatch.py:254-268` `vlogefp` / base `vrefp` are exact maths unless a site is listed in `est_sites`.
  - `ppcrun.py:20-34` rounding mode assumed nearest, FPSCR and CR1 not kept, `fctiw` writes zero upper bits;
    fused multiply-add and conversions are hand-written (`:645-690`). `rldimi.` stops the run.
  - `renderready_native.py:1613-1646` `stwcx.` always succeeds, `mfmsr` gives 0; kernel imports answer 0
    (`ppcguest.py:566-569`).
- **Fix:** one small hardware-truth file per estimate (the Xenia test vectors already used for log2 / 2^x; add the
  same for frsqrte, vrefp, vrsqrtefp, vmsum3) run as a self-test by both sides; say "Xenia-exact", not
  "console-exact", where no console vector exists.

### M14. PC gate bookkeeping that can hide a broken build
- **Where:** `pcgate.sh:19-20`.
- **What:** if cargo is killed before printing any `test result` line, the summary reads `TESTS passed  failed  0
  build-errors` (empty numbers). The runner is copied from a target folder shared by all PRs, so after a failed
  build the previous PR's `renderready_cases.exe` is what the rows run on.
- **Confirmed:** read.
- **Fix:** delete the two runner exes before building; write `TESTS BROKEN` when no `test result` line exists or
  cargo's exit code is non-zero.

---

## LOW

- **L1. Duplicate specs:** 156 addresses have more than one `spec()` line; the last silently wins
  (`renderready_native.py:255`). The precheck only flags it for rows whose status changed. Fix: `spec()` raises on
  a repeat unless `replace=True`. (ran)
- **L2. Exe-side cache key** (`:947-974`) leaves out `checks/stack_args.txt` (which stack words are compared,
  `:868-875`), `functions.csv` (function sizes -> edge values, store-conditional scan) and spec helpers more than
  one call deep. A stale entry replays an old reference. Entries are pickles, loaded without a check. Fix: hash
  those two files into the key. (read)
- **L3. est_sites key:** any 8-digit hex token that the two exe runs disagree on is treated as a float
  (`estkey.py:435-437, 457-481`), so a pointer or packed integer moved by the estimate gets a float tolerance. A
  flip with no named decision is accepted as "estimate alone". (read)
- **L4. Rust runner:** a missing image file is read as empty, no error (`renderready_cases.rs:15130`); guest memory
  never faults on the null page, so a port that reads through a null pointer the exe never follows is not caught
  by a crash; statics in a port survive from case to case. A panic or a wrong line count does fail the run
  (`renderready_native.py:2783, 3028-3030`) - that part is sound. (read)
- **L5. Memory compare** is the net change at the end only, and leaves out the stack (0x70000000-0x70400000) and
  the top 64 KB (`:1772`). A result written through a pointer into the caller's frame is compared only if the spec
  adds `show_sp`. (read)
- **L6. Batch coverage is pooled:** all rows of a gate write into one coverage folder, so a function's branch can
  be credited from a run where it executed inside another row's check, compared only through that row's outputs.
  (plausible)
- **L7. Adapter logic:** arms such as `0x82868FD8` (`renderready_cases.rs:1701-1712`) round addresses and decide
  stores in the adapter. The check proves adapter + port together, not the typed port alone. (read, sampled)

---

## What I could not confirm
- The current Mac gate (`batch1995.sh`, `gatewt.sh`, `rrok.sh`): whether H7's pattern, a "KeyError counted as
  something else" rule, or swallowed exit codes are still there. Three things to grep for on the Mac: `2>/dev/null`
  on the RR line, `tail -1`, and any `grep -c ... cases match` not paired with an exit code.
- How main's `coverage.csv` is rebuilt after merges (full re-run or merged author rows). If it is merged rows, H4,
  M1 and M6 apply to every label on the map.
- Whether a weekly full RR re-run exists and is read; it is the only thing that would catch H1 and M12 after the
  fact.
