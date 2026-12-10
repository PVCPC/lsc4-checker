# How LSC4 checks its ports

> **Partly out of date.** This page describes the checker as of 2026-12-06. Where it and the code disagree, the
> code is right; the README's Status section lists the known gaps.

LSC4 is a rewrite of GTA IV's Xbox 360 game logic in Rust, one function at a time. This page explains how we decide that a rewritten function behaves like the original, what the result labels mean, and where the method falls short.

Numbers are from the repository's main branch and its function index as rebuilt on 2026-12-06.

**Read this first.** The weak spots, stated up front:

- **Mostly AI-written.** Ports, the specs that decide what is compared, the written reasons why a branch can only go one way, and most reviews are written by AI agents. The spec for a function is usually written by the same author as its port.
- **No real-console validation.** Nothing here is run on an Xbox 360. The reference is the game's executable run on our own interpreter. Its estimate tables come from the Xenia emulator and, for one instruction, from measurements on a PlayStation 3, not from our own hardware runs.
- **The merge gate re-runs seed 1 only** (2,000 cases, or the spec's own count). The other 16 seeds of the standard run are run by the author, not the gate.
- **Raw-memory ports.** 6,315 of the 21,873 ported functions (29%) still work on the game's raw memory layout. 5,254 of them are step-by-step copies of the machine code that the project's own rules say must be rewritten.
- **Failing and dropped rows.** 68 functions are on the failing list and do not count as checked: 33 with mismatching cases, 18 only partly written, the rest for other reasons. The list dates from a full run on 2026-11-08 and has been edited by hand since. Another 383 functions are held at weak whatever their coverage says, 306 of them because they have no standard run.
- **Recordings come from an x86 recompilation.** The recording checks in section 9 compare against a recompiled build of the game running on a PC, not the console and not our interpreter.

Contents:

1. The reference: the executable, not a decompilation
2. Running the original code: the interpreter
3. One function at a time: the harness
4. What must match
5. Cases, seeds and dropped cases
6. Branch coverage: strong and weak
7. Branches that can only go one way
8. Floating point, and the allowances that exist
9. Checks against recordings
10. Before a change merges
11. Current numbers
12. What this does not prove
13. Worked example
14. Criticism wanted

## 1. The reference: the executable, not a decompilation

The reference is the game's own Xbox 360 executable, title update 8, unpacked to a flat memory image based at `0x82000000`. We don't ship it. Every contributor runs the checks against their own copy. The function index is of the image linked 2011-06-07, 19,922,944 bytes, CRC-32 `35B6E622`.

A common suggestion is to first build C++ that matches the executable exactly, then port from that. We use the executable directly instead. A decompilation is itself a translation that has to be verified, while the machine code is by definition what the game does. Decompiler output and reverse-engineering notes help us understand a function, but a port is not checked against them.

There is one place where the reference is not the executable run on our interpreter: the recording checks in section 9 use a recompiled build of the executable.

## 2. Running the original code: the interpreter

`ppcrun.py` runs single functions from the image. Most instructions are not hand-written. Each is lifted to p-code by Ghidra's SLEIGH description of the PowerPC (the `pypcode` package, language `PowerPC:BE:64:64-32addr`: 64-bit registers and 32-bit addresses, as on the 360), and our own small p-code evaluator runs it. So for those instructions the meaning is Ghidra's, as far as our evaluator runs p-code correctly. Float p-code operations run on the host's floats, with our own rules for which NaN comes out.

Where SLEIGH is wrong or silent, the interpreter does the work itself. These are the places to scrutinise:

- **Fused multiply-add** (`fmadd`, `fmsub`, `fnmadd`, `fnmsub` and single forms). SLEIGH lifts them as a multiply and an add, rounded twice. The CPU rounds once, so we compute them fused. The first NaN operand in frA, frB, frC order is passed through quieted, and an invalid operation gives the default NaN.
- **Float-to-integer conversion.** `fctiw` and `fctid`, which SLEIGH lifts with the wrong rounding, and `fctiwz` and `fctidz`, which it doesn't saturate. The rounding mode is assumed to be round-to-nearest. The float status register is not modelled, so code that reads or changes it would run wrongly without warning.
- **Estimates.** `frsqrte`, `vrsqrtefp` and `vrefp` return table-based estimates, not exact results. The `frsqrte` and `vrsqrtefp` tables come from the Xenia emulator. The `vrefp` table was measured on a PlayStation 3 by an RPCS3 contributor; its processor is taken to have the same vector unit. All three are spot-checked against Xenia's test values, which were recorded on a real Xbox 360. `fres`, the scalar reciprocal estimate, is not done by hand: it runs as SLEIGH lifts it. We have not measured them on a console ourselves. `vlogefp` and `vexptefp` are computed exactly unless a spec names the site (section 8). The rounding of the four-lane dot product `vmsum4fp128` is an assumption.
- **VMX128**, the 360's own vector instructions, isn't in Ghidra's description. `vmxpatch.py` implements the forms the checks have met, on a separate vector register file. A vector instruction it doesn't know stops the run with its name, so nothing runs past an unknown instruction silently. The vector unit's non-IEEE mode (denormals flushed to zero) is modelled.
- **Traps** (`tw`, `twi`, ...) are evaluated. One whose condition holds ends that case, which is then dropped like a fault (section 5). One spec lets a debug trap pass.
- **Also done by hand:** single-precision loads and stores, `rldimi`, the CR0 bits of integer record forms, NaN selection for the basic float operations, `dcbz`, the time base (`mftb`, a simple counter), cache and sync instructions (no-ops), and store-conditionals (always succeed). Float record forms (CR1) are not modelled.

Memory layout follows the earlier native harness, so old and new checks agree on addresses. The low 64 KB fault, so a null-pointer read is a fault and not a zero. The heap is at `0x40000000`, the stack below `0x70400000`, and the processor control region at `0x7FFF0000` in r13. Any other untouched byte outside the image reads as zero and can be written. So only null-page accesses fault. A wild pointer anywhere else does not, unlike on the console. Writes go to a copy, and the image file is never changed. An indirect call (`bctrl`) to an address that isn't a known function start faults, and so does running outside the code section. System imports return 0.

Python 3.14 or newer is required, and the interpreter refuses older versions, because older Python quietly changes signalling NaNs when converting floats. That would give the original code a different input than the port gets.

`test_ppcguest.py` spot-checks the `vrefp` and `frsqrte` estimates (15 values) and the fused NaN rules. `test_vmxpatch_nan.py` checks the vector and scalar NaN rules. These are spot checks, not exhaustive, and they don't cover the `vrsqrtefp` table.

An earlier harness ran a PC recompilation of the game. It used unfused multiply-adds, exact square-root estimates and x86 NaN and denormal behaviour. Results from it no longer count for the function checks. The recording checks in section 9 still use a recompiled build, with the limits described there.

## 3. One function at a time: the harness

Most checks go through one generic harness, `checks/renderready_native.py`: about 18,100 of the 21,250 checked functions have a spec for it. The rest are covered by other check scripts or by recordings. Each spec is a short description of what to feed the function:

- **Arguments,** one letter each: a pointer to a random block, any word, 0 or 1, a small number, a list of pointers, a vtable of fake functions, and so on.
- **Callees.** The callees a spec lists are not run. Each call is caught and answered with a scripted value in r3 and f1, plus scripted words written through its arguments. The spec says which arguments of each call are compared. A callee the spec doesn't list runs for real. A spec can also mark a callee `inline`, so the original runs it and our side runs its port (about 130 specs do). The compiler's small register-save helpers always run.
- **Globals** to seed, and which float regions to compare as floats.

Each case fills memory blocks with random words drawn from a mix: zeros, small integers, floats, pointers to other blocks, and addresses of fake functions. The fake functions stand in for any function pointer the code may load and call. The constants the function compares against, and their neighbours, are mixed in, so an off-by-one is not left to chance. Then the harness:

1. runs the original function on the interpreter, logging the calls it makes to hooked callees and every byte it changes;
2. sends the same starting memory, arguments and callee answers to our Rust version (a cargo example that reads the case as text lines and prints the same log);
3. compares the two logs.

**The spec is the trust boundary.** It chooses which callee arguments are logged, whether the result is compared, which words are skipped and which allowances apply. It also chooses the inputs: 281 specs never feed a NaN or an infinity. A weak spec gives a passing check. Specs are usually written by the port's author, and most authors are AI agents.

**What runs on the Rust side.** For readable ports, it is the port itself, called through an adapter that builds our types from the case's memory. This is not yet true everywhere:

- 5,254 ported functions are step-by-step copies that work on raw memory. For them the check runs that copy.
- 1,614 more are checked with no readable port linked to them.
- Whether the check really runs the readable function has been measured for 6,179 readable ports. For 181 of them it does not: it runs an old raw copy, or never reaches the readable function.

The map marks all of these. The raw-memory layer, meaning those copies plus the adapters, is not small: about 18.6 MB of the main crate's 46 MB of source. A rule in the repository forbids new ports that work on the game's raw memory layout. Existing ones are being rewritten.

## 4. What must match

For every compared case, these must match, subject to the allowances in section 8:

- **Calls made.** The sequence of calls to the callees the spec lists, each with its target and the arguments the spec names (integer and float registers). 10 specs leave out pure query callees. Kernel imports are not logged.
- **Memory written.** Every byte whose value changed, compared as bytes. Float regions are compared as floats, so NaN rules apply (section 8). The stack and the top 64 KB are left out. About 25 specs also leave out named words (for example an object a destructor has let go of, or words that nothing reads).
- **Result.** r3 (low 32 bits), or f1 read as single precision, where the spec names a result. About half the specs name none, and then no result is compared. For about 2,900 specs neither a call nor a result is compared, only the memory written. No other register is compared unless a spec adds it.

The call log means a port that gets the right answer by a different route, such as calling things in another order, skipping a call or passing different arguments, still fails, as far as the spec logs those calls and arguments.

## 5. Cases, seeds and dropped cases

The standard run is seed 1 with 2,000 cases, then seeds 11 to 26 with 125 cases each: 4,000 compared cases from 17 separately seeded random streams. Every compared case must match. Branch coverage (section 6) is measured on the seed-1 run, from compared cases only.

About 1,350 specs set their own case count instead. About 1,330 use fewer: 1,284 use 60 per seed (nearly all are script commands that only pass their arguments on to one function), 9 use 30. 8 use more.

Some draws can't be compared. They are dropped. The standard run and the gate then replace them with fresh draws, up to ten times the target count (a setting, `RR_TOPUP=10`, that is off by default):

- **Fault:** the original code followed a random pointer into the unmapped low page, called through a pointer that isn't a function, ran outside the code, or hit a trap.
- **Stalled:** the original code ran over 3,000,000 instructions (the default cap), typically walking a random list that never ends.
- **Unsupported:** it reached an instruction neither SLEIGH nor the vector module handles.
- **Spec drop:** a spec can name a point in the original that only impossible input reaches. Cases that get there are dropped (16 specs).

The counts are printed, e.g. `2000 compared of 2880 drawn, 880 dropped`. A run that can't reach its count is marked `short` and fails. A run passes if it reaches its count, even when most draws were dropped. A case that takes too long on the clock on either side is reported as a hang and fails the function. It is not dropped.

Where random memory rarely reaches a path, a spec can plant realistic values, such as a valid object type or a real event code, into every tenth case by default. Any case can be saved and replayed alone (`RR_STATES` / `RR_REPLAY`) to investigate a mismatch.

## 6. Branch coverage: strong and weak

Four thousand matching cases mean little if they all took the same path. So while checks run, the interpreter records every instruction it executes and, for each one, whether it fell through to the next (`PPCRUN_COVERAGE`). `coverage.py` then labels each function it saw run:

- **strong:** every conditional branch the checks executed went both ways at least once, or is listed with a reason as one-way (section 7).
- **weak:** it matched, but some conditional branch only ever went one way, so the code on the other side was never compared.
- **not measured:** no branch data is on file. About 1,300 of these have a harness spec whose coverage was never recorded. The rest are checked only by other scripts.

Four things the strong label does not mean:

- It does not mean every instruction ran. Only branches that executed are counted. About 890 strong functions have instructions that never executed, for example switch cases reached through a jump table.
- About 7,200 strong functions have no conditional branch at all, so the label is automatic for them.
- It does not mean every branch was seen in the function's own check. A branch counts wherever the interpreter ran it, including when the function ran as an unscripted callee inside another function's check.
- It is not only earned on the interpreter. Recording checks (section 9) have their own branch log and also write strong and weak labels.

The coverage file records instructions run, instructions in the function, conditional branches run, and branches seen both ways, e.g. `66,66,10,10`.

This is branch coverage, not path coverage. Every branch going both ways does not mean every combination of branches was seen.

## 7. Branches that can only go one way

Compiled code contains tests that can't fail: a value re-tested after an earlier test already settled it, or a signed test on a value that can't be negative. No input reaches the other side, or reaching it would need something the console can't do, such as an allocation larger than its memory. These would leave a correct function weak forever. Each such branch may be listed in `one_way_branches.csv` with a written reason that anyone with the image can check against the disassembly. A row has the function, the branch and the reason:

```
82965998,829659E8,"never taken: reaching 0x829659E4 needs count > 0x10 ... so r31 < last
                   and the cmplw cr6,r31,r30 never reports equal"
```

(Shortened here. The file has the full reason.)

A listed branch counts as both ways. The file lists about 1,830 branches in about 970 functions. This is a judgement, mostly made by AI agents, so it's the part of the method most dependent on review. The worked example in section 13 is a case where it went wrong.

## 8. Floating point, and the allowances that exist

On the interpreter, which is the only run that counts, the spec-wide tolerances (`ulp`, `tol`, `exe_math`) are removed, and floats must match bit for bit. Exceptions:

- **NaN payloads.** By default, two NaNs are equal wherever floats are compared (float results, float call arguments, memory logged with a call, and declared float memory), regardless of sign or payload. A spec can set `nan_strict` to compare NaN bits too (18 do), and the specs that list estimate sites always do.
- **Named float allowances.** About 50 specs in 12 spec files still name individual values that are allowed a bounded difference. They cover three known differences between our plain arithmetic and the console's: its square-root, reciprocal, log and exponent estimates; its vector unit flushing denormals to zero; and the summation order of its vector dot products. The spec names the values and the bound, and the run reports how many cases used an allowance and the largest difference.
- **Estimate sites.** Where the original uses the console's square-root estimate, our ports use a plain square root. For those functions (16 specs) each case runs twice on the original, once as it is and once with the estimate replaced by a plain square root. Our result must lie within the difference between the two runs plus 1 ulp (the smallest step between two neighbouring floats).
- **Decisions near a threshold.** Everything else must still match exactly, with one exception. In about 20 specs (the estimate-site ones and 7 others), a decision that sits within a traced bound of its threshold may go the other way, for example a value that truncates one step off. Each such case is printed.

These are known debt. They are in the spec files for anyone to read, but they do mean "bit for bit" is not true for every checked function.

## 9. Checks against recordings

Some systems can't be meaningfully tested on random memory. The physics-driven character animation behaviours are the main example. For these we record the state step by step while a recompiled build of the game's code runs on a PC, and replay the same steps through our port, comparing the results.

That build is machine-translated from the executable, with the console's estimate instructions put back. It is not the console and not our interpreter. Its NaN handling is the PC's, so results that depend on a NaN can differ from hardware. The repository's own notes call these verdicts "per the recomp".

Branch coverage for these comes from a branch log in the recording build, not from the interpreter. A branch counts only if it went both ways in a recording that our port replays with zero differing bits. Limits:

- Nothing checks that our port took the same branch as the recording. Only the output state is compared.
- All recordings start from two starting states.
- The branch log was compared with the interpreter's on only three small functions.
- Recordings that didn't reproduce were left out: 5 of 69 scenes, 3 of 39 behaviour recordings, and 5 of 292 in the largest batch.

Follow-up work on weak functions in general is tracked in `weak_findings.csv`, each line marked clean, port bug, harness bug, spec widened, recording only, or open. 924 lines are open.

## 10. Before a change merges

This describes the gate.

Pull requests that change code are merged with main as it stood when the gate started, on a separate machine, and tested before they merge:

- the Rust test suite (about 2,850 tests at recent gates, 48 ignored), and a compile check of every example;
- the harness, re-run at seed 1 (2,000 cases or the spec's own count, with branch coverage) for the functions the change adds to the index (up to 12), the functions whose existing port or spec it edits (up to 30, found by their addresses in the changed lines), and the functions whose coverage rows it edits. Until 2026-12-06 only the first and last group were re-run, so editing an existing port or spec did not re-run its check;
- any other check script that names a changed module or function. This is a text match, so a check that reaches changed code only indirectly can be missed.

What the gate does not do:

- It does not run seeds 11 to 26. Those are run by the author.
- Index rebuilds (38 of the last 300 merges) merge directly, without the gate. Until 2026-12-06, changes that touched only index files, docs, spec files or the test runner could also merge without one.
- If main changes a code file the pull request also touches after the gate ran, the gate is run again. Shared files that nearly every change adds to (the spec files, the test runner, module lists, index files) are left out of that comparison, so an overlap there does not cause a re-run.

Our rule is that a change merges only if there are zero failed tests, no check exits with an error, and every re-run function still matches. Since 2026-12-06 the merge script enforces this: it refuses a change unless the gate result is green and the change is the same one the gate tested. Before that, the rule was applied by the maintainer (an AI agent supervised by a person) reading the gate's output. The gate recomputes coverage for the re-run functions, but a strong label that the coverage doesn't back is still not an automatic failure. The worked example got through that way.

Several changes may be tested together as a batch. If a batch fails, each member is gated alone, so the failing change is found.

After batches of merges, the function map is rebuilt from the repository, and an audit refuses to publish it if any label disagrees with the committed index files. The audit does not re-run checks, so a wrong number in those files passes it. Reviewers also re-run checks on merged work. That is how the worked example was found.

## 11. Current numbers

From the function index as rebuilt on 2026-12-06:

- Functions in the executable: 38,405. About 3,270 of these are code between known functions whose boundaries are the least certain.
- Ported (our own version exists): 21,873
  - step-by-step copies on raw memory, to be rewritten: 5,254
  - readable, but still on the game's memory layout: 1,061
  - checked, but with no readable port linked: 1,614
- Checked against the original: 21,250
  - strong: 15,476
  - weak: 2,533
  - not measured: 3,241
- Finished (readable, on our own types, and proven), as the project's public map counts it: 10,723. The map flags 271 of these as having an open finding, for example a check that still runs an old copy.
- Stand-ins (our code does less than the game for now): 1,582
- Functions with a noted assumption: 305
- On the failing list: 68 (33 mismatching, 18 only partly written, 17 other). These don't count as checked.
- Held at weak: 383, 306 of them because they have no standard run.

"Checked" means a check script in the repository calls the function and the function isn't on the failing list. The index reads this from the scripts and runs nothing, so it does not record that the check passed. It does not by itself mean the function passed the full standard run. Strong is the best label a check can give, but it is only the coverage label: it includes functions run on fewer cases (section 5), functions labelled from recordings (section 9), about 7,200 with no branch, and raw-memory copies. Only the 10,723 finished functions are counted as both proven and readable, and 271 of those carry an open finding.

## 12. What this does not prove

- **Nothing is validated on a real console.** The interpreter is our reading of the hardware, built on Ghidra's description, an emulator's estimate tables and the manuals.
- **Most of the work is done by AI agents,** including specs, one-way reasons and reviews. The author of a port usually writes the spec that judges it.
- **Functions are tested one at a time.** Listed callees are scripted, not run. This shows that each function does what the original does given the same answers from its callees. It does not show that the functions combine correctly. Whole-game agreement needs end-to-end comparison, which we don't do yet. The recording checks cover a few subsystems over recorded steps.
- **Random memory is not real game state.** Cases cover inputs that never happen in play, and can rarely reach states that do. Planting helps, but only where someone wrote a plant.
- **The cases are fixed.** Every run draws the same 4,000, and the gate uses a seed the author has already run, so a port can be fitted to them.
- **Dropped cases aren't compared.** If the original crashes on an input, we don't know what our version does there. The drop rate is high for some functions.
- **Wild pointers behave differently.** Only the low 64 KB fault. Elsewhere the original reads zeros where the console would crash.
- **Branch coverage isn't path coverage,** and strong doesn't mean every instruction ran.
- **The interpreter is trusted by both sides.** If SLEIGH, our p-code evaluator or one of our own instruction implementations is wrong, the original code runs wrongly and a matching port inherits the same mistake. Some of the hand-written parts have spot tests. None has been checked against a real console by us.
- **One-way reasons are judgements.** A wrong reason hides untested code.
- **Floats are not bit-exact everywhere.** NaN payloads are not compared by default, and about 70 specs carry an allowance of some kind (section 8).
- **The gate is narrower than the standard run** (section 10), and until 2026-12-06 its pass rule was applied by reading output, not enforced by a script.
- **Raw-memory ports** (6,315) match the game but are not the readable rewrite the project is for.
- **Recordings are from an x86 recompilation,** not the console.
- **Weak and not-measured functions** (5,774) are not proof, and are labelled as such.

## 13. Worked example

Function `0x8296B2F0` (physics, 66 instructions, 10 conditional branches). A contributor's pull request ran it at the standard bar, 2,000 cases plus 16 seeds of 125, all matching. Two branches only ever went one way. Both have this shape:

```
8296B308  lhz    r8, 8(r11)      ; load a 16-bit unsigned value: 0..65535
8296B30C  cmpwi  cr6, r8, 0      ; compare it with 0 as a signed number
8296B310  blt    cr6, 8296B328   ; "less than 0": can never be taken
```

A work-in-progress commit on the contributor's branch listed both as one-way with this reason. The commit that was actually submitted left the reasons out but set the label to strong (10 of 10), and it merged. The gate's own output showed 8 of 10 for this function, and the maintainer agent did not act on it. The map audit let it through because it trusts the committed coverage file.

After the merge, a review agent working under the same contributor's account re-ran the check, recomputed coverage, found 8 of 10 branches both ways with no reasons on file, and reported it on the pull request. So the mistake was found by the contributor's own review pass, not by a second person and not by the gate.

We checked the instructions in the image and agree that both branches are impossible. A follow-up pull request (#4684) put the two reasons back. It merged on 2026-12-06, so the label is backed again: 8 branches seen both ways and 2 with a reason on file. Its gate ran the test suite. It did not re-run this function, because the fix changes only the reasons file. The mistake was caught only after merge.

The label reached main wrong, and nothing automatic stopped it. That's why we're asking for outside review of the method.

## 14. Criticism wanted

We want to hear where this is wrong or weaker than it looks, in particular:

- flaws in what is compared, or in how cases are drawn;
- instructions the interpreter or vector module gets wrong, especially from anyone who can test on real hardware;
- a function marked strong whose one-way reasons you think are wrong;
- specs that compare too little;
- better ways to check whole-game behaviour.
