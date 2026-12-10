#!/usr/bin/env python3
"""proved.py: which RR rows passed under the checker as it is now (checker audit 2, item 13; audit 3 H1 H2 M1 M6 L7).

"Proven" used to be read from "a spec exists" plus a committed coverage.csv line: a row that passed once kept that label
however much the checker, its data or the row's spec changed afterwards. Now the harness writes, with RR_PROVED=<file>
set, one line per function it ran (renderready_native.py's main):

    address,seeds,cases,result,checker,spec,commit,date

seeds `1` or `11-26` (the seeds that run took), cases the count asked per seed (RR_CASES), result `pass` only for a full
pass (every case matched, no hang, nothing short, under the drop limit), checker the hash below, spec the row's spec
hash (renderready_native.py --spec-hashes), commit the tree's HEAD, date UTC. This file merges such lines into
rust/docs/function-index/proved.csv, keeping the latest line per row and seed set. function_index.py and map_audit.py then
draw an RR row strong only when proved.csv has a pass for seed 1 (2000 cases) and seeds 11-26 (125 each) under the current
checker hash and the row's current spec hash. With no proved.csv at all nothing changes: the first full run writes it.

Only the repo manager writes proved.csv (audit 3 H2: both hashes are printed by the tools, so a typed line would pass).
merge drops a new line dated in the future or from a commit main does not hold, and prints each line it drops. A line
already in proved.csv is only dropped with --prune (checker audit 4 M6: a checkout whose origin/main is behind would
delete newer lines).

Gate lines (checker audit 4 M6): a gate runs on its own merge of main and the PR, a commit that never reaches main
(PRs are squash-merged). The gate ends its RR_PROVED file with `proved.py --stamp`: `<its commit>,<rust stamp>,<fn_table>`
(nothing, and exit 1, when its checkout holds Rust git doesn't). After the PR's merge, merge gives such a line the
newest commit of main's last 500 with that same Rust and that same fn_table, the squash commit when main had not moved,
and keeps it; with none it drops the line. So a kept line still names, by content, the Rust it ran on. Landing compares
the whole Rust tree (the stamp is one hash); from its landing commit on, a gate line counts per row like any other.

Named checks (audit 3 M1, switched on by checker audit 5 M1): a hand-written check in checks/ (crew.py and the like)
gets one line per function it names (checks_scan.py) from each real run of it: the function in `address`, `check:<its
file>` in `seeds`, in `cases` the runs of it that ran the function's code, `result` pass (every run that ran it exited
0), fail, timeout or notrun (no run reached its code: a check that needs an argument, a helper module, a stub),
`checker` the checker hash, `spec` check_specs' hash, the commit and date. Only check_proofs.py writes them, from runs
as the gate runs the check (none of the knobs a check reads, a checkout whose Rust git holds); nothing prints a line
from a typed exit code. A row with no spec is strong only with a current pass line (its checker accepted, its spec
what check_specs gives now) and no current fail or timeout line (check_verdicts: function_index.py, map_audit.py).

A narrowing key needs a written reason (checker audit 3 M5): a pass counts only when the row's spec, as the harness
loads it, has a `<key>_why` of 3 words or more for every narrowing key (precheck_guards.unreasoned, read by
narrow_report.py --keys; keys passed through **kwargs, a helper, a SPECS[...] write or a plant all count). Checked here,
when the map is drawn, not in the harness, so the proof lines and the checker hash stay as they are.
PROVED_NEEDS_WHY=0 turns it off (the repo manager's switch, while reasons are being written); on by default.

The Rust (audit 3 H1, checker audit 4 M7), per row: a proof line's commit names the Rust it was built from. A proof
counts only while the row's OWN Rust is as at that commit (same_rows): in the .rs files under rust/crates that cite its
address (port_files: the map's own way to find a port, function_index.py's ADDR), at the commit and now, the items
citing it, its arm in a lookup table, its place in a list, and the same file's items those name (own_code; 12-08,
was the whole file), and its
arm in the runner (arms: renderready_cases.rs is compared by arm, not as a file, as every port PR edits it). A row
with neither is not proven. A change to the compiler or the dependencies (RUST past rust/crates) un-proves every row,
and so does anything under RUST that git doesn't hold. --stale lists the rows to re-run, oldest proof first.
PROVED_NEEDS_RUST=0 turns the rule off (the repo manager's switch; map_audit.py prints a line while it or
PROVED_NEEDS_WHY is off).
Shared Rust (checker audit 5 H1): so must be the Rust the row's check runs past its own code, in any file: the helpers,
trait impls, types and consts rust_reach.py follows to from the row's arms (as rustc resolves each name: modules,
`use`, the trait in scope, the type named; not every item of that name: tried 12-07, one shared trait reached 15,956
of 15,964 arms), and the own code of each function its spec runs by its port (`at`, `inline`). A helper that changed
since the proof un-proves every row that reaches it; comments and blank space don't count.
ponytail: rust_reach.py is static: a function passed as a value or called through a fn pointer or `dyn` object the
row never names is not followed (its head lists these). The exact rule needs the run to record the Rust it executed
(coverage per case): the next checker version.

checker hash: the harness's own Python modules (comments and blank lines left out: tokens only) and the data it reads
(void / wide results, call arguments, stack arguments, h5_ret.csv when present). functions.csv is not in it (it was, so
every merge that edited the file staled every proof): what the harness takes from it (fn_table: every row's start and
size) is compared per proof line, now against the line's commit.
checker_equiv.csv (old_hash,new_hash,pr,reason): a checker change a PR declares leaves default runs as they were (an
opt-in mode, off unless set); a proof under old_hash counts under new_hash, and so on down the chain. Only the repo
manager adds lines; map_audit.py checks the file's format.
The runners' own Rust is in it too (checker audit 5 H1: shared_rust): what every case runs whatever its row (the case
reader, the call recorder, the result and memory printer), as the items of renderready_cases.rs and native.rs that
the runner's `fn main` reaches by name in those two files, arms and tables by address left out (each row's own:
same_rows). Not the files whole: the runner's arms, `mod` lines and adapters moved it on 68 of their last 120 commits;
this moved on 7, each a harness change (the 6 "RR harness:" commits of 12-06/07 and #4972).
ponytail: by name, in those two files: the guest memory (aimgunparts::Mem) and other crates' code main reaches are
not in it (each row's rust_reach follows what its own arms call), nor an impl's head (its fns are).
The harness writes lines only from the gate's settings (renderready_native.not_standard: RR_TOPUP=10 and a fixed list,
checker audit 5 M7), with the fewest cases a seed compared as the line's cases (M6), and none from a checkout with Rust
git doesn't hold or a runner not built from its Rust (stale_rust, M5: runner_fresh). Lines from before (cases: the
count asked for) count as they did. A runner's stamp, <runner>.rust (--runner-stamp, run in the checkout that built
it, right after the build): that checkout's rust stamp and the runner's sha256, so a checkout made after the build
with the same Rust keeps it, and one with other Rust, or a runner rebuilt or swapped since, doesn't. ponytail: a
runner with no stamp is judged by file times, as before (older than a Rust file of the checkout: refused).

usage: python3 proved.py merge [--prune] <RR_PROVED files...>   (into proved.csv; --prune: its own lines are filtered too)
       python3 proved.py --stamp                        a gate's last line for its RR_PROVED file (see Gate lines)
       python3 proved.py --runner-stamp <runner>...     where the runners were built, after the build: <runner>.rust
       GTA4_IMAGE=<image> python3 proved.py --stale N  the N RR rows with no current proof (oldest first)
       python3 proved.py --hash                         the current checker hash
       python3 proved.py --rust                         HEAD's rust stamp
       GTA4_IMAGE=<image> python3 proved.py --changed <base>   the rows whose spec, hashed whole, differs from <base>'s
       python3 proved.py                                the self-test
"""
import ast, atexit, csv, datetime, functools, gc, glob, hashlib, io, os, pickle, re, subprocess, sys, tokenize, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..', '..'))
# The modules renderready_native.py loads from tools/xbox360-re (its specs aside). renderready_native.py refuses to
# write a proof line when it has loaded one not listed here, so a new one cannot escape the hash.
MODULES = ('checks/renderready_native.py', 'checks/estkey.py', 'checks/renderready_heldprop.py',
           'checks/renderready_physics_startup.py', 'ppcguest.py', 'ppcrun.py', 'single_rounding.py', 'snapseed.py',
           'vmx128dis.py', 'vmx_estimates.py', 'vmxpatch.py',
           'call_args.py', 'layout.py', 'void_results.py',   # loaded since #4959 (call_args) and #4949 (h5_ret's void_results, layout)
           '../precheck_guards.py')   # loaded too (narrowing, unreasoned), from tools/: outside the check above (checker audit 3)
DATA = ('checks/void_results.csv', 'checks/wide_results.csv', 'checks/call_args.csv', 'checks/stack_args.txt',
        'checks/h5_ret.csv')
FIELDS = ('address', 'seeds', 'cases', 'result', 'checker', 'spec', 'commit', 'date')
NEED = (('1', 2000), ('11-26', 125))   # (seed set, fewest cases a seed) a row must pass both of
REPLAY = frozenset(s for s, _ in NEED)  # a replay line's seeds (a named check's: CHECK)
RUST = ('rust/crates', 'rust/vendor', 'rust/Cargo.toml', 'rust/Cargo.lock', 'rust/rust-toolchain.toml')
MAIN = 'origin/main'                   # merge keeps lines from commits this holds
SKEW = 600                             # seconds a machine's clock may run ahead of the merging one's
DATE = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ')
ROW = re.compile(r'[0-9A-F]{8}|[\w.-]+\.py')   # an RR row, or a named check's file
HEX = re.compile(r'[0-9a-f]{10,40}')           # a line's commit field, before git sees it (checker audit 4 L5)
RUNNER = 'rust/crates/gta4-data/examples/renderready_cases.rs'   # compared by arm (arms), not as a file
ARM = re.compile(r'^[ \t]*((?:0x82[0-9A-Fa-f]{6}[ \t]*\|?[ \t]*)+)(?:if\b[^\n]*?)?=>', re.M)   # `0xA | 0xB =>`
NEEDS_RUST = os.environ.get('PROVED_NEEDS_RUST', '1') != '0'   # checker audit 4 M7, see above
# checker audit 4 L3: the files whose lines carry the hashes they ran under (`checker,spec` columns). Add a file here
# in the PR that gives it the columns; map_audit.py fails when the list and the columns disagree (column_errors).
HASHED = ()
# 12-08: a line that loads a spec file (renderready_native.py's `exec(open(...'renderready_specs*.py')).read())`) is
# not the harness: the specs it loads are hashed per row (spec_hashes), as edits to an existing spec file always were.
# Before, each PR adding a spec file moved this hash and un-proved every row (#4863, #4943: 4,704 strong labels).
SPEC_EXEC = re.compile(r"^exec\(open\(os\.path\.join\(os\.path\.dirname\(os\.path\.abspath\(__file__\)\), "
                       r"'renderready_specs\w*\.py'\)\)\.read\(\)\)[ \t]*$", re.M)


SHARED_RUST = (RUNNER, 'rust/crates/gta4-data/src/native.rs')   # read by shared_rust, so in the checker hash
_STR_CMT = re.compile(r'(b?"(?:\\.|[^"\\])*"|b?\'(?:\\.|[^\'\\\n])\')|//[^\n]*|/\*.*?\*/', re.S)   # (rust_reach.STR_CMT)


def shared_rust(root=ROOT):
    """The runners' own Rust (see checker hash), comments and blank space out, as one text: in SHARED_RUST's files,
    the pieces the runner's `fn main` reaches by the names they define, pieces holding arms or a list of addresses
    left out. A file missing, or that can't be cut, reads `<path> none`."""
    ps, mains = [], []
    for f in SHARED_RUST:
        p = os.path.join(root, f)
        got = _pieces(open(p, encoding='utf-8').read()) if os.path.exists(p) else None
        if got is None:
            return f + ' none'
        mains += [len(ps) + i for i, q in enumerate(got[0]) if f == RUNNER and 'main' in q['defs']]
        ps += got[0]
    by, seen, todo = {}, set(), mains
    for i, q in enumerate(ps):
        for n in q['defs']:
            by.setdefault(n, []).append(i)
    while todo:
        i = todo.pop()
        if i not in seen and not ps[i]['arms'] and not ps[i]['list']:
            seen.add(i)
            todo += [j for n in ps[i]['refs'] for j in by.get(n, ())]
    return '\n'.join(sorted(re.sub(r'\s+', ' ', _STR_CMT.sub(lambda m: m.group(1) or ' ', ps[i]['text'])).strip() for i in seen))


def checker_hash(tools=HERE):
    """The checker as it judges a row, as 12 hex digits (tools: a tree's tools/xbox360-re)."""
    h = hashlib.sha256()
    for m in MODULES:
        p = os.path.join(tools, m)
        if not os.path.exists(p):
            h.update(m.encode() + b' none')
            continue
        toks = tokenize.generate_tokens(io.StringIO(SPEC_EXEC.sub('', open(p, encoding='utf-8').read())).readline)
        h.update(m.encode() + ' '.join(t.string for t in toks if t.type not in (tokenize.COMMENT, tokenize.NL)).encode())
    for d in DATA:
        p = os.path.join(tools, d)
        h.update(d.encode() + (open(p, 'rb').read().replace(b'\r\n', b'\n') if os.path.exists(p) else b' none'))
    h.update(b'shared rust ' + shared_rust(os.path.join(tools, '..', '..')).encode())
    return h.hexdigest()[:12]


def rust_stamp(commit='HEAD', root=ROOT):
    """The Rust a commit builds (audit 3 H1), as 12 hex digits: git's tree ids of RUST there; None when git can't
    name them (an unknown commit) or the commit is not 10 to 40 hex digits (a proof line's field: audit 4 L5)."""
    if commit != 'HEAD' and not HEX.fullmatch(commit):
        return None
    r = subprocess.run(['git', 'rev-parse', *(f'{commit}:{p}' for p in RUST)], cwd=root, capture_output=True, text=True)
    return None if r.returncode else hashlib.sha256(r.stdout.encode()).hexdigest()[:12]


EXAMPLE = re.compile(r'''example[\s'",=]+([\w-]+)''')   # pcgate.sh's pattern, and `=`


def _py(p):
    """A Python file's (the module files it imports, the example names it holds, its tokens as compared)."""
    return _parse(open(p, encoding='utf-8').read())


@functools.lru_cache(None)
def _parse(src):
    mods = {m.split('.')[0] + '.py' for n in ast.walk(ast.parse(src)) for m in
            ([a.name for a in n.names] if isinstance(n, ast.Import) else
             [n.module] if isinstance(n, ast.ImportFrom) and n.module and not n.level else [])}
    toks = tokenize.generate_tokens(io.StringIO(src).readline)
    return sorted(mods), sorted(set(EXAMPLE.findall(src))), ' '.join(t.string for t in toks if t.type not in (tokenize.COMMENT, tokenize.NL))


def check_files(path, tools=HERE):
    """A named check's Python (its file and the tools/xbox360-re modules it imports, on through theirs), and the Rust
    examples they run ({name: its files}: `--example <name>` or, as most checks write it, `'--example', '<name>'`; a
    name with no example file is a word, not an example)."""
    # every path absolute: a file reached under two spellings (`F:/x` and `F:\x`, `.` and the full path) is one file
    tools, files, todo = os.path.abspath(tools), set(), [os.path.abspath(path)]
    while todo:
        p = todo.pop()
        if p not in files:
            files.add(p)
            todo += [q for m in _py(p)[0] for q in (os.path.join(tools, 'checks', m), os.path.join(tools, m)) if os.path.exists(q)]
    ex, exs = os.path.join(tools, '..', '..', 'rust', 'crates', '*', 'examples'), {}
    for p in files:
        for e in _py(p)[1]:
            rs = sorted(glob.glob(os.path.join(ex, e + '.rs')) + glob.glob(os.path.join(ex, e, '*.rs')))
            if rs:
                exs[e] = rs
    return files, exs


def check_hash(path, tools=HERE):
    """A named check as it judges (audit 3 M1), as 12 hex digits: its Python (check_files), tokens only, and the
    bytes of the Rust examples it runs.
    ponytail: a file a check reads or execs another way (open(), exec()) is not followed; the ports: check_specs."""
    tools = os.path.abspath(tools)
    files, exs = check_files(path, tools)
    h = hashlib.sha256()
    for p in sorted(files):
        h.update(os.path.relpath(p, tools).replace(os.sep, '/').encode() + b'\0' + _py(p)[2].encode())
    for e in sorted(exs):
        h.update(e.encode() + b''.join(open(r, 'rb').read().replace(b'\r\n', b'\n') for r in exs[e]))
    return h.hexdigest()[:12]


CHECK = 'check:'   # a named check's proof line: seeds `check:<its file>` (checker audit 5 M1)


def rust_files(root=ROOT):
    """The files under RUST a tree holds: in a git checkout git's (None when it has any git doesn't hold, changed or
    new, or functions.csv changed: clean_rust); in a tree that is no git checkout (`git archive`, as precheck.sh's
    audit tree) every file there, since nothing in it can differ from its commit."""
    if os.path.exists(os.path.join(root, '.git')):
        if clean_rust(root, (FCSV,)) is None:
            return None
        out = subprocess.run(['git', 'ls-files', '-z', '--', *RUST], cwd=root, capture_output=True).stdout
        return {f.decode('utf-8') for f in out.split(b'\0') if f}
    out = set()
    for p in RUST:
        if os.path.isfile(os.path.join(root, p)):
            out.add(p)
        for d, _, fs in os.walk(os.path.join(root, p)):
            out.update(os.path.relpath(os.path.join(d, f), root).replace(os.sep, '/') for f in fs)
    return out


def file_hash(root, files):
    """The files' paths and bytes (CRLF as LF: a Windows checkout's text), as 64 hex digits."""
    h = hashlib.sha256()
    for f in sorted(files):
        h.update(f.encode() + b'\0' + hashlib.sha256(open(os.path.join(root, f), 'rb').read().replace(b'\r\n', b'\n')).digest())
    return h.hexdigest()


def check_specs(pairs, root=ROOT):
    """Checker audit 5 M1: {(row, check file): the `spec` hash its named-check proof line must carry now}, 12 hex
    digits of: the check (check_hash); the Rust its examples reach, in any file (rust_reach.py from every item of each
    example, as the H1 rule follows a row's check: helpers, trait impls, types, consts; comments and blank space out);
    the row's own code (own_code in each file citing it, as same_rows compares it); the build past rust/crates (the
    toolchain, the workspace manifest, vendored crates, the crates' manifests, the lock's packages the runners
    build); functions.csv's starts and sizes (fn_table); the writer, check_proofs.py (tokens: a gate runs the PR's own
    copy, so a line holds on main only while main's copy is the same). A check that runs no example (a lib test, a recording) takes
    the whole Rust tree. Everything is read from the files (their bytes, CRLF as LF), never from git's ids, so a git
    checkout and a `git archive` copy of the same commit (precheck.sh's audit tree) give the same hashes; {} when a git
    checkout holds Rust or a functions.csv git doesn't (rust_files).
    ponytail: static, as rust_reach is (a fn pointer, a `dyn` call the example never names); the exact rule needs the
    run to record the Rust it executed."""
    root = os.path.abspath(root)
    held = rust_files(root) if pairs else None
    if held is None:
        return {}
    tools = os.path.join(root, 'tools', 'xbox360-re')
    crates = {f for f in held if f.startswith(RUST[0] + '/')}
    mans = {f for f in crates if re.fullmatch(r'rust/crates/[^/]+/Cargo\.toml', f)}
    lock = os.path.join(root, LOCK)
    pk = lock_packages(open(lock, encoding='utf-8').read()) if os.path.exists(lock) else {}
    build = file_hash(root, (held - crates - {LOCK}) | mans)
    build += '\n'.join(pk[k] for k in sorted(runner_closure(pk))) + fn_table(open(os.path.join(root, FCSV), encoding='utf-8').read())
    wr = os.path.join(tools, 'check_proofs.py')
    build += '\0' + (_py(wr)[2] if os.path.exists(wr) else '')
    whole = file_hash(root, held)
    sys.modules.setdefault('proved', sys.modules[__name__])
    sys.path.insert(0, HERE)
    import rust_reach   # here, not at the top: the harness refuses proof lines once it loads a module not in MODULES
    rd = functools.lru_cache(None)(lambda f: open(os.path.join(root, f), encoding='utf-8', errors='replace').read() if f in crates else None)
    cks = {c: check_files(os.path.join(tools, 'checks', c), tools)[1] for c in sorted({c for _, c in pairs})
           if re.fullmatch(r'[\w.-]+\.py', c) and os.path.exists(os.path.join(tools, 'checks', c))}
    rel = lambda p: os.path.relpath(p, root).replace(os.sep, '/')
    exfiles = {e: [rel(r) for r in rs] for exs in cks.values() for e, rs in exs.items()}
    # each example a root of its own (an example dir by its main.rs), seeing both crates the runners are built from
    tops = {e: next((f for f in fs if f.endswith('/main.rs')), fs[0]) for e, fs in exfiles.items()}
    ix = rust_reach.Index(rd, rust_reach.ROOTS + tuple((None, f, ('gta4_data', 'gta4_nm')) for f in sorted(set(tops.values()))))

    @functools.lru_cache(None)
    def reached(e):
        seeds = [(ix.pieces[i][2], ix.pieces[i][1]['text']) for f in exfiles[e] for first, n in ix.spans.get(f, ())
                 for i in range(first, first + n)]
        txt = lambda p: rust_reach.norm(ix.pieces[p][1]['text']) if isinstance(p, int) else rust_reach.norm(ix.pieces[p[0]][1]['text']) + ' use ' + p[1]
        return '\n'.join(sorted(txt(p) for p in rust_reach.reach(ix, seeds)))

    want, own = {a for a, _ in pairs}, {}   # the files citing each row, as port_files finds them, from the files
    for f in sorted(f for f in crates if port_file(f)):
        for m in CITE.finditer(rd(f)):
            a = m.group().replace('_', '')[-8:].upper()
            if a in want:
                own.setdefault(a, set()).add(f)
    chash = {c: hashlib.sha256((check_hash(os.path.join(tools, 'checks', c), tools) + build +
                                ('\n'.join(e + '\0' + reached(e) for e in sorted(exs)) if exs else 'all ' + whole)).encode()).hexdigest()
             for c, exs in cks.items()}
    return {(a, c): hashlib.sha256((chash[c] + repr([(f, own_code(a, rd(f) or '')) for f in sorted(own.get(a, ()))])).encode()).hexdigest()[:12]
            for a, c in pairs if c in chash}


def check_pairs(rows):
    """The (row, check file) pairs proved.csv's named-check lines name."""
    return {(r['address'], r['seeds'][len(CHECK):]) for r in rows if r['seeds'].startswith(CHECK)}


def check_verdicts(rows, oks, now):
    """Checker audit 5 M1: {row: (the checks with a current pass line for it, those with a current fail or timeout
    line)} from proved.csv's named-check lines; current: its checker in oks (accepted()) and its spec what check_specs
    gives now (now). A notrun line (the check never reached the row's code) and a stale line say nothing."""
    out = {}
    for r in rows:
        if r['seeds'].startswith(CHECK) and r['checker'] in oks and r['spec'] == now.get((r['address'], r['seeds'][len(CHECK):])):
            p, f = out.setdefault(r['address'], (set(), set()))
            if r['result'] in ('pass', 'fail', 'timeout'):
                (p if r['result'] == 'pass' else f).add(r['seeds'][len(CHECK):])
    return out


def _code(c):
    return (c.co_code, c.co_names, tuple(_code(k) if hasattr(k, 'co_code') else repr(k) for k in c.co_consts))


def _names(c):
    """The global names a code object and the code nested in it (a lambda or def inside) look up."""
    return set(c.co_names).union(*(_names(k) for k in c.co_consts if hasattr(k, 'co_code')))


def _ints(c):
    """The int constants a code object and the code nested in it hold (the addresses it names)."""
    return {k for k in c.co_consts if type(k) is int}.union(*(_ints(k) for k in c.co_consts if hasattr(k, 'co_code')))


# 12-08 (#4896, vexel-ac): the harness's table of every spec. A spec function that looks a spec up in it (euph1's
# _eu1_fixed: SPECS[addr]) hashed the whole table, so an edit to any spec moved 22 specs' hashes (826197E8 among them)
# and the gate blamed them on the PR. Now only the entries whose address the function's own code names count.
# ponytail: an address passed in as an argument (_eu1_fixed(addr)) is not followed; the caller's spec is its own row.
_TABLE = 'SPECS'


_TOOLS = HERE   # the tree whose specs stable() walks (--full-spec-hashes sets it)
# Globals that say where a module lives, not what a spec says: a spec function that reads one (821DC100's
# _ifr_look_bound reads __file__ to find vmxpatch) hashed differently in every checkout folder.
_WHERE = ('__file__', '__cached__', '__spec__', '__loader__')


def _spec_code(c):
    """Code the specs wrote: spec files are exec'd as text (`<string>`), or a tools/xbox360-re file the checker hash
    leaves out. The harness's own (MODULES) and the standard library's are not."""
    if c.co_filename.startswith('<'):
        return True
    f = os.path.normcase(os.path.abspath(c.co_filename))
    return f.startswith(os.path.normcase(_TOOLS)) and f not in {os.path.normcase(os.path.join(_TOOLS, m)) for m in MODULES}


def stable(x, depth=0, on=frozenset(), memo=None):
    """A spec's whole content as plain data, functions by their code (audit 3 M6). The harness's spec hash (its own
    _stable) misses data past 6 levels (written `...`), a functools.partial's function (its printed name only) and
    the helpers of the specs' helpers past two levels. Here: no depth cut; a partial is its function and arguments; a
    function the specs wrote has every global its code (nested code's too) names, on until none are left; a harness or
    standard-library function its code, with its globals only in the first two levels (the checker hash covers the
    harness). The globals that hold the checkout's folder (_WHERE) are left out, so a spec hashes the same in any
    folder; its code and constants still count. A value inside itself is `<cycle>`; bytes are their length and sha256; an object with the default repr,
    its type and attributes. Used by --changed (the gate's row picks), and by the harness's spec_hash for every spec
    its own _stable sees only in part (checker audit 5 M12): a change here re-proves those rows (about 1,100).
    ponytail: a class is its repr (its methods unhashed)."""
    memo = {} if memo is None else memo
    if id(x) in on:
        return '<cycle>'
    if id(x) in memo:
        return memo[id(x)]
    on |= {id(x)}
    f = lambda v: stable(v, depth + 1, on, memo)
    if isinstance(x, functools.partial):
        out = ('partial', f(x.func), f(x.args), f(x.keywords))
    elif hasattr(x, '__code__'):
        g = getattr(x, '__globals__', {})
        names = {n: f({k: v for k, v in g[n].items() if k in _ints(x.__code__)} if n == _TABLE and isinstance(g[n], dict) else g[n])
                 for n in sorted(_names(x.__code__)) if n in g and n not in _WHERE and not isinstance(g[n], type(os))} \
            if depth < 2 or _spec_code(x.__code__) else {}
        out = ('fn', _code(x.__code__), tuple(f(c.cell_contents) for c in (x.__closure__ or ())), f(x.__defaults__),
               tuple(sorted(names.items(), key=lambda t: t[0])), f(getattr(x, '__kwdefaults__', None)))
    elif isinstance(x, dict):
        out = ('d', tuple(sorted(((repr(k), f(v)) for k, v in x.items()), key=lambda t: t[0])))
    elif isinstance(x, (list, tuple)):
        out = (type(x).__name__, tuple(f(v) for v in x))
    elif isinstance(x, (set, frozenset)):
        out = ('s', tuple(sorted(repr(f(v)) for v in x)))
    elif isinstance(x, (bytes, bytearray, memoryview)):
        out = ('b', len(x), hashlib.sha256(x).hexdigest())
    elif type(x).__repr__ is object.__repr__ and hasattr(x, '__dict__') and not isinstance(x, type):
        out = ('o', type(x).__qualname__, f(vars(x)))
    else:
        out = repr(x)
    memo[id(x)] = out
    return out


def full_hash(spec):
    return hashlib.sha256(re.sub(r' at 0x[0-9a-fA-F]+', '', repr(stable(spec))).encode()).hexdigest()[:12]


def spec_hashes(tools=HERE, full=False):
    """{row: spec hash} from the harness itself (needs GTA4_IMAGE: the spec files read the image as they load); full:
    each spec hashed whole by stable() (this file's), the tree's own harness loading them."""
    cmd = [os.path.abspath(__file__), '--full-spec-hashes', tools] if full else [os.path.join(tools, 'checks', 'renderready_native.py'), '--spec-hashes']
    out = subprocess.run([sys.executable, *cmd], capture_output=True, text=True, check=True).stdout
    return dict(l.split(',') for l in out.split())


def spec_runs(tools=HERE):
    """{row: [the other functions its spec runs by their ports]}: `at` (a second spec of a function runs that one) and
    `inline` (callees the check runs by their ports), a snap's `inline` too; from the harness's specs as loaded
    (GTA4_IMAGE needed, as for spec_hashes)."""
    out = subprocess.run([sys.executable, os.path.abspath(__file__), '--spec-runs', tools], capture_output=True, text=True, check=True).stdout
    return {a: b.split() for a, b in (l.split(',') for l in out.splitlines() if l)}


def changed_specs(base, root=ROOT):
    """Audit 3 L7 (and M6 for the gate): the rows whose spec, hashed whole, differs from <base>'s (new rows too). Each
    tree's harness loads its own specs; this file hashes both. An edit to a spec(...) line that names no address, or
    deep in its data, still picks its row."""
    import shutil, tarfile, tempfile
    t = tempfile.mkdtemp(prefix='specdiff')
    try:
        # all of tools/: the harness imports tools/precheck_guards.py (checker audit M10), so with tools/xbox360-re
        # alone every call failed and the gate fell back to the diff's rows (12-08, found on #4941)
        tar = subprocess.run(['git', 'archive', base, 'tools', 'rust/docs/function-index'], cwd=root,
                             capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(tar)).extractall(t, filter='data')
        old = spec_hashes(os.path.join(t, 'tools', 'xbox360-re'), full=True)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    return sorted(a for a, h in spec_hashes(full=True).items() if old.get(a) != h)


NEEDS_WHY = os.environ.get('PROVED_NEEDS_WHY', '1') != '0'   # checker audit 3 M5, see above


def unreasoned(tools=HERE):
    """{row: 'key key'}: the rows whose spec has a narrowing key with no written reason (GTA4_IMAGE needed, as for
    spec_hashes); {} with PROVED_NEEDS_WHY=0."""
    if not NEEDS_WHY:
        return {}
    out = subprocess.run([sys.executable, os.path.join(tools, 'narrow_report.py'), '--keys'],
                         capture_output=True, text=True, check=True).stdout
    return dict(l.split(',', 1) for l in out.splitlines() if l)


def read(path):
    return list(csv.DictReader(open(path, encoding='utf-8'))) if os.path.exists(path) else []


EQUIV = os.path.join(ROOT, 'rust', 'docs', 'function-index', 'checker_equiv.csv')
EQUIV_COLS = ['old_hash', 'new_hash', 'pr', 'reason']
FCSV = 'rust/docs/function-index/functions.csv'


def accepted(checker, path=EQUIV):
    """The checker hashes a proof line may carry and still count under <checker>: it, and each hash that reaches it
    through checker_equiv.csv's old_hash -> new_hash lines."""
    back = {}
    for r in read(path):
        back.setdefault(r['new_hash'], set()).add(r['old_hash'])
    ok, todo = {checker}, [checker]
    while todo:
        new = back.get(todo.pop(), set()) - ok
        ok |= new
        todo += new
    return ok


def equiv_errors(path=EQUIV):
    """checker_equiv.csv's format problems: each line two different checker hashes, the PR, and why default runs are
    unchanged (map_audit.py fails on any)."""
    if not os.path.exists(path):
        return []
    lines = list(csv.reader(open(path, encoding='utf-8', newline='')))
    if not lines or lines[0] != EQUIV_COLS:
        return ['checker_equiv.csv: the first line must be ' + ','.join(EQUIV_COLS)]
    out, seen = [], set()
    for n, p in enumerate(lines[1:], 2):
        if len(p) > 4:
            out.append(f'checker_equiv.csv line {n}: more than 4 fields (a reason with a comma goes in double quotes)')
        elif len(p) != 4 or not all(re.fullmatch(r'[0-9a-f]{12}', h) for h in p[:2]) or p[0] == p[1]:
            out.append(f'checker_equiv.csv line {n}: needs old_hash and new_hash, two different 12-digit checker hashes')
        elif not re.fullmatch(r'#?\d+', p[2]):
            out.append(f'checker_equiv.csv line {n}: pr must be the PR number')
        elif len(p[3].split()) < 3:
            out.append(f'checker_equiv.csv line {n}: reason must say why default runs are unchanged')
        elif tuple(p[:2]) in seen:
            out.append(f'checker_equiv.csv line {n}: repeats an earlier line')
        seen.add(tuple(p[:2]))
    return out


def fn_table(text):
    """What the harness takes from functions.csv, as 12 hex digits: every row's start and size. ppcguest.py faults a
    call through a pointer (bcctrl) to an address no row starts at, and any pc past the last row's end;
    renderready_native.py reads a row's code (and its sc_also callees', its `at` function's) as far as its size.
    ponytail: the whole table for every row, so a start or size changed anywhere stales every proof (none changed on
    main from 10-09 to 12-07, 1,554 commits that edited the file); per row (the starts its run reached, written in the
    proof line) at the next checker version."""
    return hashlib.sha256('\n'.join(sorted(','.join(p[:2]).upper() for p in (l.split(',', 2) for l in text.splitlines()[1:])
                                           if len(p) > 1)).encode()).hexdigest()[:12]


def clean_rust(root=ROOT, also=()):
    """HEAD's rust stamp, or None when the checkout has anything under RUST (and `also`) that git doesn't hold
    (changed or new)."""
    r = subprocess.run(['git', 'status', '--porcelain', '--', *RUST, *also], cwd=root, capture_output=True, text=True)
    return None if r.returncode or r.stdout.strip() else rust_stamp('HEAD', root)


def newest_rust(root=ROOT):
    """The newest file time of the Rust git tracks in a checkout (RUST), 0 when there is none."""
    fs = subprocess.run(['git', 'ls-files', '-z', '--', *RUST], cwd=root, capture_output=True).stdout.split(b'\0')
    return max((os.stat(os.path.join(root, f.decode())).st_mtime for f in fs if f), default=0)


def runner_stamp(runner, root=ROOT):
    """Checker audit 5 M5: `<rust stamp> <the runner's sha256, 16 digits>`, what <runner>.rust holds; None when the
    checkout has Rust git doesn't hold."""
    rust = clean_rust(root)
    return None if rust is None else f'{rust} {hashlib.sha256(open(runner, "rb").read()).hexdigest()[:16]}'


def stamp_runner(runner, root=ROOT):
    """--runner-stamp, in the checkout that just built the runner: writes <runner>.rust and returns its line; None
    (nothing written) when the runner is missing or older than a Rust file of the checkout (not built from it), or the
    checkout has Rust git doesn't hold."""
    ok = os.path.exists(runner) and os.stat(runner).st_mtime >= newest_rust(root)
    line = runner_stamp(runner, root) if ok else None
    if line:
        open(runner + '.rust', 'w', encoding='utf-8').write(line + '\n')
    return line


def runner_fresh(runner, root=ROOT):
    """Checker audit 5 M5: whether a built runner (RR_RUNNER / RR_RUNNER_NM) is this checkout's Rust. With a stamp
    (<runner>.rust): it names this checkout's Rust and the runner's bytes, whatever the file times. With none: the
    runner is no older than every Rust file git tracks here (ponytail: a runner copied over with a new time passes)."""
    if not os.path.exists(runner):
        return False
    try:
        return open(runner + '.rust', encoding='utf-8').read().strip() == runner_stamp(runner, root)
    except FileNotFoundError:
        return os.stat(runner).st_mtime >= newest_rust(root)


def port_file(f):
    """A file port_files looks in: .rs under rust/crates, not tests/ or examples/ but examples/renderready_parts, not
    the runner."""
    return f.endswith('.rs') and f != RUNNER and ('/renderready_parts/' in f or not ('/examples/' in f or '/tests/' in f))


# port_files' address, as git grep -o -w finds it (a word: no letter, digit or _ either side), for check_specs
CITE = re.compile(r'(?<![0-9A-Za-z_])(?:0x)?82[0-9A-Fa-f]{2}_?[0-9A-Fa-f]{4}(?![0-9A-Za-z_])')


def port_files(commit, root=ROOT, files=None):
    """{row: the Rust files that cite its address at a commit}: its own Rust, found as the map finds a port
    (function_index.py's ADDR: `82xxxxxx`, with or without 0x, as a whole word; and `0x82xx_xxxx`, which the tables write). .rs files under rust/crates; not
    tests/ and examples/ (the checks' own code, which no RR runs), but the runner's parts (examples/renderready_parts);
    not the runner itself (arms). Over-wide on purpose: a file that only calls or mentions a row counts for it.
    files: look in these only (same_rows: the files that differ), 100 a git call to stay under a command's length."""
    mine = port_file
    files = [RUST[0]] if files is None else sorted(f for f in files if mine(f))
    out = {}
    for i in range(0, len(files), 100):
        r = subprocess.run(['git', '--literal-pathspecs', 'grep', '-o', '-w', '-I', '-E', '(0x)?82[0-9A-Fa-f]{2}_?[0-9A-Fa-f]{4}',
                            commit, '--', *files[i:i + 100]], cwd=root, capture_output=True, text=True, encoding='utf-8', errors='replace')
        for l in r.stdout.splitlines():
            f, a = l.split(':', 1)[1].rsplit(':', 1)
            if mine(f):
                out.setdefault(a.replace('_', '')[-8:].upper(), set()).add(f)
    return out


def arms(text):
    """{row: the text of its arm(s) in the runner}: from `0xADDR [| 0xADDR...] =>` to the next arm's start (the last
    arm of a match also takes what follows it: the safe side)."""
    out, ms = {}, list(ARM.finditer(text))
    for m, n in zip(ms, ms[1:] + [None]):
        for a in re.findall('82[0-9A-Fa-f]{6}', m.group(1)):
            out[a.upper()] = out.get(a.upper(), '') + text[m.start():n.start() if n else len(text)]
    return out


LOCK = 'rust/Cargo.lock'
RUNNER_PKGS = ('gta4-data', 'gta4-nm')   # the crates the RR runners (renderready_cases, renderready_nm) are built from


def lock_packages(text):
    """Cargo.lock as {"name version": its [[package]] block}."""
    out = {}
    for b in text.replace('\r\n', '\n').split('\n[[package]]\n')[1:]:
        f = dict(re.findall(r'^(name|version) = "([^"]*)"', b, re.M))
        out[f"{f.get('name')} {f.get('version')}"] = b.strip()
    return out


def runner_closure(pk):
    """The lock's packages the runners build: RUNNER_PKGS and everything under them."""
    by_name = {}
    for k in pk:
        by_name.setdefault(k.split()[0], []).append(k)
    seen, todo = set(), [k for n in RUNNER_PKGS for k in by_name.get(n, ())]
    while todo:
        k = todo.pop()
        if k in seen:
            continue
        seen.add(k)
        deps = pk[k].split('dependencies = [', 1)[1].split(']', 1)[0] if 'dependencies = [' in pk[k] else ''
        for d in re.findall(r'^ "([^"]+)",?$', deps, re.M):   # "name", "name version" or "name version (source)"
            p = d.split()
            todo += [x for x in by_name.get(p[0], ()) if len(p) == 1 or x.split()[1] == p[1]]
    return seen


def lock_same(old, new):
    """A Cargo.lock change that touches no package the runners build (12-08: #4888 added windows-sys to gta4-viewer's
    list, a viewer-only Windows dependency, and the whole-file rule un-proved 4,780 rows). Any change to a package in
    either side's runner closure, or one that leaves the runners unfound, still un-proves every row."""
    a, b = lock_packages(old), lock_packages(new)
    ca, cb = runner_closure(a), runner_closure(b)
    if not ca or not cb:
        return False
    return not {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)} & (ca | cb)


# 12-08: a row's own code in a file is the code that cites it, not the whole file. Per file, six merges on 12-08 (#4932
# #4755 #4827 #4897 #4893 #4888) un-proved 1,059 rows whose own code no PR touched: they shared a file with code that
# changed. Those files are mostly lookup tables: snp.rs is one `run` with an arm per row (1,478) and a `HAS` list.
ADDR = re.compile(r'\b(?:0x)?(82[0-9A-Fa-f]{2})_?([0-9A-Fa-f]{4})\b')   # port_files' pattern (git grep -w)
_TOK = re.compile(r'//[^\n]*|/\*|b?r(#*)"|b?"(?:\\.|[^"\\])*"|'
                  r"b?'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|.)|[^'\\\n])'|[{}()\[\];,]", re.S)
_OPEN = re.compile(r'\s*\{')
_CMT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)
_DEF = re.compile(r'\b(?:fn|struct|enum|union|trait|type|const|static|macro_rules!)\s+(?:mut\s+)?([A-Za-z_]\w*)')
_BLOCK = re.compile(r'(?:\s|//[^\n]*|/\*.*?\*/|#!?\[[^\]]*\])*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?'
                    r'(?:impl|mod|trait|extern\s+"[^"]*")\b', re.S)
_LIST = re.compile(r'\s*(?:#!?\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+(\w+)\s*:[^=]*=\s*&?\s*\[[\s,0-9A-Fa-fx_]*\]\s*;\s*')
# names that are primitive types or the prelude's: a method of that name (`fn u32` on a guest-memory reader) is not
# what a `u32` in a row's code names
_PRIM = frozenset('u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64 bool char str Self self Some None Ok Err '
                  'Option Result Vec Box String'.split())


def _scan(text, pos=0):
    """(token, end) for each bracket, `;` and `,` of Rust source from pos, past comments, strings and chars;
    ValueError for a raw string that never ends."""
    while True:
        m = _TOK.search(text, pos)
        if not m:
            return
        t, pos = m.group(), m.end()
        if t == '/*':   # nested block comment
            n = 1
            while n and pos < len(text):
                if text.startswith('/*', pos):
                    n, pos = n + 1, pos + 2
                elif text.startswith('*/', pos):
                    n, pos = n - 1, pos + 2
                else:
                    pos += 1
        elif m.group(1) is not None:   # raw string r#"..."#
            end = text.find('"' + m.group(1), pos)
            if end < 0:
                raise ValueError('raw string')
            pos = end + 1 + len(m.group(1))
        elif len(t) == 1:
            yield t, pos


def items(text):
    """A .rs file (or a block's body) cut into its items, each with the comments and attributes above it; what follows
    the last item is the last piece. None when the brackets don't balance (the caller takes the whole file)."""
    out, start, depth = [], 0, 0
    try:
        for t, pos in _scan(text):
            if t in '{([':
                depth += 1
            elif t in '})]':
                depth -= 1
                if depth < 0:
                    return None
                if depth == 0 and t == '}':
                    out.append(text[start:pos]); start = pos
            elif depth == 0 and t == ';':
                out.append(text[start:pos]); start = pos
    except ValueError:
        return None
    return None if depth else out + [text[start:]]


def _flat(text, out, depth=0):
    """items(text) into out, an `impl` / `mod` / `trait` / `extern` block as its head (the text up to its `{`, and the
    `}`) followed by its own items, cut the same way. False when a cut fails."""
    its = items(text)
    if its is None:
        return False
    for it in its:
        code = _CMT.sub('', it)
        p = {'text': it, 'cites': {(a + b).upper() for a, b in ADDR.findall(it)}, 'code': bool(code.strip()),
             'refs': set(re.findall(r'[A-Za-z_]\w*', code)) - _PRIM, 'defs': set(), 'arms': {}, 'list': None, 'kids': None}
        opened = next((pos for t, pos in _scan(it) if t == '{'), None) if _BLOCK.match(it) and depth < 8 else None
        if opened is not None and it.rstrip().endswith('}'):
            close = it.rstrip().rfind('}')
            p['text'] = it[:opened] + it[close:]
            p['cites'] = {(a + b).upper() for a, b in ADDR.findall(p['text'])}
            out.append(p)
            first = len(out)
            if not _flat(it[opened:close], out, depth + 1):
                return False
            p['kids'] = range(first, len(out))
            continue
        lm = _LIST.fullmatch(code)
        if lm:
            p['list'] = lm.group(1)
        else:
            p['defs'], p['arms'] = set(_DEF.findall(code)), _arms(it)
        out.append(p)
    return True


def _arms(text):
    """{row: [each match arm naming it, whole]}: from `0xA | 0xB =>` (proved.ARM, as arms() finds the runner's) to the
    end of its `{ ... }` body or, for an expression, its `,` (or the `}` that closes the match). An arm inside another
    arm's body is in both: a row the outer arm names owns the whole outer arm, inner match and all."""
    out = {}
    for m in ARM.finditer(text):
        block, end, depth = bool(_OPEN.match(text, m.end())), len(text), 0
        try:
            for t, pos in _scan(text, m.end()):
                if t in '{([':
                    depth += 1
                elif t in '})]':
                    depth -= 1
                    if depth < 0:   # the match's own `}`: the arm ended before it
                        end = pos - 1
                        break
                    if block and depth == 0:
                        end = pos
                        break
                elif t == ',' and depth == 0:
                    end = pos
                    break
        except ValueError:
            pass
        for a in re.findall('82[0-9A-Fa-f]{6}', m.group(1)):
            out.setdefault(a.upper(), []).append(text[m.start():end])
    return out


# 12-08: no size cap: same_rows asks for a file's pieces once per row citing it, row by row, so 64 entries thrashed
# (the map audit took 13m41s on the PC, 1m34s with this, same output). It holds each .rs text one run reads.
@functools.lru_cache(None)
def _pieces(text):
    """(_flat's pieces, the rows a `//!` line cites), or None when the file can't be cut."""
    out = []
    if not _flat(text, out):
        return None
    return out, {(x + y).upper() for l in text.splitlines() if re.match(r'\s*//!', l) for x, y in ADDR.findall(l)}


@functools.lru_cache(None)   # 12-09: same_rows asks again per commit for the same text (900,000 calls, 80 s a run)
def own_code(a, text):
    """Row a's own code in one .rs file's text, to compare at two commits: each item citing it, as text; in an item with
    match arms by address (a lookup table's `0x82.. => ...`) its arms only, whole (_arms); in a list of
    addresses (`const HAS: &[u32] = &[0x82..]`) only that it is listed; a cite in a block's head (a doc on an `impl`)
    the whole block. Then, again and again, the same file's items (fns, types, consts; not tables or lists) those name.
    The whole file when it can't be cut, when a `//!` line (the file's own head) cites the row, or when a cite sits in
    no item (comments after the last one).
    ponytail: a table's code outside the arms (the `run` around them) is shared, as the runner's is (same_rows)."""
    got = _pieces(text)
    if got is None or a in got[1]:
        return ('file', text)
    ps, take, arm, lists = got[0], set(), [], []
    for i, p in enumerate(ps):
        if a not in p['cites']:
            continue
        if not p['code']:
            return ('file', text)
        if p['kids'] is not None:
            take.add(i); take.update(p['kids'])
        elif a in p['arms']:
            arm += p['arms'][a]
        elif p['list']:
            lists.append(p['list'])
        else:
            take.add(i)
    refs = set().union(*(ps[i]['refs'] for i in take), *(set(re.findall(r'[A-Za-z_]\w*', _CMT.sub('', x))) for x in arm))
    grew = True
    while grew:
        grew = False
        for i, p in enumerate(ps):
            if i not in take and p['defs'] & refs and not p['arms'] and not p['list'] and p['kids'] is None:
                take.add(i); refs |= p['refs']; grew = True
    return tuple(sorted(ps[i]['text'] for i in take)), tuple(sorted(arm)), tuple(sorted(lists))


def forkmap(fn, items):
    """[fn(x) for x in items], shared out over forked copies of this process, one per core (12-09: same_rows,
    checks_scan.py). Each copy runs the same code on the same data, so the answers are a plain loop's, in its order;
    only they travel back (pickled). A plain loop where there is no fork (Windows), or for one item. Here, not in a
    module of its own: the harness loads this file, and a module the checker hash leaves out stops its proof lines."""
    items = list(items)
    n = min(os.cpu_count() or 1, len(items))
    if n < 2 or not hasattr(os, 'fork'):
        return [fn(x) for x in items]
    kids = []
    gc.freeze()   # the copies' collector leaves this process's objects alone: their pages stay shared, not copied
    for k in range(n):
        r, w = os.pipe()
        pid = os.fork()
        if not pid:   # the copy: its share, then out, whatever happens (never back into the caller's code)
            try:
                os.close(r)
                try:
                    out = (True, [fn(x) for x in items[k::n]])
                except BaseException:
                    out = (False, traceback.format_exc())
                with os.fdopen(w, 'wb') as f:
                    pickle.dump(out, f)
            finally:
                os._exit(0)
        os.close(w)
        kids.append((pid, r))
    gc.unfreeze()
    res = [None] * len(items)
    for k, (pid, r) in enumerate(kids):
        with os.fdopen(r, 'rb') as f:
            ok, out = pickle.load(f)   # EOFError when the copy died
        os.waitpid(pid, 0)
        if not ok:
            raise RuntimeError('forkmap: a copy failed:\n' + out)
        res[k::n] = out
    return res


def same_rows(root=ROOT, rust=NEEDS_RUST, runs=None):
    """same(row, commit): functions.csv's starts and sizes (fn_table) are as they were at that commit, and (rust:
    checker audit 4 M7) so is the row's own Rust: in each file that cites its address, there or now (port_files), its
    own code (own_code: the code citing it, its arm in a lookup table, its place in a list of addresses, and the
    same file's items those name) reads the same at that commit and
    HEAD, its runner arm (arms) reads the same, and it has one of the two (12-08: before, any change to such a file
    un-proved every row it cites). And (checker audit 5 H1) so is the Rust its check runs past that: the own code of
    each function its spec runs by its port (runs: spec_runs, computed when None), and every item, in any file,
    rust_reach.py follows to from there (a helper, a trait impl, a type, a const: rust_reach.Index.touched). False
    for every
    row when RUST past rust/crates differs (the compiler, the dependencies), when the checkout holds Rust git doesn't
    (clean_rust), when git cannot show the commit, or when the commit field is not 10 to 40 hex digits (audit 4 L5:
    never handed to git).
    ponytail: functions.csv is the whole table. rust_reach.py's own limits (a function passed as a value, a call
    through a fn pointer or `dyn`) are in its head.
    ponytail: three or four git calls per distinct commit in proved.csv (0.2 to 0.7 s each on the real tree, PC); the
    first commit with Rust changes indexes the crates (about 10 s) and loads the specs (spec_runs)."""
    def git(*a):
        return subprocess.run(['git', *a], cwd=root, capture_output=True, text=True, encoding='utf-8', errors='replace')
    table = fn_table(open(os.path.join(root, FCSV), encoding='utf-8').read())
    clean = not rust or clean_rust(root) is not None
    own = port_files('HEAD', root) if rust and clean else {}
    arm = arms(git('show', 'HEAD:' + RUNNER).stdout) if rust and clean else {}

    cat, texts = {}, {}   # one `git cat-file --batch` per process (12-09: a `git show` each was 5,000 forks, 90 s a run)

    @functools.lru_cache(None)
    def show(rev, f):
        """`git show rev:f`'s text, or None when it fails."""
        if os.getpid() not in cat:
            p = cat[os.getpid()] = subprocess.Popen(['git', 'cat-file', '--batch'], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            atexit.register(lambda: (p.stdin.close(), p.wait()))
        p = cat[os.getpid()]
        p.stdin.write(f'{rev}:{f}\n'.encode()); p.stdin.flush()
        head = p.stdout.readline().split()   # `<id> <type> <size>`, else `<name> missing` / `<name> ambiguous`
        if head[-1:] == [b'missing']:
            return None   # no such file there (git show fails the same)
        found = len(head) == 3 and head[2].isdigit()
        data = p.stdout.read(int(head[2]) + 1)[:-1] if found else None
        if found and head[1] == b'blob':
            # as git show's text through subprocess: utf-8, bad bytes replaced, \r\n and \r as \n; one str per blob
            return texts.setdefault(head[0], data.decode('utf-8', 'replace').replace('\r\n', '\n').replace('\r', '\n'))
        r = git('show', f'{rev}:{f}')   # ambiguous, or not a file: git show's own answer
        return None if r.returncode else r.stdout

    @functools.lru_cache(None)
    def diff(commit):
        """The files under RUST that differ between the commit and HEAD; None: no row counts."""
        if not HEX.fullmatch(commit):
            return None
        r = git('show', f'{commit}:{FCSV}')
        if r.returncode or fn_table(r.stdout) != table:
            return None
        if not rust:
            return frozenset()
        d = git('diff', '--name-only', '--no-renames', commit, 'HEAD', '--', *RUST)
        files = set(d.stdout.splitlines())
        if LOCK in files and lock_same(show(commit, LOCK) or '', show('HEAD', LOCK) or ''):
            files.discard(LOCK)   # 12-08: a lock change outside what the runners build un-proves nothing
        if d.returncode or any(not f.startswith(RUST[0] + '/') for f in files):
            return None
        return frozenset(files)

    @functools.lru_cache(None)
    def changed(commit):
        """The rows whose own Rust differs between the commit and HEAD; None: no row counts."""
        files = diff(commit)
        if files is None or not rust:
            return files
        was = port_files(commit, root, files)
        old = arms(show(commit, RUNNER) or '') if RUNNER in files else arm

        def moved(a):
            return any(own_code(a, show(commit, f) or '') != own_code(a, show('HEAD', f) or '')
                       for f in sorted((own.get(a, set()) | was.get(a, set())) & files))
        return frozenset(a for a in {*own, *was, *arm, *old} if arm.get(a) != old.get(a) or moved(a))

    @functools.lru_cache(None)
    def index():
        """(rust_reach, its index of the HEAD tree, a reader, the spec runs, the runner's arms): only once a commit
        differs."""
        sys.modules.setdefault('proved', sys.modules[__name__])
        sys.path.insert(0, HERE)
        import rust_reach   # here, not at the top: the harness refuses proof lines once it loads a module not in MODULES
        held = set(git('ls-files', '--', RUST[0]).stdout.splitlines())
        # the checkout's files git holds: clean_rust found them as at HEAD
        rd = functools.lru_cache(None)(lambda f: open(os.path.join(root, f), encoding='utf-8', errors='replace').read() if f in held else None)
        return (rust_reach, rust_reach.Index(rd), rd, spec_runs(os.path.join(root, 'tools', 'xbox360-re')) if runs is None else runs,
                _arms(rd(RUNNER) or ''))

    @functools.lru_cache(None)
    def reached(a):
        rr, ix, rd, sr, rarm = index()
        return frozenset(rr.reach(ix, rr.entries(ix, a, rd, own, rarm, sr)))

    @functools.lru_cache(None)
    def touched(commit):
        """HEAD's pieces and `use` bindings whose code differs at the commit (rust_reach.Index.touched)."""
        return frozenset(index()[1].touched({f: show(commit, f) for f in sorted(diff(commit)) if f.endswith('.rs')}))

    answers = {}   # (row, commit): same()'s answer, from warm()

    def same(a, commit):
        if (a, commit) in answers:
            return answers[a, commit]
        gone = changed(commit) if clean else None
        if gone is None or not rust:
            return gone is not None
        if not (a in own or a in arm) or a in gone:
            return False
        if not diff(commit):
            return True
        return not any(b in gone for b in index()[3].get(a, ())) and not reached(a) & touched(commit)

    def edited(commit):
        """Checker audit 5 H1, the gate's side: the rows whose check runs Rust that differs between commit and HEAD
        past their own code (a helper, a trait impl, a const, in any file; the functions their specs run): a branch's
        gate re-runs them, so a broken helper fails its callers before the merge."""
        files = git('diff', '--name-only', '--no-renames', commit, 'HEAD', '--', RUST[0]).stdout.split()
        t = index()[1].touched({f: show(commit, f) for f in sorted(files) if f.endswith('.rs')}) if clean and files else set()
        return {a for a in {*own, *arm} if reached(a) & t} if t else set()
    def warm(pairs):
        """same() for many (row, commit) pairs at once (12-09): each commit's rows in a forked copy (forkmap), on all
        cores, by the same code. The index is built here first, once, so the copies share it."""
        by = {}
        for a, c in sorted(pairs):
            by.setdefault(c, []).append(a)
        if clean and rust and any(diff(c) for c in by):   # a commit that differs: same() needs the index
            index()
        cs = sorted(by)
        for c, got in zip(cs, forkmap(lambda c: [same(a, c) for a in by[c]], cs)):
            answers.update(zip([(a, c) for a in by[c]], got))
    same.edited, same.warm = edited, warm
    return same


def column_errors(idx, proof=True, hashed=None):
    """Checker audit 4 L3: once proved.csv exists, a file in HASHED must have its `checker` column (taking the column
    out would switch its rule off again), and a file with the column must be in HASHED."""
    out = []
    for name in ('mutation_flat.csv', 'covrr.csv', 'coverage.csv'):
        p = os.path.join(idx, name)
        has = 'checker' in (open(p, encoding='utf-8').readline().strip().split(',') if os.path.exists(p) else ())
        if proof and has != (name in (HASHED if hashed is None else hashed)):
            out.append(f'{name}: has no `checker` column but proved.HASHED lists it: its lines must carry the hashes they ran under'
                       if not has else f'{name}: has a `checker` column: add it to proved.HASHED in the same PR, so the column cannot be taken out again')
    return out


def current(rows, checker, specs, *, bare, same=None, equiv=EQUIV):
    """The rows proven now: a pass line for each NEED seed set under this checker (or one checker_equiv.csv chains to
    it) and the row's spec hash, with functions.csv's starts and sizes (fn_table) and the Rust (checker audit 4 M7)
    (the row's own: the files citing it and its runner arm) as at the line's commit (same_rows), and no
    narrowing key in its spec without a written reason (bare: unreasoned(), audit 3 M5). Keyword-only past specs, so
    #4970's reason list and #4974's same() cannot swap places (checker audit 4)."""
    oks, same, ok = accepted(checker, equiv), same or same_rows(), {}
    rows = [r for r in rows if r['result'] == 'pass' and r['checker'] in oks and specs.get(r['address']) == r['spec']
            and r['address'] not in bare]
    if hasattr(same, 'warm'):   # same_rows': all cores
        same.warm({(r['address'], r['commit']) for r in rows})
    for r in rows:
        if same(r['address'], r['commit']):
            ok.setdefault(r['address'], set()).update(s for s, n in NEED if r['seeds'] == s and int(r['cases']) >= n)
    return {a for a, s in ok.items() if len(s) == len(NEED)}


def main_commits(ref=MAIN, root=ROOT):
    """{first 10 hex digits: full id} of every commit <ref> holds."""
    out = subprocess.run(['git', 'rev-list', ref], cwd=root, capture_output=True, text=True, check=True).stdout
    return {c[:10]: c for c in out.split()}


def stamp(root=ROOT):
    """A gate's stamp line (checker audit 4 M6): `<HEAD, 10 digits>,<rust stamp>,<fn_table>` of what git holds at HEAD;
    None when the checkout has Rust or a functions.csv git doesn't hold (its lines are then dropped: nothing names what
    they ran on)."""
    rust = clean_rust(root, (FCSV,))
    out = [subprocess.run(['git', *a], cwd=root, capture_output=True, text=True, encoding='utf-8')
           for a in (('rev-parse', '--short=10', 'HEAD'), ('show', 'HEAD:' + FCSV))]
    return None if rust is None or any(r.returncode for r in out) else f'{out[0].stdout.strip()},{rust},{fn_table(out[1].stdout)}'


def landed(rust, fns, ref=MAIN, root=ROOT, last=500):
    """The newest of <ref>'s last 500 commits whose Rust and fn_table are a gate's stamp, or None. Any commit <ref>
    holds will do: same_rows compares its Rust and table, not its place in history.
    ponytail: 500 (one git call each until the Rust matches); a gate's PR merges within a few commits of its gate."""
    out = subprocess.run(['git', 'rev-list', f'-{last}', ref], cwd=root, capture_output=True, text=True, check=True).stdout
    for c in out.split():
        if rust_stamp(c, root) == rust:
            r = subprocess.run(['git', 'show', f'{c}:{FCSV}'], cwd=root, capture_output=True, text=True, encoding='utf-8')
            if not r.returncode and fn_table(r.stdout) == fns:
                return c
    return None


def merge(path, files, commits=None, now=None, prune=False, landed=landed):
    """Into proved.csv the latest line per row and seed set. Audit 3 H2: a new line dated after now (plus SKEW), with
    no date, or from a commit main does not hold is dropped, so a typed line cannot outrank a real fail. Checker audit
    4 M6: a line from a gate's own commit, stamped in its file (stamp), takes the commit of main with that Rust and
    fn_table (landed) and is kept; every dropped line is printed; a line already in proved.csv is kept as it is
    (prune: filtered like a new one)."""
    commits = main_commits() if commits is None else commits
    late = ((now or datetime.datetime.now(datetime.timezone.utc)) + datetime.timedelta(seconds=SKEW)).strftime('%Y-%m-%dT%H:%M:%SZ')
    text = {f: open(f, encoding='utf-8').read().splitlines() if os.path.exists(f) else [] for f in [path] + files}
    stamps = {p[0]: p[1:] for ls in text.values() for p in (l.split(',') for l in ls)
              if len(p) == 3 and HEX.fullmatch(p[0]) and all(re.fullmatch('[0-9a-f]{12}', h) for h in p[1:])}
    found = functools.lru_cache(None)(lambda c: landed(*stamps[c]))
    latest, dropped = {}, 0
    for f, ls in text.items():
        for l in ls:
            p = l.split(',')
            if len(p) != len(FIELDS) or p[0] == 'address' or not ROW.fullmatch(p[0]):
                continue
            why = None
            if f != path or prune:
                if not DATE.fullmatch(p[7]) or p[7] > late:
                    why = 'no date, or dated ahead'
                elif not (HEX.fullmatch(p[6]) and commits.get(p[6][:10], '').startswith(p[6])):
                    to = found(p[6][:10]) if HEX.fullmatch(p[6]) and p[6][:10] in stamps else None
                    if to:
                        p[6] = to[:10]
                    else:
                        why = (f'a gate commit, and none of {MAIN}\'s last commits has its Rust and functions.csv' if p[6][:10] in stamps
                               else f'a commit {MAIN} does not hold, with no stamp line')
            if why:
                dropped += 1
                print(f'dropped ({why}): {l}')
                continue
            k = (p[0], p[1])
            if k not in latest or p[7] >= latest[k][7]:
                latest[k] = p
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(','.join(FIELDS) + '\n')
        f.writelines(','.join(p) + '\n' for _, p in sorted(latest.items()))
    print(f'{path}: {len(latest)} lines; {dropped} dropped')


AUTO = 'proved.csv: '   # failing.csv lines sync_failing writes, and so may take away


def sync_failing(proved_path, failing_path):
    """Checker audit 5 M13: failing.csv's replay rows built from proved.csv. A row whose line for seed 1 or seeds 11-26
    is a fail and that failing.csv doesn't list gets a line (AUTO, then words progress_svg's tooltip reads); such a line
    goes once the row has no failing line. Lines written by hand (a partial port, a harness note) stay as they are.
    Returns (added, taken away)."""
    fails = {}
    for r in csv.DictReader(open(proved_path, encoding='utf-8')):
        if r['seeds'] in ('1', '11-26') and r['result'] == 'fail':
            fails.setdefault(r['address'].upper(), set()).add(r['seeds'])
    lines = open(failing_path, encoding='utf-8').read().splitlines()
    keep = lines[:1] + [l for l in lines[1:] if l[:8].upper() in fails or not l[9:].lstrip('"').startswith(AUTO)]
    have = {l[:8].upper() for l in keep[1:]}
    add = [f'{a},{AUTO}' + ('SEEDS 11-26 FAILED' if fails[a] == {'11-26'} else 'its replay fails on seed 1')
           for a in sorted(set(fails) - have)]
    with open(failing_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(keep + add) + '\n')
    return len(add), len(lines) - len(keep)


def main():
    global _TOOLS
    path = os.path.join(HERE, '..', '..', 'rust', 'docs', 'function-index', 'proved.csv')
    if sys.argv[1:2] == ['--hash']:
        print(checker_hash())
    elif sys.argv[1:2] == ['--rust']:
        print(rust_stamp())
    elif sys.argv[1:2] == ['merge']:
        merge(path, [a for a in sys.argv[2:] if a != '--prune'], prune='--prune' in sys.argv)
        print('failing.csv: %d lines added, %d taken away (sync_failing)' % sync_failing(path, os.path.join(os.path.dirname(path), 'failing.csv')))
    elif sys.argv[1:2] == ['--stamp']:
        line = stamp()
        print(line or 'no stamp: this checkout has Rust or a functions.csv git does not hold (git status)', file=None if line else sys.stderr)
        return 0 if line else 1
    elif sys.argv[1:2] == ['--runner-stamp'] and len(sys.argv) > 2:
        for r in sys.argv[2:]:
            line = stamp_runner(r)
            print(f'{r}.rust: {line}' if line else f'{r}: no stamp (missing, older than a Rust file here, or Rust git does '
                  'not hold: git status)', file=None if line else sys.stderr)
            if not line:
                return 1
    elif sys.argv[1:2] == ['--changed'] and len(sys.argv) == 3:
        print('\n'.join(changed_specs(sys.argv[2])))
    elif sys.argv[1:2] == ['--full-spec-hashes'] and len(sys.argv) == 3:
        _TOOLS = os.path.abspath(sys.argv[2])
        sys.path.insert(0, os.path.join(_TOOLS, 'checks'))
        sys.argv = ['renderready_native.py']
        import renderready_native as rn
        print(''.join(f'{k:08X},{full_hash(rn.SPECS[k])}\n' for k in sorted(rn.SPECS)), end='')
    elif sys.argv[1:2] == ['--spec-runs'] and len(sys.argv) == 3:
        sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[2]), 'checks'))
        sys.argv = ['renderready_native.py']
        import renderready_native as rn
        for k, sp in sorted(rn.SPECS.items()):
            snap = sp.get('snap') if isinstance(sp.get('snap'), dict) else {}
            runs = ({sp.get('at', k)} | set(sp.get('inline', ())) | set(snap.get('inline', ()))) - {k}
            if runs:
                print(f'{k:08X},' + ' '.join(f'{b:08X}' for b in sorted(runs)))
    elif sys.argv[1:2] == ['--stale']:
        rows, specs, same = [r for r in read(path) if r['seeds'] in REPLAY], spec_hashes(), same_rows(rust=True)   # also with PROVED_NEEDS_RUST=0
        ok = current(rows, checker_hash(), specs, bare=())   # its proof lines only: a re-run cannot give a row its reason
        when, other = {}, set()
        for r in rows:
            when[r['address']] = min(when.get(r['address'], r['date']), r['date'])
            if not same(r['address'], r['commit']):
                other.add(r['address'])
        stale = sorted((a for a in specs if a not in ok or a in other), key=lambda a: (a in ok, a in when, when.get(a, ''), a))
        print('\n'.join(stale[:int(sys.argv[2])]))
    else:
        print(__doc__)
        return 2


def selftest():
    import contextlib, shutil, tempfile
    _rows = [dict(zip(FIELDS, l.split(','))) for l in (
        '82000010,1,2000,pass,c,s,x,1', '82000010,11-26,125,pass,c,s,x,1',   # proven
        '82000020,1,2000,pass,c,s,x,1', '82000020,11-26,125,pass,old,s,x,1',  # a seed line from an old checker
        '82000030,1,10,pass,c,s,x,1', '82000030,11-26,125,pass,c,s,x,1',     # seed 1 on 10 cases only
        '82000040,1,2000,pass,c,s,x,1', '82000040,11-26,125,fail,c,s,x,1',   # seeds 11-26 failed
        '82000050,1,2000,pass,c,t,x,1', '82000050,11-26,125,pass,c,t,x,1',   # its spec changed since
        'crew.py,check,0,pass,c,,x,1')]                                      # a named check's line: no row
    _specs, yes = {a: 's' for a in ('82000010', '82000020', '82000030', '82000040', '82000050')}, lambda a, c: True
    assert current(_rows, 'c', _specs, bare={}, same=yes, equiv='') == {'82000010'}
    assert current(_rows, 'c', _specs, bare={'82000010': 'arg_always'}, same=yes, equiv='') == set()   # a narrowing key has no reason (audit 3 M5)
    # functions.csv: a proof under a table the harness now reads differently (fn_table) no longer counts
    assert current(_rows, 'c', _specs, bare={}, same=lambda a, c: a != '82000010', equiv='') == set()
    try:
        current(_rows, 'c', _specs, {}, yes)   # by position: refused (checker audit 4, the two PRs' merge)
        raise AssertionError('current() took bare / same by position')
    except TypeError:
        pass
    # fn_table: a start added anywhere (a call through a pointer to it no longer faults, checker audit 4 M1) or a size
    # changed (the row's own, an sc_also callee's, the code's end) changes it; the other columns and the order do not
    k0 = fn_table('address,size,status\n82000010,8,ported\n82000040,4,stub\n')
    assert fn_table('address,size,status\n82000040,4,checked\n82000010,8,x\n') == k0
    for rows in ('82000000,4\n82000010,8\n82000040,4\n', '82000010,12\n82000040,4\n', '82000010,8\n82000040,8\n'):
        assert fn_table('address,size\n' + rows) != k0, rows
    t = tempfile.mkdtemp(prefix='provedtest')
    try:
        # checker_hash: a spec file's exec line in the harness leaves it as it was; any other line moves it
        os.makedirs(os.path.join(t, 'checks'))
        def h(src):
            open(os.path.join(t, 'checks', 'renderready_native.py'), 'w', encoding='utf-8').write(src)
            return checker_hash(t)
        line = "exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'renderready_specs_%s.py')).read())\n"
        h0 = h('x = 1\n')
        assert h('x = 1\n' + line % 'new') == h0 and h(line % 'a' + 'x = 1\n' + line % 'b') == h0
        for other in ("exec(open('renderready_specs_new.py').read())\n", (line % 'x').replace('renderready_specs_', 'harness_'),
                      'x = 2\n', line % 'new' + 'y = 1\n'):
            assert h('x = 1\n' + other) != h0, other
        os.remove(os.path.join(t, 'checks', 'renderready_native.py'))
        # checker audit 5 H1: the runners' own Rust is in it; an arm, a `mod` line or a fn main doesn't reach is not
        run_ = os.path.join(t, 'r', RUNNER)
        os.makedirs(os.path.dirname(run_))
        def rh(src):
            open(run_, 'w', encoding='utf-8').write(src)
            return shared_rust(os.path.join(t, 'r'))
        body = 'mod a;\nfn main() {\n    serve();\n}\nfn serve() {\n    show(1)\n}\nfn show(v: u32) -> u32 { v }\nfn spare() {}\n'
        arm = 'fn arms(a: u32) -> u32 {\n    match a {\n        0x82000010 => %d,\n        _ => 0,\n    }\n}\n'
        r0 = rh(body + arm % 1)
        assert r0.startswith(SHARED_RUST[1] + ' none')
        os.makedirs(os.path.dirname(os.path.join(t, 'r', SHARED_RUST[1])))
        open(os.path.join(t, 'r', SHARED_RUST[1]), 'w', encoding='utf-8').write('pub fn native() {}\n')
        r0 = rh(body + arm % 1)
        assert r0 == 'fn main() { serve(); }\nfn serve() { show(1) }\nfn show(v: u32) -> u32 { v }', r0
        assert rh('mod b;\n' + body.replace('fn spare() {}', 'fn spare() { 2; }') + arm % 2 + '// a note\n') == r0
        assert rh(body.replace('{ v }', '{ v + 0 }') + arm % 1) != r0                     # how a result is shown
        # checker_equiv.csv: old -> c and older -> old count under c; c -> new does not make new count under c
        eq = os.path.join(t, 'equiv.csv')
        ok_line = 'cccccccccccc,dddddddddddd,4969,an opt-in mode off by default'
        open(eq, 'w', encoding='utf-8').write('old_hash,new_hash,pr,reason\nold,c,1,x\nolder,old,2,x\nc,new,3,x\n')
        assert accepted('c', eq) == {'c', 'old', 'older'} and accepted('new', eq) == {'new', 'c', 'old', 'older'}
        assert current(_rows, 'c', _specs, bare={}, same=yes, equiv=eq) == {'82000010', '82000020'}
        for body, bad in ((ok_line, None), ('old,new,pr,reason\n' + ok_line, 'first line'),
                          ('cccccccccccc,cccccccccccc,1,off by default here', 'two different'),
                          ('cccccccccccc,dddddddddddd,1,off by default, here', 'double quotes'),
                          ('cccccccccccc,dddddddddddd,1,"off by default, here"', None),
                          ('cccccccccccc,dddddddddddd,PR,off by default here', 'pr must'),
                          ('cccccccccccc,dddddddddddd,#7,safe', 'reason'),
                          (ok_line + '\n' + ok_line, 'repeats')):
            open(eq, 'w', encoding='utf-8').write(body if body.startswith('old,') else 'old_hash,new_hash,pr,reason\n' + body + '\n')
            e = equiv_errors(eq)
            assert (not e) if bad is None else (len(e) == 1 and bad in e[0]), (body, e)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    # stable (M6): spec text is exec'd, as the harness does; each change below must change the spec's data
    def spec_data(src):
        ns = {}
        exec('import functools\nK = 1\ndef h3(): return K\ndef h2(): return h3()\ndef h1(): return h2()\n'
             'def f(a, b): return a + b\n' + src, ns)
        return full_hash(ns['s'])
    base = "s = {'build': lambda: h1(), 'deep': [[[[[[[[1]]]]]]]], 'p': functools.partial(f, 1), 'b': bytes(9)}"
    assert spec_data(base) == spec_data(base)
    # a function that reads __file__ hashes the same from any folder; its own code and constants still count
    where = base + "\n__file__ = %r\ndef g(): return (__file__, %d)\ns['w'] = g"
    assert spec_data(where % ('/a/x.py', 1)) == spec_data(where % ('/b/c/x.py', 1)) != spec_data(where % ('/a/x.py', 2))
    # SPECS (#4896): a lookup by an argument hashes none of the table; one by a named address hashes that entry only
    tab = base + "\nSPECS = {1: s, 2: {'v': 2}, 3: {'v': 3}}\ndef look(a): return SPECS[a]\ns['l'] = lambda: look(1)"
    assert spec_data(tab) == spec_data(tab + "\nSPECS[2]['v'] = 9") == spec_data(tab + "\nSPECS[4] = {}")
    two = tab + "\ndef two(): return SPECS[2]['v']\ns['t'] = two"
    assert spec_data(two) == spec_data(two + "\nSPECS[3]['v'] = 9") != spec_data(two + "\nSPECS[2]['v'] = 9")
    for new in ("K = 2",                                                       # a helper's helper's helper's global
                "s['deep'][0][0][0][0][0][0][0][0] = 2",                       # data 9 levels down
                "def f(a, b): return a - b\ns['p'] = functools.partial(f, 1)",  # a partial's function's code
                "s['b'] = bytes(8) + b'1'"):
        assert spec_data(base) != spec_data(base + '\n' + new), new
    loop = []
    loop.append(loop)
    assert stable(loop) == ('list', ('<cycle>',))
    t = tempfile.mkdtemp(prefix='provedtest')
    try:
        # merge (H2): a future date, a commit main doesn't hold (and no stamp line), no date: dropped
        p, f = os.path.join(t, 'proved.csv'), os.path.join(t, 'run.csv')
        good, now = 'a' * 40, datetime.datetime(2026, 12, 7, 12, 0, tzinfo=datetime.timezone.utc)
        open(f, 'w', encoding='utf-8').write('\n'.join((
            f'82000010,1,2000,fail,c,s,{good[:10]},2026-12-07T11:00:00Z',       # the real result
            f'82000010,1,2000,pass,c,s,{good[:10]},9999-01-01T00:00:00Z',       # typed, dated ahead
            f'82000010,1,2000,pass,c,s,bbbbbbbbbb,2026-12-07T11:30:00Z',        # typed, a commit main lacks
            f'82000010,1,2000,pass,c,s,unknown,2026-12-07T11:30:00Z',
            f'82000010,1,2000,pass,c,s,{good[:10]},soon',
            f'82000020,1,2000,pass,c,s,{good[:12]},2026-12-07T12:05:00Z',        # 5 min ahead: clock skew, kept
            f'crew.py,check,0,pass,h,,{good[:10]},2026-12-07T11:00:00Z',
            # checker audit 4 M6: a gate's lines, from its own merge commit, with its stamp line: kept under main's
            # commit with that Rust and fn_table; a gate whose Rust main never got (main moved): dropped
            '82000030,1,2000,fail,c,s,cccccccccc,2026-12-07T11:00:00Z', 'cccccccccc,111111111111,222222222222',
            '82000040,1,2000,pass,c,s,dddddddddd,2026-12-07T11:00:00Z', 'dddddddddd,333333333333,222222222222')) + '\n')
        # a line already in proved.csv from a commit this checkout's main lacks (its origin/main is behind): kept
        open(p, 'w', encoding='utf-8').write(','.join(FIELDS) + '\n82000050,1,2000,pass,c,s,eeeeeeeeee,2026-12-07T10:00:00Z\n')
        land = lambda rust, fns: good if (rust, fns) == ('111111111111', '222222222222') else None
        with contextlib.redirect_stdout(io.StringIO()) as said:
            merge(p, [f], {good[:10]: good}, now, landed=land)
        got = [(r['address'], r['result'], r['commit']) for r in read(p)]
        assert got == [('82000010', 'fail', good[:10]), ('82000020', 'pass', good[:12]), ('82000030', 'fail', good[:10]),
                       ('82000050', 'pass', 'eeeeeeeeee'), ('crew.py', 'pass', good[:10])], got
        drops = [l for l in said.getvalue().splitlines() if l.startswith('dropped (')]   # every dropped line is printed
        assert len(drops) == 5 and sum('82000040' in l and 'gate commit' in l for l in drops) == 1, drops
        with contextlib.redirect_stdout(io.StringIO()) as said:
            merge(p, [], {good[:10]: good}, now, prune=True)   # --prune: proved.csv's own lines are filtered too
        assert '82000050' not in {r['address'] for r in read(p)} and 'dropped (a commit' in said.getvalue()
        # checker audit 4 L5: a commit field that is not 10 to 40 hex digits never reaches git
        real = subprocess.run
        try:
            def no_git(cmd, **kw):
                raise AssertionError(f'git was handed {cmd}')
            subprocess.run = no_git
            for c in ('--output=x', '-h', 'unknown', 'abc', 'A' * 10, 'a' * 41, 'aaaaaaaaaa;x', ''):
                assert rust_stamp(c, t) is None, c
        finally:
            subprocess.run = real
        # checker audit 4 M7 (audit 3 H1) in a made-up repo: a proof counts while the row's OWN Rust is its commit's
        g = os.path.join(t, 'repo')
        src, fcsv, runner = os.path.join(g, 'rust', 'crates', 'gta4-data', 'src'), os.path.join(g, FCSV), os.path.join(g, RUNNER)
        for q in (src, os.path.dirname(fcsv), os.path.dirname(runner)):
            os.makedirs(q)
        port, port2, shared = (os.path.join(src, n) for n in ('half.rs', 'twice.rs', 'mem.rs'))
        def git(*a):
            return subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false',
                                   *a], cwd=g, capture_output=True, text=True, check=True).stdout.strip()
        def write(path, text):
            open(path, 'w', encoding='utf-8', newline='\n').write(text)
        def commit(path, text):
            write(path, text)
            git('add', '-A'); git('commit', '-q', '-m', 'x')
            return git('rev-parse', '--short=10', 'HEAD')
        git('init', '-q')
        for q in RUST[1:]:   # rust_stamp names every RUST path
            q = os.path.join(g, q + ('/x' if q.endswith('vendor') else ''))
            os.makedirs(os.path.dirname(q), exist_ok=True); open(q, 'w').write('x')
        A, B, C = '82000010', '82000020', '82000030'   # A: a file and an arm; B: a table line and a shared arm; C: that arm only
        half = '/// 0x82000010\npub fn half(n: u32) -> u32 { n %s }\n'
        arm_ = 'fn run(a: u32) -> u32 {\n    match a {\n        0x82000010 => gta4_data::half::half(1),\n        0x82000020 | 0x82000030 => {\n            twice(%d)\n        }\n        _ => 0,\n    }\n}\n'
        write(port, half % '/ 2')
        write(port2, "pub const T: (u32, u32) = (0x8200_0020, 2);   // the tables' spelling\n")
        write(shared, 'pub fn rd(a: u32) -> u32 { a }\n')
        write(os.path.join(src, 'lib.rs'), 'pub mod half;\npub mod twice;\npub mod mem;\n')
        write(runner, arm_ % 1)
        c1 = commit(fcsv, 'address,size\n82000010,8\n')
        assert set(arms(arm_ % 1)) == {A, B, C} and arms(arm_ % 1)[B] == arms(arm_ % 1)[C] != arms(arm_ % 2)[B]
        assert port_files('HEAD', g) == {A: {'rust/crates/gta4-data/src/half.rs'}, B: {'rust/crates/gta4-data/src/twice.rs'}}
        same_rows = functools.partial(globals()['same_rows'], runs={})   # no specs here (spec_runs)
        s = same_rows(g)
        assert s(A, c1) and s(B, c1) and s(C, c1) and stamp(g) == f'{c1},{rust_stamp(c1, g)},{fn_table(open(fcsv).read())}'
        assert not s('82000040', c1)                                                     # no Rust of its own found: not proven
        assert not s(A, '--output=x')                                                    # L5: refused, not run
        open(port, 'a', encoding='utf-8', newline='\n').write('// edited, not committed\n')
        assert not same_rows(g)(A, c1) and not same_rows(g)(B, c1) and stamp(g) is None  # Rust git doesn't hold: no row
        c2 = commit(port, half % '>> 1')                                                 # A's port changed after its proof
        s = same_rows(g)
        assert not s(A, c1) and s(A, c2) and s(B, c1) and s(C, c1)                       # A only: B and C keep theirs
        assert same_rows(g, rust=False)(A, c1)                                           # PROVED_NEEDS_RUST=0
        assert landed(rust_stamp(c2, g), fn_table(open(fcsv).read()), 'HEAD', g)[:10] == c2   # a gate's stamp finds c2
        assert landed(rust_stamp(c1, g), fn_table(open(fcsv).read()), 'HEAD', g)[:10] == c1
        assert landed('0' * 12, fn_table(open(fcsv).read()), 'HEAD', g) is None
        c3 = commit(os.path.join(g, 'README.md'), 'not Rust\n')                         # a change outside RUST: still proven
        assert same_rows(g)(A, c2) and not same_rows(g)(A, c1)
        c4 = commit(port, half % '/ 2')                                                  # A's port back as it was at c1
        assert same_rows(g)(A, c1) and not same_rows(g)(A, c2)
        c5 = commit(shared, 'pub fn rd(a: u32) -> u32 { a + 0 }\n')                     # shared Rust no row's check runs
        assert same_rows(g)(A, c1) and same_rows(g)(B, c1)
        c6 = commit(runner, arm_ % 2)                                                    # B and C's runner arm changed
        s = same_rows(g)
        assert s(A, c1) and not s(B, c1) and not s(C, c1) and s(B, c6) and s(C, c6)
        c7 = commit(port2, 'pub const T: u32 = 2;\n')                                    # B's file no longer cites it: it did at c6
        s = same_rows(g)
        assert not s(B, c6) and s(B, c7) and s(A, c6) and s(C, c6)
        # 12-08 own_code: a file citing two rows; the other row's item changes: A keeps; a same-file helper A names: A loses
        both = '/// 0x82000010\npub fn half(n: u32) -> u32 { k(n) }\nfn k(n: u32) -> u32 { n / %d }\n/// 0x82000040\npub fn other() -> u32 { %d }\n'
        c9 = commit(port, both % (2, 1))
        c10 = commit(port, both % (2, 5))                                                # 0x82000040's item only
        assert same_rows(g)(A, c9)
        c11 = commit(port, both % (3, 5))                                                # k, which A's item calls
        assert not same_rows(g)(A, c10) and same_rows(g)(A, c11)
        c8 = commit(os.path.join(g, RUST[3]), 'y')                                       # Cargo.lock (the dependencies): every row
        s = same_rows(g)
        assert not s(A, c7) and not s(C, c7) and s(A, c8)
        # checker audit 5 H1: shared Rust a row's check runs, in another file: A's port calls rd (mem.rs) at c12
        c12 = commit(port, '/// 0x82000010\npub fn half(n: u32) -> u32 { crate::mem::rd(n) / 2 }\n')
        c13 = commit(shared, '// a comment\npub fn rd(a: u32) -> u32 {\n    a + 0\n}\n')   # comments and blank space only
        s = same_rows(g)
        assert s(A, c12) and s(B, c12) and s(C, c12)
        c14 = commit(shared, 'pub fn rd(a: u32) -> u32 { a + 1 }\n')                    # rd changed: A's proof goes
        s = same_rows(g)
        assert not s(A, c12) and not s(A, c13) and s(A, c14) and s(B, c12) and s(C, c12)
        assert not same_rows(g, runs={C: [A]})(C, c12)                                    # C's spec runs A's port
        assert same_rows(g).edited(c12) == {A} and same_rows(g).edited(c14) == set()      # the gate's side: rd's callers
        assert same_rows(g, runs={C: [A]}).edited(c12) == {A, C}
        assert same_rows(g, rust=False)(A, c12)
        # checker audit 5 M5: a built runner and its stamp (--runner-stamp, in the checkout that built it)
        rb = os.path.join(t, 'runner.bin')
        open(rb, 'wb').write(b'built')
        os.utime(rb, (1, 1))                                                             # older than this checkout's Rust
        assert stamp_runner(rb, g) is None and not runner_fresh(rb, g)                   # so not built from it
        os.utime(rb)
        assert stamp_runner(rb, g) and runner_fresh(rb, g)
        os.utime(rb, (1, 1))                                                             # a checkout made after the build
        assert runner_fresh(rb, g)                                                       # the stamp holds, not file times
        open(rb, 'ab').write(b'!')                                                       # rebuilt or swapped since its stamp
        assert not runner_fresh(rb, g)
        os.utime(rb)
        assert stamp_runner(rb, g) and runner_fresh(rb, g)
        commit(shared, 'pub fn rd(a: u32) -> u32 { a + 2 }\n')                          # the checkout's Rust moved on
        assert not runner_fresh(rb, g)
        os.remove(rb + '.rust'); os.utime(rb)
        assert runner_fresh(rb, g)                                                       # no stamp: file times, as before
        write(shared, '// not committed\n')
        assert stamp_runner(rb, g) is None and not os.path.exists(rb + '.rust')
        git('checkout', '--', '.')
        commit(shared, 'pub fn rd(a: u32) -> u32 { a + 1 }\n')                         # rd as at c14 again (M5 above moved it)
        # checker audit 5 M1: a named check's line hash. k.py's example calls half (A's port), which calls mem::rd;
        # n.py runs no example (the whole Rust tree)
        exd, ckd = os.path.join(g, 'rust', 'crates', 'gta4-data', 'examples'), os.path.join(g, 'tools', 'xbox360-re', 'checks')
        os.makedirs(exd, exist_ok=True); os.makedirs(ckd)
        write(os.path.join(ckd, 'k.py'), "CMD = ['cargo', 'run', '--example', 'k_cases']\n")
        write(os.path.join(ckd, 'n.py'), "print('no example')\n")
        commit(os.path.join(exd, 'k_cases.rs'), 'fn main() {\n    println!("{}", gta4_data::half::half(4));\n}\n')
        P = {(A, 'k.py'), (B, 'k.py'), (A, 'n.py')}
        h1 = check_specs(P, g)
        assert set(h1) == P and len(set(h1.values())) == 3, h1
        # a `git archive` copy of the same commit (precheck.sh audits one): no .git, no git call, the same hashes
        import tarfile
        ar = os.path.join(t, 'archive')
        tarfile.open(fileobj=io.BytesIO(subprocess.run(['git', 'archive', 'HEAD'], cwd=g, capture_output=True, check=True).stdout)).extractall(ar)
        assert not os.path.exists(os.path.join(ar, '.git')) and check_specs(P, ar) == h1
        commit(shared, 'pub fn rd(a: u32) -> u32 {\n    a + 1\n}\n')                   # blank space only: k's the same
        h = check_specs(P, g)
        assert h[(A, 'k.py')] == h1[(A, 'k.py')] and h[(B, 'k.py')] == h1[(B, 'k.py')] and h[(A, 'n.py')] != h1[(A, 'n.py')]
        commit(shared, 'pub fn rd(a: u32) -> u32 { a + 2 }\n')                         # rd, which k reaches: every line moves
        h2 = check_specs(P, g)
        assert all(h2[p] != h1[p] for p in P), (h1, h2)
        commit(port2, 'pub const T: u32 = 3;\n')                                         # Rust k does not reach: n's line only
        h3 = check_specs(P, g)
        assert h3[(A, 'k.py')] == h2[(A, 'k.py')] and h3[(B, 'k.py')] == h2[(B, 'k.py')] and h3[(A, 'n.py')] != h2[(A, 'n.py')]
        commit(os.path.join(exd, 'k_cases.rs'), 'fn main() {\n    println!("{}", gta4_data::half::half(5));\n}\n')   # the example
        h4 = check_specs(P, g)
        assert h4[(A, 'k.py')] != h3[(A, 'k.py')] and h4[(A, 'n.py')] != h3[(A, 'n.py')]
        commit(os.path.join(ckd, 'k.py'), "CMD = ['cargo', 'run', '-q', '--example', 'k_cases']\n")   # the check
        h5 = check_specs(P, g)
        assert h5[(A, 'k.py')] != h4[(A, 'k.py')] and h5[(A, 'n.py')] == h4[(A, 'n.py')]
        commit(fcsv, 'address,size\n82000010,12\n')                                    # functions.csv's sizes: every line
        h6 = check_specs(P, g)
        assert all(h6[p] != h5[p] for p in P)
        open(shared, 'a', encoding='utf-8', newline='\n').write('// not committed\n')
        assert check_specs(P, g) == {}                                                   # Rust git doesn't hold: no line counts
        git('checkout', '-q', '--', shared)
        assert check_specs(P, g) == h6
        # the same lines whatever spelling the root comes in (`F:/x`, `F:\x`, `.`): k.py now imports zz.py, a module
        # that sorts after checks/ in one spelling and before it in another
        write(os.path.join(g, 'tools', 'xbox360-re', 'zz.py'), 'Z = 1\n')
        write(os.path.join(ckd, 'k.py'), "import zz\nCMD = ['cargo', 'run', '-q', '--example', 'k_cases']\n")
        h7, here = check_specs(P, g), os.getcwd()
        assert h7[(A, 'k.py')] != h6[(A, 'k.py')] and check_specs(P, g.replace('\\', '/')) == h7
        os.chdir(g)
        try:
            assert check_specs(P, '.') == h7
        finally:
            os.chdir(here)
        # the writer (check_proofs.py, run from the PR's own tree by a gate): an edit moves every line, a comment none
        wr = os.path.join(g, 'tools', 'xbox360-re', 'check_proofs.py')
        write(wr, 'V = 1\n')
        h8 = check_specs(P, g)
        assert all(h8[p] != h7[p] for p in P)
        write(wr, '# a comment\nV = 1\n')
        assert check_specs(P, g) == h8
        write(wr, 'V = 2\n')
        assert all(v != h8[p] for p, v in check_specs(P, g).items())
        # own_code on its own: the cut, a //! head, a cite outside any item, brackets that don't balance
        t1 = '//! file head\nuse x::y;\n/// 0x82000010\n#[inline]\nfn a() -> [u8; 2] { [1, 2] }\nconst S: &str = "}{";\nfn b() { a(); }\n// 0x82000020\n'
        assert items(t1)[1:3] == ['\n/// 0x82000010\n#[inline]\nfn a() -> [u8; 2] { [1, 2] }', '\nconst S: &str = "}{";']
        assert own_code(A, t1) == (('\n/// 0x82000010\n#[inline]\nfn a() -> [u8; 2] { [1, 2] }',), (), ())
        assert own_code(B, t1) == ('file', t1) and own_code(A, '//! 0x82000010\n' + t1)[0] == 'file'
        assert own_code(A, t1 + '}')[0] == 'file' and own_code(A, t1.replace('fn b() { a(); }', "fn b<'a>(c: char) -> char { 'x' }")) == own_code(A, t1)
        # a lookup table: A's arm, not B's; A's place in the list, not the list; a helper A's arm names
        tb = ('#[rustfmt::skip]\npub const HAS: &[u32] = &[0x82000010, 0x82000020];\n'
              'pub fn run(a: u32) -> u32 {\n    match a {\n        0x82000010 => one(),\n        0x82000020 => %s,\n        _ => 0,\n    }\n}\n'
              'fn one() -> u32 { %d }\n')
        assert own_code(A, tb % ('two()', 1)) == own_code(A, tb % ('three()', 1)) != own_code(A, tb % ('two()', 2))
        assert own_code(B, tb % ('two()', 1)) != own_code(B, tb % ('three()', 1))
        assert own_code(A, (tb % ('two()', 1)).replace('0x82000020]', '0x82000020, 0x82000030]')) == own_code(A, tb % ('two()', 1))
        assert own_code(A, (tb % ('two()', 1)).replace('0x82000010, 0x82000020]', '0x82000020]')) != own_code(A, tb % ('two()', 1))
        # an impl: A's method and what it calls in the file, not B's method; a doc on the impl: the whole impl
        im = 'impl S {\n    /// 0x82000010\n    fn a(&self) -> u32 { self.k() }\n    fn k(&self) -> u32 { %d }\n    /// 0x82000020\n    fn b(&self) -> u32 { %d }\n}\n'
        assert own_code(A, im % (1, 2)) == own_code(A, im % (1, 5)) != own_code(A, im % (3, 2))
        di = '/// 0x82000010\nimpl S {\n    fn a() {}\n    fn b() -> u32 { %d }\n}\n'
        assert own_code(A, di % 1) != own_code(A, di % 2)
        # an arm inside another arm: the outer arm's rows own it whole (its shared code too); a later arm doesn't
        nt = ('pub fn run(a: u32) -> u32 {\n    match a {\n        0x82000010 | 0x82000020 => {\n            let k = %d;\n'
              '            match a {\n                0x82000010 => k,\n                _ => 0,\n            }\n        }\n'
              '        0x82000030 => %d,\n    }\n}\n')
        assert own_code(A, nt % (1, 3)) != own_code(A, nt % (2, 3)) and own_code(B, nt % (1, 3)) != own_code(B, nt % (2, 3))
        assert own_code(C, nt % (1, 3)) == own_code(C, nt % (2, 3)) != own_code(C, nt % (1, 4))
        assert own_code(A, nt % (1, 3)) == own_code(A, nt % (1, 4))
        assert [len(x) for x in _arms(nt % (1, 3))[A]] == [len(x) for x in _arms(nt % (1, 3))[A]] and len(_arms(nt % (1, 3))[A]) == 2
        # checker audit 4 L3: a listed file without its `checker` column fails; so does a column on a file not listed
        idx = os.path.join(t, 'idx'); os.makedirs(idx)
        open(os.path.join(idx, 'covrr.csv'), 'w').write('address,ran,result,fns,own,checker,spec\n')
        open(os.path.join(idx, 'mutation_flat.csv'), 'w').write('address,result,killed,mutants,faulted,equivalent,note\n')
        assert column_errors(idx, hashed=('covrr.csv',)) == [] and column_errors(idx, proof=False, hashed=()) == []
        e = column_errors(idx, hashed=('covrr.csv', 'mutation_flat.csv'))
        assert len(e) == 1 and e[0].startswith('mutation_flat.csv: has no `checker` column'), e
        e = column_errors(idx, hashed=())
        assert len(e) == 1 and e[0].startswith('covrr.csv: has a `checker` column'), e
        os.remove(os.path.join(idx, 'covrr.csv'))                                        # the file gone: its column is gone
        assert len(column_errors(idx, hashed=('covrr.csv',))) == 1
        # check_hash (M1): the check, a module it imports, the example it names; a change to any of them shows
        tools = os.path.join(t, 'tools', 'xbox360-re')
        ex = os.path.join(t, 'rust', 'crates', 'gta4-data', 'examples')
        os.makedirs(os.path.join(tools, 'checks')); os.makedirs(ex)
        chk, helper, rs = os.path.join(tools, 'checks', 'c.py'), os.path.join(tools, 'helper.py'), os.path.join(ex, 'c_cases.rs')
        rs2 = os.path.join(ex, 'c_list.rs')
        open(chk, 'w').write("import os\nfrom helper import x  # the shared part\nCMD = 'cargo run --example c_cases'\n"
                             "CMD2 = ['cargo', 'run', '--example', 'c_list']  # for example the list style\n")
        open(rs2, 'w').write('fn main() {}\n')
        open(helper, 'w').write('x = 1\n')
        open(rs, 'w').write('fn main() {}\n')
        h0 = check_hash(chk, tools)
        open(chk, 'a').write('# a comment only\n')
        assert check_hash(chk, tools) == h0, 'a comment changed the check hash'
        for q, s in ((helper, 'x = 2\n'), (rs, 'fn main() { }\n'), (rs2, 'fn main() { }\n')):   # rs2: audit 4 M2
            old = open(q).read(); open(q, 'w').write(s)
            assert check_hash(chk, tools) != h0, q
            open(q, 'w').write(old)
        assert check_hash(chk, tools) == h0
        # check_verdicts (checker audit 5 M1): a current pass is for the row, a current fail or timeout against it; a
        # notrun line, a line under another checker or spec hash, and a replay line say nothing
        L = lambda a, c, res, ck='cur', sp='k': {'address': a, 'seeds': CHECK + c, 'result': res, 'checker': ck, 'spec': sp}
        now = {(a, c): 'k' for a in ('82000010', '82000020', '82000030') for c in ('c.py', 'd.py')}
        v = check_verdicts([L('82000010', 'c.py', 'pass'), L('82000010', 'd.py', 'notrun'), L('82000020', 'c.py', 'pass'),
                            L('82000020', 'd.py', 'timeout'), L('82000030', 'c.py', 'pass', 'old'), L('82000030', 'd.py', 'pass', sp='x'),
                            {'address': '82000030', 'seeds': '1', 'result': 'pass', 'checker': 'cur', 'spec': 'k'}], {'cur'}, now)
        assert v == {'82000010': ({'c.py'}, set()), '82000020': ({'c.py'}, {'d.py'})}, v
        assert check_pairs([L('82000010', 'c.py', 'pass'), {'address': '82000030', 'seeds': '1'}]) == {('82000010', 'c.py')}
        # sync_failing (audit 5 M13): a failing proof line gets a failing.csv line; one that passes again loses its
        # AUTO line; hand lines stay
        pc, fc = os.path.join(t, 'p.csv'), os.path.join(t, 'f.csv')
        open(pc, 'w').write(','.join(FIELDS) + '\n' + '\n'.join((
            '82000010,1,2000,pass,c,s,x,1', '82000010,11-26,125,fail,c,s,x,1', '82000020,1,2000,fail,c,s,x,1',
            '82000030,1,2000,pass,c,s,x,1', '82000040,1,2000,pass,c,s,x,1', '82000050,1,2000,fail,c,s,x,1')) + '\n')
        open(fc, 'w').write('address,result\n82000040,"partial port: half"\n82000030,proved.csv: its replay fails on seed 1\n'
                            '82000050,"8/9 cases match"\n')
        assert sync_failing(pc, fc) == (2, 1)
        assert open(fc).read() == ('address,result\n82000040,"partial port: half"\n82000050,"8/9 cases match"\n'
                                   '82000010,proved.csv: SEEDS 11-26 FAILED\n82000020,proved.csv: its replay fails on seed 1\n')
        assert sync_failing(pc, fc) == (0, 0)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    print('proved.py self-test: ok')


if __name__ == '__main__':
    sys.exit(main() if len(sys.argv) > 1 else selftest())
