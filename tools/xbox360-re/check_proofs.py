#!/usr/bin/env python3
"""check_proofs.py: proof lines for the hand-written named checks (checker audit 5 M1).

A row with no RR spec was drawn proven when coverage.csv said strong and a check file named it (checks_scan.py), with
nothing to say the check had ever passed, on which code or under which checker. This runs named checks as the gate runs
them (pcgate.sh's chk step) and writes, for each function a check names, one line for proved.py merge:

    <row>,check:<check file>,<runs that ran its code>,<pass|fail|timeout|notrun>,<checker hash>,<spec>,<commit>,<date>

pass: every run of the check that ran the row's code (its ppcrun coverage, PPCRUN_COVERAGE, holds an instruction of
the row) exited 0; fail / timeout: one of them did not; notrun: no run reached the row's code (a check that needs an
argument the gate does not give, a helper module, an address it only stubs). spec is proved.check_specs' hash (the
check, the Rust its examples reach, the row's own Rust, the build, functions.csv's starts and sizes, this file), so an
edit to any of those makes the line stale: a PR's edit to this file writes lines main never takes, until main has it. The file ends with proved.py --stamp's line, so a gate's lines land as replay lines do.

Lines come only from runs here, never from a typed exit code (checker audit 5 M5 / M7), and only:
 - from a checkout whose tools/ and rust/ git holds as at HEAD (no edits, nothing untracked);
 - with the gate's settings: RR_TOPUP=10, RR_FAULTS=1, a 2400 s limit per python run, and none of the knobs a check
   or the tools read (every os.environ name their source reads, all RR_*, PPCRUN_*, PYTHON*), so CASES_CMD, RUST_DIR,
   EST_BIN, SEED and the like cannot point a run at other code or fewer cases. The examples run by cargo from this
   checkout (built first: `build`).
How a check runs (pcgate.sh's chk): nav*.py with the game's xex and navmeshes.img; cutparse.py and template_load.py with
the folder the host keeps for them beside the game (DATA; exit 2 when it has none); one that takes an address once per
address on its `# Checks:` lines, less those failing.csv lists (the gate's "gap"); any other with no arguments.

usage: python3 check_proofs.py build [--root R] [check.py ...]      the cargo build their runs need (one queued build job)
       python3 check_proofs.py run [--root R] <out> [check.py ...]  run them (CHECK_JOBS at once, default 6), lines to <out>,
                                                                    logs to <out>.d/
       python3 check_proofs.py gate <out> <check>                   one check as the gate runs it (cwd: the gate's tree): its
                                                                    output on stdout, its exit code, its lines to <out>
       python3 check_proofs.py                                      the self-test
With no checks named: every check that names a functions.csv row with no RR spec and a coverage.csv line (GTA4_IMAGE
needed). Then, from a
clean main checkout: python3 proved.py merge <out> (proved.csv), and a function index regen.
ponytail: the row "ran" when any instruction of its functions.csv range ran in a run of the check; a check that runs a
row only as a callee of the function it compares still credits it (coverage per compared call: checker audit 5 M16).
"""
import bisect, concurrent.futures as cf, csv, datetime, os, re, shutil, signal, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import proved            # noqa: E402
from checks_scan import scan   # noqa: E402

LIMIT = 2400   # seconds per python run, as pcgate.sh's chk
IDX = 'rust/docs/function-index'
KEEP = {'GTA4_IMAGE', 'GTA4_GAME', 'GTA4_UPDATE', 'NM_TASKREC', 'PATH', 'HOME', 'USERPROFILE', 'TEMP', 'TMP', 'TMPDIR',
        'SYSTEMROOT', 'LOCALAPPDATA', 'APPDATA', 'CARGO_TARGET_DIR', 'CARGO_HOME', 'RUSTUP_HOME', 'CARGO_BUILD_JOBS'}
READS = re.compile(r'''(?:environ(?:\.get)?\s*[(\[]\s*|getenv\s*\(\s*)['"]([A-Za-z_]\w*)['"]|['"]([A-Za-z_]\w*)['"]\s+(?:not\s+)?in\s+os\.environ''')


def checks_dir(root):
    return os.path.join(root, 'tools', 'xbox360-re', 'checks')


def is_check(name):
    """A check file (not a spec file, a test, the harness)."""
    return name.endswith('.py') and not name.startswith(('test_', 'renderready_specs', '__')) and name != 'renderready_native.py'


def knobs(root):
    """Every environment name a check or a tools/xbox360-re module reads, less KEEP."""
    out = set()
    for d in (checks_dir(root), os.path.dirname(checks_dir(root))):
        for f in os.listdir(d):
            if f.endswith('.py'):
                out |= {a or b for a, b in READS.findall(open(os.path.join(d, f), encoding='utf-8', errors='replace').read())}
    return out - KEEP


def gate_env(root, base=None):
    """The environment a proof run gets: the caller's, less every knob (knobs, RR_*, PPCRUN_*, PYTHON*), with the gate's
    RR_TOPUP=10 and RR_FAULTS=1."""
    drop = knobs(root)
    env = {k: v for k, v in (os.environ if base is None else base).items()
           if k.upper() not in drop and k not in drop and not k.upper().startswith(('RR_', 'PPCRUN_', 'PYTHON'))}
    return {**env, 'RR_TOPUP': '10', 'RR_FAULTS': '1'}


# Checks that read game files a gate host takes out once (the game's own stay out of the repo): {check: (its folder
# under <data>/checkdata, <data> the folder holding the game folder (GTA4_GAME), how the folder is made)}. pcgate.sh's
# and runchk.sh's chk steps give the same folders.
DATA = {'cutparse.py': ('cuts', 'cutparse_cases dump <game> <data>/checkdata/cuts'),
        'template_load.py': ('shaders', 'template_dump extract <game>/default.xex <game>/common.rpf <data>/checkdata/shaders')}


def runs(root, name, game=None):
    """How the gate runs a check: [argument lists], and a note when it runs none."""
    body = open(os.path.join(checks_dir(root), name), encoding='utf-8', errors='replace').read()
    g = os.environ.get('GTA4_GAME', '') if game is None else game
    if name.startswith('nav'):
        return [[f'{g}/default.xex', f'{g}/xbox360/data/cdimages/navmeshes.img']], ''
    if name in DATA:   # a host without the folder says so (exit 2), never runs the check on something else
        d = os.path.join(os.path.dirname(os.path.normpath(g)), 'checkdata', DATA[name][0]) if g else ''
        return ([[d]], '') if d and os.path.isdir(d) else ([], f'needs {d or "GTA4_GAME"}: made once per gate host by {DATA[name][1]}')
    if re.search(r"add_argument\(.(address|addr).", body):
        ads = sorted({x[2:].upper() for l in body.splitlines() if l.startswith('# Checks:') for x in re.findall(r'0x8[0-9A-Fa-f]{7}', l)})
        known = {l[:8].upper() for l in open(os.path.join(root, IDX, 'failing.csv'), encoding='utf-8')}
        if not ads:
            return [], 'needs an address and lists none on a # Checks: line'
        return [[a] for a in ads if a not in known], ' '.join(f'{a}: gap (listed in failing.csv), not run' for a in ads if a in known)
    return [[]], ''


def run_one(root, name, args, env, cov, log):
    """One python run of a check with its coverage kept in cov: its exit code (124 when the limit ran out; the whole
    process tree is stopped)."""
    os.makedirs(cov, exist_ok=True)
    with open(log, 'a', encoding='utf-8') as lg:
        lg.write(f'== {name} {" ".join(args)}\n'); lg.flush()
        p = subprocess.Popen([sys.executable, os.path.join('tools', 'xbox360-re', 'checks', name), *args], cwd=root,
                             env={**env, 'PPCRUN_COVERAGE': cov}, stdout=lg, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             **({'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt' else {'start_new_session': True}))
        try:
            return p.wait(LIMIT)
        except subprocess.TimeoutExpired:
            if os.name == 'nt':
                subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], capture_output=True)
            else:
                os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            lg.write(f'{name}: stopped after {LIMIT} s\n')
            return 124


def ran(cov):
    """The sorted instruction addresses a run's coverage folder holds."""
    pcs = set()
    for f in os.listdir(cov) if os.path.isdir(cov) else ():
        for l in open(os.path.join(cov, f), encoding='utf-8', errors='replace'):
            if len(l) >= 8:
                try:
                    pcs.add(int(l[:8], 16))
                except ValueError:
                    pass
    return sorted(pcs)


def verdicts(rows, results, sizes):
    """{row: (runs that ran its code, result)} from results [(exit code, sorted pcs)], sizes {row: size}."""
    out = {}
    for a in rows:
        lo, hi = int(a, 16), int(a, 16) + max(sizes.get(a, 4), 4)
        hit = [rc for rc, pcs in results if bisect.bisect_left(pcs, lo) < bisect.bisect_left(pcs, hi)]
        out[a] = (len(hit), 'notrun' if not hit else 'pass' if not any(hit) else 'timeout' if 124 in hit else 'fail')
    return out


def clean(root):
    """'' when git holds tools/ and rust/ (and functions.csv) as at HEAD, else why not."""
    r = subprocess.run(['git', 'status', '--porcelain', '--', 'tools', 'rust'], cwd=root, capture_output=True, text=True)
    return 'git status failed' if r.returncode else ('tools/ or rust/ differs from HEAD: ' + r.stdout.split('\n')[0]) if r.stdout.strip() else ''


def named(root):
    """{check file: the functions.csv rows it names} (checks_scan.py), check files only."""
    starts = {l[:8].upper() for l in open(os.path.join(root, IDX, 'functions.csv'), encoding='utf-8')}
    out = {}
    for a, fs in scan(checks_dir(root))[0].items():
        for f in fs:
            if is_check(f) and '%08X' % a in starts:
                out.setdefault(f, set()).add('%08X' % a)
    return out


def default_checks(root, names):
    """The checks that name a row with no RR spec and a coverage.csv line (the rows this rule can draw strong)."""
    specs = proved.spec_hashes(os.path.join(root, 'tools', 'xbox360-re'))
    with open(os.path.join(root, IDX, 'coverage.csv'), encoding='utf-8') as f:
        cov = {r['address'].upper() for r in csv.DictReader(f)}
    return sorted(c for c, rs in names.items() if any(a not in specs and a in cov for a in rs))


def sizes_of(root):
    with open(os.path.join(root, IDX, 'functions.csv'), encoding='utf-8') as f:
        return {r['address'].upper(): int(r['size'] or 4) for r in csv.DictReader(f)}


def check_lines(root, name, rows, results, sizes, ck, commit, now):
    v = verdicts(sorted(rows), results, sizes)
    spec = proved.check_specs({(a, name) for a in v}, root)
    return [f'{a},{proved.CHECK}{name},{n},{res},{ck},{spec[(a, name)]},{commit},{now}' for a, (n, res) in sorted(v.items())]


def do_check(root, name, env, work, log):
    """Run one check as the gate does: (exit code as the gate scores it, [(exit code, pcs)] per run, note)."""
    args, note = runs(root, name)
    results, rc = [], 0 if args or not note.startswith('needs') else 2
    for i, a in enumerate(args):
        cov = os.path.join(work, f'cov{i}')
        r = run_one(root, name, a, env, cov, log)
        results.append((r, ran(cov)))
        rc = r or rc
    return rc, results, note


def stamp_and_head(root):
    st = proved.stamp(root)
    commit = subprocess.run(['git', 'rev-parse', '--short=10', 'HEAD'], cwd=root, capture_output=True, text=True).stdout.strip()
    return st, commit


def main():
    a = sys.argv[1:]
    root = proved.ROOT
    if '--root' in a:
        i = a.index('--root'); root = os.path.abspath(a[i + 1]); del a[i:i + 2]
    if not a:
        return selftest()
    if a[0] == 'gate' and len(a) == 3:   # one check, in the gate's own tree (cwd)
        root = os.getcwd()
        out, name = a[1], a[2] if a[2].endswith('.py') else a[2] + '.py'
        work = tempfile.mkdtemp(prefix='chkproof')
        try:
            log = os.path.join(work, 'log')
            rc, results, note = do_check(root, name, gate_env(root), work, log)
            sys.stdout.write(open(log, encoding='utf-8', errors='replace').read() if os.path.exists(log) else '')
            if note:
                print(note)
            why = clean(root)
            st, commit = stamp_and_head(root)
            if why or not st:
                print(f'{name}: no proof lines ({why or "no stamp"})')
            else:
                lines = check_lines(root, name, named(root).get(name, ()), results, sizes_of(root), proved.checker_hash(os.path.join(root, 'tools', 'xbox360-re')),
                                    commit, datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
                with open(out, 'w', encoding='utf-8', newline='\n') as f:
                    f.write(''.join(l + '\n' for l in lines) + st + '\n')
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return rc
    if a[0] in ('build', 'run'):
        names = named(root)
        out = a[1] if a[0] == 'run' else None
        want = [c if c.endswith('.py') else c + '.py' for c in a[2 if out else 1:]] or default_checks(root, names)
        if a[0] == 'build':
            return build(root, want)
        why = clean(root)
        st, commit = stamp_and_head(root)
        if why or not st:
            print(f'no proof lines: {why or "no stamp (proved.py --stamp)"}')
            return 1
        env, sizes = gate_env(root), sizes_of(root)
        ck = proved.checker_hash(os.path.join(root, 'tools', 'xbox360-re'))
        logs = out + '.d'
        os.makedirs(logs, exist_ok=True)
        jobs = int(os.environ.get('CHECK_JOBS') or 6)

        def one(c):
            work = tempfile.mkdtemp(prefix='chkproof')
            try:
                rc, results, note = do_check(root, c, env, work, os.path.join(logs, c[:-3] + '.log'))
                return c, rc, results, note
            finally:
                shutil.rmtree(work, ignore_errors=True)
        # slowest first (pcgate.sh's chkdur.txt order, when the file is there)
        dur = {}
        p = os.path.join(os.path.dirname(root), 'chkdur.txt')
        for l in (open(p, encoding='utf-8') if os.path.exists(p) else ()):
            x = l.split()
            if len(x) == 2 and x[1].isdigit():
                dur[x[0] + '.py'] = int(x[1])
        want.sort(key=lambda c: -dur.get(c, 900))
        done = {}
        with cf.ThreadPoolExecutor(jobs) as pool:
            for c, rc, results, note in pool.map(one, want):
                done[c] = (rc, results, note)
                print(f'{c} exit={rc} runs={len(results)}{" " + note if note else ""}', flush=True)
        now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        pairs = {(r, c) for c in done for r in names.get(c, ())}
        spec = proved.check_specs(pairs, root)
        lines = []
        for c, (rc, results, note) in sorted(done.items()):
            for r, (n, res) in sorted(verdicts(sorted(names.get(c, ())), results, sizes).items()):
                lines.append(f'{r},{proved.CHECK}{c},{n},{res},{ck},{spec[(r, c)]},{commit},{now}')
        with open(out, 'w', encoding='utf-8', newline='\n') as f:
            f.write(''.join(l + '\n' for l in lines) + st + '\n')
        print(f'{out}: {len(lines)} lines from {len(done)} checks')
        return 0
    print(__doc__)
    return 2


def build(root, want):
    """cargo build of every example the checks run (release, by crate), and gta4-data's lib tests when a check runs
    `cargo test` (gangcars.py)."""
    tools = os.path.join(root, 'tools', 'xbox360-re')
    by = {}
    test = False
    for c in want:
        files, exs = proved.check_files(os.path.join(tools, 'checks', c), tools)
        test |= any("'cargo', 'test'" in open(f, encoding='utf-8').read() for f in files)
        for e, rs in exs.items():
            crate = os.path.relpath(rs[0], os.path.join(root, 'rust', 'crates')).split(os.sep)[0]
            by.setdefault(crate, set()).add(e)
    rust, rc = os.path.join(root, 'rust'), 0
    for crate, es in sorted(by.items()):
        cmd = ['cargo', 'build', '-q', '--release', '-p', crate] + [x for e in sorted(es) for x in ('--example', e)]
        print(' '.join(cmd), flush=True)
        rc = subprocess.run(cmd, cwd=rust).returncode or rc
    if test:
        rc = subprocess.run(['cargo', 'test', '--no-run', '-q', '-p', 'gta4-data', '--lib'], cwd=rust).returncode or rc
    return rc


def selftest():
    # verdicts: a run reaches the row when an instruction of its range ran; pass needs every such run at 0
    res = [(0, [0x82000000, 0x82000010]), (1, [0x82000104]), (124, [0x82000204])]
    v = verdicts(['82000000', '82000100', '82000200', '82000300'], res, {'82000000': 8, '82000100': 8, '82000200': 8, '82000300': 8})
    assert v == {'82000000': (1, 'pass'), '82000100': (1, 'fail'), '82000200': (1, 'timeout'), '82000300': (0, 'notrun')}, v
    assert verdicts(['82000000'], [(0, [0x82000000]), (2, [0x82000004])], {'82000000': 8}) == {'82000000': (2, 'fail')}
    assert verdicts(['82000000'], [(0, [0x82000008])], {'82000000': 8}) == {'82000000': (0, 'notrun')}   # just past its end
    # the environment: a knob a check reads, RR_* and PYTHON* go; the gate's two settings are set
    t = tempfile.mkdtemp(prefix='chkproofs')
    try:
        ck = os.path.join(t, 'tools', 'xbox360-re', 'checks'); os.makedirs(ck)
        os.makedirs(os.path.join(t, IDX))
        open(os.path.join(t, IDX, 'failing.csv'), 'w').write('address,result\n82000020,x\n')
        open(os.path.join(ck, 'c.py'), 'w').write("import os\nX = os.environ.get('CASES_CMD')\nif 'SEED' in os.environ: pass\n")
        open(os.path.join(ck, 'navq.py'), 'w').write('')
        open(os.path.join(ck, 'one.py'), 'w').write("# Checks: 0x82000010, 0x82000020\np.add_argument('address')\n")
        open(os.path.join(ck, 'none.py'), 'w').write("p.add_argument('address')\n")
        e = gate_env(t, {'CASES_CMD': 'x', 'SEED': '1', 'RR_TOPUP': '3', 'RR_NO_STACK': '1', 'PYTHONPATH': 'x', 'GTA4_IMAGE': 'i', 'PATH': 'p'})
        assert e == {'GTA4_IMAGE': 'i', 'PATH': 'p', 'RR_TOPUP': '10', 'RR_FAULTS': '1'}, e
        assert runs(t, 'c.py') == ([[]], '') and len(runs(t, 'navq.py')[0][0]) == 2
        assert runs(t, 'one.py') == ([['82000010']], '82000020: gap (listed in failing.csv), not run')
        assert runs(t, 'none.py')[0] == [] and runs(t, 'none.py')[1].startswith('needs')
        # a check that reads a prepared folder: given it from beside the game folder, or exit 2 and a note without it
        open(os.path.join(ck, 'cutparse.py'), 'w').write('')
        game, cuts = os.path.join(t, 'data', 'game'), os.path.join(t, 'data', 'checkdata', 'cuts')
        assert runs(t, 'cutparse.py', game)[0] == [] and runs(t, 'cutparse.py', game)[1].startswith('needs ' + cuts)
        assert runs(t, 'cutparse.py', '')[0] == [] and runs(t, 'cutparse.py', '')[1].startswith('needs GTA4_GAME')
        os.makedirs(cuts)
        assert runs(t, 'cutparse.py', game) == ([[cuts]], '') and runs(t, 'cutparse.py', game + os.sep) == ([[cuts]], '')
    finally:
        shutil.rmtree(t, ignore_errors=True)
    print('check_proofs.py self-test: ok')


if __name__ == '__main__':
    sys.exit(main())
