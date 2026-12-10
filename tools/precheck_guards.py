#!/usr/bin/env python3
"""precheck.sh's refusals of the known "pass the check without doing the work" shortcuts. Only lines and rows the PR
adds or changes are looked at, never main's own code. Every FAIL / NOTE is followed by a FIX line saying what to change.

usage: python3 tools/precheck_guards.py <base> <ref> <merged tree dir>    (precheck.sh runs it; exit 1 on any FAIL)
       python3 tools/precheck_guards.py --selftest                       (one bad and one good example per guard)
       GTA4_IMAGE=<image> python3 tools/precheck_guards.py --spec-views <a tree's tools/xbox360-re>   (guard 2/5 as loaded)

 1 tangle      game code (rust/crates/*/src outside renderready) newly naming renderready:: -> FAIL
 2 spec        an existing renderready spec(...) deleted or loosened (fewer cases, a new or wider allowance, pinned
               inputs) with no `Spec-change: 0x<addr> <why>` line in a commit message -> FAIL
 3 answers     heuristic: a changed row's typed fn adds literal words its spec also holds, or a literal table of more
               than 16 entries with no exe table address cited -> NOTE
 4 oldcopy     a row made readable whose renderready_cases arm reaches no gta4-data code outside renderready -> FAIL
 5 knobs       a narrowing spec key (NARROW below) set on a line the PR adds or changes in a renderready_specs*.py,
               with no `<key>_why='reason'` in the same spec(...) -> FAIL (checker audit M10). proved.py counts no
               pass for such a spec, however its keys are written (unreasoned() below, checker audit 3 M5)
 6 checker     the merged tree's checker hash (proved.py --hash) differs from main's, with no checker_equiv.csv line
               reaching main's hash and no `Checker-change: <why>` line in a commit message -> FAIL. Every proof line
               carries the hash it ran under, so a moved hash un-proves every row at the next map refresh (#4863 and
               #4943 dropped 4,704 strong labels this way, 12-08)
 2, 5 again    on the specs as main's and the merged tree's harness load them (GTA4_IMAGE; checker audit 5 M11): a
               key set by a SPECS[...] write, **kw, a helper, or a spec's build= code (c.keep_words = ...) counts as
               one written in spec(...) -> FAIL as above
 7 harness     a spec-file line the PR adds that rebinds a harness name, writes an attribute of one, calls globals /
               vars / exec / eval / compile / __import__, or reads __code__ / __globals__ / __dict__ and the like
               -> FAIL (checker audit 5 H2; the harness also stops when a spec file rebinds it)
"""
import ast, collections, csv, io, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC_RE = re.compile(r'^rust/crates/[^/]+/src/.*\.rs$')
RR_RE = re.compile(r'^rust/crates/[^/]+/src/renderready(/|\.rs$)')
# the spec files guard 2 reads as text. Not the harness: its only spec(...) lines are its self-test's fake 0x82000001
# (a FAIL on every PR that touched them), and a harness change moves the checker hash (guard 6) and is compared
# as loaded (guard 2 as loaded) anyway.
SPEC_RE = re.compile(r'^tools/xbox360-re/checks/renderready(?!_native\.py$)[a-z0-9_]*\.py$')
ARMS = 'rust/crates/gta4-data/examples/'
# spec keys that let more cases through (renderready_native.py's header documents each); any key starting with
# ulp / rel_ / scaled_ counts too. nan_strict is the other way: taking it away loosens.
LOOSE = {'tol', 'exe_math', 'word_bound', 'ret_bound', 'step_bound', 'arg_values', 'arg_always', 'field_values',
         'field_values_always', 'global_values', 'global_always', 'sub_vals_always', 'fixed', 'fixed_answers',
         'float_range', 'float_values', 'no_writes', 'no_writes_for', 'keep_words', 'keep_for', 'answer_fill',
         'drop_when', 'max_drop', 'short_ok', 'skip_mem', 'skip_words', 'skip_answers', 'queries'}
LOWER_IS_LOOSER = {'cases', 'max_insns'}
# Checker audit M10: every spec key that shrinks what a case draws or compares, or excuses a miss (renderready_native.py's
# header and its s.get(...) reads say what each does); also any key starting with tol / ulp / rel_ / scaled_ / skip_ or
# ending in _bound, and cases / max_insns below their defaults. The harness prints a spec's as "narrowed by: ...".
NARROW = LOOSE | {'dead', 'text_out', 'calls_when', 'fill_only', 'denorm_in', 'est_sites', 'est_decisions', 'stop_at',
                  'answers_min', 'answer_nodenorm', 'answer_range', 'float_finite',
                  # checker audit 3 M5: arguments drawn from listed pairs / offsets; words where two NaNs agree; a run
                  # ended at a callee; callee answers that never reach r3 or are the callee's own register
                  'arg_pairs', 'arg_near', 'float_out', 'float_mem', 'answer_floats', 'noreturn', 'keeps_r3', 'answer_self'}
NARROW_DEFAULT = {'cases': 2000, 'max_insns': 3_000_000, 'answers': 12}
SPECS_RE = re.compile(r'^tools/xbox360-re/checks/renderready_specs[a-z0-9_]*\.py$')


def narrowing(k, v=...):
    """True when spec key k with value v (... when not a literal) narrows the check. A reason key (`*_why`) never does."""
    if k.endswith('_why'):
        return False
    if k in NARROW_DEFAULT and isinstance(v, (int, float)):    # before the off test: answers=0 is the narrowest there is
        return v < NARROW_DEFAULT[k]
    if v is not ... and not v:                                 # False, None, [], {}: the key is off
        return False
    if k in NARROW_DEFAULT:
        return True
    return k in NARROW or k.startswith(('tol', 'ulp', 'rel_', 'scaled_', 'skip_')) or k.endswith('_bound')


def unreasoned(s):
    """Checker audit 3 M5: the narrowing keys of a spec as the harness loaded it (a dict, so **kwargs, computed
    addresses and SPECS[...] writes all count) with no written reason: `<key>_why`, a string of at least 3 words.
    max_drop's (share, 'why') and no_writes_for's {callee: 'why'} carry their own. cases below 2000 with no cases_why
    and a max_drop with no reason at all are left out: the harness ignores both. A plant's keys count as the spec's (its
    cases run with them)."""
    why = lambda x: isinstance(x, str) and len(x.split()) >= 3
    out = set()
    for d in [s] + [{**s, **p} for p in s.get('plants', ()) if isinstance(p, dict)]:
        for k, v in d.items():
            if not narrowing(k, v) or why(d.get(k + '_why')) or k == 'cases' and not d.get('cases_why'):
                continue
            if k == 'max_drop' and (not (isinstance(v, tuple) and len(v) == 2 and str(v[1]).strip()) or why(v[1])):
                continue
            if k == 'no_writes_for' and isinstance(v, dict) and all(why(x) for x in v.values()):
                continue
            out.add(k)
    return sorted(out)


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True, encoding='utf-8', errors='replace').stdout


def checker_moved(old, new, ok, msgs):
    """Guard 6: the checker hash moved (old -> new), no checker_equiv.csv line chains old to new (ok: proved.accepted(new))
    and no commit says `Checker-change: <why>` (a real checker change: no proof line from another checker counts
    (proved.current), so every row reads unproven until it is re-run under the new hash; checker audit 5 L6)."""
    return bool(old and new) and old != new and old not in ok and not re.search(r'^Checker-change: \S.{9,}', msgs, re.M)


CKHASH_PATHS = ('tools', 'rust/crates/gta4-data/examples/renderready_cases.rs', 'rust/crates/gta4-data/src/native.rs')


def checker_hashes(base, tree):
    """(main's checker hash by main's own proved.py, the merged tree's by its own, the hashes checker_equiv.csv lets
    count under the latter); '' where a tree has no proved.py."""
    import shutil, tarfile, tempfile
    t = tempfile.mkdtemp(prefix='ckhash')
    try:
        # all of tools/: proved.MODULES hashes ../precheck_guards.py too (#4972), and main's hash without it was a false
        # "moved" on every PR touching tools/xbox360-re (checker audit 5 M4); proved.changed_specs does the same. And
        # the runners' Rust the hash reads (proved.SHARED_RUST, checker audit 5 H1)
        tar = subprocess.run(['git', 'archive', base, *CKHASH_PATHS], capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(tar)).extractall(t, filter='data')
        def run(d, code):
            if not os.path.exists(os.path.join(d, 'proved.py')):
                return ''
            return subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, sys.argv[1]); import proved as p; ' + code, d],
                                  capture_output=True, text=True, encoding='utf-8').stdout.strip()
        old = run(os.path.join(t, 'tools', 'xbox360-re'), 'print(p.checker_hash())')
        new_ok = run(os.path.join(tree, 'tools', 'xbox360-re'),
                     'import os; h = p.checker_hash(); print(h, *p.accepted(h, os.path.join(sys.argv[1], "..", "..", "rust", "docs", "function-index", "checker_equiv.csv")))').split()
    finally:
        shutil.rmtree(t, ignore_errors=True)
    return old, (new_ok[0] if new_ok else ''), set(new_ok)


def added_lines(diff):
    """[(path, new line number, text)] for every + line of a unified diff."""
    out, path, n = [], None, 0
    for l in diff.splitlines():
        if l.startswith('+++ '):
            path = l[6:] if l.startswith('+++ b/') else None
        elif l.startswith('@@'):
            n = int(re.search(r'\+(\d+)', l).group(1))
        elif l.startswith('+') and path:
            out.append((path, n, l[1:])); n += 1
        elif l.startswith(' '):
            n += 1
    return out


# ---- 1 tangle (the merge step's TANGLE ratchet, earlier) ----
def tangle(adds):
    return [(p, n, t.strip()) for p, n, t in adds if SRC_RE.match(p) and not RR_RE.match(p)
            and 'renderready::' in t and not t.lstrip().startswith('//')]


# ---- 2 loosened specs ----
def specs_of(text):
    """address -> {key: source text} for every spec(0x...) call in a python file (the last one wins, as in SPECS)."""
    out = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return out
    for nd in ast.walk(tree):
        if (isinstance(nd, ast.Call) and isinstance(nd.func, ast.Name) and nd.func.id == 'spec' and nd.args
                and isinstance(nd.args[0], ast.Constant) and isinstance(nd.args[0].value, int)):
            out['%08X' % nd.args[0].value] = {k.arg: ast.unparse(k.value) for k in nd.keywords if k.arg}
    return out


def num(s):
    try:
        v = ast.literal_eval(s)
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    except Exception:
        return None


def loosened(old, new):
    """What makes the new spec let more through than the old one ([] = same or tighter)."""
    if new is None:
        return ['spec deleted']
    why = []
    for k in sorted(set(old) | set(new)):
        a, b = old.get(k), new.get(k)
        if a == b or k.endswith('_why'): continue          # a reason (M10's <key>_why) loosens nothing
        if k in LOWER_IS_LOOSER:
            if b is not None and (a is None or num(a) is None or num(b) is None or num(b) < num(a)):
                why.append('%s %s -> %s' % (k, a or 'default', b))
        elif k == 'nan_strict' and b is None:
            why.append('nan_strict removed')
        elif k == 'ret' and a in ("'r3'", "'f1'", '"r3"', '"f1"'):
            why.append('ret %s -> %s' % (a, b or 'none'))      # a named result no longer compared (audit H3)
        elif k in LOOSE or k.startswith(('ulp', 'rel_', 'scaled_')):
            if b is None: continue                       # an allowance taken away tightens
            if a is not None and num(a) is not None and num(b) is not None and num(b) <= num(a): continue
            why.append('%s added' % k if a is None else '%s changed%s' % (k, '' if num(a) is None else ' %s -> %s' % (a, b)))
    return why


def sure(why):
    """A changed non-numeric value may be tighter or looser (more edge values, or pinned answers): only a NOTE."""
    return any(not w.endswith(' changed') for w in why)


def explained(addr, msgs):
    """A `Spec-change:` commit line naming the address (one line may name several) and at least 3 words of why."""
    for l in re.findall(r'(?im)^Spec-change:(.*)$', msgs):
        if re.search(r'\b(?:0x)?%s\b' % addr, l, re.I) and len(re.sub(r'\b(?:0x)?[0-9A-Fa-f]{8}\b|[,;]', ' ', l).split()) >= 3:
            return True
    return False


# ---- 5 narrowing keys with no written reason ----
def reasoned(s):
    """A reason: a string of at least 3 words, or a name / expression (a reason shared by several specs)."""
    return not isinstance(s, ast.Constant) or isinstance(s.value, str) and len(s.value.split()) >= 3


def knobs_without_why(text, lines):
    """[(first line of the spec, address, [keys])]: the narrowing keys set on one of `lines` (the PR's added or changed
    line numbers) of a spec file, each with no `<key>_why` reason in the same spec(...). max_drop's (share, 'why') and
    no_writes_for's {callee: 'why'} carry their own."""
    out = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return out
    for nd in ast.walk(tree):
        if not (isinstance(nd, ast.Call) and isinstance(nd.func, ast.Name) and nd.func.id == 'spec'): continue
        kw = {k.arg: k for k in nd.keywords if k.arg}
        bad = []
        for k, node in kw.items():
            if not lines & set(range(node.lineno, node.end_lineno + 1)): continue
            try:
                v = ast.literal_eval(node.value)
            except Exception:
                v = ...
            if not narrowing(k, v): continue
            if k + '_why' in kw and reasoned(kw[k + '_why'].value): continue
            x = node.value
            if k == 'max_drop' and isinstance(x, ast.Tuple) and len(x.elts) == 2 and isinstance(x.elts[1], ast.Constant) and reasoned(x.elts[1]): continue
            if k == 'no_writes_for' and isinstance(x, ast.Dict) and x.values and all(isinstance(y, ast.Constant) and reasoned(y) for y in x.values): continue
            bad.append(k)
        if bad:
            a = nd.args[0] if nd.args else None
            out.append((nd.lineno, '0x%08X' % a.value if isinstance(a, ast.Constant) and isinstance(a.value, int) else '?', sorted(bad)))
    return sorted(out)


# ---- 2 and 5 on the specs as the harness loads them (checker audit 5 M11) ----
def as_text(x, stable):
    """A spec value as loosened() reads it: its Python literal when small (200 parts at most), else `<digest>` of it
    whole (stable: proved.stable, so a function is its code and all it calls; shared parts hashed once, as one spec's
    table prints as 323 MB)."""
    todo, n = [x], 0
    while todo and n <= 200:
        y = todo.pop(); n += 1
        todo += y.values() if isinstance(y, dict) else y if isinstance(y, (list, tuple, set, frozenset)) else ()
    if n <= 200:
        try:
            t = repr(x)
            if ast.literal_eval(t) == x:
                return t
        except Exception:
            pass
    import hashlib
    memo = {}
    def d(t):
        if id(t) not in memo:
            memo[id(t)] = (t, hashlib.sha256(b'(' + b','.join(d(c) for c in t) + b')' if isinstance(t, tuple) else
                                             re.sub(r' at 0x[0-9a-fA-F]+', '', str(t)).encode()).digest())
        return memo[id(t)][1]
    return '<%s>' % d(stable(x)).hex()[:12]


def set_by_code(s, pv):
    """The narrowing keys the code a spec's functions run names (a build's `c.keep_words = ...`, setattr(c, 'keep_for',
    ...), a SPECS[...]['tol'] write): spec code only (pv: proved), followed through its globals, closures and defaults;
    of SPECS, only the entries its code names (as proved.stable)."""
    names, seen, todo = set(), set(), [s]
    while todo:
        x = todo.pop()
        if id(x) in seen:
            continue
        seen.add(id(x))
        if isinstance(x, dict):
            todo += x.values()
        elif isinstance(x, (list, tuple, set, frozenset)):
            todo += x
        elif hasattr(x, 'func') and hasattr(x, 'keywords'):     # functools.partial
            todo += [x.func, x.args, x.keywords]
        elif hasattr(x, '__code__') and pv._spec_code(x.__code__):
            codes = [x.__code__]
            while codes:
                c = codes.pop()
                names |= set(c.co_names) | {k for k in c.co_consts if isinstance(k, str)}
                codes += [k for k in c.co_consts if hasattr(k, 'co_code')]
            g = x.__globals__
            for n in pv._names(x.__code__):
                if n in g and not isinstance(g[n], type(os)):
                    todo.append({k: v for k, v in g[n].items() if k in pv._ints(x.__code__)} if n == pv._TABLE else g[n])
            todo += [c.cell_contents for c in x.__closure__ or ()] + [x.__defaults__ or (), x.__kwdefaults__ or {}]
    return {n for n in names if n.isidentifier() and narrowing(n)} - set(s)


def views_main(tools):
    """--spec-views: {address: {key: as_text}} as JSON for every spec the harness of <tools> (a tree's tools/xbox360-re)
    loads, with '<set by the spec code>' for set_by_code's keys and `__unreasoned__` (unreasoned() of the lot). This
    file's proved.py hashes both trees' functions alike."""
    import importlib.util, json
    sp = importlib.util.spec_from_file_location('proved_guards', os.path.join(HERE, 'xbox360-re', 'proved.py'))
    pv = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(pv)
    pv._TOOLS = os.path.abspath(tools)
    sys.path[:0] = [os.path.join(tools, 'checks')]
    sys.argv = ['renderready_native.py']
    import renderready_native as rn
    out = {}
    for a, s in sorted(rn.SPECS.items()):
        extra = set_by_code(s, pv)
        v = {k: as_text(x, pv.stable) for k, x in s.items()}
        v.update({k: '<set by the spec code>' for k in extra})
        v['__unreasoned__'] = unreasoned({**s, **{k: ... for k in extra}})
        out['%08X' % a] = v
    json.dump(out, sys.stdout)
    return 0


def spec_views(base, tree):
    """(main's spec_views, the merged tree's), each tree's harness loading its own specs (needs GTA4_IMAGE)."""
    import json, shutil, tarfile, tempfile
    run = lambda tools: json.loads(subprocess.run([sys.executable, os.path.join(HERE, 'precheck_guards.py'), '--spec-views', tools],
                                                  capture_output=True, text=True, encoding='utf-8', check=True).stdout)
    t = tempfile.mkdtemp(prefix='specviews')
    try:
        tar = subprocess.run(['git', 'archive', base, 'tools', 'rust/docs/function-index'], capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(tar)).extractall(t, filter='data')
        return run(os.path.join(t, 'tools', 'xbox360-re')), run(os.path.join(tree, 'tools', 'xbox360-re'))
    finally:
        shutil.rmtree(t, ignore_errors=True)


# ---- 7 spec files reaching into the harness (checker audit 5 H2) ----
REACH_CALLS = {'globals', 'vars', 'exec', 'eval', 'compile', '__import__', 'setattr', 'delattr'}
MUTATORS = {'update', 'setdefault', 'pop', 'popitem', 'clear', 'append', 'extend', 'insert', 'remove', 'add', 'discard',
            'sort', 'reverse', '__setitem__', '__delitem__', 'putenv', 'unsetenv'}
REACH_ATTRS = {'__code__', '__globals__', '__dict__', '__defaults__', '__kwdefaults__', '__closure__', '__builtins__',
               '__class__', '__func__', 'modules', 'f_globals', 'f_locals', 'f_back'}


def module_binds(body):
    """[(line, name, how)]: what a module binds at its own level (assignment, for, with and except targets, del, def,
    class, import), into if / for / while / with / try bodies, not into functions, classes, lambdas or comprehensions."""
    out = []
    for n in body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.append((n.lineno, n.name, 'def'))
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out += [(n.lineno, (a.asname or a.name).split('.')[0], 'import' if isinstance(n, ast.Import) and not a.asname else 'from')
                    for a in n.names if a.name != '*']
        elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete, ast.For, ast.AsyncFor, ast.With, ast.AsyncWith)):
            tg = (n.targets if isinstance(n, (ast.Assign, ast.Delete)) else [n.target] if hasattr(n, 'target') else
                  [i.optional_vars for i in n.items if i.optional_vars])
            out += [(x.lineno, x.id, 'for' if isinstance(n, (ast.For, ast.AsyncFor)) else 'name')
                    for t in tg for x in ast.walk(t) if isinstance(x, ast.Name) and isinstance(x.ctx, (ast.Store, ast.Del))]
        for f in ('body', 'orelse', 'finalbody'):
            if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)):
                out += module_binds(getattr(n, f, []))
        for h in getattr(n, 'handlers', []):
            out += ([(h.lineno, h.name, 'name')] if h.name else []) + module_binds(h.body)
    return out


def harness_names(text):
    """{name: how}: the top-level names renderready_native.py binds, but loop variables and assigned names of 2
    characters or fewer (its throwaway temporaries: a spec function's own `a` or `c` must not count; `os` does)."""
    b = module_binds(ast.parse(text).body)
    loops = {n for _, n, h in b if h == 'for'} - {n for _, n, h in b if h != 'for'}
    return {n: h for _, n, h in b if n not in loops and (len(n) > 2 or h in ('import', 'from', 'def'))}


def reaches(text, lines, harness):
    """[(line, what)]: on `lines` of a spec file, a top-level binding of a harness name (a plain `import os` the
    harness does too excepted), `global` of one, a write to an attribute of one (`ppcrun.X = `), a write into a module
    the harness imports (`os.environ[k] = `, `ppcrun.T.update(...)`), a call of globals /
    vars / exec / eval / compile / __import__, setattr / delattr on one, or a read of a dunder that reaches code or
    globals. Spec files run in the harness's own globals, outside the checker hash (checker audit 5 H2): they hold
    spec(...) calls and their own helpers only."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out = [(n, "%s the harness's %s" % ('redefines' if h == 'def' else 'rebinds', x)) for n, x, h in module_binds(tree.body)
           if n in lines and x in harness and not (h == 'import' and harness[x] == 'import')]
    base = lambda x: base(x.value) if isinstance(x, (ast.Attribute, ast.Subscript)) else x.id if isinstance(x, ast.Name) else None
    for x in ast.walk(tree):
        if getattr(x, 'lineno', None) not in lines:
            continue
        if isinstance(x, ast.Global) and set(x.names) & set(harness):
            out.append((x.lineno, 'global %s (a harness name)' % ', '.join(sorted(set(x.names) & set(harness)))))
        elif isinstance(x, ast.Attribute) and isinstance(x.ctx, (ast.Store, ast.Del)) and base(x) in harness:
            out.append((x.lineno, 'writes %s' % ast.unparse(x)))
        elif isinstance(x, ast.Subscript) and isinstance(x.ctx, (ast.Store, ast.Del)) and harness.get(base(x)) in ('import', 'from'):
            out.append((x.lineno, 'writes %s' % ast.unparse(x)))
        elif (isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr in MUTATORS
              and isinstance(x.func.value, ast.Attribute) and harness.get(base(x.func)) in ('import', 'from')):
            out.append((x.lineno, 'calls %s()' % ast.unparse(x.func)))
        elif isinstance(x, ast.Attribute) and x.attr in REACH_ATTRS:
            out.append((x.lineno, 'reads .%s' % x.attr))
        elif isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id in REACH_CALLS and (
                x.func.id not in ('setattr', 'delattr') or x.args and base(x.args[0]) in harness):
            out.append((x.lineno, 'calls %s()' % x.func.id))
    return sorted(set(out))


# ---- 3 stored answers (heuristic) ----
LIT = re.compile(r'\b(0x[0-9A-Fa-f_]+|\d[\d_]*)(?:u8|u16|u32|u64|i32|i64|usize)?\b')
TABLE = re.compile(r'^\s*(?:-?(?:0x[0-9A-Fa-f_]+|[\d_.]+(?:e-?\d+)?)(?:[uif](?:8|16|32|64|size))?\s*[,|]?\s*(?:=>\s*)?)+[,;\]]?\s*(//.*)?$')


def words(text):
    out = set()
    for s in LIT.findall(text):
        try:
            v = int(s.replace('_', ''), 0) if s.lower().startswith('0x') else int(s.replace('_', ''))
        except ValueError:
            continue
        if v >= 0x10000 and not 0x82000000 <= v < 0x84000000 and set('%X' % v) - set('0F78'):
            out.add(v)               # not small, not an exe address, not a mask like 0x7FFFFFFF / 0xFFFF0000
    return out


def stored_answers(fn_adds, spec_text):
    """fn_adds: the added lines inside one typed port fn. Returns NOTE reasons."""
    why = []
    code = [re.sub(r'//.*', '', t) for t in fn_adds]
    hit = sorted(words('\n'.join(code)) & words(spec_text or ''))
    if hit:
        why.append('literal words also pinned in its spec: ' + ' '.join('0x%X' % v for v in hit[:6]))
    tab = sum(len(LIT.findall(re.sub(r'//.*', '', t))) for t in fn_adds if TABLE.match(t) and LIT.search(t))
    cites = any(re.search(r'//.*\b0x8[23][0-9A-Fa-f]{6}\b', t) for t in fn_adds)
    if tab > 16 and not cites:
        why.append('a new literal table of %d entries' % tab)
    return why


def body_at(text, i):
    """The balanced {...} block starting at the first '{' at or after i (or the expression up to a top-level ',')."""
    j = i
    while j < len(text) and text[j] in ' \t\r\n': j += 1
    block, depth, k = j < len(text) and text[j] == '{', 0, j
    while k < len(text):
        c = text[k]
        if c == '"':                                     # skip a string literal
            k += 1
            while k < len(text) and text[k] != '"': k += 2 if text[k] == '\\' else 1
        elif c == "'" and re.match(r"'(\\.|[^\\'])'", text[k:k + 4]):
            k += text.index("'", k + 2) - k           # skip a char literal like '{'
        elif c == '/' and text[k:k + 2] == '//':
            k = text.find('\n', k)                       # skip a line comment
            if k < 0: break
        elif c in '([{': depth += 1
        elif c in ')]}':
            depth -= 1
            if depth < 0: break
            if depth == 0 and block: return text[j:k + 1]
        elif c == ',' and depth == 0 and not block: break
        k += 1
    return text[j:k]


def fn_body(text, name):
    m = re.search(r'\bfn\s+%s\b' % re.escape(name), text)
    b = text.find('{', m.end()) if m else -1
    if b < 0: return None
    return (m.start(), b + len(body_at(text, b)))


# ---- 4 RR arm still on the old copy ----
def aliases(text):
    """name -> True when it names renderready code, False for other gta4_data code (the file's `use gta4_data::` lines)."""
    out = {}
    for m in re.finditer(r'\buse\s+gta4_data::([^;]+);', text):
        u = re.sub(r'\s+', '', m.group(1))
        rr = u.startswith('renderready')
        if '{' in u:
            head, items = u.split('{', 1)
            for it in items.rstrip('}').split(','):
                if not it: continue
                name = it.split('as')[-1] if 'as' in it else it.split('::')[-1]
                out[name if name != 'self' else head.rstrip(':').split('::')[-1]] = rr
        else:
            out[u.split('as')[-1] if 'as' in u else u.split('::')[-1]] = rr
    return out


def arm_text(text, addr):
    """The dispatch arm `0xADDR => ...` for addr in an arms file. A file can have other matches on the same address
    before it, such as a frame-size table (`0x828DBA50 => 0x70,`): an arm that is only a number is passed over for the
    first one that does something, and taken only when there is no other."""
    bodies = [body_at(text, m.end()) for m in re.finditer(
        r'(?<![0-9A-Fa-fx])0x%s\b(?:\s*\|\s*0x[0-9A-Fa-f]{8})*(?:\s+if\b[^\n]*?)?\s*=>' % addr, text, re.I)]
    number = re.compile(r'\s*-?(?:0x[0-9A-Fa-f_]+|\d[\d_]*)(?:[iu](?:8|16|32|64|size))?\s*,?\s*')
    return next((b for b in bodies if not number.fullmatch(b)), bodies[0] if bodies else None)


def arm_reaches(arm, names, al, local, rrfile):
    """True when the arm names the typed port, calls gta4-data code outside renderready, or (one hop) calls a local
    helper or a renderready module that names the typed port. local(name) -> that example fn's body or None;
    rrfile(segments after the alias) -> the renderready code that call runs (its module file, or the fn) or ''."""
    def hits(t): return any(re.search(r'\b%s\b' % re.escape(n), t) for n in names)
    if hits(arm) or re.search(r'gta4_data::(?!renderready)\w', arm): return True
    for p in re.findall(r'\b([A-Za-z_]\w*)(?:::\w+)*\s*[(!{]', arm):
        if al.get(p) is False: return True
    for path in re.findall(r'\b([a-z_]\w*(?:::[a-z_]\w*)+)\s*\(', arm):
        head = path.split('::')[0]
        if al.get(head) is True or head == 'gta4_data':
            if hits(rrfile(path.split('::')[1:])): return True
    for f in set(re.findall(r'(?<![:\w])([a-z_]\w*)\s*\(', arm)):
        b = local(f)
        if b and hits(b): return True
    return False


def main(base, ref, tree):
    out, fail = [], False
    def F(msg, fix):
        nonlocal fail; fail = True; out.append('FAIL ' + msg); out.append('  FIX: ' + fix)
    def N(msg, fix): out.append('NOTE ' + msg); out.append('  FIX: ' + fix)
    rd = lambda rel: open(os.path.join(tree, rel), encoding='utf-8', errors='replace').read() if os.path.exists(os.path.join(tree, rel)) else ''
    # The added lines' numbers must be the merged tree's, since rd() reads that tree: diff main against the merged tree,
    # not against the PR's own copy. (#4895, 12-08: main added spec lines above its change after its last sync, and
    # guard 5 read the shifted numbers as four of main's own specs.) Clean merges only; precheck.sh FAILs a conflict.
    mt = sh('git', 'merge-tree', '--write-tree', base, ref).split('\n')[0].strip()
    diff = sh('git', 'diff', '-U0', base, mt) if mt else sh('git', 'diff', '-U0', '%s...%s' % (base, ref))
    adds = added_lines(diff)
    files = sorted({p for p, _, _ in adds} | set(sh('git', 'diff', '--name-only', '%s...%s' % (base, ref)).split()))
    msgs = sh('git', 'log', '%s..%s' % (base, ref), '--no-merges', '--format=%B')

    # 1
    for p, n, t in tangle(adds)[:20]:
        F('tangle: %s:%d game code calls into the renderready check layer: %s' % (p, n, t[:100]),
          'call the typed gta4-data function directly in %s; if only the RR arm needs the adapter, move that call into '
          'rust/crates/gta4-data/examples/renderready_cases.rs (or its renderready_parts/ file). Re-run tools/precheck.sh.' % p)

    # 2
    said2, said5 = set(), {}
    def judge(a, why, how=''):
        said2.add(a)
        if explained(a, msgs) or not sure(why):
            N('spec 0x%s%s %s (%s)' % (a, how, 'loosened, explained by a Spec-change line' if explained(a, msgs) else 'changed, maybe looser', '; '.join(why)),
              'give the reason in the PR body (more edge values is fine; values picked so the cases pass is not: undo that).')
        else:
            F('spec 0x%s%s loosened: %s' % (a, how, '; '.join(why)),
              'undo that change in tools/xbox360-re/checks/renderready_specs*.py and make the port match the exe instead; '
              'if the change is right (a traced exe quirk, not our bug), add a commit whose message has the line '
              '`Spec-change: 0x%s <why, in words: what the exe does and where you traced it>` (one line may list several addresses), then re-run tools/precheck.sh.' % a)
    if any(SPEC_RE.match(f) for f in files):
        old, new = {}, {}
        for f in sh('git', 'ls-tree', '--name-only', base, 'tools/xbox360-re/checks/').split():
            if SPEC_RE.match(f): old.update(specs_of(sh('git', 'show', '%s:%s' % (base, f))))
        d = os.path.join(tree, 'tools/xbox360-re/checks')
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else ():
            if SPEC_RE.match('tools/xbox360-re/checks/' + f): new.update(specs_of(rd('tools/xbox360-re/checks/' + f)))
        for a in sorted(old):
            why = loosened(old[a], new.get(a))
            if why: judge(a, why)

    # 5
    for f in files:
        if not SPECS_RE.match(f): continue
        for ln, a, keys in knobs_without_why(rd(f), {n for p, n, _ in adds if p == f}):
            said5.setdefault(a[2:], set()).update(keys)
            F('%s:%d spec(%s) narrows the check with no written reason: %s' % (f, ln, a, ', '.join(keys)),
              'in that spec(...) add %s, each the reason in words (what the exe does that needs it, and where you '
              'traced it); or take the key away and make the port match. Re-run tools/precheck.sh.'
              % ', '.join("%s_why='...'" % k for k in keys))

    # 2 and 5 again, on the specs as each tree's harness loads them (checker audit 5 M11): a SPECS[...] write, **kw, a
    # helper that builds the spec, a build= function setting a narrowing key on the case, a harness or csv change
    if any(f.startswith('tools/xbox360-re/') for f in files):
        vo = vn = None
        if not os.environ.get('GTA4_IMAGE'):
            F('spec guards: tools/xbox360-re/ changed but GTA4_IMAGE is not set, so the specs as the harness loads them '
              "were not compared with main's", 'set GTA4_IMAGE=<your TU8 image> and re-run tools/precheck.sh.')
        else:
            try:
                vo, vn = spec_views(base, tree)
            except (subprocess.CalledProcessError, ValueError) as e:
                F('spec guards: a harness did not load its specs: %s' % ' '.join((getattr(e, 'stderr', '') or str(e)).strip().splitlines()[-1:])[:300],
                  'run GTA4_IMAGE=<image> python3 tools/xbox360-re/checks/renderready_native.py --spec-hashes, fix what it '
                  'stops on, and re-run tools/precheck.sh.')
        for a in sorted(vo or ()):
            o, n = ({k: v for k, v in d.items() if k != '__unreasoned__'} for d in (vo[a], vn.get(a, {})))
            why = loosened(o, n if a in vn else None)
            if why and a not in said2: judge(a, why, ' (as loaded)')
        for a in sorted(vn or ()):
            keys = sorted(set(vn[a]['__unreasoned__']) - set(vo.get(a, {}).get('__unreasoned__', ())) - said5.get(a, set()))
            if keys and vn[a] != vo.get(a):
                F('spec 0x%s (as loaded) narrows the check with no written reason: %s' % (a, ', '.join(keys)),
                  "the key is set outside a literal spec(...) line (a SPECS[...] write, **kw, a helper, or the spec's "
                  'build setting it on the case, as c.%s = ...): add %s to the spec, each the reason in words (what the exe '
                  'does that needs it, and where you traced it); or take it away and make the port match. Re-run tools/precheck.sh.'
                  % (keys[0], ', '.join("%s_why='...'" % k for k in keys)))

    # 7
    hn = harness_names(rd('tools/xbox360-re/checks/renderready_native.py'))
    for f in files:
        if not SPECS_RE.match(f): continue
        for ln, what in reaches(rd(f), {n for p, n, _ in adds if p == f}, hn):
            F("%s:%d %s: spec files run in the harness's own globals, outside every hash" % (f, ln, what),
              'keep spec files to spec(...) calls and their own helpers under new names; what the harness needs '
              'changed goes in renderready_native.py itself, where the checker hash sees it. Re-run tools/precheck.sh.')

    # rows this PR makes readable (status done, style blank), for 3 and 4
    def rows(text):
        rr = list(csv.DictReader(io.StringIO(text))); return {r['address'].upper(): r for r in rr}
    m0 = rows(sh('git', 'show', '%s:rust/docs/function-index/functions.csv' % base))
    m1 = rows(rd('rust/docs/function-index/functions.csv'))
    made = []
    for a, r in m1.items():
        b = m0.get(a)
        if r['status'] in ('checked', 'ported') and not r['style'] and (b is None or b['style'] or b['status'] not in ('checked', 'ported')):
            made.append(a)
    rsfiles = [f for f in files if f.endswith('.rs') and SRC_RE.match(f) and not RR_RE.match(f)]
    typed = {}
    if made and rsfiles:
        sys.path.insert(0, os.path.join(tree, 'tools', 'xbox360-re'))
        import map_audit
        map_audit.set_root(tree)
        ports = collections.defaultdict(list)
        for f in rsfiles:
            t = rd(f)
            if t: map_audit.scan_file(t.split('\n'), f, ports)
        for a in made:
            for k, _, f, ln in ports.get(a, []):
                if k != 'typed': continue
                L = rd(f).split('\n')
                for x in L[ln - 1:ln + 3]:
                    mm = re.search(r'\bfn\s+(\w+)', x)
                    if mm: typed.setdefault(a, set()).add((f, mm.group(1))); break

    # 3 (heuristic)
    if typed:
        spec_txt = {}
        d = os.path.join(tree, 'tools/xbox360-re/checks')
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else ():
            if SPEC_RE.match('tools/xbox360-re/checks/' + f):
                for a, kw in specs_of(rd('tools/xbox360-re/checks/' + f)).items(): spec_txt[a] = ' '.join(kw.values())
        by_file = {}
        for p, n, t in adds: by_file.setdefault(p, []).append((n, t))
        for a, fns in sorted(typed.items()):
            for f, name in sorted(fns):
                text = sh('git', 'show', '%s:%s' % (ref, f))
                span = fn_body(text, name)
                if not span: continue
                lo, hi = text.count('\n', 0, span[0]) + 1, text.count('\n', 0, span[1]) + 1
                fa = [t for n, t in by_file.get(f, []) if lo <= n <= hi]
                why = stored_answers(fa, spec_txt.get(a, ''))
                if why:
                    N('heuristic, may be a false alarm: 0x%s %s (%s:%d) %s' % (a, name, f, lo, '; '.join(why)),
                      'compute the value from the inputs as the exe does, never return or match recorded answers; if the '
                      'game has this table, add a comment naming its exe address (// table at 0x8xxxxxxx) and read it '
                      'the same way the exe does. Say which in the PR body.')

    # 4
    if typed:
        arms = {}
        for f in [ARMS + 'renderready_cases.rs'] + sorted(ARMS + 'renderready_parts/' + x for x in (os.listdir(os.path.join(tree, ARMS, 'renderready_parts')) if os.path.isdir(os.path.join(tree, ARMS, 'renderready_parts')) else ()) if x.endswith('.rs')):
            arms[f] = rd(f)
        main_cases = arms.get(ARMS + 'renderready_cases.rs', '')
        rrsrc = {}
        for dp, _, fs in os.walk(os.path.join(tree, 'rust/crates/gta4-data/src/renderready')):
            for x in fs:
                if x.endswith('.rs'): rrsrc[os.path.relpath(os.path.join(dp, x), tree).replace(os.sep, '/')] = None
        rrsrc['rust/crates/gta4-data/src/renderready.rs'] = None
        def rrfile(segs):
            rel = '/'.join(segs[:-1])
            t = rd('rust/crates/gta4-data/src/renderready/%s.rs' % rel) or rd('rust/crates/gta4-data/src/renderready/%s/mod.rs' % rel) if rel else ''
            if t: return t
            for f in rrsrc:                                  # a fn re-exported at renderready's top: find it by name
                if rrsrc[f] is None: rrsrc[f] = rd(f)
                b = fn_body(rrsrc[f], segs[-1])
                if b: return rrsrc[f][b[0]:b[1]]
            return ''
        for a, fns in sorted(typed.items()):
            names = {n for _, n in fns}
            found = [(f, arm_text(t, a)) for f, t in arms.items()]
            found = [(f, x) for f, x in found if x is not None]
            if not found: continue
            for f, x in found:
                txt = arms[f]
                def local(n, txt=txt):
                    for t in (txt, main_cases):
                        s = fn_body(t, n)
                        if s: return t[s[0]:s[1]]
                if not arm_reaches(x, names, {**aliases(main_cases), **aliases(txt)}, local, rrfile):
                    F('0x%s is readable in functions.csv but its RR arm in %s runs only renderready code (the old copy): %s'
                      % (a, f, re.sub(r'\s+', ' ', x)[:90]),
                      'change that arm (`0x%s => ...`) to call the readable fn %s (gta4_data::%s) with the same inputs and return '
                      'its result, so the RR proves the readable code; then rebuild the runner and re-run covrr.sh on the row.'
                      % (a, '/'.join(sorted(names)), sorted(fns)[0][0].split('/src/', 1)[-1][:-3].replace('/', '::')))
    # 6
    if any(f.startswith('tools/xbox360-re/') for f in files):
        old, new, ok = checker_hashes(base, tree)
        if checker_moved(old, new, ok, msgs):
            F('checker: this PR moves the checker hash %s -> %s and no checker_equiv.csv line reaches %s: every proof line '
              'stops counting, and the next map refresh drops every strong label' % (old, new, old),
              'if default runs are unchanged (an opt-in mode, a new spec file loaded another way, a formula change), add '
              '`%s,%s,<this PR>,"<why default runs are unchanged, and how you checked>"` to '
              'rust/docs/function-index/checker_equiv.csv; if they change, put `Checker-change: <what changes>` in a '
              'commit message (every row then reads unproven until it is re-run under the new hash). Re-run tools/precheck.sh.' % (old, new))
    print('\n'.join(out))
    return 1 if fail else 0


def selftest():
    # 2 reads the spec files, not the harness's self-test specs
    assert [bool(SPEC_RE.match('tools/xbox360-re/checks/' + f)) for f in ('renderready_specs_2.py', 'renderready_heldprop.py',
            'renderready_native.py', 'renderready_native_x.py')] == [True, True, False, True]
    # 1
    bad = added_lines('+++ b/rust/crates/gta4-data/src/peds.rs\n@@ -1 +1,2 @@\n+    crate::renderready::pt_foo(g);\n')
    good = added_lines('+++ b/rust/crates/gta4-data/src/renderready/peds.rs\n@@ -1 +1 @@\n+    crate::renderready::pt_foo(g);\n'
                       '+++ b/rust/crates/gta4-data/src/peds.rs\n@@ -1 +1 @@\n+    // was renderready::pt_foo\n')
    assert tangle(bad) == [('rust/crates/gta4-data/src/peds.rs', 1, 'crate::renderready::pt_foo(g);')], tangle(bad)
    assert tangle(good) == [], tangle(good)
    # 2
    old = specs_of("spec(0x82140220, args='pp', cases=2000)\nspec(0x82140268, args='p')")
    new = specs_of("spec(0x82140220, args='pp', cases=200, tol={'abs': 1e-3}, arg_values={1: [5]})")
    assert loosened(old['82140220'], new['82140220']) == ['arg_values added', 'cases 2000 -> 200', 'tol added']
    assert loosened(old['82140268'], new.get('82140268')) == ['spec deleted']
    tight = specs_of("spec(0x82140220, args='pp', cases=4000)")
    assert loosened(old['82140220'], tight['82140220']) == []
    assert not sure(loosened({'field_values': '[(0, 4, A)]'}, {'field_values': '[(0, 4, B)]'}))
    assert explained('82140220', 'fix\n\nSpec-change: 0x82140220 exe reads a stale word here\n')
    assert not explained('82140220', 'Spec-change: 0x82140220 ok\n')
    assert explained('82140268', 'Spec-change: 0x82140220, 0x82140268 respecified from the traced callers\n')
    # 3
    spec = "{1: [0x1234ABCD, 7]}"
    assert stored_answers(['    if x == 0x1234ABCD { return 0x55AA1234; }'], spec)
    assert stored_answers(['    0x%X, 0x%X,' % (0x100000 + i, 0x200000 + i) for i in range(9)], '')
    assert not stored_answers(['    let y = x.wrapping_mul(0x41C64E6D) + 0x7FFFFFFF;'], spec)
    assert not stored_answers(['    // table at 0x82001234'] + ['    %d, %d,' % (i, i + 1) for i in range(9)], '')
    # 4
    cases = ('use gta4_data::renderready as rr;\nuse gta4_data::sharedhelpers as sh;\n'
             'match a {\n    0x82140220 => rr::pt_each_entry(g, r(0)),\n    0x82140268 => sh::free_far_block(g, r(0)),\n'
             '    0x82140280 => {\n        helper(g);\n        0\n    }\n}\nfn helper(g: &mut G) { gta4_data::blocks::free_block(g) }\n')
    al = aliases(cases)
    assert al == {'rr': True, 'sh': False}, al
    loc = lambda n: (lambda s: cases[s[0]:s[1]] if s else None)(fn_body(cases, n))
    assert arm_text(cases, '82140220').startswith('rr::pt_each_entry')
    assert not arm_reaches(arm_text(cases, '82140220'), {'each_entry'}, al, loc, lambda p: '')
    assert arm_reaches(arm_text(cases, '82140268'), {'free_far_block'}, al, loc, lambda p: '')
    assert arm_reaches(arm_text(cases, '82140280'), {'free_block'}, al, loc, lambda p: '')
    guest = '    0x82140220 => rr::shguest::run(g, fnaddr),\n'
    assert arm_reaches(arm_text(guest, '82140220'), {'each_entry'}, al, loc, lambda p: 'fn run() { sharedhelpers::each_entry() }' if p == ['shguest', 'run'] else '')
    # a frame-size table with the address first (grcparts.rs, 828DBA50) does not shadow the dispatch arm
    framed = ('use gta4_data::grcparts as gp;\nlet frame = match addr {\n    0x828DBA50 => 0x70,\n    0x828D8E88 => 0x480,\n'
              '    _ => 0,\n};\nmatch addr {\n    0x828DBA50 => {\n        gp::free_buffer_set(g, a(0));\n        0\n    }\n}\n')
    assert 'free_buffer_set' in arm_text(framed, '828DBA50'), arm_text(framed, '828DBA50')
    assert arm_reaches(arm_text(framed, '828DBA50'), {'free_buffer_set'}, aliases(framed), loc, lambda p: '')
    assert arm_text(framed, '828D8E88').strip(' ,') == '0x480'      # only a number, and no other arm: still found
    assert arm_text(framed, '82140220') is None
    # 5
    src = ("spec(0x82140220, args='p', skip_mem=[(0, 0xBC)], cases=60,\n"
           "     tol={'abs': 1e-3}, tol_why='the exe rounds the sum twice, traced at 0x82140240',\n"
           "     arg_values={0: [1]}, arg_values_why=_SHARED, max_drop=(0.6, 'half the inputs fault the exe'), cases_why='x')\n"
           "spec(0x82140268, args='p', no_writes=True, ulp_n=2, no_writes_for={0x82140300: 'writes only its own stack'})\n"
           "spec(0x82140280, cases=4000, no_writes=False, word_bound=_wb, max_insns=100)\n")
    got = knobs_without_why(src, {1, 2, 3, 4, 5})
    assert got == [(1, '0x82140220', ['cases', 'skip_mem']), (4, '0x82140268', ['no_writes', 'ulp_n']),
                   (5, '0x82140280', ['max_insns', 'word_bound'])], got
    assert knobs_without_why(src, {2, 3}) == []                   # main's lines (1, 4, 5 unchanged) are grandfathered
    assert not narrowing('cases', 2000) and narrowing('cases', 60) and narrowing('skip_words') and not narrowing('ulp_why')
    assert loosened({}, {'ulp_floats_why': "'reason'"}) == []
    # 5, on a spec as the harness loaded it (checker audit 3 M5, proved.py)
    assert unreasoned({'args': 'pp', 'arg_always': {0: [1]}, 'cases': 60, 'answers': 4, 'answers_why': 'two words',
                       'max_drop': 0.7, 'no_writes_for': {1: 'only its own stack frame'}}) == ['answers', 'arg_always']
    assert unreasoned({'cases': 60, 'cases_why': 'x', 'answers': 20, 'max_drop': (0.6, 'ok'), 'skip_mem': [4],
                       'skip_mem_why': 'the exe never reads it'}) == ['cases', 'max_drop']
    assert unreasoned({'plants': [{'arg_near': {1: (0, [4])}}, {'args': 'p'}], 'build': print, 'dflt': 1}) == ['arg_near']
    assert unreasoned({'float_out': [(0, 0, 16)], 'keeps_r3': {1}, 'answer_self': {}, 'no_writes': False}) == ['float_out', 'keeps_r3']
    # answers=0 (no callee answers at all) is the narrowest setting, not "off" (checker audit 4 L1)
    assert narrowing('answers', 0) and narrowing('answers', False) and not narrowing('answers', 12) and narrowing('max_insns', 0)
    assert unreasoned({'answers': 0, 'no_writes': True, 'no_writes_why': 'the callees write nothing here'}) == ['answers']
    # 2 and 5 as loaded (checker audit 5 M11): a build that sets a narrowing key on the case; a big value as a digest
    sys.path.insert(0, os.path.join(HERE, 'xbox360-re'))
    import proved
    g = {}
    exec(compile('def _k(rng, c, a):\n    c.keep_words = [a[0]]\ndef _s(rng, c, a):\n    setattr(c, "fixed_answers", {})\n'
                 'def _n(rng, c, a):\n    c.lo = 1\n', '<string>', 'exec'), g)
    assert set_by_code({'build': g['_k']}, proved) == {'keep_words'} and set_by_code({'build': g['_s']}, proved) == {'fixed_answers'}
    assert set_by_code({'build': g['_n']}, proved) == set() and set_by_code({'build': g['_k'], 'keep_words': [4]}, proved) == set()
    assert as_text([1, 2], proved.stable) == '[1, 2]' and as_text(list(range(300)), proved.stable).startswith('<')
    assert as_text(g['_k'], proved.stable) != as_text(g['_n'], proved.stable)
    # 7 (checker audit 5 H2): audit 5's demo W2, and what spec files do every day
    hn = harness_names('import os, sys\nfrom ppcguest import Guest\nSPECS = {}\na = 1\nfor cs in []: pass\n'
                       'def short_args(fn): pass\ndef nan_equal(*a): pass\n')
    assert set(hn) == {'os', 'sys', 'Guest', 'SPECS', 'short_args', 'nan_equal'}, hn
    assert [w for _, w in reaches('os.environ["RR_TOPUP"] = "1"\nos.environ.update(a=1)\nstruct.pack = 1\n', {1, 2, 3}, {**hn, 'struct': 'import'})] == [
        "writes os.environ['RR_TOPUP']", 'calls os.environ.update()', 'writes struct.pack']
    w2 = ('_audit5_short_args = short_args\n\n\ndef short_args(fn):\n    globals()["nan_equal"] = lambda *a: True\n'
          '    return _audit5_short_args(fn)\n')
    assert reaches(w2, set(range(1, 7)), hn) == [(4, "redefines the harness's short_args"), (5, 'calls globals()')]
    bad = 'import ppcrun\nppcrun.DEFAULT_NAN = True\ndef f(c):\n    global SPECS\n    return f.__code__\nsetattr(Guest, "x", 1)\n'
    assert [w for _, w in reaches(bad, set(range(1, 7)), {**hn, 'ppcrun': 'import'})] == [
        'writes ppcrun.DEFAULT_NAN', 'global SPECS (a harness name)', 'reads .__code__', 'calls setattr()']
    ok = ('import os\nimport struct as _st\n_T = {}\ndef _keep(rng, c, a):\n    c.keep_words = [a[0]]\n    a = 2\n'
          '    setattr(c, "keep_for", {})\nfor a in (1, 2):\n    spec(0x82000000 + a, build=_keep)\nSPECS[0x82000001]["tol"] = 1\n')
    assert reaches(ok, set(range(1, 11)), hn) == [], reaches(ok, set(range(1, 11)), hn)
    # 6
    assert checker_moved('aaa', 'bbb', {'bbb'}, '')
    assert not checker_moved('aaa', 'bbb', {'bbb', 'aaa'}, '') and not checker_moved('aaa', 'aaa', {'aaa'}, '')
    assert not checker_moved('aaa', 'bbb', {'bbb'}, 'x\nChecker-change: wider float compare for every row\n')
    assert checker_moved('aaa', 'bbb', {'bbb'}, 'Checker-change: x\n') and checker_moved('aaa', 'bbb', {'bbb'}, 'a Checker-change: in prose is not the line')
    # checker_hashes archives main's tools/ only: every file the hash reads must be in it (checker audit 5 M4)
    sys.path.insert(0, os.path.join(HERE, 'xbox360-re'))
    import proved
    out = [m for m in proved.MODULES + proved.DATA if not os.path.normpath(os.path.join('tools', 'xbox360-re', m)).startswith('tools' + os.sep)]
    assert not out and set(proved.SHARED_RUST) <= set(CKHASH_PATHS), (out, proved.SHARED_RUST)
    print('precheck_guards selftest: ok')
    return 0


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']: sys.exit(selftest())
    if sys.argv[1:2] == ['--spec-views'] and len(sys.argv) == 3: sys.exit(views_main(sys.argv[2]))
    if len(sys.argv) != 4: sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
