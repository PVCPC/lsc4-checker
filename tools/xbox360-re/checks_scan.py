#!/usr/bin/env python3
# Which original functions the checks in tools/xbox360-re/checks/ run and compare with ours (board row F4c1), for
# function_index.py's `checked` status. Read from each check's source, nothing is run:
# - the first argument of every `<emulator>.call(...)`: a literal, a module constant (also unpacked from a tuple, or
#   held in a tuple, list or dict), either side of `a if c else b`, a name a `for` loop takes from such a constant (inside that loop, and
#   by place when the loop unpacks: `for a, stub in ((0x82..., 0x82...),)` gives `a` only the first places),
#   or a name imported from a sibling module (`from gamefile import LINE`), or a name assigned from any of those before
#   the call (`fn = OPS[op]`). Stubs and patches are not counted: they
#   are what a check stands in for, not what it compares;
# - a `# Checks: 0x82..., 0x82...` line, for a check that compares against a recording of the running game instead
#   of calling the function (checks/timecyc_frame.py and the like), or for anything else this cannot read. Write one
#   in any check this cannot read: nothing is kept here, so a check that needs one has to carry it itself;
# - the address a spec file registers with `spec(0x82...)`, or with a wrapper that hands its first argument to
#   `spec` (`_fw(0x82..., body, ...)`, `_yn(0x82..., fn)`): the harness calls the emulator at every address a spec
#   line registers, so a spec line is a call the check makes. Wrappers are read across the checks dir because the
#   spec files `exec` one another.
# usage: python3 checks_scan.py [<checks dir>]   prints address, check files; and the checks it found nothing in
import ast, collections, os, re, sys

CHECKS_LINE = re.compile(r'^#\s*Checks:\s*(.*)$', re.M)
ADDR = re.compile(r'0x82[0-9A-Fa-f]{6}')

def _ints(v):
    """Every int in a value, through tuples, lists, sets and dicts (their values)."""
    if isinstance(v, bool): return set()
    if isinstance(v, int): return {v}
    if isinstance(v, dict): v = v.values()
    if isinstance(v, (tuple, list, set, frozenset, type({}.values()))):
        return set().union(*(_ints(x) for x in v)) if v else set()
    return set()

def _constants(tree, imported):
    """Module-level and function-level `NAME = value` with a literal value, `A, B = 1, 2` unpacked."""
    env = dict(imported)
    def value(n):
        try: return ast.literal_eval(n)
        except Exception: pass
        if isinstance(n, ast.Name) and n.id in env: return env[n.id]
        if isinstance(n, (ast.Tuple, ast.List)):
            vs = [value(e) for e in n.elts]
            return None if any(v is None for v in vs) else tuple(vs)
        if isinstance(n, ast.Dict):
            ks, vs = [value(k) if k else None for k in n.keys], [value(x) for x in n.values]
            return None if any(v is None for v in ks + vs) else dict(zip(ks, vs))
        return None
    for _ in range(2):                         # twice: a constant built from one defined further down
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign): continue
            v = value(node.value)
            if v is None: continue
            for t in node.targets:
                if isinstance(t, ast.Name): env[t.id] = v
                elif isinstance(t, ast.Tuple) and isinstance(v, tuple) and len(v) == len(t.elts):
                    for e, x in zip(t.elts, v):
                        if isinstance(e, ast.Name): env[e.id] = x
    return env

def _loop_names(tree, env, scopes=None):
    """Names a `for` loop takes from a constant: each gets every int the constant holds. A tuple target takes each
    item place by place (`for a, f, at in ((0x82A70DC8, 0x824F1430, 0), ...)`: `a` only the first places), so a stub's
    address held beside a spec's is not read as one the spec runs. `scopes`, if given, gets each loop's own names
    keyed by the node that holds the loop's body (the `for`, or a comprehension's expression)."""
    out = collections.defaultdict(set)
    parents = {}
    for node in ast.walk(tree):
        for ch in ast.iter_child_nodes(node): parents[ch] = node
    for node in ast.walk(tree):
        if not isinstance(node, (ast.For, ast.comprehension)): continue
        it, view = node.iter, None
        if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr in ('items', 'values', 'keys'):
            view, it = it.func.attr, it.func.value
        src = env.get(it.id) if isinstance(it, ast.Name) else None
        if src is None:
            try: src = ast.literal_eval(it)
            except Exception: continue
        own = collections.defaultdict(set)
        if isinstance(node.target, ast.Name):
            own[node.target.id] |= _ints(src)
        else:
            if isinstance(src, dict):
                items = list(src.items()) if view == 'items' else list(src.values()) if view == 'values' else list(src)
            elif isinstance(src, (tuple, list, set, frozenset)):
                items = list(src)
            else:
                items = [src]
            for item in items:
                _unpack(node.target, item, own)
        for k, v in own.items(): out[k] |= v
        if scopes is not None:
            holder = node if isinstance(node, ast.For) else parents.get(node)
            scopes[holder] = own
    return out

def _unpack(target, value, out):
    """A loop target given one item: names matched to the item's places when the shapes agree, else every name every
    int in the item (a starred target, or an item of another length)."""
    if isinstance(target, ast.Name):
        out[target.id] |= _ints(value)
    elif (isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (tuple, list))
          and len(target.elts) == len(value) and not any(isinstance(e, ast.Starred) for e in target.elts)):
        for e, v in zip(target.elts, value):
            _unpack(e, v, out)
    else:
        ints = _ints(value)
        for n in ast.walk(target):
            if isinstance(n, ast.Name): out[n.id] |= ints

def _targets(n, env, loops):
    if isinstance(n, ast.IfExp): return _targets(n.body, env, loops) | _targets(n.orelse, env, loops)
    try: return _ints(ast.literal_eval(n))
    except Exception: pass
    if isinstance(n, ast.Name):
        return _ints(env[n.id]) if n.id in env else set(loops.get(n.id, ()))
    if isinstance(n, ast.Subscript):           # TABLE[key]: the key's entry when it is known, else any of them
        base = _targets_value(n.value, env)
        try: return _ints(base[ast.literal_eval(n.slice)])
        except Exception: return _ints(base)
    return set()

def _literal(n, env):
    if isinstance(n, ast.Constant): return n.value
    if isinstance(n, ast.Name): return env.get(n.id)
    if isinstance(n, (ast.Tuple, ast.List)):
        vs = [_literal(x, env) for x in n.elts]
        return None if any(v is None for v in vs) else tuple(vs)
    if isinstance(n, ast.Dict):
        ks, vs = [_literal(k, env) if k else None for k in n.keys], [_literal(x, env) for x in n.values]
        return None if any(v is None for v in ks + vs) else dict(zip(ks, vs))
    return None

def _targets_value(n, env):
    if isinstance(n, ast.Name): return env.get(n.id)
    if isinstance(n, (ast.Dict, ast.Tuple, ast.List)): return _literal(n, env)   # the table written inline, not through a name
    if isinstance(n, ast.Subscript):
        b = _targets_value(n.value, env)
        try: return b[ast.literal_eval(n.slice)]
        except Exception: return b
    return None

def _spec_wrappers(trees):
    """Names of functions that hand their first argument to `spec`: the spec files' wrappers (`_fw`, `_yn`)."""
    out = set()
    for tree in trees.values():
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef) or not node.args.args:
                continue
            p = node.args.args[0].arg
            for c in ast.walk(node):
                if (isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == 'spec'
                        and c.args and isinstance(c.args[0], ast.Name) and c.args[0].id == p):
                    out.add(node.name)
                    break
    return out

def scan(checks_dir):
    """{address: set of check file names}, and the check files nothing was found in."""
    files = sorted(f for f in os.listdir(checks_dir) if f.endswith('.py'))
    sibling = os.path.dirname(os.path.abspath(checks_dir))
    trees = {f: ast.parse(open(os.path.join(checks_dir, f), encoding='utf-8').read()) for f in files}
    wrappers = _spec_wrappers(trees)
    module_env = {}
    def imported(tree):
        out = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                path = os.path.join(sibling, node.module + '.py')
                if not os.path.exists(path): continue
                if node.module not in module_env:
                    module_env[node.module] = _constants(ast.parse(open(path, encoding='utf-8').read()), {})
                for a in node.names:
                    if a.name in module_env[node.module]: out[a.asname or a.name] = module_env[node.module][a.name]
        return out
    def one(f):
        text = open(os.path.join(checks_dir, f), encoding='utf-8').read()
        tree = trees[f]
        env = _constants(tree, imported(tree))
        scopes = {}
        loops = _loop_names(tree, env, scopes)
        parents = {}
        for node in ast.walk(tree):
            for ch in ast.iter_child_nodes(node): parents[ch] = node
        def at(node):
            """The loop names a call sees: an enclosing loop's own (the innermost first) over the file's."""
            seen, p = dict(loops), parents.get(node)
            chain = []
            while p is not None:
                if p in scopes: chain.append(scopes[p])
                p = parents.get(p)
            for own in reversed(chain): seen.update(own)
            return seen
        # A name assigned from what resolves to addresses (`fn = OPS[op]`, `fn = A if c else B`) before it is
        # called: twice, for a name assigned from another such name.
        for _ in range(2):
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    got_v = _targets(node.value, env, loops)
                    if got_v:
                        loops[node.targets[0].id] = set(loops.get(node.targets[0].id, ())) | got_v
        got = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.args:
                fn = node.func
                if isinstance(fn, ast.Attribute) and fn.attr == 'call':
                    got |= _targets(node.args[0], env, at(node))
                # A spec line registers the address the harness calls the emulator at: it is a call the check makes.
                elif isinstance(fn, ast.Name) and (fn.id == 'spec' or fn.id in wrappers):
                    got |= _targets(node.args[0], env, at(node))
        for line in CHECKS_LINE.findall(text):
            got |= {int(a, 16) for a in ADDR.findall(line)}
        return list({a for a in got if 0x82000000 <= a < 0x83000000})   # (a list: in the set's own order)
    # each file on its own, so on all cores (proved.forkmap, 12-09), then gathered in file order as one loop did
    from proved import forkmap
    found, empty = collections.defaultdict(set), []
    for f, got in zip(files, forkmap(one, files)):
        for a in got: found[a].add(f)
        if not got: empty.append(f)
    return found, empty

if __name__ == '__main__':
    d = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'checks')
    found, empty = scan(d)
    for a in sorted(found): print('%08X %s' % (a, ' '.join(sorted(found[a]))))
    print('%d addresses from %d checks; nothing found in: %s' % (len(found), len(set().union(*found.values())),
          ', '.join(empty) or 'none'), file=sys.stderr)
