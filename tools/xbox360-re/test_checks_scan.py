import os, tempfile, textwrap, unittest
from checks_scan import scan

def run(files):
    """Scan a made-up tools/xbox360-re: {name: source}; a name with a / is a sibling module."""
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, 'checks'))
        for name, src in files.items():
            path = os.path.join(d, name.split('/', 1)[1]) if '/' in name else os.path.join(d, 'checks', name)
            open(path, 'w').write(textwrap.dedent(src))
        return scan(os.path.join(d, 'checks'))

class ChecksScanTests(unittest.TestCase):
    def test_constants_and_literals(self):
        found, empty = run({'a.py': '''
            FN = 0x82200000
            READ, UPDATE = 0x82200010, 0x82200020
            x.call(FN, 1); x.call(READ); x.call(0x82200030)
        '''})
        self.assertEqual(set(found), {0x82200000, 0x82200010, 0x82200030})
        self.assertEqual(empty, [])
    def test_stubs_and_patches_not_counted(self):
        found, _ = run({'a.py': '''
            STUB = 0x82300000
            x.call(0x82200000, stubs={STUB: 0}, patches={0x82300010: None})
        '''})
        self.assertEqual(set(found), {0x82200000})
    def test_ifexp_subscript_and_loop(self):
        found, _ = run({'a.py': '''
            ROLL, SCRAPE = 0x82200000, 0x82200010
            SETTERS = {'p': 0x82200020, 's': 0x82200030}
            PAIRS = ((0x82200040, 1, 2), (0x82200050, 3, 4))
            x.call(ROLL if r else SCRAPE)
            x.call(SETTERS[op])
            for fn, a, b in PAIRS:
                x.call(fn, a, b)
        '''})
        self.assertEqual(set(found), {0x82200000, 0x82200010, 0x82200020, 0x82200030, 0x82200040, 0x82200050})
    def test_name_assigned_from_inline_table(self):
        """`fn = {..}[op]` before the call: the table is written inline, not through a name (vehcontacts.py)."""
        found, empty = run({'a.py': '''
            CONTACTS, BOX, PROCESS = 0x8237FE10, 0x8263F858, 0x82640210
            fn = {'W': CONTACTS, 'X': BOX, 'Y': PROCESS}[op]
            x.call(fn, *args)
        '''})
        self.assertEqual(set(found), {0x8237FE10, 0x8263F858, 0x82640210})
        self.assertEqual(empty, [])
    def test_imported_from_sibling_and_checks_line(self):
        found, empty = run({'lib/gamefile.py': 'LINE = 0x82200000\n',
                            'a.py': 'from gamefile import LINE\nx.call(LINE)\n',
                            'b.py': '# Checks: 0x82200010, 0x82200020\nrecord()\n',
                            'c.py': 'print(1)\n'})
        self.assertEqual(found[0x82200000], {'a.py'})
        self.assertEqual(found[0x82200020], {'b.py'})
        self.assertEqual(empty, ['c.py'])
    def test_checks_line_alone_counts(self):
        """A check against a recording has no call to read: its `# Checks:` line is all there is."""
        found, empty = run({'a.py': '# Checks: 0x82200010, 0x82200020\nrecord()\n'})
        self.assertEqual(set(found), {0x82200010, 0x82200020})
        self.assertEqual(empty, [])
    def test_checks_line_and_calls_together(self):
        found, _ = run({'a.py': '# Checks: 0x82200010\nx.call(0x82200020)\n'})
        self.assertEqual(set(found), {0x82200010, 0x82200020})
    def test_real_checks_carry_their_own_line(self):
        """Nothing is kept here for a check, so every check in the repo has to name its own targets: the recording
        checks (no call anywhere) are the ones that would fall out if their line went missing."""
        checks = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'checks')
        _, empty = scan(checks)
        self.assertEqual([f for f in ('timecyc_frame.py', 'timecyc_pass.py', 'weather_frames.py') if f in empty], [])
    def test_spec_lines_and_wrappers_count(self):
        """A spec line is the address the harness calls the emulator at; a wrapper that hands its first argument
        to spec counts too (the spec files' `_fw`, `_yn`), across files since the spec files exec one another."""
        found, empty = run({'lib/harness.py': 'def spec(addr, **kw): SPECS[addr] = kw\n',
                            'a.py': 'from harness import spec\nspec(0x82200000, args="B")\n',
                            'b.py': 'def _fw(at, body):\n    spec(at, calls={body: (3, 0)})\n_fw(0x82200010, 0x82200020)\n',
                            'c.py': 'from harness import spec\nspec(0x82200030, calls={0x82200040: (0, 0)})\n'})
        self.assertEqual(set(found), {0x82200000, 0x82200010, 0x82200030})
        self.assertEqual(found[0x82200010], {'b.py'})
        self.assertEqual(empty, [])

    def test_other_calls_ignored(self):
        found, _ = run({'a.py': 'subprocess.call(["cargo", "test"])\nx.call(12)\n'})
        self.assertEqual(found, {})
    def test_unpacked_loop_names_take_their_own_place(self):
        """renderready_specs_r828c.py's exit thunks: `_a` runs, `_f` is the stub it calls; 0x824F1430 was read as run."""
        found, _ = run({'a.py': '''
            for _a, _f, _at in ((0x82A70DC8, 0x824F1430, 0), (0x82A73480, 0x828CA980, 0)):
                spec(_a, calls={_f: ((3,), 0)}, ret=None)
        '''})
        self.assertEqual(set(found), {0x82A70DC8, 0x82A73480})
    def test_dict_items_loop_keys(self):
        """`for _a, _k in KINDS.items(): spec(_a, ...)` runs the keys (renderready_specs_euph7.py)."""
        found, _ = run({'a.py': '''
            KINDS = {0x8260E6D8: 'F', 0x8260FF00: 'FF'}
            for _a, _k in KINDS.items():
                spec(_a, args=_k)
        '''})
        self.assertEqual(set(found), {0x8260E6D8, 0x8260FF00})
    def test_loop_names_seen_only_inside_their_loop(self):
        """A stub table's keys taken by a comprehension's `_k` are not a later loop's `_k` (renderready_specs_r828c.py)."""
        found, _ = run({'a.py': '''
            STUBS = {0x821B3560: ((3,), 0)}
            calls = {_k: _v for _k, _v in STUBS.items()}
            for _k, _a in ((0x828CFB49, 0x828CFB48),):
                spec(_k, at=_a)
        '''})
        self.assertEqual(set(found), {0x828CFB49})

if __name__ == '__main__': unittest.main()
