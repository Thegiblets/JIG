"""The shared tamper set (tools/make_tamper_set.py): JIG's own verify gives the expected code at the expected entry.

jig-verify runs the same cases against the same expected.json (V2).
"""

import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

from jig import journal
from jig.errors import JigError

TOOL = Path(__file__).resolve().parent.parent / "tools" / "make_tamper_set.py"


def load_tool():
    spec = importlib.util.spec_from_file_location("make_tamper_set", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TamperSet(unittest.TestCase):
    def test_jig_verify_reports_every_case_as_expected(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        expected = load_tool().make(out)
        self.assertGreaterEqual(len(expected["cases"]), 20)
        for name, case in expected["cases"].items():
            with self.subTest(case=name):
                try:
                    j = journal.verify(out / name)
                    if "anchor" in case:
                        j.check_anchor(case["anchor"])
                    got = (None, None)
                except JigError as exc:
                    got = (exc.code, exc.where)
                want = (case["code"], None if case["seq"] is None else f"journal[{case['seq']}]")
                self.assertEqual(got, want)

    def test_output_is_the_same_every_run(self):
        tool = load_tool()
        a, b = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, a, True)
        self.addCleanup(shutil.rmtree, b, True)
        tool.make(a)
        tool.make(b)
        files = sorted(p.relative_to(a) for p in a.rglob("*") if p.is_file())
        self.assertEqual(files, sorted(p.relative_to(b) for p in b.rglob("*") if p.is_file()))
        for f in files:
            self.assertEqual((a / f).read_bytes(), (b / f).read_bytes(), f)


if __name__ == "__main__":
    unittest.main()
