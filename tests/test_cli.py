"""P4 tests: every command end to end (R11), and private keys never leak (R12)."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jig import canonical, journal
from jig.cli import main

ROOT = Path(__file__).resolve().parent.parent


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "home"
        self.output = []

    def jig(self, *argv, ok=True):
        code = main(["--home", str(self.home), *argv], out=self.output.append)
        self.assertEqual(code, 0 if ok else 1, (argv, self.output[-5:]))
        return self.output[-1] if self.output else ""

    def new(self, name, template, *fields):
        argv = ["new", template, "-o", str(self.tmp / f"{name}.json")]
        for field in fields:
            argv += ["-f", field]
        self.jig(*argv)
        return str(self.tmp / f"{name}.json")

    def hydration(self):
        self.jig("init")
        for args in (("start", "default", "name=Start", "fact=me.water_ml"),
                     ("add", "add-input", "name=Add", "total=me.water_ml", "input=me.drank_ml"),
                     ("max", "at-most", "name=Max", "fact=me.water_ml", "limit=6000"),
                     ("goal", "at-least", "name=Goal", "fact=me.water_ml", "target=2000",
                      "deadline=2026-12-11T21:00:00Z")):
            self.jig("add", self.new(*args))

    def test_every_command(self):
        self.hydration()
        self.jig("observe", "--fact", "me.drank_ml=500", "--at", "2026-12-11T09:00:00Z")
        self.jig("observe", "--fact", "me.drank_ml=9000", "--at", "2026-12-11T10:00:00Z")
        self.assertIn("rejected", "\n".join(self.output[-5:]))
        report = self.new("drink", "report", "fact=me.drank_ml", "value=1600", "at=2026-12-11T11:00:00Z")
        self.jig("observe", report)
        self.jig("state")
        self.assertEqual(self.output[-1], "me.water_ml = 2100")
        self.jig("state", "nobody")
        self.assertEqual(self.output[-1], "(no facts)")
        self.jig("explain", "7")
        self.assertIn("goal", self.output[-1])
        self.jig("log", "-n", "2")
        self.assertTrue(self.output[-1].startswith("    7 observe"))
        self.jig("anchor")
        anchor = self.output[-2]
        self.assertTrue(anchor.startswith("jig-anchor:1:7:sha256:"))
        self.jig("verify")
        self.assertTrue(self.output[-1].startswith("OK: 8 entries"))
        self.jig("new", "default", "-f", "name=x", "-f", "fact=a.b")
        self.assertTrue(self.output[-1].startswith('{"author":'))
        self.jig("verify", "--anchor", anchor)
        self.assertIn("1 anchor(s) match", self.output[-1])
        self.jig("replay")
        max_id = canonical.loads(Path(self.tmp / "max.json").read_bytes())["id"]
        self.jig("retire", max_id[7:20], "--reason", "testing")
        self.jig("retire", max_id[7:20], "--reason", "again", ok=False)
        self.jig("retire", "", "--reason", "empty prefix", ok=False)
        self.jig("observe", "--fact", "me.drank_ml=1", "--fact", "me.drank_ml=2", "--at", "2026-12-11T11:30:00Z")
        record = canonical.loads((self.home / "journal.jsonl").read_bytes().splitlines()[-1])["body"]
        self.assertEqual([f["v"] for f in record["observed"]], [1, 2])  # repeats kept, in order
        self.jig("state", "--home", str(self.home))  # --home after the command works too
        self.jig("observe", "--fact", "me.drank_ml=9000", "--at", "2026-12-11T12:00:00Z")
        self.jig("state", "me")
        self.assertIn("me.water_ml = 11102", self.output)
        self.jig("observe", "--fact", "tmp.x=1", "--session", "--at", "2026-12-11T13:00:00Z")
        self.jig("state", "tmp")
        self.assertEqual(self.output[-1], "(no facts)")
        self.jig("new")
        self.assertTrue(any(line.startswith("at-least") for line in self.output))
        journal.replay(self.home)

    def test_errors_exit_1_with_code_and_place(self):
        self.hydration()
        cases = [
            (("init",), "E_JOURNAL_EXISTS"),
            (("add", str(self.tmp / "missing.json")), "E_FILE"),
            (("explain", "1"), "E_NOT_OBSERVE"),
            (("retire", "ffffffff", "--reason", "x"), "E_NOT_ACTIVE"),
            (("observe",), "E_FIELD_MISSING"),
            (("observe", "--fact", "nodot=1"), "E_FIELD_VALUE at --fact nodot:"),
            (("new", "at-most", "-f", "name=x", "-f", "fact=bad", "-f", "limit=1"), "E_FIELD_VALUE at -f fact:"),
            (("retire", "", "--reason", "x"), "E_FIELD_VALUE"),
            (("observe", "--fact", "me.x=1.5"), "E_JSON_FLOAT"),
            (("new", "at-least", "-f", "name=x"), "E_FIELD_MISSING"),
            (("new", "nope"), "E_FIELD_VALUE"),
            (("verify", "--anchor", "garbage"), "E_ANCHOR_FORMAT"),
        ]
        for argv, code in cases:
            with self.subTest(argv=argv):
                result = subprocess.run([sys.executable, "-B", "-m", "jig", "--home", str(self.home), *argv],
                                        capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(result.stderr.startswith(f"error: {code}"), result.stderr)

    def test_no_journal(self):
        self.assertEqual(main(["--home", str(self.tmp / "none"), "state"], out=self.output.append), 1)

    def test_init_refuses_to_overwrite_keys(self):
        (self.home / "keys").mkdir(parents=True)
        self.assertEqual(main(["--home", str(self.home), "init"], out=self.output.append), 1)
        self.assertEqual(list((self.home / "keys").iterdir()), [])


class Keys(unittest.TestCase):
    """R12: run every command, then search all output and files for the private keys."""

    def test_private_keys_never_leave_the_keys_folder(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        home, work = tmp / "home", tmp / "work"
        work.mkdir()
        env = dict(os.environ, JIG_HOME=str(home), PYTHONPATH=str(ROOT))
        said = []

        def jig(*argv):
            r = subprocess.run([sys.executable, "-B", "-m", "jig", *argv], capture_output=True, cwd=work, env=env)
            said.append(r.stdout + r.stderr)

        jig("init")
        jig("new")
        jig("new", "at-most", "-f", "name=Max", "-f", "fact=me.n", "-f", "limit=5", "-o", "max.json")
        jig("new", "add-input", "-f", "name=Add", "-f", "total=me.n", "-f", "input=me.d")
        jig("add", "max.json")
        jig("observe", "--fact", "me.d=1", "--at", "2026-12-11T09:00:00Z")
        jig("observe", "--fact", "me.n=9", "--at", "2026-12-11T09:01:00Z")
        jig("new", "default", "-f", "name=D", "-f", "fact=me.z", "-o", "d.json")
        jig("add", "d.json")
        jig("retire", canonical.loads((work / "d.json").read_bytes())["id"], "--reason", "signed by the author key")
        self.assertIn(b"Retired", said[-1])
        for argv in (("state",), ("explain", "2"), ("log",), ("verify",), ("replay",), ("anchor",),
                     ("retire", "zz", "--reason", "x"), ("add", "nope.json")):
            jig(*argv)

        keyfiles = sorted(p.name for p in (home / "keys").iterdir())
        self.assertEqual(keyfiles, ["author.key", "engine.key"])
        secrets = []
        for name in keyfiles:
            seed = bytes.fromhex((home / "keys" / name).read_text().strip())
            secrets += [seed, seed.hex().encode(), seed.hex().upper().encode()]
        everything = list(said)
        for path in tmp.rglob("*"):
            if path.is_file() and path.parent != home / "keys":
                everything.append(path.read_bytes())
        self.assertGreater(len(everything), 20)
        for blob in everything:
            for secret in secrets:
                self.assertNotIn(secret, blob)


class Tour(unittest.TestCase):
    def test_tour_runs_from_a_fresh_clone_without_pausing(self):
        r = subprocess.run([sys.executable, "-B", str(ROOT / "demo" / "tour.py"), "--no-pause"],
                           capture_output=True, text=True, cwd=tempfile.gettempdir())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("error: E_CHAIN_HASH at journal[6]", r.stdout + r.stderr)
        self.assertIn("error: E_ANCHOR_MISMATCH at journal[8]", r.stdout + r.stderr)
        self.assertIn("every cycle matches byte for byte", r.stdout)


if __name__ == "__main__":
    unittest.main()
