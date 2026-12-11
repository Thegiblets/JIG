"""P3 tests: journal tamper detection (R7), replay (R8), authority tied to position (R10)."""

import shutil
import tempfile
import unittest
from pathlib import Path

from jig import canonical, capsule, journal, keys
from jig.errors import JigError

ORIGINAL = Path(__file__).parent / "vectors" / "original"
AUTHOR = keys.from_seed(bytes([1]) * 32)
SECOND = keys.from_seed(bytes([2]) * 32)
ENGINE = keys.from_seed(bytes([3]) * 32)
STRANGER = keys.from_seed(bytes([4]) * 32)


def where(fn, *args):
    """(code, where) of the JigError fn raises, or None."""
    try:
        fn(*args)
    except JigError as exc:
        return exc.code, exc.where
    return None


def observation(ml, minute, key=AUTHOR):
    return capsule.make("observation", {"name": "drink", "at": f"2026-12-11T09:{minute:02d}:00Z", "source": "me",
                                        "facts": [{"e": "me", "a": "drank_ml", "v": ml}]}, key)


ADD = capsule.make("rule", {"name": "Add water", "priority": 1, "when": True,
                            "then": [{"set": {"e": "me", "a": "water_ml", "v": {"add": [
                                {"get": ["me", "water_ml"]}, {"input": ["me", "drank_ml"]}]}}}]}, AUTHOR)
START = capsule.make("rule", {"name": "Start at zero", "priority": 9, "when": {"not": {"has": ["me", "water_ml"]}},
                              "then": [{"set": {"e": "me", "a": "water_ml", "v": 0}}]}, AUTHOR)
MAX = capsule.make("constraint", {"name": "Max", "severity": "reject",
                                  "must": {"le": [{"get": ["me", "water_ml"]}, 6000]}}, AUTHOR)
GOAL = capsule.make("goal", {"name": "2 litres", "done_when": {"ge": [{"get": ["me", "water_ml"]}, 2000]}}, AUTHOR)


class Base(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)

    def build(self):
        """genesis, author_add, 4 admits, 3 observes (one rejected), retire: seq 0-9."""
        j = journal.Journal.create(self.home, AUTHOR, ENGINE)
        j.add_author(keys.public_name(SECOND), AUTHOR)
        for c in (START, ADD, MAX, GOAL):
            j.admit(c)
        j.observe(observation(500, 1))
        j.observe(observation(9000, 2))
        j.observe(observation(1500, 3, key=SECOND))
        j.retire(MAX["id"], "too strict", SECOND)
        return j

    @property
    def lines(self):
        return (self.home / "journal.jsonl").read_bytes().split(b"\n")[:-1]

    def write(self, lines):
        (self.home / "journal.jsonl").write_bytes(b"".join(line + b"\n" for line in lines))

    def edit(self, seq, change, rehash=False, resign=False):
        lines = self.lines
        entry = canonical.loads(lines[seq])
        change(entry)
        if rehash or resign:
            entry["hash"] = journal.entry_hash(entry["seq"], entry["kind"], entry["prev"], entry["body"])
        if resign:
            entry["sig"] = keys.sign(ENGINE, entry["hash"])
        lines[seq] = canonical.dumps(entry)
        self.write(lines)

    def assert_both(self, code, seq):
        """verify and replay both report code at journal[seq]."""
        self.assertEqual(where(journal.verify, self.home), (code, f"journal[{seq}]"))
        self.assertEqual(where(journal.replay, self.home), (code, f"journal[{seq}]"))


class Writing(Base):
    def test_clean_journal_verifies_replays_and_reopens(self):
        j = self.build()
        self.assertEqual(j.head[0], 9)
        self.assertEqual(j.facts[("me", "water_ml")], 2000)
        self.assertEqual(len(self.lines), 10)
        again = journal.replay(self.home)
        self.assertEqual((again.head, again.facts), (j.head, j.facts))
        journal.verify(self.home)
        record = journal.Journal.open(self.home, ENGINE).observe(observation(250, 4))
        self.assertEqual(record["outcome"], "committed")
        journal.replay(self.home)

    def test_rejected_cycle_is_journaled_but_changes_nothing(self):
        self.build()
        entry = canonical.loads(self.lines[7])
        self.assertEqual(entry["body"]["outcome"], "rejected")
        self.assertEqual(entry["body"]["state_before"], entry["body"]["state_after"])

    def test_every_line_is_canonical_and_lf(self):
        self.build()
        data = (self.home / "journal.jsonl").read_bytes()
        self.assertNotIn(b"\r", data)
        for line in self.lines:
            self.assertEqual(canonical.dumps(canonical.loads(line)), line)

    def test_same_inputs_same_bytes(self):
        self.build()
        first = (self.home / "journal.jsonl").read_bytes()
        other = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other, True)
        self.home, keep = other, self.home
        self.build()
        self.assertEqual((other / "journal.jsonl").read_bytes(), first)
        self.home = keep

    def test_refusals_write_nothing(self):
        j = self.build()
        before = (self.home / "journal.jsonl").read_bytes()
        for call, code in (
            (lambda: j.admit(ADD), "E_ALREADY_ACTIVE"),
            (lambda: j.admit(MAX), "E_RETIRED"),
            (lambda: j.admit(observation(1, 5)), "E_NOT_ADMISSIBLE"),
            (lambda: j.observe(observation(500, 1)), "E_DUPLICATE_OBSERVATION"),
            (lambda: j.observe(observation(1, 6, key=STRANGER)), "E_AUTHOR_UNTRUSTED"),
            (lambda: j.admit(capsule.make("goal", {"name": "g", "done_when": True}, STRANGER)), "E_AUTHOR_UNTRUSTED"),
            (lambda: j.retire(ADD["id"], "x", STRANGER), "E_AUTHOR_UNTRUSTED"),
            (lambda: j.retire(MAX["id"], "x", AUTHOR), "E_RETIRED"),
            (lambda: j.retire(ADD["id"], "", AUTHOR), "E_CHAIN_FORMAT"),
            (lambda: j.add_author(keys.public_name(SECOND), AUTHOR), "E_AUTHOR_EXISTS"),
            (lambda: j.add_author("ed25519:nope", AUTHOR), "E_KEY_FORMAT"),
        ):
            with self.subTest(code=code):
                self.assertEqual(where(call)[0], code)
        self.assertEqual((self.home / "journal.jsonl").read_bytes(), before)
        stored = {p.name for p in (self.home / "capsules").iterdir()}
        self.assertEqual(len(stored), 7)  # 4 admitted + 3 observed; nothing from STRANGER

    def test_last_author_cannot_be_removed(self):
        j = self.build()
        j.remove_author(keys.public_name(SECOND), AUTHOR)
        self.assertEqual(where(j.remove_author, keys.public_name(AUTHOR), AUTHOR)[0], "E_LAST_AUTHOR")
        journal.replay(self.home)

    def test_removed_author_loses_authority_but_history_stands(self):
        j = self.build()
        j.remove_author(keys.public_name(SECOND), AUTHOR)
        self.assertEqual(where(j.observe, observation(1, 7, key=SECOND))[0], "E_AUTHOR_UNTRUSTED")
        journal.replay(self.home)  # SECOND's earlier observation and retire still verify

    def test_create_twice_and_wrong_engine_key(self):
        self.build()
        self.assertEqual(where(journal.Journal.create, self.home, AUTHOR, ENGINE)[0], "E_JOURNAL_EXISTS")
        self.assertEqual(where(journal.Journal.open, self.home, STRANGER), ("E_ENGINE_KEY", "journal[0]"))

    def test_read_only_and_verify_only_cannot_write(self):
        self.build()
        self.assertEqual(where(journal.Journal.open(self.home).observe, observation(1, 8))[0], "E_ENGINE_KEY")
        j = journal.Journal.open(self.home, ENGINE, rerun=False)
        self.assertEqual(where(j.observe, observation(1, 8))[0], "E_REPLAY_DIVERGED")

    def test_second_writer_refused(self):
        self.build()
        a = journal.Journal.open(self.home, ENGINE)
        b = journal.Journal.open(self.home, ENGINE)
        a.observe(observation(1, 10))
        self.assertEqual(where(b.observe, observation(2, 11))[0], "E_JOURNAL_CHANGED")
        journal.replay(self.home)


class Tampering(Base):
    """R7: one test per row of the original's tamper table, each at the right entry."""

    def setUp(self):
        super().setUp()
        self.build()

    def bump(self, entry):
        entry["body"]["state_after"] = "sha256:" + "0" * 64

    def test_edited_not_rehashed(self):
        self.edit(6, self.bump)
        self.assert_both("E_CHAIN_HASH", 6)

    def test_edited_and_rehashed_without_engine_key(self):
        self.edit(6, self.bump, rehash=True)
        self.assert_both("E_CHAIN_SIG", 6)

    def test_edited_and_resigned_with_engine_key(self):
        self.edit(6, self.bump, resign=True)
        self.assertEqual(where(journal.verify, self.home), ("E_CHAIN_PREV", "journal[7]"))
        self.assertEqual(where(journal.replay, self.home), ("E_REPLAY_DIVERGED", "journal[6]"))

    def test_resigned_last_entry_still_caught_by_replay(self):
        lines = self.lines[:8]
        self.write(lines)
        self.edit(7, lambda e: e["body"].__setitem__("outcome", "committed"), resign=True)
        journal.verify(self.home)  # nothing follows it, so the chain alone can't tell
        self.assertEqual(where(journal.replay, self.home), ("E_REPLAY_DIVERGED", "journal[7]"))

    def test_rechained_up_to_an_author_approval(self):
        # Engine key holder edits seq 6 and re-signs everything after it: the
        # chain passes until the retire at seq 9, whose approval signed the old prev.
        lines, prev = self.lines, None
        for seq in range(6, 10):
            entry = canonical.loads(lines[seq])
            if seq == 6:
                self.bump(entry)
            else:
                entry["prev"] = prev
            entry = journal.make_entry(seq, entry["kind"], entry["prev"], entry["body"], ENGINE)
            prev = entry["hash"]
            lines[seq] = canonical.dumps(entry)
        self.write(lines)
        self.assertEqual(where(journal.verify, self.home), ("E_AUTH_INVALID", "journal[9]"))
        self.assertEqual(where(journal.replay, self.home), ("E_REPLAY_DIVERGED", "journal[6]"))

    def test_observation_capsule_edited_or_deleted(self):
        oid = canonical.loads(self.lines[6])["body"]["observation"]
        path = self.home / "capsules" / (oid[7:] + ".json")
        o = canonical.loads(path.read_bytes())
        o["body"]["facts"][0]["v"] = 5000
        path.write_bytes(canonical.dumps(o))
        self.assert_both("E_ID_MISMATCH", 6)
        path.unlink()
        self.assert_both("E_STORE_MISSING", 6)

    def test_malformed_capsule_reference(self):
        self.edit(3, lambda e: e["body"].__setitem__("capsule", "../../etc/passwd"), resign=True)
        self.assertEqual(where(journal.verify, self.home), ("E_CHAIN_FORMAT", "journal[3]"))

    def test_deleted(self):
        lines = self.lines
        del lines[4]
        self.write(lines)
        self.assert_both("E_CHAIN_SEQ", 4)

    def test_inserted(self):
        lines = self.lines
        lines.insert(4, lines[3])
        self.write(lines)
        self.assert_both("E_CHAIN_SEQ", 4)

    def test_reordered(self):
        lines = self.lines
        lines[4], lines[5] = lines[5], lines[4]
        self.write(lines)
        self.assert_both("E_CHAIN_SEQ", 4)

    def test_capsule_edited(self):
        path = self.home / "capsules" / (ADD["id"][7:] + ".json")
        changed = dict(ADD, body=dict(ADD["body"], priority=99))
        path.write_bytes(canonical.dumps(changed))
        self.assert_both("E_ID_MISMATCH", 3)

    def test_capsule_deleted(self):
        (self.home / "capsules" / (MAX["id"][7:] + ".json")).unlink()
        self.assert_both("E_STORE_MISSING", 4)

    def test_capsule_file_resigned_by_stranger(self):
        path = self.home / "capsules" / (ADD["id"][7:] + ".json")
        path.write_bytes(canonical.dumps(dict(ADD, sig=keys.sign(STRANGER, ADD["id"]))))
        self.assert_both("E_SIG_INVALID", 3)

    def test_torn_tail_and_noncanonical_line(self):
        data = (self.home / "journal.jsonl").read_bytes()
        (self.home / "journal.jsonl").write_bytes(data + b'{"seq":10')
        self.assertEqual(where(journal.verify, self.home), ("E_TORN_TAIL", "journal[10]"))
        lines = self.lines[:-1]  # drop the torn piece by rewriting
        lines[2] = lines[2].replace(b'{"body"', b'{ "body"', 1)
        self.write(lines)
        self.assertEqual(where(journal.verify, self.home), ("E_CHAIN_FORMAT", "journal[2]"))

    def test_truncation_only_caught_by_anchor(self):
        anchor = journal.Journal.open(self.home, ENGINE).anchor()
        self.assertTrue(anchor.startswith("jig-anchor:1:9:sha256:"))
        self.write(self.lines[:8])
        j = journal.replay(self.home)  # a shorter journal is still a valid journal
        self.assertEqual(where(j.check_anchor, anchor), ("E_ANCHOR_MISMATCH", "journal[9]"))

    def test_rewritten_history_caught_by_anchor(self):
        anchor = journal.Journal.open(self.home, ENGINE).anchor()
        self.write(self.lines[:5])
        j = journal.Journal.open(self.home, ENGINE)
        for minute in range(4):
            j.observe(observation(100, 20 + minute))
        j.retire(MAX["id"], "too strict", AUTHOR)
        journal.replay(self.home)  # a consistent forgery, made with both keys
        self.assertEqual(where(j.check_anchor, anchor), ("E_ANCHOR_MISMATCH", "journal[9]"))
        for bad in ("jig-anchor:1:9:sha256:xyz", "jig-anchor:2:9:" + j.head[1], "jig-anchor:1:-1:" + j.head[1]):
            self.assertEqual(where(j.check_anchor, bad)[0], "E_ANCHOR_FORMAT")


class Authority(Base):
    """R10: the engine records decisions but can't grant itself authority."""

    def setUp(self):
        super().setUp()
        self.build()

    def test_approval_copied_to_another_place_is_refused(self):
        lines = self.lines
        retire = canonical.loads(lines[9])
        # Move SECOND's retire approval one place earlier, re-chaining with the engine key.
        moved = journal.make_entry(8, "retire", canonical.loads(lines[7])["hash"], retire["body"], ENGINE)
        self.write(lines[:8] + [canonical.dumps(moved)])
        self.assert_both("E_AUTH_INVALID", 8)

    def test_engine_cannot_add_an_author_itself(self):
        lines = self.lines
        prev = canonical.loads(lines[9])["hash"]
        body = journal.sign_authority("author_add", prev, {"key": keys.public_name(STRANGER)}, ENGINE)
        self.write(lines + [canonical.dumps(journal.make_entry(10, "author_add", prev, body, ENGINE))])
        self.assert_both("E_AUTHOR_UNTRUSTED", 10)

    def test_engine_cannot_forge_an_author_signature(self):
        lines = self.lines
        prev = canonical.loads(lines[9])["hash"]
        body = journal.sign_authority("author_add", prev, {"key": keys.public_name(STRANGER)}, ENGINE)
        body["by"] = keys.public_name(AUTHOR)
        self.write(lines + [canonical.dumps(journal.make_entry(10, "author_add", prev, body, ENGINE))])
        self.assert_both("E_AUTH_INVALID", 10)

    def test_observation_replayed_twice_is_refused(self):
        lines = self.lines
        again = canonical.loads(lines[6])["body"]
        prev = canonical.loads(lines[9])["hash"]
        self.write(lines + [canonical.dumps(journal.make_entry(10, "observe", prev, again, ENGINE))])
        self.assert_both("E_DUPLICATE_OBSERVATION", 10)

    def test_untrusted_capsule_slipped_into_the_store(self):
        stranger = capsule.make("goal", {"name": "g", "done_when": True}, STRANGER)
        journal.Store(self.home).put(stranger)
        lines = self.lines
        prev = canonical.loads(lines[9])["hash"]
        entry = journal.make_entry(10, "admit", prev, {"capsule": stranger["id"]}, ENGINE)
        self.write(lines + [canonical.dumps(entry)])
        self.assert_both("E_AUTHOR_UNTRUSTED", 10)

    def test_genesis_must_be_first_and_only(self):
        lines = self.lines
        prev = canonical.loads(lines[9])["hash"]
        g = canonical.loads(lines[0])
        self.write(lines + [canonical.dumps(journal.make_entry(10, "genesis", prev, g["body"], ENGINE))])
        self.assert_both("E_GENESIS", 10)


class OriginalJournals(unittest.TestCase):
    """R8 and format compatibility: the original's eight journals verify and replay here."""

    def test_all_verify_and_replay(self):
        examples = sorted(p for p in ORIGINAL.iterdir() if p.is_dir())
        self.assertEqual(len(examples), 8)
        for example in examples:
            with self.subTest(example=example.name):
                journal.verify(example)
                j = journal.replay(example)
                self.assertEqual(j.head[1], canonical.loads(
                    (example / "journal.jsonl").read_bytes().splitlines()[-1])["hash"])


if __name__ == "__main__":
    unittest.main()
