"""Build the shared tamper set: one clean journal and one folder per kind of tampering.

    python tools/make_tamper_set.py OUT_DIR

Writes OUT_DIR/<case>/ (a JIG folder: journal.jsonl and capsules/) and
OUT_DIR/expected.json:
    {"keys": {"engine": ..., "author": ...},
     "cases": {case: {"code": CODE or null, "seq": N or null, "anchor": LINE?}}}

JIG's tests check its own verify against expected.json (tests/test_tamper_set.py).
jig-verify commits the output and checks itself against the same file. Same
codes at the same entries on both sides is what V2 asks for.

Everything is made from fixed DEMO seeds, so the output is the same every run.
"""

import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from jig import canonical, capsule, journal, keys  # noqa: E402

AUTHOR = keys.from_seed(bytes([1]) * 32)
SECOND = keys.from_seed(bytes([2]) * 32)
ENGINE = keys.from_seed(bytes([3]) * 32)
STRANGER = keys.from_seed(bytes([4]) * 32)


def observation(ml, minute, key=AUTHOR):
    return capsule.make("observation", {"name": "drink", "at": f"2026-12-11T09:{minute:02d}:00Z", "source": "me",
                                        "facts": [{"e": "me", "a": "drank_ml", "v": ml}]}, key)


START = capsule.make("rule", {"name": "Start at zero", "priority": 9, "when": {"not": {"has": ["me", "water_ml"]}},
                              "then": [{"set": {"e": "me", "a": "water_ml", "v": 0}}]}, AUTHOR)
ADD = capsule.make("rule", {"name": "Add water", "priority": 1, "when": True,
                            "then": [{"set": {"e": "me", "a": "water_ml", "v": {"add": [
                                {"get": ["me", "water_ml"]}, {"input": ["me", "drank_ml"]}]}}}]}, AUTHOR)
MAX = capsule.make("constraint", {"name": "Max", "severity": "reject",
                                  "must": {"le": [{"get": ["me", "water_ml"]}, 6000]}}, AUTHOR)
GOAL = capsule.make("goal", {"name": "2 litres", "done_when": {"ge": [{"get": ["me", "water_ml"]}, 2000]}}, AUTHOR)


def build(home):
    """seq 0 genesis, 1 author_add, 2-5 admits, 6-8 observes (7 rejected), 9 retire by SECOND."""
    j = journal.Journal.create(home, AUTHOR, ENGINE)
    j.add_author(keys.public_name(SECOND), AUTHOR)
    for c in (START, ADD, MAX, GOAL):
        j.admit(c)
    j.observe(observation(500, 1))
    j.observe(observation(9000, 2))
    j.observe(observation(1500, 3, key=SECOND))
    j.retire(MAX["id"], "too strict", SECOND)
    return j


class Case:
    def __init__(self, home):
        self.home = home
        self.path = home / "journal.jsonl"

    @property
    def lines(self):
        return self.path.read_bytes().split(b"\n")[:-1]

    def write(self, lines):
        self.path.write_bytes(b"".join(line + b"\n" for line in lines))

    def entry(self, seq):
        return canonical.loads(self.lines[seq])

    def put(self, seq, entry):
        lines = self.lines
        lines[seq] = canonical.dumps(entry)
        self.write(lines)

    def append(self, kind, body):
        prev = self.entry(len(self.lines) - 1)["hash"]
        self.write(self.lines + [canonical.dumps(journal.make_entry(len(self.lines), kind, prev, body, ENGINE))])

    def capsule_path(self, capsule_id):
        return self.home / "capsules" / (capsule_id[len("sha256:"):] + ".json")


def bump(entry):
    entry["body"]["state_after"] = "sha256:" + "0" * 64


def resign(entry):
    entry["hash"] = journal.entry_hash(entry["seq"], entry["kind"], entry["prev"], entry["body"])
    entry["sig"] = keys.sign(ENGINE, entry["hash"])
    return entry


# Each case: (function changing a Case, expected code, expected seq). None, None means clean.
def edited(c):
    e = c.entry(6); bump(e); c.put(6, e)


def edited_rehashed(c):
    e = c.entry(6); bump(e); e["hash"] = journal.entry_hash(6, e["kind"], e["prev"], e["body"]); c.put(6, e)


def edited_resigned(c):
    e = c.entry(6); bump(e); c.put(6, resign(e))


def rechained_to_approval(c):
    prev = None
    for seq in range(6, 10):
        e = c.entry(seq)
        if seq == 6:
            bump(e)
        else:
            e["prev"] = prev
        c.put(seq, resign(e))
        prev = c.entry(seq)["hash"]


def deleted(c):
    lines = c.lines; del lines[4]; c.write(lines)


def inserted(c):
    lines = c.lines; lines.insert(4, lines[3]); c.write(lines)


def reordered(c):
    lines = c.lines; lines[4], lines[5] = lines[5], lines[4]; c.write(lines)


def capsule_edited(c):
    c.capsule_path(ADD["id"]).write_bytes(canonical.dumps(dict(ADD, body=dict(ADD["body"], priority=99))))


def capsule_deleted(c):
    c.capsule_path(MAX["id"]).unlink()


def capsule_resigned(c):
    c.capsule_path(ADD["id"]).write_bytes(canonical.dumps(dict(ADD, sig=keys.sign(STRANGER, ADD["id"]))))


def observation_edited(c):
    path = c.capsule_path(c.entry(6)["body"]["observation"])
    o = canonical.loads(path.read_bytes()); o["body"]["facts"][0]["v"] = 5000
    path.write_bytes(canonical.dumps(o))


def torn_tail(c):
    c.path.write_bytes(c.path.read_bytes() + b'{"seq":10')


def noncanonical(c):
    lines = c.lines; lines[2] = lines[2].replace(b'{"body"', b'{ "body"', 1); c.write(lines)


def bad_reference(c):
    e = c.entry(3); e["body"]["capsule"] = "../../etc/passwd"; c.put(3, resign(e))


def approval_moved(c):
    retire = c.entry(9)
    moved = journal.make_entry(8, "retire", c.entry(7)["hash"], retire["body"], ENGINE)
    c.write(c.lines[:8] + [canonical.dumps(moved)])


def engine_adds_author(c):
    prev = c.entry(9)["hash"]
    c.append("author_add", journal.sign_authority("author_add", prev, {"key": keys.public_name(STRANGER)}, ENGINE))


def forged_approval(c):
    prev = c.entry(9)["hash"]
    body = journal.sign_authority("author_add", prev, {"key": keys.public_name(STRANGER)}, ENGINE)
    body["by"] = keys.public_name(AUTHOR)
    c.append("author_add", body)


def double_observe(c):
    c.append("observe", c.entry(6)["body"])


def untrusted_capsule(c):
    stranger = capsule.make("goal", {"name": "g", "done_when": True}, STRANGER)
    journal.Store(c.home).put(stranger)
    c.append("admit", {"capsule": stranger["id"]})


def second_genesis(c):
    c.append("genesis", c.entry(0)["body"])


def capsule_garbage(c):
    c.capsule_path(ADD["id"]).write_bytes(b"{bad")


def _signed_oddity(c, **changes):
    """A capsule a trusted author really signed, but that JIG must refuse; admitted at seq 10."""
    odd = dict({"jig": 1, "type": "goal", "author": keys.public_name(AUTHOR),
                "body": {"name": "odd", "done_when": True}}, **changes)
    odd["id"] = capsule.compute_id(odd)
    odd["sig"] = keys.sign(AUTHOR, odd["id"])
    c.capsule_path(odd["id"]).write_bytes(canonical.dumps(odd))
    c.append("admit", {"capsule": odd["id"]})


def capsule_wrong_version(c):
    _signed_oddity(c, jig=2)


def capsule_unknown_type(c):
    _signed_oddity(c, type="wish")


def clean(c):
    pass


def truncated(c):
    c.write(c.lines[:8])


def rewritten(c):
    c.write(c.lines[:5])
    j = journal.Journal.open(c.home, ENGINE)
    for minute in range(4):
        j.observe(observation(100, 20 + minute))
    j.retire(MAX["id"], "too strict", AUTHOR)


CASES = {
    "clean": (clean, None, None),
    "edited": (edited, "E_CHAIN_HASH", 6),
    "edited_rehashed": (edited_rehashed, "E_CHAIN_SIG", 6),
    "edited_resigned": (edited_resigned, "E_CHAIN_PREV", 7),
    "rechained_to_approval": (rechained_to_approval, "E_AUTH_INVALID", 9),
    "deleted": (deleted, "E_CHAIN_SEQ", 4),
    "inserted": (inserted, "E_CHAIN_SEQ", 4),
    "reordered": (reordered, "E_CHAIN_SEQ", 4),
    "capsule_edited": (capsule_edited, "E_ID_MISMATCH", 3),
    "capsule_deleted": (capsule_deleted, "E_STORE_MISSING", 4),
    "capsule_resigned": (capsule_resigned, "E_SIG_INVALID", 3),
    "observation_edited": (observation_edited, "E_ID_MISMATCH", 6),
    "capsule_garbage": (capsule_garbage, "E_JSON_INVALID", 3),
    "capsule_wrong_version": (capsule_wrong_version, "E_VERSION", 10),
    "capsule_unknown_type": (capsule_unknown_type, "E_TYPE_UNKNOWN", 10),
    "torn_tail": (torn_tail, "E_TORN_TAIL", 10),
    "noncanonical": (noncanonical, "E_CHAIN_FORMAT", 2),
    "bad_reference": (bad_reference, "E_CHAIN_FORMAT", 3),
    "approval_moved": (approval_moved, "E_AUTH_INVALID", 8),
    "engine_adds_author": (engine_adds_author, "E_AUTHOR_UNTRUSTED", 10),
    "forged_approval": (forged_approval, "E_AUTH_INVALID", 10),
    "double_observe": (double_observe, "E_DUPLICATE_OBSERVATION", 10),
    "untrusted_capsule": (untrusted_capsule, "E_AUTHOR_UNTRUSTED", 10),
    "second_genesis": (second_genesis, "E_GENESIS", 10),
    # These two pass on their own; only the anchor (taken from the clean journal) catches them.
    "truncated": (truncated, "E_ANCHOR_MISMATCH", 9),
    "rewritten": (rewritten, "E_ANCHOR_MISMATCH", 9),
}
NEEDS_ANCHOR = ("truncated", "rewritten")


def make(out):
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    base = out / "_base"
    build(base)
    seq, digest = journal.Journal.open(base, ENGINE).head
    anchor = f"jig-anchor:1:{seq}:{digest}"
    expected = {"keys": {"engine": keys.public_name(ENGINE), "author": keys.public_name(AUTHOR)}, "cases": {}}
    for name, (change, code, at) in CASES.items():
        home = out / name
        shutil.copytree(base, home, ignore=shutil.ignore_patterns("anchors.jsonl"))
        change(Case(home))
        case = {"code": code, "seq": at}
        if name in NEEDS_ANCHOR:
            case["anchor"] = anchor
        expected["cases"][name] = case
    shutil.rmtree(base)
    (out / "expected.json").write_bytes(json.dumps(expected, indent=2, sort_keys=True).encode() + b"\n")
    return expected


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    made = make(sys.argv[1])
    print(f"Wrote {len(made['cases'])} cases to {sys.argv[1]}")
