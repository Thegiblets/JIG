"""P1 tests: canonical JSON, capsule IDs (R1), signatures and trust (R2).

Test vectors in tests/vectors/original/hydration/capsules are capsules written by the
original JIG (github.com/JamesTheGiblet/JIG, v0.19.0), signed with its public
demo author key. Matching them shows the rebuild keeps the same format.
"""

import copy
import json
import unittest
from pathlib import Path

from jig import canonical, capsule, keys, timestamps
from jig.errors import JigError

VECTORS = sorted((Path(__file__).parent / "vectors" / "original" / "hydration" / "capsules").glob("*.json"))
ORIGINAL_AUTHOR = "ed25519:74ea3b0f6c85df45d83524fae876d6f435d0941cd95cde60851b397e2aa2ce8d"

KEY_A = keys.from_seed(bytes(range(32)))
KEY_B = keys.from_seed(bytes(range(1, 33)))
A = keys.public_name(KEY_A)
B = keys.public_name(KEY_B)

OBS = {"name": "bottle", "at": "2026-10-25T10:00:00+01:00", "source": "test",
       "facts": [{"e": "me", "a": "drank_ml", "v": 500, "scope": "session"}]}
RULE = {"name": "Add water", "priority": 10, "when": True,
        "then": [{"set": {"e": "me", "a": "water_ml", "v": 1}}]}
CONSTRAINT = {"name": "Max", "must": True, "severity": "reject"}
GOAL = {"name": "2 litres", "done_when": True, "deadline": "2026-10-25T21:00:00Z"}


def code_of(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except JigError as exc:
        return exc.code
    return None


def resign(c, key):
    """Recompute id and signature after an edit, as a forger with `key` would."""
    c = copy.deepcopy(c)
    c["id"] = capsule.compute_id(c)
    c["sig"] = keys.sign(key, c["id"])
    return c


class OriginalVectors(unittest.TestCase):
    """R1 and R2 against capsules the original JIG wrote."""

    def test_there_are_vectors(self):
        self.assertEqual(len(VECTORS), 10)

    def test_ids_match_the_original(self):
        for path in VECTORS:
            with self.subTest(path.name):
                c = canonical.loads(path.read_bytes())
                self.assertEqual(capsule.compute_id(c), c["id"])
                self.assertEqual(c["id"], "sha256:" + path.stem)

    def test_canonical_bytes_match_the_original_files(self):
        for path in VECTORS:
            with self.subTest(path.name):
                self.assertEqual(canonical.dumps(canonical.loads(path.read_bytes())), path.read_bytes())

    def test_original_capsules_pass_with_the_original_author_trusted(self):
        for path in VECTORS:
            with self.subTest(path.name):
                capsule.load(path.read_bytes(), trusted={ORIGINAL_AUTHOR})

    def test_original_capsules_refused_when_author_not_trusted(self):
        self.assertEqual(code_of(capsule.load, VECTORS[0].read_bytes(), trusted={A}), "E_AUTHOR_UNTRUSTED")


class Canonical(unittest.TestCase):
    def test_keys_sorted_by_utf16_not_code_point(self):
        # U+1F600 is one code point above U+E000, but its UTF-16 form (D83D DE00) sorts first.
        self.assertEqual(canonical.dumps({"\ue000": 1, "\U0001F600": 2}),
                         '{"\U0001F600":2,"\ue000":1}'.encode("utf-8"))

    def test_no_whitespace_and_rfc8785_escapes(self):
        self.assertEqual(canonical.dumps({"b": [1, True, None], "a": "x\ny\u001f\"\\é/"}),
                         '{"a":"x\\ny\\u001f\\"\\\\é/","b":[1,true,null]}'.encode("utf-8"))

    def test_floats_refused_everywhere(self):
        self.assertEqual(code_of(canonical.dumps, {"v": 1.0}), "E_JSON_FLOAT")
        for text in ('{"v":1.0}', '{"v":1e3}', '{"v":NaN}', '{"v":Infinity}', '[-0.0]'):
            with self.subTest(text):
                self.assertEqual(code_of(canonical.loads, text), "E_JSON_FLOAT")

    def test_integer_range(self):
        canonical.dumps(2**63 - 1)
        canonical.dumps(-(2**63))
        self.assertEqual(code_of(canonical.dumps, 2**63), "E_INT_RANGE")
        self.assertEqual(code_of(canonical.loads, str(-(2**63) - 1)), "E_INT_RANGE")

    def test_strict_parsing(self):
        self.assertEqual(code_of(canonical.loads, '{"a":1,"a":2}'), "E_JSON_DUPLICATE_KEY")
        self.assertEqual(code_of(canonical.loads, b"\xff{}"), "E_JSON_INVALID")
        self.assertEqual(code_of(canonical.loads, "{"), "E_JSON_INVALID")
        self.assertEqual(code_of(canonical.loads, '"\\ud800"'), "E_JSON_INVALID")
        self.assertEqual(code_of(canonical.loads, "[" * 130 + "]" * 130), "E_JSON_DEPTH")

    def test_non_json_values_refused(self):
        self.assertEqual(code_of(canonical.dumps, {"v": (1, 2)}), "E_JSON_TYPE")
        self.assertEqual(code_of(canonical.dumps, {1: "x"}), "E_JSON_TYPE")


class Ids(unittest.TestCase):
    """R1: a capsule's ID is its content."""

    def test_signing_is_deterministic(self):
        self.assertEqual(capsule.make("rule", RULE, KEY_A), capsule.make("rule", RULE, KEY_A))

    def test_one_character_changes_the_id(self):
        c = capsule.make("rule", RULE, KEY_A)
        edited = copy.deepcopy(c)
        edited["body"]["name"] = "Add watex"
        self.assertNotEqual(capsule.compute_id(edited), c["id"])
        self.assertEqual(code_of(capsule.check, edited), "E_ID_MISMATCH")

    def test_tags_are_part_of_the_id_and_must_be_canonical(self):
        plain = capsule.make("rule", RULE, KEY_A)
        tagged = capsule.make("rule", RULE, KEY_A, tags=["night", "home", "home"])
        self.assertEqual(tagged["tags"], ["home", "night"])
        self.assertNotEqual(plain["id"], tagged["id"])
        for bad in (["night", "home"], ["home", "home"], [], [""]):
            with self.subTest(bad):
                c = copy.deepcopy(tagged)
                c["tags"] = bad
                self.assertIn(code_of(capsule.check, resign(c, KEY_A)), ("E_FIELD_VALUE", "E_FIELD_TYPE"))

    def test_id_prefix(self):
        c = capsule.make("rule", RULE, KEY_A)
        c["id"] = "md5:" + c["id"][7:]
        self.assertEqual(code_of(capsule.check, c), "E_ID_PREFIX")


class Signatures(unittest.TestCase):
    """R2: refuse bad signatures and untrusted authors, each with its own code."""

    def setUp(self):
        self.c = capsule.make("observation", OBS, KEY_A)

    def test_valid_and_trusted(self):
        capsule.check(self.c, trusted={A})

    def test_untrusted_author(self):
        self.assertEqual(code_of(capsule.check, self.c, trusted={B}), "E_AUTHOR_UNTRUSTED")
        self.assertEqual(code_of(capsule.check, self.c, trusted=set()), "E_AUTHOR_UNTRUSTED")

    def test_signature_changed(self):
        c = copy.deepcopy(self.c)
        c["sig"] = ("0" if c["sig"][0] != "0" else "1") + c["sig"][1:]
        self.assertEqual(code_of(capsule.check, c), "E_SIG_INVALID")

    def test_signature_malformed(self):
        for bad in ("", "xyz", self.c["sig"].upper(), self.c["sig"][:-2], 123):
            with self.subTest(bad):
                c = dict(self.c, sig=bad)
                self.assertEqual(code_of(capsule.check, c), "E_SIG_FORMAT")

    def test_signed_by_one_key_claiming_another(self):
        # B signs a capsule that names A as author: the signature can't verify as A's.
        c = dict(copy.deepcopy(self.c), author=A)
        c = resign(c, KEY_B)
        self.assertEqual(code_of(capsule.check, c), "E_SIG_INVALID")

    def test_author_swapped_after_signing(self):
        c = dict(copy.deepcopy(self.c), author=B)
        c["id"] = capsule.compute_id(c)  # forger fixes the id but can't sign as B
        self.assertEqual(code_of(capsule.check, c), "E_SIG_INVALID")

    def test_author_key_malformed(self):
        c = resign(dict(copy.deepcopy(self.c), author="ed25519:XYZ"), KEY_A)
        self.assertEqual(code_of(capsule.check, c), "E_KEY_FORMAT")

    def test_unsigned_capsule_refused(self):
        c = {k: v for k, v in self.c.items() if k != "sig"}
        self.assertEqual(code_of(capsule.check, c), "E_FIELD_MISSING")


class Shape(unittest.TestCase):
    """Every refusal is specific and never silent."""

    def bad(self, ctype, body, want):
        c = resign({"jig": 1, "type": ctype, "author": A, "body": body}, KEY_A)
        self.assertEqual(code_of(capsule.check, c), want)

    def test_all_four_types_accepted(self):
        for ctype, body in (("observation", OBS), ("rule", RULE), ("constraint", CONSTRAINT), ("goal", GOAL)):
            with self.subTest(ctype):
                capsule.check(capsule.make(ctype, body, KEY_A), trusted={A})

    def test_envelope(self):
        c = capsule.make("rule", RULE, KEY_A)
        self.assertEqual(code_of(capsule.check, dict(c, extra=1)), "E_FIELD_UNKNOWN")
        self.assertEqual(code_of(capsule.check, resign(dict(c, jig=2), KEY_A)), "E_VERSION")
        self.assertEqual(code_of(capsule.check, resign(dict(c, jig=True), KEY_A)), "E_VERSION")
        self.assertEqual(code_of(capsule.check, resign(dict(c, type="fact"), KEY_A)), "E_TYPE_UNKNOWN")
        self.assertEqual(code_of(capsule.check, []), "E_FIELD_TYPE")

    def test_observation(self):
        self.bad("observation", dict(OBS, at="2026-10-25T10:00:00+00:00"), "E_FIELD_VALUE")
        self.bad("observation", dict(OBS, at="2026-10-25 10:00:00Z"), "E_FIELD_VALUE")
        self.bad("observation", dict(OBS, facts=[]), "E_FIELD_TYPE")
        self.bad("observation", dict(OBS, facts=[{"e": "me", "a": "x", "v": {"no": 1}}]), "E_FIELD_TYPE")
        self.bad("observation", dict(OBS, facts=[{"e": "me", "a": "x", "v": 1, "scope": "local"}]), "E_FIELD_VALUE")
        self.bad("observation", dict(OBS, facts=[{"e": "me", "a": "x", "v": 1, "confidence": 80}]), "E_FIELD_UNKNOWN")
        self.bad("observation", {k: v for k, v in OBS.items() if k != "source"}, "E_FIELD_MISSING")

    def test_rule(self):
        self.bad("rule", dict(RULE, priority="10"), "E_FIELD_TYPE")
        self.bad("rule", dict(RULE, priority=True), "E_FIELD_TYPE")
        self.bad("rule", dict(RULE, then=[]), "E_FIELD_TYPE")
        both = {"set": {"e": "a", "a": "b", "v": 1}, "unset": {"e": "a", "a": "b"}}
        self.bad("rule", dict(RULE, then=[both]), "E_FIELD_VALUE")
        self.bad("rule", dict(RULE, then=[{"delete": {"e": "a", "a": "b"}}]), "E_FIELD_VALUE")
        self.bad("rule", dict(RULE, then=[{"unset": {"e": "a", "a": "b", "v": 1}}]), "E_FIELD_UNKNOWN")

    def test_constraint_and_goal(self):
        self.bad("constraint", dict(CONSTRAINT, severity="error"), "E_FIELD_VALUE")
        self.bad("goal", dict(GOAL, deadline="tomorrow"), "E_FIELD_VALUE")
        capsule.check(capsule.make("goal", {"name": "g", "done_when": True}, KEY_A))


class Timestamps(unittest.TestCase):
    def test_valid(self):
        for t in ("2026-10-25T21:00:00Z", "2026-06-12T21:30:00+01:00", "2026-01-01T00:00:00-12:00",
                  "2026-01-01T00:00:00+14:00", "2024-02-29T12:00:00+05:30"):
            with self.subTest(t):
                timestamps.parse(t)

    def test_invalid(self):
        for t in ("2026-10-25T21:00:00+00:00", "2026-10-25T21:00:00-00:00", "2026-10-25T21:00:00+14:30",
                  "2026-10-25T21:00:00-13:00", "2025-02-29T12:00:00Z", "2026-10-25T21:00Z",
                  "2026-10-25T21:00:00.5Z", "2026-10-25T21:00:00+01:60", 20261025):
            with self.subTest(t):
                self.assertEqual(code_of(timestamps.parse, t), "E_FIELD_VALUE")

    def test_moments_compared_in_utc(self):
        self.assertLess(timestamps.to_utc("2026-10-25T21:30:00+01:00"), timestamps.to_utc("2026-10-25T21:00:00Z"))


if __name__ == "__main__":
    unittest.main()
