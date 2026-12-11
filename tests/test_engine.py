"""P2 tests: expressions (R3), firing (R4), constraints (R5), goals (R6), determinism (R9).

The strongest test replays every observation in the original JIG's eight
worked examples through the new engine, and checks each session record
matches the one the original wrote, byte for byte.
"""

import copy
import json
import random
import subprocess
import sys
import unittest
from pathlib import Path

from jig import canonical, capsule, engine, expr, keys
from jig.errors import JigError

ORIGINAL = Path(__file__).parent / "vectors" / "original"
KEY = keys.from_seed(bytes(range(32)))


def code_of(fn, *args):
    try:
        fn(*args)
    except JigError as exc:
        return exc.code
    return None


def obs(facts, at="2026-10-25T23:10:00+01:00", source="test"):
    return capsule.make("observation", {"name": "o", "at": at, "source": source,
                                        "facts": [dict(zip(("e", "a", "v"), f)) for f in facts]}, KEY)


def rule(name, priority, when, then):
    return capsule.make("rule", {"name": name, "priority": priority, "when": when, "then": then}, KEY)


def setv(e, a, v, scope=None):
    action = {"set": {"e": e, "a": a, "v": v}}
    if scope:
        action["scope"] = scope
    return action


class OriginalJournals(unittest.TestCase):
    """Every session record in the original's examples, reproduced byte for byte."""

    def test_all_observations_reproduce_the_original_records(self):
        examples = sorted(p for p in ORIGINAL.iterdir() if p.is_dir())
        self.assertEqual(len(examples), 8)
        checked = 0
        for example in examples:
            store = {"sha256:" + p.stem: canonical.loads(p.read_bytes()) for p in (example / "capsules").glob("*.json")}
            facts, active = {}, []
            for line in (example / "journal.jsonl").read_bytes().splitlines():
                entry = canonical.loads(line)
                if entry["kind"] == "admit":
                    active.append(store[entry["body"]["capsule"]])
                elif entry["kind"] == "retire":
                    active = [c for c in active if c["id"] != entry["body"]["capsule"]]
                elif entry["kind"] == "observe":
                    with self.subTest(example=example.name, seq=entry["seq"]):
                        record, facts = engine.run_cycle(facts, active, store[entry["body"]["observation"]])
                        self.assertEqual(canonical.dumps(record), canonical.dumps(entry["body"]))
                    checked += 1
        self.assertEqual(checked, 55)


class Expressions(unittest.TestCase):
    """R3: a small language, integers only, every expression finishes."""

    def ev(self, node, facts=None, o=None):
        expr.validate(node)
        return expr.evaluate(node, engine.World(facts or {}), engine.Observation(o or obs([("me", "x", 1)])))

    def test_every_operator(self):
        f = {("me", "n"): 5}
        o = obs([("door", "open", True)], at="2026-10-25T23:10:00+01:00", source="hall")
        cases = [
            ({"get": ["me", "n"]}, 5), ({"get": ["me", "none"]}, None),
            ({"has": ["me", "n"]}, True), ({"has": ["me", "none"]}, False),
            ({"input": ["door", "open"]}, True), ({"input": ["me", "n"]}, None),
            ({"obs": "at"}, "2026-10-25T23:10:00+01:00"), ({"obs": "time"}, "23:10"),
            ({"obs": "date"}, "2026-10-25"), ({"obs": "source"}, "hall"),
            ({"eq": [1, 1]}, True), ({"eq": [1, True]}, False), ({"eq": [0, None]}, False), ({"ne": [0, False]}, True),
            ({"lt": [1, 2]}, True), ({"le": [2, 2]}, True), ({"gt": ["b", "a"]}, True), ({"ge": ["a", "b"]}, False),
            ({"and": [True, True]}, True), ({"or": [False, True]}, True), ({"not": False}, True),
            ({"in": [2, [1, 2, 3]]}, True), ({"in": [True, [1]]}, False),
            ({"add": [2, 3]}, 5), ({"sub": [2, 3]}, -1),
        ]
        for node, want in cases:
            with self.subTest(node=node):
                got = self.ev(node, f, o)
                self.assertTrue(expr.same(got, want), (got, want))

    def test_errors_are_values_with_paths(self):
        for node, code, path in (
            ({"lt": [1, "a"]}, "E_TYPE_MISMATCH", "$.lt"),
            ({"and": [True, 1]}, "E_TYPE_MISMATCH", "$.and[1]"),
            ({"not": {"get": ["me", "none"]}}, "E_TYPE_MISMATCH", "$.not"),
            ({"add": [2**63 - 1, 1]}, "E_INT_RANGE", "$.add"),
            ({"add": [1, None]}, "E_TYPE_MISMATCH", "$.add"),
        ):
            with self.subTest(node=node):
                got = self.ev(node)
                self.assertIsInstance(got, expr.EvalError)
                self.assertEqual((got.code, got.path), (code, path))

    def test_short_circuit_skips_errors(self):
        self.assertIs(self.ev({"and": [False, {"lt": [1, "a"]}]}), False)
        self.assertIs(self.ev({"or": [True, {"lt": [1, "a"]}]}), True)

    def test_deepest_allowed_expression_evaluates(self):
        deep = True
        for _ in range(32):
            deep = {"not": deep}
        self.assertIs(self.ev(deep), True)

    def test_validation(self):
        deep = True
        for _ in range(32):
            deep = {"not": deep}
        expr.validate(deep)
        for node, code in (({"not": deep}, "E_EXPR_DEPTH"), ({"loop": [1]}, "E_EXPR_UNKNOWN_OP"),
                           ({"eq": [1]}, "E_EXPR_ARITY"), ({"and": []}, "E_EXPR_ARITY"),
                           ({"eq": [1, 2], "ne": [1, 2]}, "E_EXPR_FORM"), ([1, 2], "E_EXPR_FORM"),
                           ({"get": ["me", ""]}, "E_EXPR_FORM"), ({"obs": "clock"}, "E_EXPR_FORM"),
                           ({"in": [1, [{"get": ["a", "b"]}]]}, "E_EXPR_FORM") ):
            with self.subTest(node=node):
                self.assertEqual(code_of(expr.validate, node), code)

    def test_floats_refused_when_parsed(self):
        self.assertEqual(code_of(canonical.loads, '{"lt":[{"get":["me","n"]},1.5]}'), "E_JSON_FLOAT")

    def test_capsules_validate_their_expressions(self):
        self.assertEqual(code_of(rule, "r", 1, {"loop": []}, [setv("a", "b", 1)]), "E_EXPR_UNKNOWN_OP")
        self.assertEqual(code_of(rule, "r", 1, True, [setv("a", "b", {"eq": [1]})]), "E_EXPR_ARITY")
        self.assertEqual(code_of(rule, "x" * 201, 1, True, [setv("a", "b", 1)]), "E_FIELD_VALUE")


class Firing(unittest.TestCase):
    """R4: priority first, once per cycle, restart from the top; always finishes."""

    def test_worked_example_from_the_design(self):
        r1 = rule("R1", 10, {"eq": [{"input": ["door", "open"]}, True]}, [setv("house", "door_event", True)])
        r2 = rule("R2", 5, {"and": [{"eq": [{"get": ["house", "door_event"]}, True]}, {"ge": [{"obs": "time"}, "22:00"]}]},
                  [setv("house", "alert", "night door")])
        r3 = rule("R3", 5, {"ne": [{"get": ["house", "alert"]}, None]}, [setv("phone", "notify", {"get": ["house", "alert"]})])
        record, facts = engine.run_cycle({}, [r3, r2, r1], obs([("door", "open", True)]))
        self.assertEqual([f["rule"] for f in record["firings"]], [r1["id"], r2["id"], r3["id"]])
        self.assertEqual(facts[("phone", "notify")], "night door")

    def test_restart_lets_a_higher_rule_preempt(self):
        # low fires first and unlocks high; on the restart high must run before mid.
        low = rule("low", 1, True, [setv("x", "go", True)])
        high = rule("high", 9, {"has": ["x", "go"]}, [setv("x", "h", 1)])
        mid = rule("mid", 5, {"has": ["x", "go"]}, [setv("x", "m", 1)])
        record, _ = engine.run_cycle({}, [mid, low, high], obs([("me", "x", 1)]))
        self.assertEqual([f["rule"] for f in record["firings"]], [low["id"], high["id"], mid["id"]])

    def test_only_exactly_true_fires(self):
        # Kept from the original on purpose: a truthy guard doesn't fire and isn't an error.
        r = rule("r", 1, {"input": ["d", "s"]}, [setv("a", "b", 1)])
        record, _ = engine.run_cycle({}, [r], obs([("d", "s", "online")]))
        self.assertEqual((record["firings"], record["guard_errors"]), ([], []))

    def test_repeated_observed_fact_last_wins(self):
        # Kept from the original: input and state both see the last value.
        r = rule("r", 1, True, [setv("a", "seen", {"input": ["d", "s"]})])
        _, facts = engine.run_cycle({}, [r], obs([("d", "s", 1), ("d", "s", 2)]))
        self.assertEqual((facts[("d", "s")], facts[("a", "seen")]), (2, 2))

    def test_counter_adds_once_per_observation(self):
        add = rule("add", 1, True, [setv("me", "n", {"add": [{"get": ["me", "n"]}, 250]})])
        facts = {("me", "n"): 0}
        for _ in range(3):
            _, facts = engine.run_cycle(facts, [add], obs([("me", "x", 1)]))
        self.assertEqual(facts[("me", "n")], 750)

    def test_guard_errors_reported_from_final_pass(self):
        bad = rule("bad", 1, {"lt": [1, "a"]}, [setv("a", "b", 1)])
        record, _ = engine.run_cycle({}, [bad], obs([("me", "x", 1)]))
        self.assertEqual(record["guard_errors"], [{"rule": bad["id"], "code": "E_TYPE_MISMATCH", "path": "$.body.when.lt"}])

    def test_failed_action_is_skipped_and_later_actions_run(self):
        r = rule("r", 1, True, [setv("a", "x", {"add": [1, "z"]}), setv("a", "y", 2)])
        record, facts = engine.run_cycle({}, [r], obs([("me", "x", 1)]))
        self.assertEqual(record["firings"][0]["errors"], [{"code": "E_TYPE_MISMATCH", "path": "$.body.then[0].set.v.add"}])
        self.assertEqual(facts, {("me", "x"): 1, ("a", "y"): 2})

    def test_session_scope_cleared_and_unset(self):
        r = rule("r", 1, True, [setv("tmp", "t", 1, scope="session"), {"unset": {"e": "me", "a": "old"}}])
        record, facts = engine.run_cycle({("me", "old"): 3}, [r], obs([("me", "x", 1, )]))
        self.assertNotIn(("tmp", "t"), facts)
        self.assertNotIn(("me", "old"), facts)
        self.assertEqual(record["firings"][0]["changes"][1], {"op": "unset", "e": "me", "a": "old", "scope": "global", "was": 3})

    def test_random_rule_sets_always_finish_and_agree(self):
        rng = random.Random(20261211)
        for n in range(1000):
            rules = [rule(f"r{i}", rng.randint(0, 3),
                          rng.choice([True, False, {"has": ["x", f"a{rng.randint(0, 4)}"]},
                                      {"lt": [{"get": ["x", f"a{rng.randint(0, 4)}"]}, rng.randint(0, 5)]}]),
                          [setv("x", f"a{rng.randint(0, 4)}", rng.choice([rng.randint(0, 5), {"add": [{"get": ["x", "a0"]}, 1]}]))])
                     for i in range(rng.randint(1, 6))]
            o = obs([("x", "a0", rng.randint(0, 3))])
            first = engine.run_cycle({}, rules, o)[0]
            self.assertLessEqual(len(first["firings"]), len(rules))
            shuffled = rules[:]
            rng.shuffle(shuffled)
            self.assertEqual(canonical.dumps(engine.run_cycle({}, shuffled, o)[0]), canonical.dumps(first), n)


class Constraints(unittest.TestCase):
    """R5: a broken reject constraint undoes the whole observation, and the attempt is recorded."""

    def setUp(self):
        self.add = rule("Add water", 1, True,
                        [setv("me", "water_ml", {"add": [{"get": ["me", "water_ml"]}, {"input": ["me", "drank_ml"]}]})])
        self.max = capsule.make("constraint", {"name": "max", "severity": "reject",
                                               "must": {"le": [{"get": ["me", "water_ml"]}, 6000]}}, KEY)

    def test_typo_rejected_state_unchanged(self):
        start = {("me", "water_ml"): 800}
        record, facts = engine.run_cycle(start, [self.add, self.max], obs([("me", "drank_ml", 9000)]))
        self.assertEqual(record["outcome"], "rejected")
        self.assertEqual(facts, start)
        self.assertEqual(record["state_before"], record["state_after"])
        self.assertEqual(record["firings"][0]["changes"][0]["v"], 9800)  # the attempt is recorded
        self.assertEqual(record["goals"], [])

    def test_observed_facts_rolled_back_too(self):
        _, facts = engine.run_cycle({}, [self.add, self.max], obs([("me", "drank_ml", 9000)]))
        self.assertEqual(facts, {})

    def test_warn_keeps_change(self):
        warn = capsule.make("constraint", dict(self.max["body"], severity="warn"), KEY)
        record, facts = engine.run_cycle({("me", "water_ml"): 800}, [self.add, warn], obs([("me", "drank_ml", 9000)]))
        self.assertEqual(record["outcome"], "committed")
        self.assertEqual(record["constraints"], [{"id": warn["id"], "ok": False}])
        self.assertEqual(facts[("me", "water_ml")], 9800)

    def test_erroring_constraint_counts_as_failed(self):
        bad = capsule.make("constraint", {"name": "bad", "severity": "reject", "must": {"lt": [1, "a"]}}, KEY)
        record, _ = engine.run_cycle({}, [bad], obs([("me", "x", 1)]))
        self.assertEqual(record["constraints"][0], {"id": bad["id"], "ok": False,
                                                    "error": {"code": "E_TYPE_MISMATCH", "path": "$.body.must.lt"}})
        self.assertEqual(record["outcome"], "rejected")


class Goals(unittest.TestCase):
    """R6: open, done, missed or error."""

    def status(self, done_when, at, facts=None, deadline="2026-10-25T21:00:00Z"):
        body = {"name": "g", "done_when": done_when}
        if deadline:
            body["deadline"] = deadline
        g = capsule.make("goal", body, KEY)
        record, _ = engine.run_cycle(facts or {}, [g], obs([("me", "x", 1)], at=at))
        return record["goals"][0]

    def test_statuses(self):
        met = {"and": [{"has": ["me", "w"]}, {"ge": [{"get": ["me", "w"]}, 2000]}]}
        self.assertEqual(self.status(met, "2026-10-25T20:00:00Z")["status"], "open")
        self.assertEqual(self.status(met, "2026-10-25T21:00:00Z")["status"], "open")  # exactly at deadline
        self.assertEqual(self.status(met, "2026-10-25T21:00:01Z")["status"], "missed")
        self.assertEqual(self.status(met, "2026-10-25T23:00:00Z", {("me", "w"): 2000})["status"], "done")
        self.assertEqual(self.status(met, "2026-10-26T09:00:00Z", deadline=None)["status"], "open")
        err = self.status({"lt": [1, "a"]}, "2026-10-25T20:00:00Z")
        self.assertEqual(err, {"id": err["id"], "status": "error",
                               "error": {"code": "E_TYPE_MISMATCH", "path": "$.body.done_when.lt"}})

    def test_deadline_compared_in_utc(self):
        # 21:30 at +01:00 is 20:30 UTC: before a 21:00Z deadline.
        self.assertEqual(self.status(False, "2026-10-25T21:30:00+01:00")["status"], "open")


class Determinism(unittest.TestCase):
    """R9: same inputs, same bytes, in a separate process too."""

    def test_separate_process_gives_identical_bytes(self):
        script = (
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "from tests.test_engine import Constraints; c = Constraints(); c.setUp();"
            "from jig import engine, canonical; from tests.test_engine import obs;"
            "r, _ = engine.run_cycle({('me','water_ml'): 800}, [c.add, c.max], obs([('me','drank_ml',400)]));"
            "sys.stdout.write(canonical.dumps(r).decode())"
        )
        root = str(Path(__file__).resolve().parent.parent)
        out = subprocess.run([sys.executable, "-B", "-c", script, root], capture_output=True, text=True,
                             encoding="utf-8", check=True, cwd=root).stdout
        c = Constraints()
        c.setUp()
        here, _ = engine.run_cycle({("me", "water_ml"): 800}, [c.add, c.max], obs([("me", "drank_ml", 400)]))
        self.assertEqual(out, canonical.dumps(here).decode())

    def test_order_of_mixed_capsules_does_not_matter(self):
        c = Constraints()
        c.setUp()
        g = capsule.make("goal", {"name": "g", "done_when": {"has": ["me", "water_ml"]}}, KEY)
        warn = capsule.make("constraint", dict(c.max["body"], severity="warn", name="w"), KEY)
        items = [c.add, c.max, g, warn]
        o = obs([("me", "drank_ml", 400)])
        first = canonical.dumps(engine.run_cycle({("me", "water_ml"): 800}, items, o)[0])
        rng = random.Random(7)
        for _ in range(20):
            rng.shuffle(items)
            self.assertEqual(canonical.dumps(engine.run_cycle({("me", "water_ml"): 800}, items, o)[0]), first)

    def test_engine_reads_no_clock_or_randomness(self):
        source = (Path(engine.__file__).read_text(encoding="utf-8") + Path(expr.__file__).read_text(encoding="utf-8"))
        for word in ("datetime.now", "time.time", "import random", "import os", "uuid", "open("):
            self.assertNotIn(word, source)


if __name__ == "__main__":
    unittest.main()
