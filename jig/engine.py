"""World state, the rule engine and the cycle.

run_cycle() is a pure function of (global facts, active capsules,
observation). It never reads the clock, the filesystem, the network or
random numbers, so the same inputs always give the same session record.
"""

import hashlib

from . import canonical, timestamps
from .expr import EvalError, evaluate

_ABSENT = object()
GOAL_STATUSES = ("open", "done", "missed", "error")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def active_hash(capsule_ids):
    """Identifies every active rule, constraint and goal: sorted, de-duplicated, newline-joined."""
    return digest("\n".join(sorted(set(capsule_ids))).encode("utf-8"))


def state_hash(facts):
    """Hash of global facts as sorted [e, a, v] triples."""
    return digest(canonical.dumps([[e, a, v] for (e, a), v in sorted(facts.items())]))


class World:
    """Facts per scope. lookup() reads session first, then global."""

    def __init__(self, global_facts):
        self.scopes = {"global": dict(global_facts), "session": {}}

    def lookup(self, e, a):
        for scope in ("session", "global"):
            if (e, a) in self.scopes[scope]:
                return True, self.scopes[scope][(e, a)]
        return False, None

    def write(self, scope, e, a, value):
        """Set a fact, or remove it with _ABSENT. Returns the change, with 'was' only if it existed."""
        facts = self.scopes[scope]
        change = {"op": "unset" if value is _ABSENT else "set", "e": e, "a": a, "scope": scope}
        if value is not _ABSENT:
            change["v"] = value
        if (e, a) in facts:
            change["was"] = facts[(e, a)]
        if value is _ABSENT:
            facts.pop((e, a), None)
        else:
            facts[(e, a)] = value
        return change

    def apply(self, actions, obs, path):
        """Run a rule's actions in order. A value that errors skips that action only."""
        changes, errors = [], []
        for i, action in enumerate(actions):
            scope = action.get("scope", "global")
            if "set" in action:
                target = action["set"]
                value = evaluate(target["v"], self, obs, f"{path}[{i}].set.v")
                if isinstance(value, EvalError):
                    errors.append(value)
                    continue
                changes.append(self.write(scope, target["e"], target["a"], value))
            else:
                target = action["unset"]
                changes.append(self.write(scope, target["e"], target["a"], _ABSENT))
        return changes, errors


class Observation:
    """What expressions can read from the observation that started the cycle."""

    def __init__(self, capsule):
        body = capsule["body"]
        self.body = body
        self.facts = {(f["e"], f["a"]): f["v"] for f in body["facts"]}

    def field(self, name):
        at = self.body["at"]
        if name == "at":
            return at
        if name == "time":
            return at[11:16]   # local HH:MM, as the reporter wrote it
        if name == "date":
            return at[:10]     # local YYYY-MM-DD
        return self.body["source"]


def rule_order(rules):
    """Highest priority first, then capsule id ascending."""
    return sorted(rules, key=lambda r: (-r["body"]["priority"], r["id"]))


def fire_rules(world, rules, obs):
    """Forward chaining, one rule per round, each rule at most once per cycle.

    After each firing, start again from the top, so a higher-priority rule
    that becomes true is never skipped. Ends after a full pass with nothing
    fired, so it runs at most N rounds. Guard errors come from that final pass.
    """
    ordered = rule_order(rules)
    fired, firings, round_no = set(), [], 0
    while True:
        guard_errors = []
        for rule in ordered:
            if rule["id"] in fired:
                continue
            result = evaluate(rule["body"]["when"], world, obs, "$.body.when")
            if isinstance(result, EvalError):
                guard_errors.append({"rule": rule["id"], **result.to_json()})
                continue
            if result is True:
                round_no += 1
                changes, errors = world.apply(rule["body"]["then"], obs, "$.body.then")
                firing = {"round": round_no, "rule": rule["id"], "changes": changes}
                if errors:
                    firing["errors"] = [e.to_json() for e in errors]
                firings.append(firing)
                fired.add(rule["id"])
                break
        else:
            return firings, guard_errors


def _holds(expression, world, obs, path):
    """(True, None) only if the expression is exactly true; an error counts as not holding."""
    result = evaluate(expression, world, obs, path)
    if isinstance(result, EvalError):
        return False, result
    return result is True, None


def run_cycle(global_facts, active, observation):
    """One observation in, one session record and the new global facts out.

    active: every active rule, constraint and goal capsule, in any order.
    Returns (record, new_global_facts). A rejected cycle returns the old facts.
    """
    rules = [c for c in active if c["type"] == "rule"]
    constraints = sorted((c for c in active if c["type"] == "constraint"), key=lambda c: c["id"])
    goals = sorted((c for c in active if c["type"] == "goal"), key=lambda c: c["id"])
    before = state_hash(global_facts)
    world = World(global_facts)
    obs = Observation(observation)

    observed = [world.write(f.get("scope", "global"), f["e"], f["a"], f["v"])
                for f in observation["body"]["facts"]]
    firings, guard_errors = fire_rules(world, rules, obs)

    results, rejected = [], False
    for c in constraints:
        ok, error = _holds(c["body"]["must"], world, obs, "$.body.must")
        result = {"id": c["id"], "ok": ok}
        if error:
            result["error"] = error.to_json()
        results.append(result)
        if not ok and c["body"]["severity"] == "reject":
            rejected = True

    if rejected:
        new_facts, goal_results = dict(global_facts), []
    else:
        new_facts = world.scopes["global"]
        goal_results = [_goal(g, world, obs) for g in goals]

    record = {
        "observation": observation["id"],
        "active": active_hash([c["id"] for c in active]),
        "state_before": before,
        "observed": observed,
        "firings": firings,
        "guard_errors": guard_errors,
        "constraints": results,
        "goals": goal_results,
        "outcome": "rejected" if rejected else "committed",
        "state_after": state_hash(new_facts),
    }
    return record, new_facts


def _goal(goal, world, obs):
    met, error = _holds(goal["body"]["done_when"], world, obs, "$.body.done_when")
    result = {"id": goal["id"]}
    if error:
        result["status"] = "error"
        result["error"] = error.to_json()
    elif met:
        result["status"] = "done"
    elif "deadline" in goal["body"] and \
            timestamps.to_utc(obs.body["at"]) > timestamps.to_utc(goal["body"]["deadline"]):
        result["status"] = "missed"
    else:
        result["status"] = "open"
    return result
