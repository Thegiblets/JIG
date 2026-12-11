# Outside critique of P1 and P2: Gemini CLI

Date: 2026-12-11. Tool: Gemini CLI 0.71.1, headless and read-only. The plan, source and tests went in on stdin.
It was asked for bugs with failing inputs, unproven requirements, security issues and over-building.
Every claim was checked against the code and against the original JIG before acting on it.

## Verdicts

| # | Claim | Verdict | Action |
|---|---|---|---|
| 1 | An invalid Ed25519 point crashes `capsule.check` with a ValueError | **Wrong.** Tried three invalid keys with a recomputed ID; all give `E_SIG_INVALID`. | None |
| 2 | A non-boolean guard silently doesn't fire and logs no error | **True, by design.** The original does the same ("only exactly true fires"). Changing it would break compatibility with the original journals. | Test pins the behaviour |
| 3 | R3: deep expressions are validated but never evaluated | **Fair gap.** | Test added |
| 4 | R4: no test of a lower rule unlocking a higher one on restart | **Fair gap.** | Test added |
| 5 | R6: a goal met after its deadline shows "done", not "missed" | **True, by design.** It matches the original; the 55-record replay depends on it. | None |
| 6 | R9: shuffling only tested on rules, not mixed capsules | **Fair gap.** | Test added |
| 7 | Signature checked before trust: forged capsules cost CPU | **Minor.** An Ed25519 check costs well under 1 ms, and the error order (`E_SIG_INVALID` before `E_AUTHOR_UNTRUSTED`) follows the original. | None |
| 8 | Repeated (e, a) in one observation is allowed | **True, by design.** It matches the original; the last value wins for both input and state. | Test pins the behaviour |
| 9 | UTF-16 key sorting is over-built | **Wrong for this project.** It's needed to match the original's bytes and IDs. | None |
| 10 | Session vs global scope is over-built | **Wrong for this project.** It's part of the format: `scope` appears in the records. | None |

Result: 0 bugs, 3 test gaps closed, 2 inherited behaviours now pinned by tests. 57 tests pass.

## Raw output

### 1. Correctness Bugs

* **Unhandled `ValueError` crash on malformed Ed25519 public keys** (*High*)
  * **File/Function:** `jig/keys.py:verify` (invoked via `capsule.check`)
  * **Issue:** `check_public` only validates the regex `^ed25519:[0-9a-f]{64}$`. It does not catch points not on Curve25519. When passed arbitrary bytes, `Ed25519PublicKey.from_public_bytes()` raises an unhandled `ValueError`, crashing the engine instead of raising a structured `JigError`.
  * **Concrete Failing Input:** Capsule with author `"ed25519:" + "ff" * 32`. `capsule.check(...)` crashes with `ValueError: The provided bytes do not represent a valid Ed25519 public key` instead of `E_KEY_FORMAT`.

* **Non-boolean guard expressions silently dropped without error** (*Medium*)
  * **File/Function:** `jig/engine.py:fire_rules` and `jig/expr.py:validate`
  * **Issue:** `expr.validate` permits any valid expression node at the root of a rule's `when` (e.g. `{"add": [1, 2]}`). In `fire_rules`, `if result is True:` checks strict identity. Truthy integers/strings evaluate without `EvalError` but fail `is True`. The rule silently never fires, and no guard error is recorded in `record["guard_errors"]`.
  * **Concrete Failing Input:** Rule with `when: {"get": ["device", "status"]}` where fact is `"online"`. The guard evaluates to `"online"`, silently never fires, and records zero `guard_errors`.

---

### 2. Requirements R1–R6 and R9 Not Proven by Tests

* **R3 (Expressions finish on deep nesting):** `test_validation` tests nesting up to depth 32 in `validate()`, but **never calls `evaluate()`** on deeply nested expressions. It verifies AST recursion limits, not evaluation execution.
* **R4 (Priority restart on rule firing):** `test_worked_example_from_the_design` fires rules in decreasing priority order (10 $\to$ 5 $\to$ 5). No test verifies that a lower-priority rule firing unlocks a previously false *higher-priority* rule that then preempts lower-priority rules on the restart pass.
* **R6 (Goal status lifecycle):** In `engine._goal`, `met` precedes deadline checks:
  ```python
  elif met: result["status"] = "done"
  elif "deadline" in goal["body"] and ...: result["status"] = "missed"
  ```
  `Goals.test_statuses` passes an observation at `23:00:00Z` against a deadline of `21:00:00Z` and asserts status `"done"`. Completing a goal *after* a missed deadline marks it `"done"`, contradicting the definition of a deadline.
* **R9 (Determinism under shuffled input order):** `Determinism` tests identical output from a subprocess, but never shuffles the active capsule set (rules, constraints, and goals mixed). Shuffling is only tested across pure rules in `Firing.test_random_rule_sets_always_finish_and_agree`.

---

### 3. Security Issues: Canonical JSON, Signatures, Trust

* **Signature verification before author trust check (DoS)** (*Medium*)
  * `jig/capsule.py:check` calls `keys.verify(...)` before checking `capsule["author"] not in trusted`. An untrusted caller can flood the engine with forged capsules, forcing expensive Ed25519 signature checks on every capsule before rejecting the author.
* **Unchecked observation fact collisions** (*Low*)
  * `capsule._observation` allows duplicate `(e, a)` pairs within `facts`. In `run_cycle`, `world.write` executes and journals each entry sequentially, but `obs.facts` in `Observation` collapses them via a dict comprehension, masking which fact expressions actually read via `input`.

---

### 4. Over-Built for a One-Week C1 Project

* **Custom RFC 8785 UTF-16 code-unit sorting:** `canonical._key_order` manually encodes to UTF-16BE to sort surrogate pairs against BMP characters. Standard lexical sort (`sorted(dict.keys())`) would have sufficed for a closed C1 engine that only controls its own schema.
* **Dual-scope machinery (`session` vs `global`):** `World.scopes["session"]` introduces scope-resolution hierarchies and unset semantics across `apply`, `write`, and `lookup`, but session facts are discarded immediately when `run_cycle` returns. A simple temporary dictionary passed into rule evaluation would achieve the same result with half the code.
