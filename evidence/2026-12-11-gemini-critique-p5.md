# Outside critique of P5 (jig-verify and CI): Gemini CLI

Date: 2026-12-11. Tool: Gemini CLI 0.71.1, headless and read-only, run outside both repos. It was given the journal spec, the plan, jig_verify.py and its tests and README, JIG's tamper-set generator and test, both CI workflows, and JIG's journal.py for comparison, all on stdin.
Each claim was checked against both codebases before acting on it.

## Verdicts

| # | Claim | Verdict | Action |
|---|---|---|---|
| 1 | A capsule with `jig: 2` is accepted by jig-verify, refused by JIG | **True.** It needs an author's signature. | Checked; tamper case `capsule_wrong_version` |
| 2 | A malformed capsule body is accepted by jig-verify | **True, by design** for this version. Rebuilding JIG's expression checker would mean sharing its logic. | Stated plainly in the README and the CHANGELOG under "Bad" |
| 3 | A garbage capsule file gives a different code | **True.** | Now `E_JSON_INVALID` like JIG; tamper case `capsule_garbage` |
| 4 | A missing capsule field gives `E_FIELD_UNKNOWN`, not `E_FIELD_MISSING` | **True.** | Split into two checks |
| 5 | An unknown capsule type gives a different code | **True.** | `E_TYPE_UNKNOWN`; tamper case `capsule_unknown_type` |
| 6 | A malformed genesis author gives a different code | **True.** | `E_AUTH_INVALID` like JIG |
| 7 | The engine key holder can rewrite outcomes | **True, and already documented.** It's the known limit; replay or an anchor catches it. | None |
| 8 | `observe` bodies aren't schema-checked | **True.** | README now says so |
| 9 | Truncation passes without an anchor | **Documented and tested.** | None |
| 10 | V1 compares whole files only, and skips without JIG | **Partly fair.** The import check is the main proof; CI checks out JIG so the test doesn't skip there. | None |
| 11 | V2 uses a static oracle | **By design.** Both sides run against the same hand-written codes, and JIG's CI rebuilds the set. | None |
| 12 | JIG's CI fails on a format change until jig-verify is updated | **True, and intended.** | Comment says how to update |
| 13 | V3 doesn't test anchors on the original samples | **Minor.** Anchors are tested in V2. | None |
| 14 | README: a malformed anchor exits 1, not 2 | **True.** | Now exits 2; tested |
| 15 | README leaves out constraints and goals, and understates the body limit | **True.** | Reworded |

Result: 6 fixes to jig-verify, 3 tamper cases added (26 now), and 4 README corrections. Everything else is by design or already documented. JIG 98 tests and jig-verify 11 tests pass.

## Raw output

### 1. Disagreements between `jig_verify.py` and JIG's `journal.py`
*(Ranked by severity)*

* **Capsule `jig` version mismatch (Accept vs Reject):**
  * *Concrete edit:* In `capsules/<id>.json`, set `"jig": 2`, re-hash and re-sign with author key, then update the `admit` entry in `journal.jsonl` and re-sign the hash chain.
  * *Disagreement:* `jig_verify.py` **accepts** (it never validates `c["jig"]`). JIG's `journal.py` **rejects** with `E_VERSION` via `capsule.parse()`.
* **Malformed capsule expressions/body (Accept vs Reject):**
  * *Concrete edit:* In an admitted rule capsule, set `"when": {"invalid_operator": 1}`, re-hash, re-sign, and update the journal.
  * *Disagreement:* `jig_verify.py` **accepts** (it never validates capsule bodies). JIG's `journal.py` **rejects** with `E_OP_UNKNOWN` during `capsules.check()`.
* **Invalid JSON in capsule store (Different error code):**
  * *Concrete edit:* Replace the contents of any referenced `capsules/<id>.json` with non-JSON bytes `{bad`.
  * *Disagreement:* `jig_verify.py` raises `E_ID_MISMATCH` (*"capsule file ... isn't valid JSON"*). JIG's `journal.py` raises `E_JSON_INVALID` (propagated from `canonical.loads`).
* **Missing capsule envelope field (Different error code):**
  * *Concrete edit:* Create a capsule missing `"body"`: `{"author": ..., "id": ..., "jig": 1, "sig": ..., "type": "rule"}`, hashed without `"body"` and referenced in `admit`.
  * *Disagreement:* `jig_verify.py` raises `E_FIELD_UNKNOWN` (`set(CAPSULE) <= set(c)` fails). JIG raises `E_FIELD_MISSING`.
* **Unknown capsule `type` (Different error code):**
  * *Concrete edit:* Admitted capsule has `"type": "unknown"`.
  * *Disagreement:* `jig_verify.py` raises `E_NOT_ADMISSIBLE`. JIG raises `E_TYPE_UNKNOWN`.
* **Genesis with malformed author key (Different error code):**
  * *Concrete edit:* In `journal[0]`, set `"by": "bad_key"`, recompute hash and re-sign with engine key.
  * *Disagreement:* `jig_verify.py` raises `E_AUTHOR_UNTRUSTED` (`body["by"] == self.author` fails). JIG raises `E_AUTH_INVALID` (`keys.verify` fails with `E_KEY_FORMAT`, caught and re-raised as `E_AUTH_INVALID`).

---

### 2. Ways a Tampered Journal Could Pass `jig-verify`

* **Observation state rewriting (engine key holder):** An attacker holding the engine key can alter `state_after`, `fired`, or `facts` in `observe` bodies, update hashes, and re-sign. Because `jig-verify` does not execute rules, it passes completely unless caught by an external anchor.
* **Observe payload injection:** `jig_verify.py` does not validate `observe` body schemas. Extra arbitrary fields injected into `observe` entries pass.
* **Corrupt capsule schemas and tags:** Capsules with illegal syntax, floats, cyclic structures, or malformed tags (`"tags": 123` or duplicate items) pass `jig-verify`.
* **Truncation/rebuild without anchor:** Omitting `--anchor` allows truncated or rewritten histories to pass.

---

### 3. Gaps in V1–V3 Proofs and CI

* **V1 proof is weak and skippable:** `hashes(ROOT) & hashes(jig)` only compares whole-file SHA-256 hashes. Copy-pasted code with a single comment changed passes. Additionally, the test silently skips (`skipTest`) if JIG is not checked out next to `jig-verify`.
* **V2 uses a static oracle:** `test_verify.py` checks against `expected.json`, which is derived from hardcoded expectations in `make_tamper_set.py:CASES`, not from executing JIG. Disagreements outside those 22 cases go undetected.
* **CI cross-repo deadlock:** In `tamper-set-matches-jig-verify`, JIG's CI tests against `Thegiblets/jig-verify` default branch. A format change in JIG immediately breaks CI, preventing PR merges until `jig-verify` is somehow updated first.
* **V3 lacks anchor testing on samples:** `test_original_jig_journals_pass` runs with `anchors=()`.

---

### 4. Misleading Statements in README

* **Exit code mismatch:** README states exit `2` is for usage errors. A malformed anchor flag (`--anchor invalid`) raises `E_ANCHOR_FORMAT` and exits `1`, not `2`. Only `E_KEY_FORMAT` with `seq is None` exits `2`.
* **Incomplete capsule list:** Under "What it checks", README lists *"Every admitted rule and every observation..."*, omitting constraints and goals.
* **Understated body verification limit:** *"not whether its rule is well formed"* obscures that *no* capsule type (constraints, goals, observations) or version field (`jig: 1`) is verified.
