# Outside critique of P3 (the journal): Gemini CLI

Date: 2026-12-11. Tool: Gemini CLI 0.71.1, headless and read-only, run outside the repo. It was given the original journal spec, the plan, journal.py and its supporting modules, and the tests, all on stdin.
Each claim was checked against the code and the original before acting on it.

## Verdicts

| # | Claim | Verdict | Action |
|---|---|---|---|
| 1 | `admit`/`observe` store an untrusted author's capsule before the trust check refuses it | **True.** It leaves orphan files on a refusal. | Trust checked before storing; test asserts nothing from the stranger is stored |
| 2a | `open` replays everything before checking the engine key | **Wrong.** Verifying the whole chain is what `open` is for; the key check only stops writes with the wrong key. | None |
| 2b | Passing a public-key string as the engine key raises AttributeError | **True but out of scope.** It's an internal API misuse; the P4 CLI loads keys itself. | None |
| 2c | `E_ENGINE_KEY` has no `journal[0]` location | **True.** | Fixed and tested |
| 3 | A malformed capsule reference gives `E_ID_PREFIX`, not `E_CHAIN_FORMAT` | **True.** The original uses `E_CHAIN_FORMAT`. | Fixed; test uses a path-traversal id |
| 4 | Re-chaining with the engine key up to an author approval isn't tested | **Fair gap.** | Test: verify gives `E_AUTH_INVALID` at seq 9, replay gives `E_REPLAY_DIVERGED` at seq 6 |
| 5 | Edited or deleted observation capsules aren't tested | **Fair gap.** | Test added |
| 6 | The original journals in `tests/vectors/original` don't exist | **Wrong.** Gemini only saw stdin. The folder holds 8 examples, and the test asserts there are 8. | None |
| 7 | Moved approvals are only tested for `retire` | **Minor.** All four kinds share one code path (`auth_message`). | None |
| 8 | A bad `retire` reason gives `E_FIELD_VALUE`, not `E_CHAIN_FORMAT` | **True.** The original uses `E_CHAIN_FORMAT`. | Fixed |

Result: 4 fixes, 3 tests added, 3 claims wrong or out of scope. 90 tests pass.

## Raw output

### 1. Correctness and Security Bugs in `journal.py`

**[HIGH] State Pollution via Untrusted Capsule Write**
* **Code:** `Journal.admit()` and `Journal.observe()` call `self.store.put(capsule)` before verifying author trust in `self._append()`. `Store.put()` performs no trust checks.
* **Attack / Failing Input:** An unauthenticated or untrusted author submits a capsule to `admit()` or `observe()`. The capsule is immediately written to disk under `capsules/<hex>.json`. `self._append()` subsequently rejects the transaction with `E_AUTHOR_UNTRUSTED`, but the file remains in the store. An attacker can fill disk space or pre-stage forged capsules into the store ahead of potential admission.

**[MEDIUM] Deferred Engine Key Verification & Type Crash in `Journal.open`**
* **Code:** `Journal.open()` (lines 231–233) iterates through and commits all entries via `ledger.check()` *before* checking `keys.public_name(engine_key) != ledger.engine`.
* **Attack / Failing Input:** 
  1. If an attacker replaces history with their own engine key and entry 5 contains invalid signatures or diverged replay, `Journal.open(home, engine_key)` aborts at seq 5 (`E_REPLAY_DIVERGED`), executing full cycle replay under the attacker's key rather than rejecting genesis (`E_ENGINE_KEY` at seq 0).
  2. Passing an engine public key string (`"ed25519:<hex>"`) instead of an `Ed25519PrivateKey` crashes with `AttributeError` (`'str' object has no attribute 'public_key'`).
  3. `JigError("E_ENGINE_KEY")` is raised without `where="journal[0]"`, violating the spec contract that every error identifies `journal[<seq>]`.

**[LOW] Internal Store Code Leaks on Malformed Journal Bodies**
* **Code:** `Store._path()` raises `E_ID_PREFIX` when `capsule_id` is not `sha256:[0-9a-f]{64}`, which `Ledger._capsule()` bubbles up directly.
* **Failing Input:** An entry with `body: {"capsule": "bad-id"}` or `{"observation": 123}` raises `E_ID_PREFIX` instead of chain framing error `E_CHAIN_FORMAT`.

---

### 2. Unproven Tamper Table Rows and Requirements

* **Tamper Table Row 3 (Re-chained history with engine key):** `test_edited_and_resigned_with_engine_key` only re-signs entry 6, leaving entry 7's `prev` stale (`E_CHAIN_PREV`). It does not prove what happens when an attacker re-signs subsequent entries through the engine key until hitting an author-signed entry (`E_AUTH_INVALID` at entry 9).
* **Tamper Table Row 5 (Observation capsule tampering):** Row 5 is only tested against rules (`ADD`) and constraints (`MAX`). No test proves that an edited or missing observation capsule is detected at its `observe` entry.
* **R8 / Multi-Journal Compatibility (`OriginalJournals`):** `OriginalJournals` reads from `tests/vectors/original`, which does not exist in the repository. The test passes trivially only when fixtures are missing or fails outright; it does not prove R8 compatibility against the original 8 journals.
* **R10 (Scope of Author Approvals):** Copying approvals to another position is only tested for `retire`. It is not proven for `author_add`, `author_remove`, or `genesis`.

---

### 3. Compatibility Deviations from Spec

* **`retire` Reason Error Code:** `Ledger._retire` raises `E_FIELD_VALUE` when `reason` is empty or `> 200` chars. The spec and reference verifier (`jig_verify.py` line 348) mandate `E_CHAIN_FORMAT` for malformed entry fields.
* **Missing Error Location on `E_ENGINE_KEY`:** Spec mandates reporting every chain error at `journal[<seq>]`. `Journal.open` omits `where`, unlike `jig_verify.py` which emits `journal[0]: E_ENGINE_KEY`.
* **Malformed Capsule Reference Code:** Malformed capsule IDs in journal lines raise `E_ID_PREFIX` instead of `E_CHAIN_FORMAT`.
