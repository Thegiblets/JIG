# Outside critique of P4 (command line and tour): Gemini CLI

Date: 2026-12-11. Tool: Gemini CLI 0.71.1, headless and read-only, run outside the repo. It was given the plan, cli.py, templates.py, the tour and the tests, with journal.py and keys.py for context, all on stdin.
Each claim was checked against the code before acting on it.

## Verdicts

| # | Claim | Verdict | Action |
|---|---|---|---|
| 1 | `jig retire ""` retires the only active capsule | **True, and the most serious.** | At least 8 id characters required; tested |
| 2 | Repeated `--fact` for the same fact silently drops all but the last | **True.** | All repeated facts kept, in order (the engine's last-one-wins applies); tested |
| 3 | Retiring an already retired capsule says `E_NOT_ACTIVE`, not `E_RETIRED` | **True.** | Fixed; tested |
| 4 | `--fact nodot=1` reports its place as `-f --fact` | **True.** | Places fixed; tests now check the place too |
| 5 | The keys folder gets the default permissions | **True on POSIX.** | Created 0700 |
| 6 | Tests don't check the place in error messages | **Fair gap.** | Two cases now check it |
| 7 | `new` without `-o` and plain `verify` aren't run | **Fair gap.** | Both added |
| 8 | The key-leak sweep never reaches author signing | **Fair gap.** It only ran a failing retire. | A successful retire added to the sweep |
| 9 | `--keep` leaves a tampered journal | **True.** | The tour tampers with a copy |
| 10 | The tour explains the wrong cycle | **Fair.** | It now explains the rejected typo |
| 11 | `--home` only works before the command | **True.** | Accepted after it as well; tested |
| 12 | The template help says `at` is required, but it defaults to now | **True.** | Help says the default is "now" |
| 13 | Private keys leak through output, files or error messages | **None found** (Gemini's own verdict). | None |

Result: 1 real bug and 11 smaller fixes or gaps, all acted on. 96 tests pass.

## Raw output

### 1. Real Bugs with Concrete Failing Commands

* **[HIGH] Accidental Retirement via Empty Prefix (`_find`)**
  * **Command:** `jig retire "" --reason "test"` (or `jig retire sha256: --reason "test"`)
  * **Failure:** In `cli.py:_find()`, `prefix` defaults to `"sha256:"`. If exactly one capsule is active in the ledger, `[i for i in j.ledger.active if i.startswith("sha256:")]` returns that single capsule. Because `len(found) == 1`, it immediately retires the active capsule without the user specifying an ID.
* **[MEDIUM] Silent Fact Dropping on Multi-Fact Observations**
  * **Command:** `jig observe --fact me.drank_ml=250 --fact me.drank_ml=500`
  * **Failure:** `_pairs()` parses arguments into a Python dictionary (`out[key] = value`). When reporting multiple events for the same entity and attribute in a single observation cycle, earlier facts (`250`) are silently overwritten by later ones (`500`) without warning.
* **[MEDIUM] `E_RETIRED` Masked as `E_NOT_ACTIVE`**
  * **Command:** `jig retire <retired_id> --reason "retire again"`
  * **Failure:** `_find()` checks only `j.ledger.active`. If an ID or prefix belongs to an already retired capsule, `_find()` raises `E_NOT_ACTIVE` ("no active capsule has that id"), completely bypassing `Ledger._retire()` and suppressing the spec-required `E_RETIRED` code.
* **[LOW] Mangled Error Path on Malformed Fact Arguments**
  * **Command:** `jig observe --fact nodot=1`
  * **Failure:** `templates._fact` hardcodes `f"-f {field}"`. Called from `cmd_observe` with `field="--fact"`, it outputs: `error: E_FIELD_VALUE at -f --fact: must look like entity.attribute...`, mangling the flag name in the error location.

---

### 2. Private Key Leakage

* **Output, Files, Error Messages:** **None found.** Keys are never printed to stdout/stderr, `E_KEY_FORMAT` omits file content, and capsules/anchors only carry derived public keys (`ed25519:<hex>`) and signatures.
* **Permissions:** Minor weakness: `_write_key()` calls `mkdir(parents=True, exist_ok=True)` on `<home>/keys`, leaving directory permissions at default umask (`0755` on POSIX) rather than restrictive `0700`. The key files themselves correctly use `0o600`.

---

### 3. Gaps in R11 and R12 Proofs

* **R11 Error Locations Untested:** `test_errors_exit_1_with_code_and_place` only verifies `result.stderr.startswith(f"error: {code}")`. It never asserts the `at <where>` portion of the error message, masking path bugs like `at -f --fact`.
* **R11 Missing Command Invocations:**
  * `jig new` without `-o` (emitting canonical JSON directly to stdout) is never exercised.
  * `jig verify` without `--anchor` is omitted from `test_every_command` (only `--anchor` is run).
* **R12 Author Key Signing Path Skipped in Leak Test:** In `Keys.test_private_keys_never_leave_the_keys_folder`, the `retire` command is only executed with invalid target `"zz"`, aborting at `_find()` before `Journal.retire()` or `keys.sign()` is ever reached. The author signing code path is therefore absent from the key-leak sweep.

---

### 4. Tour Usability Traps

* **Corrupted State Left with `--keep`:** Steps 7 and 8 tamper with and truncate `journal.jsonl` in-place. If a user runs `python demo/tour.py --keep` to inspect the resulting environment, they are left with a broken, truncated journal that fails validation.
* **`explain 8` Misses the Rejection:** Step 4 highlights the rejection of the 9000 ml typo (journal seq 7). Step 5 promises to explain the decisions, but inspects entry 8 (the subsequent valid 900 ml drink) instead of explaining entry 7 where the constraint actually fired.
* **Root-Only Flag Placement:** `parser()` defines `--home` only on the root parser. Users following standard CLI idioms who type `jig init --home ./test` or `jig state --home ./test` receive `error: unrecognized arguments: --home ./test`.
* **Template Help Mismatch:** `jig new` lists `-f at=...` as `(required)` for `report`, but `cmd_new` silently injects `_now()` if omitted.
