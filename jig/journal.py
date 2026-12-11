"""The journal: a hash-chained, engine-signed record, and the only source of truth.

Files under a journal folder:
    journal.jsonl        one canonical entry per line, append only
    capsules/<hex>.json  every admitted or observed capsule, by content hash
    anchors.jsonl        a local copy of anchors taken (proves nothing alone)

Entry: {seq, kind, prev, body, hash, sig}
    hash = sha256(canonical {seq, kind, prev, body}); the engine key signs hash.
    Entry 0 is genesis, with prev "sha256:0".
Authority (R10): genesis, retire and author changes carry "auth", an author's
signature over {kind, prev, body without auth}. prev ties it to one place in
one journal. Admit and observe are approved by the capsule's own signature,
from an author trusted at that point.

Every problem is reported at the entry where it occurs, as journal[<seq>].
Limits of this first version: one writer at a time (a write refuses if the
file changed since it was read, but there's no OS lock), and no repair
command: a torn last line is reported, not fixed.
"""

import os
import re
from pathlib import Path

from jig import canonical, capsule as capsules, engine, keys
from jig.errors import JigError

FORMAT = 1
GENESIS_PREV = "sha256:0"
JOURNAL_FILE = "journal.jsonl"
ANCHORS_FILE = "anchors.jsonl"
ANCHOR_PREFIX = "jig-anchor"
ENTRY_FIELDS = ("seq", "kind", "prev", "body", "hash", "sig")
BODY_FIELDS = {
    "genesis": ("jig", "engine", "by", "auth"),
    "admit": ("capsule",),
    "retire": ("capsule", "reason", "by", "auth"),
    "author_add": ("key", "by", "auth"),
    "author_remove": ("key", "by", "auth"),
}
KINDS = tuple(BODY_FIELDS) + ("observe",)
ACTIVE_TYPES = ("rule", "constraint", "goal")
_ID = re.compile(r"^sha256:[0-9a-f]{64}$")


def _err(code, seq, message):
    return JigError(code, message, f"journal[{seq}]")


def entry_hash(seq, kind, prev, body):
    return engine.digest(canonical.dumps({"seq": seq, "kind": kind, "prev": prev, "body": body}))


def make_entry(seq, kind, prev, body, engine_key):
    digest = entry_hash(seq, kind, prev, body)
    return {"seq": seq, "kind": kind, "prev": prev, "body": body, "hash": digest,
            "sig": keys.sign(engine_key, digest)}


def auth_message(kind, prev, body):
    """What an author signs: the hash of kind, prev and the body without auth."""
    unsigned = {k: v for k, v in body.items() if k != "auth"}
    return engine.digest(canonical.dumps({"kind": kind, "prev": prev, "body": unsigned}))


def sign_authority(kind, prev, fields, author_key):
    """A body for genesis, retire or an author change, approved by author_key at this place."""
    body = dict(fields, by=keys.public_name(author_key))
    body["auth"] = keys.sign(author_key, auth_message(kind, prev, body))
    return body


class Store:
    """Capsule files under <home>/capsules/, named by hash. Re-checked on every read."""

    def __init__(self, home):
        self.folder = Path(home) / "capsules"

    def _path(self, capsule_id):
        if not isinstance(capsule_id, str) or not _ID.match(capsule_id):
            raise JigError("E_ID_PREFIX", "capsule reference must be sha256: and 64 lowercase hex digits")
        return self.folder / (capsule_id[len("sha256:"):] + ".json")

    def put(self, capsule):
        capsules.check(capsule)
        path = self._path(capsule["id"])
        data = canonical.dumps(capsule)
        if not path.exists():
            self.folder.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, path)

    def get(self, capsule_id):
        path = self._path(capsule_id)
        if not path.exists():
            raise JigError("E_STORE_MISSING", f"no capsule file for {capsule_id}")
        found = canonical.loads(path.read_bytes())
        # The file must hold the capsule it is named for, and be a valid capsule.
        if not isinstance(found, dict) or found.get("id") != capsule_id or capsules.compute_id(found) != capsule_id:
            raise JigError("E_ID_MISMATCH", f"capsule file for {capsule_id} doesn't hash to its name")
        return capsules.check(found)


class Ledger:
    """What the journal says so far. check() validates one entry and returns a commit function."""

    def __init__(self, rerun=True):
        self.rerun = rerun
        self.next_seq = 0
        self.head = GENESIS_PREV
        self.hashes = []
        self.engine = None
        self.trusted = set()
        self.active = {}
        self.retired = set()
        self.observed = set()
        self.facts = {}

    def check(self, entry, store):
        seq = self.next_seq
        if not isinstance(entry, dict) or sorted(entry) != sorted(ENTRY_FIELDS):
            raise _err("E_CHAIN_FORMAT", seq, "entry must have exactly: " + ", ".join(ENTRY_FIELDS))
        if entry["seq"] != seq or isinstance(entry["seq"], bool):
            raise _err("E_CHAIN_SEQ", seq, f"expected seq {seq}, found {entry['seq']!r}")
        if entry["prev"] != self.head:
            raise _err("E_CHAIN_PREV", seq, "prev doesn't match the previous entry's hash")
        kind, body = entry["kind"], entry["body"]
        if kind not in KINDS:
            raise _err("E_KIND_UNKNOWN", seq, f"unknown kind {kind!r}")
        if (seq == 0) != (kind == "genesis"):
            raise _err("E_GENESIS", seq, "genesis must be entry 0, and only entry 0")
        if not isinstance(body, dict):
            raise _err("E_CHAIN_FORMAT", seq, "body must be an object")
        if kind in BODY_FIELDS and sorted(body) != sorted(BODY_FIELDS[kind]):
            raise _err("E_CHAIN_FORMAT", seq, f"{kind} body must have exactly: " + ", ".join(BODY_FIELDS[kind]))
        if entry["hash"] != entry_hash(seq, kind, entry["prev"], body):
            raise _err("E_CHAIN_HASH", seq, "hash doesn't match the entry's contents")
        signer = body["engine"] if kind == "genesis" else self.engine
        try:
            keys.verify(signer, entry["hash"], entry["sig"])
        except JigError as exc:
            raise _err("E_CHAIN_SIG", seq, exc.message) from None

        effect = getattr(self, "_" + kind)(seq, entry["prev"], body, store)

        def commit():
            effect()
            self.next_seq += 1
            self.head = entry["hash"]
            self.hashes.append(entry["hash"])
        return commit

    def _auth(self, seq, kind, prev, body, trusted):
        if body["by"] not in trusted:
            raise _err("E_AUTHOR_UNTRUSTED", seq, f"{body['by']} isn't a trusted author here")
        try:
            keys.verify(body["by"], auth_message(kind, prev, body), body["auth"])
        except JigError as exc:
            raise _err("E_AUTH_INVALID", seq, exc.message) from None

    def _capsule(self, seq, store, capsule_id):
        if not isinstance(capsule_id, str) or not _ID.match(capsule_id):
            raise _err("E_CHAIN_FORMAT", seq, "capsule reference must be sha256: and 64 lowercase hex digits")
        try:
            return store.get(capsule_id)
        except JigError as exc:
            raise _err(exc.code, seq, exc.message) from None

    def _genesis(self, seq, prev, body, store):
        if body["jig"] != FORMAT or isinstance(body["jig"], bool):
            raise _err("E_VERSION", seq, f"journal format {body['jig']!r} isn't supported")
        # The first author vouches for themselves, visibly, at seq 0.
        self._auth(seq, "genesis", prev, body, {body["by"]})

        def effect():
            self.engine = body["engine"]
            self.trusted.add(body["by"])
        return effect

    def _admit(self, seq, prev, body, store):
        c = self._capsule(seq, store, body["capsule"])
        if c["type"] not in ACTIVE_TYPES:
            raise _err("E_NOT_ADMISSIBLE", seq, "observations are observed, not admitted")
        if c["author"] not in self.trusted:
            raise _err("E_AUTHOR_UNTRUSTED", seq, f"{c['author']} wasn't trusted at this point")
        if c["id"] in self.active:
            raise _err("E_ALREADY_ACTIVE", seq, f"{c['id']} is already active")
        if c["id"] in self.retired:
            raise _err("E_RETIRED", seq, f"{c['id']} was retired; make a new capsule instead")
        return lambda: self.active.__setitem__(c["id"], c)

    def _retire(self, seq, prev, body, store):
        self._auth(seq, "retire", prev, body, self.trusted)
        target = body["capsule"]
        if target not in self.active:
            raise _err("E_RETIRED" if target in self.retired else "E_NOT_ACTIVE", seq, f"{target} isn't active")
        if not isinstance(body["reason"], str) or not 0 < len(body["reason"]) <= 200:
            raise _err("E_CHAIN_FORMAT", seq, "reason must be 1-200 characters")

        def effect():
            del self.active[target]
            self.retired.add(target)
        return effect

    def _author_add(self, seq, prev, body, store):
        self._auth(seq, "author_add", prev, body, self.trusted)
        try:
            keys.check_public(body["key"])
        except JigError as exc:
            raise _err("E_KEY_FORMAT", seq, exc.message) from None
        if body["key"] in self.trusted:
            raise _err("E_AUTHOR_EXISTS", seq, f"{body['key']} is already trusted")
        return lambda: self.trusted.add(body["key"])

    def _author_remove(self, seq, prev, body, store):
        self._auth(seq, "author_remove", prev, body, self.trusted)
        if body["key"] not in self.trusted:
            raise _err("E_AUTHOR_UNTRUSTED", seq, f"{body['key']} isn't a trusted author")
        if len(self.trusted) == 1:
            raise _err("E_LAST_AUTHOR", seq, "a journal with no trusted author could never change again")
        return lambda: self.trusted.discard(body["key"])

    def _observe(self, seq, prev, body, store):
        o = self._capsule(seq, store, body.get("observation"))
        if o["type"] != "observation":
            raise _err("E_NOT_ADMISSIBLE", seq, f"{o['type']} capsules can't be observed")
        if o["author"] not in self.trusted:
            raise _err("E_AUTHOR_UNTRUSTED", seq, f"{o['author']} wasn't trusted at this point")
        # Otherwise the engine key alone could count "drank 250 ml" twice.
        if o["id"] in self.observed:
            raise _err("E_DUPLICATE_OBSERVATION", seq, f"{o['id']} was already observed")
        if not self.rerun:
            return lambda: self.observed.add(o["id"])
        active = [self.active[i] for i in sorted(self.active)]
        record, facts = engine.run_cycle(self.facts, active, o)
        if canonical.dumps(record) != canonical.dumps(body):
            raise _err("E_REPLAY_DIVERGED", seq, _first_difference(body, record))

        def effect():
            self.observed.add(o["id"])
            self.facts = facts
        return effect


def _first_difference(stored, recomputed):
    for field in sorted(set(stored) | set(recomputed)):
        if canonical.dumps(stored.get(field)) != canonical.dumps(recomputed.get(field)):
            return f"field {field!r} differs from what this engine computes"
    return "records differ"


def read_entries(path):
    """Parse every line. Chain checks are the Ledger's job."""
    path = Path(path)
    if not path.exists():
        raise JigError("E_JOURNAL_MISSING", f"no journal at {path}")
    data = path.read_bytes()
    if not data:
        raise _err("E_GENESIS", 0, "the journal is empty")
    lines = data.split(b"\n")
    if lines[-1] != b"":
        raise _err("E_TORN_TAIL", len(lines) - 1, "the last line is incomplete")
    entries = []
    for seq, line in enumerate(lines[:-1]):
        try:
            entry = canonical.loads(line)
        except JigError as exc:
            raise _err("E_CHAIN_FORMAT", seq, exc.message) from None
        if canonical.dumps(entry) != line:
            raise _err("E_CHAIN_FORMAT", seq, "line isn't in canonical form")
        entries.append(entry)
    return entries


def parse_anchor(line):
    """'jig-anchor:1:<seq>:sha256:<hex>' -> (seq, hash)."""
    parts = line.strip().split(":")
    if (len(parts) != 5 or parts[0] != ANCHOR_PREFIX or parts[1] != str(FORMAT)
            or not re.fullmatch(r"0|[1-9][0-9]*", parts[2]) or not _ID.match(parts[3] + ":" + parts[4])):
        raise JigError("E_ANCHOR_FORMAT", f"expected {ANCHOR_PREFIX}:{FORMAT}:<seq>:sha256:<64 hex>")
    return int(parts[2]), parts[3] + ":" + parts[4]


class Journal:
    """A journal folder. Open it to verify (rerun=False) or replay (rerun=True, the default)."""

    def __init__(self, home, ledger, engine_key, size):
        self.home = Path(home)
        self.path = self.home / JOURNAL_FILE
        self.store = Store(home)
        self.ledger = ledger
        self.engine_key = engine_key
        self._size = size

    @classmethod
    def create(cls, home, author_key, engine_key):
        home = Path(home)
        if (home / JOURNAL_FILE).exists():
            raise JigError("E_JOURNAL_EXISTS", f"{home} already has a journal")
        home.mkdir(parents=True, exist_ok=True)
        journal = cls(home, Ledger(), engine_key, 0)
        journal.path.touch()
        fields = {"jig": FORMAT, "engine": keys.public_name(engine_key)}
        journal._append("genesis", sign_authority("genesis", GENESIS_PREV, fields, author_key))
        return journal

    @classmethod
    def open(cls, home, engine_key=None, rerun=True):
        """Check the whole chain. rerun=True also re-runs every cycle (replay)."""
        home = Path(home)
        ledger, store = Ledger(rerun), Store(home)
        for entry in read_entries(home / JOURNAL_FILE):
            ledger.check(entry, store)()
        if engine_key is not None and keys.public_name(engine_key) != ledger.engine:
            raise JigError("E_ENGINE_KEY", "that isn't the engine key this journal was created with", "journal[0]")
        return cls(home, ledger, engine_key, (home / JOURNAL_FILE).stat().st_size)

    @property
    def head(self):
        return self.ledger.next_seq - 1, self.ledger.head

    @property
    def facts(self):
        return dict(self.ledger.facts)

    def admit(self, capsule):
        if capsule.get("type") not in ACTIVE_TYPES:
            raise JigError("E_NOT_ADMISSIBLE", "observations are observed, not admitted")
        capsules.check(capsule, self.ledger.trusted)  # nothing from an untrusted author reaches the store
        self.store.put(capsule)
        self._append("admit", {"capsule": capsule["id"]})

    def retire(self, capsule_id, reason, author_key):
        self._authority("retire", {"capsule": capsule_id, "reason": reason}, author_key)

    def add_author(self, key, author_key):
        self._authority("author_add", {"key": key}, author_key)

    def remove_author(self, key, author_key):
        self._authority("author_remove", {"key": key}, author_key)

    def observe(self, observation):
        """Run one cycle, journal it, and return the session record."""
        if observation.get("type") != "observation":
            raise JigError("E_NOT_ADMISSIBLE", "only observation capsules can be observed")
        capsules.check(observation, self.ledger.trusted)
        self.store.put(observation)
        active = [self.ledger.active[i] for i in sorted(self.ledger.active)]
        record, _ = engine.run_cycle(self.ledger.facts, active, observation)
        self._append("observe", record)
        return record

    def anchor(self):
        seq, digest = self.head
        with open(self.home / ANCHORS_FILE, "ab") as f:
            f.write(canonical.dumps({"seq": seq, "hash": digest}) + b"\n")
        return f"{ANCHOR_PREFIX}:{FORMAT}:{seq}:{digest}"

    def check_anchor(self, line):
        seq, digest = parse_anchor(line)
        if seq >= len(self.ledger.hashes):
            raise JigError("E_ANCHOR_MISMATCH", "the journal is shorter than the anchor: history was cut off",
                           f"journal[{seq}]")
        if self.ledger.hashes[seq] != digest:
            raise JigError("E_ANCHOR_MISMATCH", "this isn't the entry that was anchored: history was rewritten",
                           f"journal[{seq}]")

    def _authority(self, kind, fields, author_key):
        self._append(kind, sign_authority(kind, self.ledger.head, fields, author_key))

    def _append(self, kind, body):
        """Check with the same code replay uses, write one line, then commit."""
        if self.engine_key is None:
            raise JigError("E_ENGINE_KEY", "opened read-only: no engine key")
        if not self.ledger.rerun:
            raise JigError("E_REPLAY_DIVERGED", "opened without replay, so the state is unknown")
        entry = make_entry(self.ledger.next_seq, kind, self.ledger.head, body, self.engine_key)
        commit = self.ledger.check(entry, self.store)
        if self.path.stat().st_size != self._size:
            raise JigError("E_JOURNAL_CHANGED", "the journal changed since it was read; open it again")
        line = canonical.dumps(entry) + b"\n"
        with open(self.path, "ab") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        self._size += len(line)
        commit()
        return entry


def verify(home):
    """Fast check: chain, signatures, authority and capsules, without re-running cycles."""
    return Journal.open(home, rerun=False)


def replay(home):
    """Full check: everything verify does, and every cycle re-run and matched byte for byte."""
    return Journal.open(home, rerun=True)
