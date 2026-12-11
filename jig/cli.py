"""The `jig` command line.

Usage: python -m jig [--home DIR] <command> ...
The home folder defaults to $JIG_HOME, then ~/.jig. It holds the journal,
capsules, anchors and keys/. Private keys are only ever written to
<home>/keys/ and are never printed (R12).

Every failure prints "error: <CODE> at <where>: <message>" and exits 1.
"""

import argparse
import datetime
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from jig import __version__, canonical, capsule as capsules, journal, keys, templates
from jig.errors import JigError

KEY_FILES = {"author": "author.key", "engine": "engine.key"}


# --- keys: only ever inside <home>/keys ----------------------------------------

def _write_key(home, role, private_key):
    folder = home / "keys"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    seed = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    path = folder / KEY_FILES[role]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(seed.hex() + "\n")


def _key(home, role):
    path = home / "keys" / KEY_FILES[role]
    if not path.exists():
        raise JigError("E_KEY_MISSING", f"no {role} key; run jig init", str(path))
    text = path.read_text(encoding="ascii").strip()
    try:
        return keys.from_seed(bytes.fromhex(text))
    except ValueError:
        raise JigError("E_KEY_FORMAT", f"the {role} key file is damaged", str(path)) from None


# --- helpers -------------------------------------------------------------------

def _value(text):
    """JSON where it parses (numbers, true, false, null, quoted text), otherwise plain text."""
    try:
        return canonical.loads(text)
    except JigError as exc:
        if exc.code == "E_JSON_FLOAT":
            raise
        return text


def _pairs(items, flag):
    """[(key, value)] in the order given; repeats are kept."""
    out = []
    for item in items or []:
        key, eq, value = item.partition("=")
        if not eq or not key:
            raise JigError("E_FIELD_VALUE", "must look like KEY=VALUE", f"{flag} {item}")
        out.append((key, _value(value)))
    return out


def _read_capsule(path):
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise JigError("E_FILE", exc.strerror or "can't read the file", str(path)) from None
    return capsules.load(data)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _open(home, write=False):
    return journal.Journal.open(home, _key(home, "engine") if write else None)


def _show(value):
    return json.dumps(value, ensure_ascii=False)


def _find(j, prefix):
    """The one active capsule whose id starts with prefix."""
    text = prefix if prefix.startswith("sha256:") else "sha256:" + prefix
    if len(text) < len("sha256:") + 8:
        raise JigError("E_FIELD_VALUE", "give at least 8 characters of the id", prefix)
    if [i for i in j.ledger.retired if i.startswith(text)] and not [i for i in j.ledger.active if i.startswith(text)]:
        raise JigError("E_RETIRED", "that capsule was already retired", prefix)
    found = [i for i in j.ledger.active if i.startswith(text)]
    if len(found) != 1:
        raise JigError("E_NOT_ACTIVE", "no active capsule has that id" if not found else
                       "that prefix matches more than one active capsule; give more of the id", prefix)
    return found[0]


def _entries(home):
    return journal.read_entries(home / journal.JOURNAL_FILE)


# --- commands ------------------------------------------------------------------

def cmd_init(home, args, out):
    if (home / journal.JOURNAL_FILE).exists():
        raise JigError("E_JOURNAL_EXISTS", f"{home} already has a journal")
    if (home / "keys").exists():
        raise JigError("E_KEY_EXISTS", "keys already exist here; refusing to overwrite them", str(home / "keys"))
    author, engine = keys.generate(), keys.generate()
    _write_key(home, "author", author)
    _write_key(home, "engine", engine)
    journal.Journal.create(home, author, engine)
    out(f"Created a JIG folder at {home}")
    out(f"  author: {keys.public_name(author)}")
    out(f"  engine: {keys.public_name(engine)}")
    out("Private keys are in keys/. Don't share them or commit them.")


def cmd_new(home, args, out):
    if args.template is None:
        for name, (ctype, purpose, fields, _) in templates.TEMPLATES.items():
            out(f"{name:10} {ctype:12} {purpose}")
            for field, (help_text, default) in fields.items():
                need = "required" if default is templates.REQUIRED else f"default {_show(default)}"
                out(f"    -f {field}=...  {help_text} ({need})")
        return
    answers = dict(_pairs(args.field, "-f"))
    if args.template == "report" and answers.get("at", "now") == "now":
        answers["at"] = _now()
    ctype, body = templates.build(args.template, answers)
    c = capsules.make(ctype, body, _key(home, "author"))
    data = canonical.dumps(c)
    if args.output:
        Path(args.output).write_bytes(data + b"\n")
        out(f"Wrote {ctype} {c['id']} to {args.output}")
    else:
        out(data.decode("utf-8"))


def cmd_add(home, args, out):
    c = _read_capsule(args.file)
    _open(home, write=True).admit(c)
    out(f"Admitted {c['type']} {c['body']['name']!r} {c['id']}")


def cmd_retire(home, args, out):
    j = _open(home, write=True)
    target = _find(j, args.id)
    j.retire(target, args.reason, _key(home, "author"))
    out(f"Retired {target}")


def cmd_observe(home, args, out):
    if bool(args.file) == bool(args.fact):
        raise JigError("E_FIELD_MISSING", "give either an observation file or --fact E.A=V", "observe")
    if args.file:
        o = _read_capsule(args.file)
    else:
        facts = []
        for name, value in _pairs(args.fact, "--fact"):
            e, a = templates._fact(name, f"--fact {name}")
            fact = {"e": e, "a": a, "v": value}
            if args.session:
                fact["scope"] = "session"
            facts.append(fact)
        body = {"name": args.name, "at": args.at or _now(), "source": args.source, "facts": facts}
        o = capsules.make("observation", body, _key(home, "author"))
    j = _open(home, write=True)
    record = j.observe(o)
    _print_record(j.head[0], record, out, brief=True)


def _print_record(seq, r, out, brief=False):
    out(f"Cycle at journal[{seq}]: {r['outcome']}")
    if not brief:
        out(f"  observation {r['observation']}")
        for change in r["observed"]:
            out(f"  reported {change['e']}.{change['a']} = {_show(change['v'])}")
    for f in r["firings"]:
        for change in f["changes"]:
            was = f" (was {_show(change['was'])})" if "was" in change else ""
            new = "unset" if change["op"] == "unset" else f"= {_show(change['v'])}"
            out(f"  rule {f['rule'][:15]}... {change['e']}.{change['a']} {new}{was}")
        for err in f.get("errors", []):
            out(f"  rule {f['rule'][:15]}... action error {err['code']} at {err['path']}")
    for g in r["guard_errors"]:
        out(f"  guard error in {g['rule'][:15]}...: {g['code']} at {g['path']}")
    for c in r["constraints"]:
        out(f"  constraint {c['id'][:15]}... {'ok' if c['ok'] else 'BROKEN'}")
    for g in r["goals"]:
        out(f"  goal {g['id'][:15]}... {g['status']}")
    if r["outcome"] == "rejected":
        out("  A reject constraint was broken, so nothing from this cycle was kept.")


def cmd_state(home, args, out):
    facts = _open(home).facts
    shown = [(k, v) for k, v in sorted(facts.items()) if args.entity in (None, k[0])]
    for (e, a), v in shown:
        out(f"{e}.{a} = {_show(v)}")
    if not shown:
        out("(no facts)")


def cmd_explain(home, args, out):
    j = _open(home)  # replays, so the record shown is one this engine reproduces
    entries = _entries(home)
    if not 0 <= args.seq < len(entries) or entries[args.seq]["kind"] != "observe":
        raise JigError("E_NOT_OBSERVE", "that entry isn't a cycle; see jig log", f"journal[{args.seq}]")
    _print_record(args.seq, entries[args.seq]["body"], out)
    del j


def cmd_log(home, args, out):
    journal.verify(home)
    entries = _entries(home)
    for e in entries[-args.n:] if args.n else entries:
        b = e["body"]
        detail = {"genesis": lambda: f"first author {b['by'][:20]}...",
                  "admit": lambda: b["capsule"],
                  "retire": lambda: f"{b['capsule']} ({b['reason']})",
                  "author_add": lambda: b["key"], "author_remove": lambda: b["key"],
                  "observe": lambda: f"{b['outcome']}, {len(b['firings'])} firing(s)"}[e["kind"]]()
        out(f"{e['seq']:>5} {e['kind']:13} {detail}")


def cmd_verify(home, args, out):
    j = journal.verify(home)
    for line in args.anchor or []:
        j.check_anchor(line)
    out(f"OK: {j.head[0] + 1} entries; chain, signatures, authority and capsules check out"
        + (f"; {len(args.anchor)} anchor(s) match" if args.anchor else ""))


def cmd_replay(home, args, out):
    j = journal.replay(home)
    out(f"OK: {j.head[0] + 1} entries replayed; every cycle matches byte for byte")


def cmd_anchor(home, args, out):
    out(_open(home).anchor())
    out("Keep this line somewhere this computer can't edit (a message, paper, a public repo).")


def parser():
    p = argparse.ArgumentParser(prog="jig", description="Signed rules, a deterministic engine, a journal you can replay.")
    p.add_argument("--home", help="JIG folder (default: $JIG_HOME, then ~/.jig)")
    p.add_argument("--version", action="version", version=f"jig {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    real_add = sub.add_parser
    sub.add_parser = lambda *a, **k: real_add(*a, parents=[common], **k)
    sub.add_parser("init", help="create a JIG folder, keys and the first entry")
    s = sub.add_parser("new", help="make a signed capsule from a template (no template: list them)")
    s.add_argument("template", nargs="?")
    s.add_argument("-f", "--field", action="append", metavar="KEY=VALUE")
    s.add_argument("-o", "--output", metavar="FILE")
    s = sub.add_parser("add", help="admit a rule, constraint or goal")
    s.add_argument("file")
    s = sub.add_parser("retire", help="retire an active capsule, permanently")
    s.add_argument("id", help="the id, or a unique start of it")
    s.add_argument("--reason", required=True)
    s = sub.add_parser("observe", help="run a cycle for an observation")
    s.add_argument("file", nargs="?")
    s.add_argument("--fact", action="append", metavar="E.A=V")
    s.add_argument("--at", help="time of the report (default: now)")
    s.add_argument("--name", default="report")
    s.add_argument("--source", default="me")
    s.add_argument("--session", action="store_true", help="keep the facts for this cycle only")
    s = sub.add_parser("state", help="show current facts")
    s.add_argument("entity", nargs="?")
    s = sub.add_parser("explain", help="show one cycle step by step")
    s.add_argument("seq", type=int)
    s = sub.add_parser("log", help="list journal entries")
    s.add_argument("-n", type=int, default=0)
    s = sub.add_parser("verify", help="check the chain without re-running cycles")
    s.add_argument("--anchor", action="append", metavar="LINE")
    sub.add_parser("replay", help="re-run every cycle and compare")
    sub.add_parser("anchor", help="print an anchor line for the current head")
    return p


def main(argv=None, out=print):
    args = parser().parse_args(argv)
    home = Path(args.home or os.environ.get("JIG_HOME") or Path.home() / ".jig")
    try:
        globals()["cmd_" + args.command](home, args, out)
    except JigError as exc:
        sys.stdout.flush()
        print(f"error: {exc.code}" + (f" at {exc.where}" if exc.where else "") + f": {exc.message}", file=sys.stderr)
        return 1
    return 0
