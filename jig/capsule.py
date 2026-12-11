"""Capsules: small signed JSON documents. A capsule's ID is its content.

    id  = "sha256:" + hex(sha256(canonical JSON of every field except id and sig))
    sig = hex(ed25519 signature over the UTF-8 bytes of id)

check() refuses, with a stable code, anything that isn't a well-formed,
correctly signed capsule from a trusted author. Expressions inside bodies
are checked by the expression language (phase 2); here they need only be
JSON values.
"""

import hashlib

from . import canonical, expr, keys, timestamps
from .errors import JigError

FORMAT = 1
TYPES = ("observation", "rule", "constraint", "goal")
SCOPES = ("global", "session")
SEVERITIES = ("warn", "reject")


def compute_id(capsule):
    unsigned = {k: v for k, v in capsule.items() if k not in ("id", "sig")}
    return "sha256:" + hashlib.sha256(canonical.dumps(unsigned)).hexdigest()


def make(ctype, body, private_key, tags=None):
    """Build, sign and check a capsule. Tags are sorted and de-duplicated."""
    capsule = {"jig": FORMAT, "type": ctype, "author": keys.public_name(private_key), "body": body}
    if tags:
        capsule["tags"] = sorted(set(tags), key=lambda t: t.encode("utf-16-be"))
    capsule["id"] = compute_id(capsule)
    capsule["sig"] = keys.sign(private_key, capsule["id"])
    check(capsule)
    return capsule


def check(capsule, trusted=None):
    """Refuse anything that isn't a valid capsule. If trusted is given, the author must be in it.

    Order: JSON, envelope, type, tags, body, id, signature, trust.
    """
    canonical.check(capsule)
    _fields(capsule, ("jig", "type", "author", "body", "id", "sig"), ("tags",), "$")
    if capsule["jig"] != FORMAT or isinstance(capsule["jig"], bool):
        raise JigError("E_VERSION", f"only format {FORMAT} is supported", "$.jig")
    if capsule["type"] not in TYPES:
        raise JigError("E_TYPE_UNKNOWN", f"type must be one of {', '.join(TYPES)}", "$.type")
    keys.check_public(capsule["author"], "$.author")
    if "tags" in capsule:
        _tags(capsule["tags"])
    BODIES[capsule["type"]](capsule["body"], "$.body")
    if not isinstance(capsule["id"], str) or not capsule["id"].startswith("sha256:"):
        raise JigError("E_ID_PREFIX", "id must start with sha256:", "$.id")
    if capsule["id"] != compute_id(capsule):
        raise JigError("E_ID_MISMATCH", "id doesn't match the content", "$.id")
    keys.verify(capsule["author"], capsule["id"], capsule["sig"], "$.sig")
    if trusted is not None and capsule["author"] not in trusted:
        raise JigError("E_AUTHOR_UNTRUSTED", "author isn't trusted", "$.author")
    return capsule


def load(data, trusted=None):
    """Parse capsule bytes strictly, then check them."""
    return check(canonical.loads(data), trusted)


# --- shape checks -----------------------------------------------------------

def _fields(obj, required, optional, path):
    if not isinstance(obj, dict):
        raise JigError("E_FIELD_TYPE", "must be an object", path)
    for name in required:
        if name not in obj:
            raise JigError("E_FIELD_MISSING", f"missing {name!r}", path)
    unknown = sorted(set(obj) - set(required) - set(optional))
    if unknown:
        raise JigError("E_FIELD_UNKNOWN", f"unknown field {unknown[0]!r}", path)


def _str(value, path, nonempty=True):
    if not isinstance(value, str) or (nonempty and not value):
        raise JigError("E_FIELD_TYPE", "must be a non-empty string" if nonempty else "must be a string", path)


def _name(value, path):
    """Names, sources, entities and attributes: 1-200 characters."""
    if not expr.is_name(value):
        raise JigError("E_FIELD_VALUE", f"must be 1-{expr.MAX_NAME} characters", path)


def _int(value, path):
    if not isinstance(value, int) or isinstance(value, bool):
        raise JigError("E_FIELD_TYPE", "must be an integer", path)


def _list(value, path, nonempty=True):
    if not isinstance(value, list) or (nonempty and not value):
        raise JigError("E_FIELD_TYPE", "must be a non-empty list" if nonempty else "must be a list", path)


def _scope(obj, path):
    if "scope" in obj and obj["scope"] not in SCOPES:
        raise JigError("E_FIELD_VALUE", f"scope must be one of {', '.join(SCOPES)}", f"{path}.scope")


def _tags(tags):
    _list(tags, "$.tags")
    for i, tag in enumerate(tags):
        _str(tag, f"$.tags[{i}]")
    if tags != sorted(set(tags), key=lambda t: t.encode("utf-16-be")):
        raise JigError("E_FIELD_VALUE", "tags must be sorted and unique", "$.tags")


def _observation(body, path):
    _fields(body, ("name", "at", "source", "facts"), (), path)
    _name(body["name"], f"{path}.name")
    timestamps.parse(body["at"], f"{path}.at")
    _name(body["source"], f"{path}.source")
    _list(body["facts"], f"{path}.facts")
    for i, fact in enumerate(body["facts"]):
        here = f"{path}.facts[{i}]"
        _fields(fact, ("e", "a", "v"), ("scope",), here)
        _name(fact["e"], f"{here}.e")
        _name(fact["a"], f"{here}.a")
        if isinstance(fact["v"], (dict, list)):
            raise JigError("E_FIELD_TYPE", "a fact's value must be a string, integer, boolean or null", f"{here}.v")
        _scope(fact, here)


def _rule(body, path):
    _fields(body, ("name", "priority", "when", "then"), (), path)
    _name(body["name"], f"{path}.name")
    _int(body["priority"], f"{path}.priority")
    expr.validate(body["when"], f"{path}.when")
    _list(body["then"], f"{path}.then")
    for i, action in enumerate(body["then"]):
        here = f"{path}.then[{i}]"
        if not isinstance(action, dict):
            raise JigError("E_FIELD_TYPE", "must be an object", here)
        verbs = [v for v in ("set", "unset") if v in action]
        if len(verbs) != 1:
            raise JigError("E_FIELD_VALUE", "each action has exactly one of set or unset", here)
        verb = verbs[0]
        _fields(action, (verb,), ("scope",), here)
        _scope(action, here)
        target = action[verb]
        if verb == "set":
            _fields(target, ("e", "a", "v"), (), f"{here}.set")
        else:
            _fields(target, ("e", "a"), (), f"{here}.unset")
        _name(target["e"], f"{here}.{verb}.e")
        _name(target["a"], f"{here}.{verb}.a")
        if verb == "set":
            expr.validate(target["v"], f"{here}.set.v")


def _constraint(body, path):
    _fields(body, ("name", "must", "severity"), (), path)
    _name(body["name"], f"{path}.name")
    expr.validate(body["must"], f"{path}.must")
    if body["severity"] not in SEVERITIES:
        raise JigError("E_FIELD_VALUE", "severity must be warn or reject", f"{path}.severity")


def _goal(body, path):
    _fields(body, ("name", "done_when"), ("deadline",), path)
    _name(body["name"], f"{path}.name")
    expr.validate(body["done_when"], f"{path}.done_when")
    if "deadline" in body:
        timestamps.parse(body["deadline"], f"{path}.deadline")


BODIES = {"observation": _observation, "rule": _rule, "constraint": _constraint, "goal": _goal}

