"""Templates for `jig new`: fill in a few fields, get a capsule body.

Each template lists its fields with help text, and builds a body from the
answers. Values are read as JSON where they parse (numbers, true, false,
null), otherwise as text. The body is then checked like any other capsule.
"""

from jig.errors import JigError


def _fact(text, where):
    entity, dot, attribute = text.partition(".")
    if not dot or not entity or not attribute:
        raise JigError("E_FIELD_VALUE", "must look like entity.attribute, e.g. me.water_ml", where)
    return entity, attribute


def _observation(f):
    e, a = _fact(f["fact"], "-f fact")
    return {"name": f["name"], "at": f["at"], "source": f["source"], "facts": [{"e": e, "a": a, "v": f["value"]}]}


def _add_input(f):
    e, a = _fact(f["total"], "-f total")
    ie, ia = _fact(f["input"], "-f input")
    return {"name": f["name"], "priority": f["priority"], "when": {"ne": [{"input": [ie, ia]}, None]},
            "then": [{"set": {"e": e, "a": a, "v": {"add": [{"get": [e, a]}, {"input": [ie, ia]}]}}}]}


def _default(f):
    e, a = _fact(f["fact"], "-f fact")
    return {"name": f["name"], "priority": f["priority"], "when": {"not": {"has": [e, a]}},
            "then": [{"set": {"e": e, "a": a, "v": f["value"]}}]}


def _at_most(f):
    e, a = _fact(f["fact"], "-f fact")
    return {"name": f["name"], "severity": f["severity"],
            "must": {"or": [{"not": {"has": [e, a]}}, {"le": [{"get": [e, a]}, f["limit"]]}]}}


def _at_least(f):
    e, a = _fact(f["fact"], "-f fact")
    body = {"name": f["name"], "done_when": {"and": [{"has": [e, a]}, {"ge": [{"get": [e, a]}, f["target"]]}]}}
    if f.get("deadline") is not None:
        body["deadline"] = f["deadline"]
    return body


# name: (capsule type, what it's for, {field: (help, default or REQUIRED)}, builder)
REQUIRED = object()
TEMPLATES = {
    "report": ("observation", "Report one fact", {
        "name": ("what happened", "report"), "fact": ("entity.attribute", REQUIRED),
        "value": ("the value", REQUIRED), "at": ("time, e.g. 2026-12-11T09:00:00Z", "now"),
        "source": ("who or what reported it", "me")}, _observation),
    "default": ("rule", "Set a fact to a starting value if it isn't set yet", {
        "name": ("rule name", REQUIRED), "fact": ("entity.attribute", REQUIRED),
        "value": ("starting value", 0), "priority": ("higher fires first", 100)}, _default),
    "add-input": ("rule", "Add a reported number to a running total", {
        "name": ("rule name", REQUIRED), "total": ("entity.attribute to add to", REQUIRED),
        "input": ("entity.attribute reported", REQUIRED), "priority": ("higher fires first", 10)}, _add_input),
    "at-most": ("constraint", "Keep a number at or below a limit", {
        "name": ("constraint name", REQUIRED), "fact": ("entity.attribute", REQUIRED),
        "limit": ("the highest allowed value", REQUIRED), "severity": ("reject or warn", "reject")}, _at_most),
    "at-least": ("goal", "Reach a number, optionally by a deadline", {
        "name": ("goal name", REQUIRED), "fact": ("entity.attribute", REQUIRED),
        "target": ("the value to reach", REQUIRED), "deadline": ("optional time", None)}, _at_least),
}


def build(template, answers):
    """(capsule type, body) from a template name and {field: value}."""
    if template not in TEMPLATES:
        raise JigError("E_FIELD_VALUE", "unknown template; choose from " + ", ".join(TEMPLATES), "template")
    ctype, _, fields, builder = TEMPLATES[template]
    unknown = sorted(set(answers) - set(fields))
    if unknown:
        raise JigError("E_FIELD_UNKNOWN", f"{template} has no field {unknown[0]}", f"-f {unknown[0]}")
    filled = {}
    for field, (_, default) in fields.items():
        if field in answers:
            filled[field] = answers[field]
        elif default is REQUIRED:
            raise JigError("E_FIELD_MISSING", f"{template} needs -f {field}=...", f"-f {field}")
        else:
            filled[field] = default
    return ctype, builder(filled)
