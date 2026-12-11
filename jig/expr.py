"""The expression language: JSON, not text, so there's nothing to parse.

Literals are strings, integers, booleans and null. Operators are one-key
objects. No loops, recursion, variables or functions, so every expression
finishes in time proportional to its size.

validate() checks shape before a capsule is accepted. evaluate() returns a
value, or an EvalError: errors are values, not crashes.
"""

from dataclasses import dataclass

from . import canonical
from .errors import JigError

MAX_DEPTH = 32
MAX_NAME = 200
OBS_FIELDS = ("at", "time", "date", "source")

# operator -> shape of its argument
OPERATORS = {
    "get": "ref", "has": "ref", "input": "ref",
    "obs": "field",
    "eq": "pair", "ne": "pair", "lt": "pair", "le": "pair", "gt": "pair", "ge": "pair",
    "add": "pair", "sub": "pair",
    "and": "many", "or": "many",
    "not": "one",
    "in": "member",
}


def is_literal(node):
    return node is None or isinstance(node, (bool, int, str))


def is_name(value):
    return isinstance(value, str) and 1 <= len(value) <= MAX_NAME


def validate(node, path="$", depth=0):
    """Raise JigError unless node is a well-formed expression."""
    if is_literal(node):
        canonical.check(node, path)
        return
    if isinstance(node, list):
        raise JigError("E_EXPR_FORM", "a list is only allowed as the second argument of 'in'", path)
    if not isinstance(node, dict) or len(node) != 1:
        raise JigError("E_EXPR_FORM", "an operator must be an object with exactly one key", path)
    ((op, arg),) = node.items()
    if op not in OPERATORS:
        raise JigError("E_EXPR_UNKNOWN_OP", f"unknown operator {op!r}", path)
    if depth + 1 > MAX_DEPTH:
        raise JigError("E_EXPR_DEPTH", f"operators nest deeper than {MAX_DEPTH}", path)
    here = f"{path}.{op}"
    shape = OPERATORS[op]
    if shape == "ref":
        _args(arg, 2, here)
        for i, part in enumerate(arg):
            if not is_name(part):
                raise JigError("E_EXPR_FORM", f"must be a name of 1-{MAX_NAME} characters", f"{here}[{i}]")
    elif shape == "field":
        if arg not in OBS_FIELDS:
            raise JigError("E_EXPR_FORM", f"must be one of {', '.join(OBS_FIELDS)}", here)
    elif shape in ("pair", "many"):
        _args(arg, 2 if shape == "pair" else None, here)
        for i, part in enumerate(arg):
            validate(part, f"{here}[{i}]", depth + 1)
    elif shape == "one":
        validate(arg, here, depth + 1)
    else:  # member: [expression, [literal, ...]]
        _args(arg, 2, here)
        validate(arg[0], f"{here}[0]", depth + 1)
        if not isinstance(arg[1], list):
            raise JigError("E_EXPR_FORM", "second argument of 'in' must be a list of literals", f"{here}[1]")
        for i, option in enumerate(arg[1]):
            if not is_literal(option):
                raise JigError("E_EXPR_FORM", "'in' options must be literals", f"{here}[1][{i}]")
            canonical.check(option, f"{here}[1][{i}]")


def _args(arg, count, path):
    if not isinstance(arg, list):
        raise JigError("E_EXPR_FORM", "arguments must be a list", path)
    if count is None and not arg:
        raise JigError("E_EXPR_ARITY", "needs at least one argument", path)
    if count is not None and len(arg) != count:
        raise JigError("E_EXPR_ARITY", f"needs exactly {count} arguments, got {len(arg)}", path)


@dataclass(frozen=True)
class EvalError:
    """An evaluation error: a value, not a crash. Only code and path are journaled."""
    code: str
    path: str
    message: str

    def to_json(self):
        return {"code": self.code, "path": self.path}


class _Fail(Exception):
    def __init__(self, error):
        self.error = error


def evaluate(node, world, obs, path="$"):
    """Evaluate a validated expression. Returns a value or an EvalError.

    world: has lookup(e, a) -> (exists, value), session scope first
    obs:   has facts {(e, a): value} and field(name) -> value
    """
    try:
        return _eval(node, world, obs, path)
    except _Fail as fail:
        return fail.error


def _eval(node, world, obs, path):
    if is_literal(node):
        return node
    ((op, arg),) = node.items()
    here = f"{path}.{op}"
    if op == "get":
        return world.lookup(arg[0], arg[1])[1]
    if op == "has":
        return world.lookup(arg[0], arg[1])[0]
    if op == "input":
        return obs.facts.get((arg[0], arg[1]))
    if op == "obs":
        return obs.field(arg)
    if op in ("and", "or"):
        stop = op == "or"  # and stops at false, or stops at true
        for i, part in enumerate(arg):
            if _bool(_eval(part, world, obs, f"{here}[{i}]"), f"{here}[{i}]") is stop:
                return stop
        return not stop
    if op == "not":
        return not _bool(_eval(arg, world, obs, here), here)
    if op == "in":
        value = _eval(arg[0], world, obs, f"{here}[0]")
        return any(same(value, option) for option in arg[1])
    left = _eval(arg[0], world, obs, f"{here}[0]")
    right = _eval(arg[1], world, obs, f"{here}[1]")
    if op == "eq":
        return same(left, right)
    if op == "ne":
        return not same(left, right)
    if op in ("lt", "le", "gt", "ge"):
        if not ((_int(left) and _int(right)) or (isinstance(left, str) and isinstance(right, str))):
            _fail("E_TYPE_MISMATCH", here, f"can't order {_kind(left)} and {_kind(right)}")
        return {"lt": left < right, "le": left <= right, "gt": left > right, "ge": left >= right}[op]
    if not (_int(left) and _int(right)):
        _fail("E_TYPE_MISMATCH", here, f"can't {op} {_kind(left)} and {_kind(right)}")
    result = left + right if op == "add" else left - right
    if not canonical.INT_MIN <= result <= canonical.INT_MAX:
        _fail("E_INT_RANGE", here, "result doesn't fit in 64 bits")
    return result


def same(a, b):
    """Equal in type and value: 1, true, 0, false and null are all different."""
    return type(a) is type(b) and a == b


def _int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _bool(value, path):
    if not isinstance(value, bool):
        _fail("E_TYPE_MISMATCH", path, f"expected a boolean, got {_kind(value)}")
    return value


def _kind(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    return "integer" if isinstance(value, int) else "string"


def _fail(code, path, message):
    raise _Fail(EvalError(code, path, message))
