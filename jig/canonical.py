"""Canonical JSON: one spelling for every value, so one hash.

Values are strings, signed 64-bit integers, booleans, null, arrays and
objects. No floats. Object keys are sorted by UTF-16 code units, there's no
whitespace, and the output is UTF-8. For these value types the output matches
RFC 8785 (the JSON Canonicalization Scheme).
"""

import json

from .errors import JigError

INT_MIN = -(2**63)
INT_MAX = 2**63 - 1
MAX_DEPTH = 128


def _key_order(key):
    return key.encode("utf-16-be")


def _check_text(text, path):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise JigError("E_JSON_INVALID", "text contains a lone surrogate", path) from None


def check(value, path="$", depth=0):
    """Raise JigError unless value is a JIG value. Errors are reported in a fixed order."""
    if depth > MAX_DEPTH:
        raise JigError("E_JSON_DEPTH", f"nested deeper than {MAX_DEPTH}", path)
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        _check_text(value, path)
        return
    if isinstance(value, int):
        if not INT_MIN <= value <= INT_MAX:
            raise JigError("E_INT_RANGE", "integer outside signed 64-bit range", path)
        return
    if isinstance(value, float):
        raise JigError("E_JSON_FLOAT", "floats aren't allowed; use a scaled integer", path)
    if isinstance(value, list):
        for i, item in enumerate(value):
            check(item, f"{path}[{i}]", depth + 1)
        return
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise JigError("E_JSON_TYPE", "object keys must be strings", path)
            _check_text(key, path)
        for key in sorted(value, key=_key_order):
            check(value[key], f"{path}.{key}", depth + 1)
        return
    raise JigError("E_JSON_TYPE", f"{type(value).__name__} isn't a JSON value", path)


def _encode(value, out):
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, list):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out)
        out.append("]")
    else:
        out.append("{")
        for i, key in enumerate(sorted(value, key=_key_order)):
            if i:
                out.append(",")
            out.append(json.dumps(key, ensure_ascii=False))
            out.append(":")
            _encode(value[key], out)
        out.append("}")


def dumps(value):
    """Canonical UTF-8 bytes for a JIG value. Raises JigError if it isn't one."""
    check(value)
    out = []
    _encode(value, out)
    return "".join(out).encode("utf-8")


def _no_duplicates(pairs):
    obj = {}
    for key, val in pairs:
        if key in obj:
            raise JigError("E_JSON_DUPLICATE_KEY", f"key {key!r} appears twice")
        obj[key] = val
    return obj


def _refuse_float(text):
    raise JigError("E_JSON_FLOAT", f"floats aren't allowed: {text}")


def _refuse_constant(text):
    raise JigError("E_JSON_FLOAT", f"{text} isn't allowed")


def loads(data):
    """Parse bytes or text strictly: valid UTF-8, no floats, no duplicate keys, a JIG value."""
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError:
            raise JigError("E_JSON_INVALID", "not valid UTF-8") from None
    try:
        value = json.loads(data, object_pairs_hook=_no_duplicates,
                           parse_float=_refuse_float, parse_constant=_refuse_constant)
    except JigError:
        raise
    except (ValueError, RecursionError) as exc:
        raise JigError("E_JSON_INVALID", f"not valid JSON ({type(exc).__name__})") from None
    check(value)
    return value
