"""Timestamps: local time with its UTC offset, one spelling per moment.

Format: YYYY-MM-DDTHH:MM:SS followed by Z (UTC) or +HH:MM / -HH:MM.
"+00:00" is refused (use Z), and offsets run from -12:00 to +14:00.
No time-zone database is used, so replay gives the same answer anywhere.
"""

import re
from datetime import datetime, timedelta, timezone

from .errors import JigError

_FORMAT = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(Z|[+-]\d{2}:\d{2})$")


def parse(text, where="$"):
    """Return an aware datetime for a valid JIG timestamp, or raise E_FIELD_VALUE."""
    m = _FORMAT.match(text) if isinstance(text, str) else None
    if not m:
        raise JigError("E_FIELD_VALUE", "timestamp must be YYYY-MM-DDTHH:MM:SS with Z or an offset", where)
    zone = m.group(7)
    if zone == "Z":
        offset = timedelta(0)
    else:
        if zone in ("+00:00", "-00:00"):
            raise JigError("E_FIELD_VALUE", "write UTC as Z, not +00:00", where)
        sign = 1 if zone[0] == "+" else -1
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        if minutes >= 60:
            raise JigError("E_FIELD_VALUE", "offset minutes must be under 60", where)
        offset = sign * timedelta(hours=hours, minutes=minutes)
        if not timedelta(hours=-12) <= offset <= timedelta(hours=14):
            raise JigError("E_FIELD_VALUE", "offset must be between -12:00 and +14:00", where)
    try:
        return datetime(*(int(m.group(i)) for i in range(1, 7)), tzinfo=timezone(offset))
    except ValueError:
        raise JigError("E_FIELD_VALUE", "no such date or time", where) from None


def to_utc(text):
    """The same moment as a UTC datetime, for comparing deadlines."""
    return parse(text).astimezone(timezone.utc)
