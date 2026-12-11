"""Every refusal has a stable code. Never silent."""


class JigError(Exception):
    """A refusal with a stable code, a message and where it happened.

    code:  stable identifier such as "E_SIG_INVALID"; callers and tests match on it
    where: a path into the data, such as "$.body.facts[0].v", or "" if not applicable
    """

    def __init__(self, code: str, message: str, where: str = ""):
        super().__init__(f"{code}: {message}" + (f" at {where}" if where else ""))
        self.code = code
        self.message = message
        self.where = where
