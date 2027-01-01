"""Reads CloudWatch Logs filter patterns, to tell which events they match.

The same filter can be written in many ways, so comparing its text with the CIS
example would fail good set-ups. Only JSON patterns are understood, such as
{ ($.eventName = "DeleteTrail") && ($.errorCode NOT EXISTS) }.
"""

import re
from collections.abc import Callable
from fnmatch import fnmatchcase
from typing import Any

Event = dict[str, Any]
# None means we can't tell
Matcher = Callable[[Event], bool | None]

_TOKEN = re.compile(
    r"""\s*(?:
        (?P<symbol>&&|\|\||!=|<=|>=|=|<|>|\(|\))
      | (?P<field>\$(?:\.[\w-]+|\[\s*(?:\d+|'[^']*'|"[^"]*")\s*\])+)
      | "(?P<quoted>(?:[^"\\]|\\.)*)"
      | (?P<word>[^\s()=!<>&|"]+)
    )""",
    re.VERBOSE,
)
_PART = re.compile(r"""\.([\w-]+)|\[\s*(?:(\d+)|'([^']*)'|"([^"]*)")\s*\]""")
_MISSING = object()
MAX_DEPTH = 50


class UnsupportedPattern(ValueError):
    """Not a JSON pattern, or one that uses something we don't read."""


def _lookup(event: Event, path: list[str | int]) -> Any:
    value: Any = event
    for part in path:
        try:
            value = value[part]
        except (KeyError, IndexError, TypeError):
            return _MISSING
    return value


def _tokens(text: str) -> list[tuple[str, str]]:
    found, position = [], 0
    text = text.rstrip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if not match or match.lastgroup is None:
            raise UnsupportedPattern
        found.append((match.lastgroup, match[match.lastgroup]))
        position = match.end()
    return found


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]):
        self.tokens, self.position, self.depth = tokens, 0, 0

    def peek(self) -> tuple[str, str]:
        return self.tokens[self.position] if self.position < len(self.tokens) else ("end", "")

    def take(self, kind: str | None = None, value: str | None = None) -> str:
        found = self.peek()
        if (kind and found[0] != kind) or (value and found[1].upper() != value):
            raise UnsupportedPattern
        self.position += 1
        return found[1]

    def any_of(self) -> Matcher:
        """a || b. && binds more tightly."""
        return self._joined("||", self.all_of, decides=True)

    def all_of(self) -> Matcher:
        return self._joined("&&", self.term, decides=False)

    def _joined(self, symbol: str, part: Callable[[], Matcher], decides: bool) -> Matcher:
        parts = [part()]
        while self.peek() == ("symbol", symbol):
            self.take()
            parts.append(part())
        if len(parts) == 1:
            return parts[0]

        def match(event: Event) -> bool | None:
            results = [p(event) for p in parts]
            if decides in results:
                return decides
            return None if None in results else not decides

        return match

    def term(self) -> Matcher:
        if self.peek() == ("symbol", "("):
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise UnsupportedPattern
            self.take()
            inside = self.any_of()
            self.take("symbol", ")")
            self.depth -= 1
            return inside
        return self.condition()

    def condition(self) -> Matcher:
        path: list[str | int] = [
            int(number) if number else name or single or double
            for name, number, single, double in _PART.findall(self.take("field"))
        ]
        kind, value = self.peek()
        if kind == "word" and value.upper() == "NOT":
            self.take()
            self.take("word", "EXISTS")
            return lambda event: _lookup(event, path) is _MISSING
        if kind == "word" and value.upper() == "EXISTS":
            self.take()
            return lambda event: _lookup(event, path) is not _MISSING
        if kind == "word" and value.upper() == "IS":
            self.take()
            wanted = {"TRUE": True, "FALSE": False, "NULL": None}
            word = self.take("word").upper()
            if word not in wanted:
                raise UnsupportedPattern
            return lambda event: _lookup(event, path) is wanted[word]
        operator = self.take("symbol")
        if operator not in ("=", "!="):
            raise UnsupportedPattern  # comparing numbers: no CIS control needs it
        kind, expected = self.peek()
        if kind not in ("quoted", "word") or expected.startswith("%"):
            raise UnsupportedPattern
        self.take()
        return lambda event: _compare(_lookup(event, path), expected, operator == "=")


def _compare(value: Any, expected: str, equal: bool) -> bool | None:
    if value is _MISSING:
        # AWS doesn't say what != does when the field isn't there
        return False if equal else None
    # Only * is special, so stop fnmatch from reading ? and [
    pattern = re.sub(r"[?\[]", lambda m: f"[{m[0]}]", expected)
    return fnmatchcase(str(value), pattern) is equal


def parse(pattern: str) -> Matcher:
    """Raises UnsupportedPattern if we can't read it."""
    text = pattern.strip()
    if not (text.startswith("{") and text.endswith("}")):
        raise UnsupportedPattern
    parser = _Parser(_tokens(text[1:-1]))
    matcher = parser.any_of()
    if parser.peek()[0] != "end":
        raise UnsupportedPattern
    return matcher


def matches(pattern: str, event: Event) -> bool | None:
    try:
        return parse(pattern)(event)
    except UnsupportedPattern:
        return None
