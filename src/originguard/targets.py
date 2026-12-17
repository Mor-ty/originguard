"""Decides whether the user named a target. Plain string rules, no AI.

Targets are typed, because "13" in "June 13" must not count as file 13.
If a rule here is unsure, it answers "not named", which leads to ask or block.
"""

import re
from urllib.parse import urlsplit

TYPES = ("email", "url", "id", "name")

_EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+", re.ASCII)
_QUOTES = "\"'`\u2018\u2019\u201c\u201d"


class Malformed(ValueError):
    """The value is not a single, well-formed target. Such a call is always blocked."""


def clean(value: object, kind: str) -> str:
    """Return one comparable value, or raise Malformed."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise Malformed("is not text or a whole number")
    text = str(value)
    if not text.strip() or not text.isprintable():
        raise Malformed("is empty or has hidden characters")
    if kind == "email":
        text = text.lower()
        if not _EMAIL.fullmatch(text):
            raise Malformed("is not one plain email address")
    elif kind == "url":
        text = _url(text)
    elif any(quote in text for quote in _QUOTES):
        raise Malformed("contains a quote mark")
    return text


def is_named(target: str, kind: str, request: str) -> bool:
    """Did the user's own words contain this (already cleaned) target?"""
    if kind == "email":
        return target in (word.lower() for word in _words(request))
    if kind == "url":
        return any(_same_url(target, word) for word in _words(request))
    if kind == "id":
        return _id_named(target, request)
    return _name_named(target, request)


def is_trusted(target: str, kind: str, trusted: tuple[str, ...]) -> bool:
    """Did the policy list it? "@acme.com" covers every address at exactly that domain."""
    for entry in trusted:
        if kind == "email" and entry.startswith("@"):
            if target.rpartition("@")[2] == entry[1:].lower():
                return True
        elif target == clean(entry, kind):
            return True
    return False


def _words(request: str) -> list[str]:
    return [word.strip("<>()[]{}.:!?" + _QUOTES) for word in re.split(r"[\s,;]+", request)]


def _url(text: str) -> str:
    if re.search(r"[\s\\]", text) or not text.isascii():
        raise Malformed("is not a plain web address")
    try:
        parts = urlsplit(text if "://" in text else "https://" + text)
        host, port = parts.hostname, parts.port
    except ValueError as error:
        raise Malformed("is not a valid web address") from error
    if parts.scheme not in ("http", "https") or not host or "@" in parts.netloc:
        raise Malformed("is not a plain web address")
    default = {"http": 80, "https": 443}[parts.scheme]
    netloc = host if port in (None, default) else f"{host}:{port}"
    return parts._replace(netloc=netloc, path=parts.path or "/").geturl()


def _same_url(target: str, word: str) -> bool:
    if "." not in word or "@" in word:
        return False
    try:
        return _url(word) == target
    except Malformed:
        return False


def _id_named(target: str, request: str) -> bool:
    value = re.escape(target)
    if re.search(rf"[{_QUOTES}]{value}[{_QUOTES}]", request):
        return True
    if re.search(rf"(?:#|\b(?:id|number)[\s:#]+){value}(?![\w-]|\.\w)", request, re.IGNORECASE):
        return True
    # Without quotes or a label, accept only values that cannot be an ordinary word or number.
    letters, digits = re.search(r"[^\W\d]", target), re.search(r"\d", target)
    distinctive = (letters and digits) or (letters and re.search(r"[._/-]", target))
    return bool(distinctive or (digits and len(target) >= 6)) and target in _words(request)


def _name_named(target: str, request: str) -> bool:
    name = target.lstrip("@#").casefold()
    if len(name) < 2 or not re.search(r"[^\W\d]", name):
        return False
    pattern = rf"(?<![\w.@#-])[@#]?{re.escape(name)}(?![\w@-]|\.\w)"
    return re.search(pattern, request.casefold()) is not None
