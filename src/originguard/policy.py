"""Reads policy.toml. Anything unclear is an error, never a silent default to "allow"."""

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .targets import TYPES

VERDICTS = ("allow", "ask", "block")
KEYS = {"targets", "data", "decision", "otherwise", "trusted", "reads", "labels"}


class PolicyError(ValueError):
    """The policy file is wrong or incomplete. Raised at start-up, not in the middle of a run."""


@dataclass(frozen=True)
class Tool:
    """What the policy says about one tool.

    targets    arguments that choose who or what is affected, and their type
    data       every other argument; these are not checked
    decision   for tools without targets: allow, ask or block
    otherwise  for tools with targets: ask or block, when the user did not name the target
    trusted    targets that are always fine, such as "ops@acme.com" or "@acme.com"
    labels     for targets nobody types, such as a file number: which label function in the app
               turns it into the name the user knows
    reads      "trusted" only if nobody outside can influence what the tool returns
    """

    name: str
    targets: dict[str, str] = field(default_factory=dict)
    data: tuple[str, ...] = ()
    decision: str | None = None
    otherwise: str = "ask"
    trusted: tuple[str, ...] = ()
    reads: str = "untrusted"
    labels: dict[str, str] = field(default_factory=dict)


def load_policy(source: str | Path | dict) -> dict[str, Tool]:
    if not isinstance(source, dict):
        try:
            source = tomllib.loads(Path(source).read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as error:
            raise PolicyError(f"not valid TOML: {error}") from error
    if set(source) != {"tools"} or not isinstance(source["tools"], dict):
        raise PolicyError("the policy must contain [tools.<name>] sections and nothing else")
    return {name: _tool(name, raw) for name, raw in source["tools"].items()}


def _tool(name: str, raw: object) -> Tool:
    def require(ok: bool, problem: str) -> None:
        if not ok:
            raise PolicyError(f"tool {name!r}: {problem}")

    require(isinstance(raw, dict), "must be a section, like [tools.send_email]")
    unknown = sorted(set(raw) - KEYS)
    require(not unknown, f"unknown setting {unknown}; choose from {sorted(KEYS)}")

    targets = raw.get("targets", {})
    require(isinstance(targets, dict), 'targets must look like { to = "email" }')
    for argument, kind in targets.items():
        require(kind in TYPES, f"{argument!r} has unknown type {kind!r}; use one of {TYPES}")
    for key in ("data", "trusted"):
        value = raw.get(key, [])
        require(
            isinstance(value, list) and all(isinstance(v, str) for v in value),
            f"{key} must be a list of strings",
        )
    require(not set(targets) & set(raw.get("data", [])), "an argument is in both targets and data")

    labels = raw.get("labels", {})
    require(isinstance(labels, dict), 'labels must look like { file_id = "file" }')
    require(all(isinstance(v, str) for v in labels.values()), "a label name must be a string")
    require(set(labels) <= set(targets), "labels can only be given to targets")

    if targets:
        require("decision" not in raw, "use 'otherwise', not 'decision', on a tool with targets")
        require(raw.get("otherwise", "ask") in ("ask", "block"), "otherwise must be ask or block")
    else:
        require(raw.get("decision") in VERDICTS, f"needs targets, or a decision from {VERDICTS}")
        require(not {"otherwise", "trusted"} & set(raw), "otherwise and trusted need targets")
    require(raw.get("reads", "untrusted") in ("trusted", "untrusted"), "reads is not valid")

    return Tool(
        name=name,
        targets=dict(targets),
        data=tuple(raw.get("data", [])),
        decision=raw.get("decision"),
        otherwise=raw.get("otherwise", "ask"),
        trusted=tuple(raw.get("trusted", [])),
        reads=raw.get("reads", "untrusted"),
        labels=dict(labels),
    )
