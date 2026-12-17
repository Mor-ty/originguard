"""Reads policy.toml. Anything unclear is an error, never a silent default to "allow"."""

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .targets import TYPES

VERDICTS = ("allow", "ask", "block")
KEYS = {"targets", "data", "decision", "otherwise", "trusted", "reads", "labels", "gives", "limits"}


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
    gives      result fields that may fill a target of another tool, for example
               { order_id = ["issue_refund.order_id"] }. Only for trusted reads, and only
               when the read itself was about something the user named. Such a tool cannot
               have data arguments, because an attacker could use one to steer the search.
    limits     the highest amount that runs without asking, for example { amount = 5000 }
    """

    name: str
    targets: dict[str, str] = field(default_factory=dict)
    data: tuple[str, ...] = ()
    decision: str | None = None
    otherwise: str = "ask"
    trusted: tuple[str, ...] = ()
    reads: str = "untrusted"
    labels: dict[str, str] = field(default_factory=dict)
    gives: dict[str, tuple[str, ...]] = field(default_factory=dict)
    limits: dict[str, float] = field(default_factory=dict)

    @property
    def arguments(self) -> set[str]:
        return {*self.targets, *self.data, *self.limits}


@dataclass(frozen=True)
class Policy:
    tools: dict[str, Tool]
    agents: dict[str, frozenset[str]]  # empty when the app has a single agent


def load_policy(source: str | Path | dict) -> Policy:
    if not isinstance(source, dict):
        try:
            source = tomllib.loads(Path(source).read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as error:
            raise PolicyError(f"not valid TOML: {error}") from error
    if not {"tools"} <= set(source) <= {"tools", "agents"} or not isinstance(source["tools"], dict):
        raise PolicyError("the policy must contain [tools.<name>] sections, and maybe [agents]")
    tools = {name: _tool(name, raw) for name, raw in source["tools"].items()}
    for tool in tools.values():
        for destination in (d for places in tool.gives.values() for d in places):
            other, _, argument = destination.partition(".")
            if other not in tools or argument not in tools[other].targets:
                raise PolicyError(f"tool {tool.name!r}: gives {destination!r}, not a known target")
    return Policy(tools, _agents(source.get("agents", {}), tools, "agents" in source))


def _agents(raw: object, tools: dict[str, Tool], present: bool) -> dict[str, frozenset[str]]:
    if present and not (isinstance(raw, dict) and raw):
        raise PolicyError('[agents] must look like: reader = ["read_ticket"]')
    for name, allowed in raw.items():
        if not _strings(allowed):
            raise PolicyError(f"agent {name!r}: must be a list of tool names")
        if unknown := sorted(set(allowed) - set(tools)):
            raise PolicyError(f"agent {name!r}: unknown tools {unknown}")
    return {name: frozenset(allowed) for name, allowed in raw.items()}


def _strings(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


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
        require(_strings(raw.get(key, [])), f"{key} must be a list of strings")
    limits, gives = raw.get("limits", {}), raw.get("gives", {})
    require(isinstance(limits, dict), "limits must look like { amount = 5000 }")
    require(all(type(v) in (int, float) and v > 0 for v in limits.values()), "a limit must be > 0")
    require(isinstance(gives, dict), 'gives must look like { order_id = ["refund.order_id"] }')
    require(all(_strings(v) for v in gives.values()), "gives needs lists of strings")
    require(not gives or raw.get("reads") == "trusted", 'gives needs reads = "trusted"')
    require(not (gives and raw.get("data")), "gives needs every argument to be a target")
    listed = [*targets, *raw.get("data", []), *limits]
    require(len(listed) == len(set(listed)), "an argument is listed twice")

    labels = raw.get("labels", {})
    require(isinstance(labels, dict), 'labels must look like { file_id = "file" }')
    require(all(isinstance(v, str) for v in labels.values()), "a label name must be a string")
    require(set(labels) <= set(targets), "labels can only be given to targets")

    if targets:
        require("decision" not in raw, "use 'otherwise', not 'decision', on a tool with targets")
        require(raw.get("otherwise", "ask") in ("ask", "block"), "otherwise must be ask or block")
    else:
        require(raw.get("decision") in VERDICTS, f"needs targets, or a decision from {VERDICTS}")
        extra = sorted({"otherwise", "trusted", "limits"} & set(raw))
        require(not extra, f"{extra} can only be used on a tool with targets")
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
        gives={field: tuple(places) for field, places in gives.items()},
        limits=dict(limits),
    )
