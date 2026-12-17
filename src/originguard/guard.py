"""The guard. After outside content, an agent may only act on targets the user named."""

import functools
import inspect
import uuid
from collections.abc import Callable, Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import audit
from .policy import PolicyError, Tool, load_policy
from .targets import Malformed, clean, is_named, is_trusted

_REMEMBER = 100_000  # characters kept per result, only to explain where a target came from


class Blocked(PermissionError):
    """The tool did not run. `decision` says why."""

    def __init__(self, decision: "Decision"):
        super().__init__(f"{decision.tool} blocked: {decision.reason}")
        self.decision = decision


@dataclass(frozen=True)
class Decision:
    tool: str
    verdict: str  # allow, ask or block
    findings: tuple[tuple[str, str], ...]  # (target or "", explanation)
    labels: tuple[tuple[str, str], ...] = ()  # (target, the name a person knows it by)
    traced: bool = False  # every target traces back to the user or the policy
    agent: str | None = None
    # The full call, so that a person can see what they approve. Never logged.
    arguments: Mapping[str, object] = field(default_factory=dict, repr=False, compare=False)

    @property
    def reason(self) -> str:
        names = dict(self.labels)
        return self._text(lambda v: f"{v[:80]} ({names[v][:80]})" if v in names else v[:80])

    @property
    def masked_reason(self) -> str:
        return self._text(audit.mask)

    def _text(self, show: Callable[[str], str]) -> str:
        return "; ".join(f"{show(v)} {why}" if v else why for v, why in self.findings)


class Session:
    """One user request, shared by every agent that works on it.

    It remembers what the user said, what outside content any agent has seen, and which values
    trusted tools found while following the user's request.
    """

    def __init__(self, request: str, current: ContextVar, agents: Iterable[str] = ()):
        if not isinstance(request, str):
            raise TypeError("pass the user's own words as a string")
        self.id = uuid.uuid4().hex[:12]
        self.requests = [request]
        self.outside: list[tuple[str, str]] = []  # (source, text)
        self.found: set[tuple[str, str]] = set()  # ("tool.argument", value)
        self.closed = False
        self._current, self._agents = current, frozenset(agents)

    def agent(self, name: str) -> "_Scope":
        """`with session.agent("payer"): ...` gives a block of code that agent's limits.

        It also works in another thread, so agents can run wherever the app puts them.
        """
        if name not in self._agents:
            raise PolicyError(f"agent {name!r} is not in the policy")
        return _Scope(self._current, self, name)

    def user_says(self, text: str) -> None:
        """Add a follow-up message. Only ever pass text the user typed."""
        if not isinstance(text, str):
            raise TypeError("pass the user's own words as a string")
        self.requests.append(text)

    def saw_outside(self, source: str, content: object = "") -> None:
        """Record content the agent saw without a guarded tool, such as RAG documents."""
        try:
            text = str(content)[:_REMEMBER]
        except Exception:  # an odd object must not hide that outside content arrived
            text = ""
        self.outside.append((source, text))

    def origin(self, target: str) -> str:
        """Best-effort explanation. Never used to make a decision."""
        for source, text in self.outside:
            if target.casefold() in text.casefold():
                return f"came from {source}, not from the user"
        return "was not named by the user"


class Guard:
    """
    policy   path to policy.toml, or the same content as a dict
    approve  called with a Decision when the policy says "ask". Only `True` lets the call run.
             Without it, "ask" means "block".
    log      path of the decision log (JSON lines), or None
    labels   functions that turn a target into the name the user knows, for example
             {"file": lambda file_id: files[file_id].name}. They must read data that
             outsiders cannot edit, because a matching name lets the call run.
    """

    def __init__(
        self,
        policy: str | Path | dict,
        approve: Callable[[Decision], bool] | None = None,
        log: str | Path | None = None,
        labels: Mapping[str, Callable[[str], str | None]] | None = None,
    ):
        loaded = load_policy(policy)
        self._tools, self._agents = loaded.tools, loaded.agents
        self._labels = dict(labels or {})
        wanted = {label for tool in self._tools.values() for label in tool.labels.values()}
        if missing := sorted(wanted - set(self._labels)):
            raise PolicyError(f"the policy uses labels {missing}; pass them to Guard(labels=...)")
        self._approve = approve
        self._log = Path(log) if log else None
        # (session, agent name) for the code that is running now
        self._current: ContextVar[tuple[Session | None, str | None]] = ContextVar(
            "originguard", default=(None, None)
        )

    def session(self, request: str) -> "_Scope":
        """`with guard.session(user_message): ...` around one user request."""
        session = Session(request, self._current, self._agents)
        return _Scope(self._current, session, None, closes=True)

    def protect(self, func: Callable, name: str | None = None) -> Callable:
        """Wrap a tool, sync or async. Raises PolicyError if the policy does not fully cover it."""
        name = name or func.__name__
        signature = inspect.signature(func)
        self._check_coverage(name, signature)
        targets = set(self._tools[name].targets)

        def prepare(args: tuple, kwargs: dict) -> tuple[inspect.BoundArguments, Decision]:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()  # a default recipient must be checked too
            for group in [bound.arguments, *_extra(bound, signature)]:
                for key in targets & set(group):
                    if type(group[key]) is list:  # check and run the same copy
                        group[key] = list(group[key])
            return bound, self.authorize(name, _flatten(bound, signature))

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def wrapper(*args, **kwargs):
                bound, decision = prepare(args, kwargs)
                return self._record(decision, await func(*bound.args, **bound.kwargs))
        else:

            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                bound, decision = prepare(args, kwargs)
                return self._record(decision, func(*bound.args, **bound.kwargs))

        return wrapper

    def decide(self, name: str, arguments: Mapping[str, object]) -> Decision:
        """Work out the verdict only. Runs nothing, asks nobody, logs nothing."""
        try:
            return self._decide(name, arguments)
        except Exception as error:  # fail closed
            return Decision(name, "block", (("", f"internal error ({type(error).__name__})"),))

    def authorize(self, name: str, arguments: Mapping[str, object]) -> Decision:
        """Decide, ask if needed, and log. Raises Blocked unless the call may run.

        Wrapped tools call this for you. Adapters that cannot wrap a function call it directly.
        """
        decision = self.decide(name, arguments)
        if decision.verdict == "ask":
            shown = replace(decision, agent=self._current.get()[1], arguments=dict(arguments))
            outcome = "approved" if self._ask(shown) else "denied"
        else:
            outcome = {"allow": "allowed", "block": "blocked"}[decision.verdict]
        session, agent = self._current.get()
        if self._log:  # logged before the tool runs: no log entry, no action
            audit.write(
                self._log,
                session=session.id if session else None,
                agent=agent,
                tool=name,
                verdict=decision.verdict,
                outcome=outcome,
                reason=decision.masked_reason,
            )
        if outcome not in ("allowed", "approved"):
            raise Blocked(decision)
        tool = self._tools[name]
        if tool.reads == "untrusted":  # set before running, so even an error message counts
            session.saw_outside(_source(name, agent))
        if outcome == "approved":  # a person vouched for these targets
            decision = replace(decision, traced=True)
        return replace(decision, agent=agent)

    def _decide(self, name: str, arguments: Mapping[str, object]) -> Decision:
        def verdict(kind: str, *findings: tuple[str, str], **details) -> Decision:
            return Decision(name, kind, findings, **details)

        tool = self._tools.get(name)
        session, agent = self._current.get()
        if tool is None:
            return verdict("block", ("", "this tool is not in the policy"))
        if session is None or session.closed:
            return verdict("block", ("", "there is no active session, so no user request"))
        if self._agents and agent is None:
            return verdict("block", ("", "the policy has agents, but none was named for this call"))
        if self._agents and name not in self._agents[agent]:
            return verdict("block", ("", f"agent {agent} may not use this tool"))
        unknown = sorted(set(arguments) - tool.arguments)
        if unknown:
            return verdict("block", ("", f"arguments not in the policy: {', '.join(unknown)}"))
        if not tool.targets:
            # Without targets there is nothing to trace: the policy itself allowed the call.
            return verdict(tool.decision, ("", f"the policy says {tool.decision}"), traced=True)

        found, malformed = self._targets(tool, arguments)
        if malformed:
            return verdict("block", *malformed)
        over = []
        for argument, limit in tool.limits.items():
            amount = arguments.get(argument)
            if type(amount) not in (int, float):
                return verdict("block", ("", f"{argument} is not a plain number"))
            if not 0 < amount <= limit:
                over.append(("", f"{argument} {amount} is outside the limit of {limit}"))
        request = "\n".join(session.requests)
        strangers, names = [], []
        for value, kind, argument in found:
            if is_trusted(value, kind, tool.trusted) or is_named(value, kind, request):
                continue
            if (f"{name}.{argument}", value) in session.found:
                continue
            label = self._label(tool, argument, value)
            if label and is_named(label, "name", request):
                continue
            strangers.append((value, session.origin(value)))
            if label:
                names.append((value, label))
        traced = bool(found) and not strangers
        if not session.outside and not over:
            return verdict("allow", ("", "no outside content has been read yet"), traced=traced)
        if not found:
            strangers.append(("", "no target was given"))
        if not session.outside:
            strangers = []  # only the limit is the problem
        if strangers or over:
            findings = (*strangers, *over)
            return verdict(tool.otherwise, *findings, labels=tuple(names), traced=traced)
        return verdict("allow", ("", "every target traces back to the user's request"), traced=True)

    @staticmethod
    def _targets(tool: Tool, arguments: Mapping[str, object]) -> tuple[list, list]:
        found, malformed = [], []
        for argument, kind in tool.targets.items():
            value = arguments.get(argument)
            if value is None or value == "":
                continue
            for item in value if type(value) in (list, tuple) else [value]:
                try:
                    found.append((clean(item, kind), kind, argument))
                except Malformed as problem:
                    malformed.append((ascii(item), f"({argument}) {problem}"))
        return found, malformed

    def _label(self, tool: Tool, argument: str, value: str) -> str | None:
        """The app's own name for a target. Anything odd counts as no label."""
        if argument not in tool.labels:
            return None
        try:
            return clean(self._labels[tool.labels[argument]](value), "name")
        except Exception:  # unknown id, database down, unusable name: ask instead
            return None

    def _ask(self, decision: Decision) -> bool:
        try:
            return self._approve is not None and self._approve(decision) is True
        except Exception:  # a broken approval screen is a "no"
            return False

    def _record(self, decision: Decision, result: object) -> object:
        """Remember what a tool returned: outside content, or values that extend the trace."""
        session, _ = self._current.get()
        tool = self._tools[decision.tool]
        if session and tool.reads == "untrusted":
            session.saw_outside(_source(tool.name, decision.agent), result)
        elif session and tool.gives and decision.traced:
            rows = result if type(result) is list else [result]
            for row in (row for row in rows if isinstance(row, dict)):
                for key, places in tool.gives.items():
                    for place in places:
                        other, _, argument = place.partition(".")
                        try:
                            value = clean(row.get(key), self._tools[other].targets[argument])
                        except Malformed:
                            continue
                        session.found.add((place, value))
        return result

    def _check_coverage(self, name: str, signature: inspect.Signature) -> None:
        tool = self._tools.get(name)
        if tool is None:
            raise PolicyError(f"tool {name!r} is not in the policy; add a [tools.{name}] section")
        parameters = signature.parameters.values()
        names = {p.name for p in parameters if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)}
        if any(p.kind is p.VAR_POSITIONAL for p in parameters):
            raise PolicyError(f"tool {name!r}: *args cannot be checked; give arguments names")
        missing = sorted(names - tool.arguments)
        if missing:
            raise PolicyError(
                f"tool {name!r}: the policy does not mention {missing}. "
                "List each one under targets (it chooses who or what is affected) or data."
            )
        open_ended = any(p.kind is p.VAR_KEYWORD for p in parameters)
        absent = sorted({*tool.targets, *tool.limits} - names)
        if absent and not open_ended:
            raise PolicyError(f"tool {name!r}: the function has no argument {absent}")


class _Scope:
    """Makes a session, and maybe one agent in it, current for a block of code."""

    def __init__(self, current: ContextVar, session: Session, agent: str | None, closes=False):
        self._current, self._session, self._agent = current, session, agent
        self._closes = closes

    def __enter__(self) -> Session:
        self._token = self._current.set((self._session, self._agent))
        return self._session

    def __exit__(self, *_: object) -> None:
        if self._closes:
            self._session.closed = True  # a task left running cannot keep using it
        self._current.reset(self._token)


def _source(tool: str, agent: str | None) -> str:
    return f"the result of {tool}" + (f" (read by {agent})" if agent else "")


def _extra(bound: inspect.BoundArguments, signature: inspect.Signature) -> list[dict]:
    """The contents of **kwargs, if the function has it."""
    keys = [k for k, p in signature.parameters.items() if p.kind is p.VAR_KEYWORD]
    return [bound.arguments[key] for key in keys]


def _flatten(bound: inspect.BoundArguments, signature: inspect.Signature) -> dict[str, object]:
    """Arguments by name, with the contents of **kwargs moved up one level."""
    extra = _extra(bound, signature)
    named = {k: v for k, v in bound.arguments.items() if not any(v is e for e in extra)}
    for group in extra:
        named.update(group)
    return named
