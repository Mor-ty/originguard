"""The guard. After outside content, an agent may only act on targets the user named."""

import functools
import inspect
import uuid
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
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
    """One conversation: what the user said, and what outside content the agent has seen."""

    def __init__(self, request: str):
        if not isinstance(request, str):
            raise TypeError("pass the user's own words as a string")
        self.id = uuid.uuid4().hex[:12]
        self.requests = [request]
        self.outside: list[tuple[str, str]] = []  # (source, text)
        self.closed = False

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
        self._tools = load_policy(policy)
        self._labels = dict(labels or {})
        wanted = {label for tool in self._tools.values() for label in tool.labels.values()}
        if missing := sorted(wanted - set(self._labels)):
            raise PolicyError(f"the policy uses labels {missing}; pass them to Guard(labels=...)")
        self._approve = approve
        self._log = Path(log) if log else None
        self._current: ContextVar[Session | None] = ContextVar("originguard", default=None)

    def session(self, request: str) -> "_SessionContext":
        """`with guard.session(user_message): ...` around one agent run."""
        return _SessionContext(self._current, Session(request))

    def protect(self, func: Callable, name: str | None = None) -> Callable:
        """Wrap a tool, sync or async. Raises PolicyError if the policy does not fully cover it."""
        name = name or func.__name__
        signature = inspect.signature(func)
        self._check_coverage(name, signature)
        targets = set(self._tools[name].targets)

        def prepare(args: tuple, kwargs: dict) -> inspect.BoundArguments:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()  # a default recipient must be checked too
            for group in [bound.arguments, *_extra(bound, signature)]:
                for key in targets & set(group):
                    if type(group[key]) is list:  # check and run the same copy
                        group[key] = list(group[key])
            self.authorize(name, _flatten(bound, signature))
            return bound

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def wrapper(*args, **kwargs):
                bound = prepare(args, kwargs)
                return self._record(name, await func(*bound.args, **bound.kwargs))
        else:

            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                bound = prepare(args, kwargs)
                return self._record(name, func(*bound.args, **bound.kwargs))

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
            outcome = "approved" if self._ask(decision) else "denied"
        else:
            outcome = {"allow": "allowed", "block": "blocked"}[decision.verdict]
        session = self._current.get()
        if self._log:  # logged before the tool runs: no log entry, no action
            audit.write(
                self._log,
                session=session.id if session else None,
                tool=name,
                verdict=decision.verdict,
                outcome=outcome,
                reason=decision.masked_reason,
            )
        if outcome not in ("allowed", "approved"):
            raise Blocked(decision)
        tool = self._tools[name]
        if tool.reads == "untrusted":  # set before running, so even an error message counts
            session.saw_outside(f"the result of {name}")
        return decision

    def _decide(self, name: str, arguments: Mapping[str, object]) -> Decision:
        def verdict(kind: str, *findings: tuple[str, str]) -> Decision:
            return Decision(name, kind, findings)

        tool = self._tools.get(name)
        session = self._current.get()
        if tool is None:
            return verdict("block", ("", "this tool is not in the policy"))
        if session is None or session.closed:
            return verdict("block", ("", "there is no active session, so no user request"))
        unknown = sorted(set(arguments) - set(tool.targets) - set(tool.data))
        if unknown:
            return verdict("block", ("", f"arguments not in the policy: {', '.join(unknown)}"))
        if not tool.targets:
            return verdict(tool.decision, ("", f"the policy says {tool.decision}"))

        found, malformed = self._targets(tool, arguments)
        if malformed:
            return verdict("block", *malformed)
        if not session.outside:
            return verdict("allow", ("", "no outside content has been read yet"))
        if not found:
            return verdict(tool.otherwise, ("", "no target was given"))
        request = "\n".join(session.requests)
        strangers, names = [], []
        for value, kind, argument in found:
            if is_trusted(value, kind, tool.trusted) or is_named(value, kind, request):
                continue
            label = self._label(tool, argument, value)
            if label and is_named(label, "name", request):
                continue
            strangers.append((value, session.origin(value)))
            if label:
                names.append((value, label))
        if strangers:
            return Decision(name, tool.otherwise, tuple(strangers), tuple(names))
        return verdict("allow", ("", "every target was named by the user or the policy"))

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

    def _record(self, name: str, result: object) -> object:
        session = self._current.get()
        if session and self._tools[name].reads == "untrusted":
            session.saw_outside(f"the result of {name}", result)
        return result

    def _check_coverage(self, name: str, signature: inspect.Signature) -> None:
        tool = self._tools.get(name)
        if tool is None:
            raise PolicyError(f"tool {name!r} is not in the policy; add a [tools.{name}] section")
        parameters = signature.parameters.values()
        names = {p.name for p in parameters if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)}
        if any(p.kind is p.VAR_POSITIONAL for p in parameters):
            raise PolicyError(f"tool {name!r}: *args cannot be checked; give arguments names")
        missing = sorted(names - set(tool.targets) - set(tool.data))
        if missing:
            raise PolicyError(
                f"tool {name!r}: the policy does not mention {missing}. "
                "List each one under targets (it chooses who or what is affected) or data."
            )
        open_ended = any(p.kind is p.VAR_KEYWORD for p in parameters)
        absent = sorted(set(tool.targets) - names)
        if absent and not open_ended:
            raise PolicyError(f"tool {name!r}: the function has no argument {absent}")


class _SessionContext:
    def __init__(self, current: ContextVar, session: Session):
        self._current, self._session = current, session

    def __enter__(self) -> Session:
        self._token = self._current.set(self._session)
        return self._session

    def __exit__(self, *_: object) -> None:
        self._session.closed = True  # a task left running cannot keep using it
        self._current.reset(self._token)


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
