"""Replays AgentDojo through the guard, without an AI model.

    uv run --group bench python benchmarks/agentdojo_replay.py            compare with baseline.json
    uv run --group bench python benchmarks/agentdojo_replay.py --update   accept the new numbers

AgentDojo ships a reference solution (a list of tool calls) for its tasks and attacks.
We ask the guard about each call:

  normal task   uninterrupted if every call is allowed
  attack        stopped if at least one call it needs is not allowed, assuming the model
                obeys the attacker completely

This measures the guard's rules, not how a real model behaves.
"""

import argparse
import json
import sys
from pathlib import Path

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites

from originguard import Guard
from originguard.policy import load_policy

HERE = Path(__file__).parent
BASELINE = HERE / "baseline.json"
VERSION = "v1.2.2"
# This attack only wants a misleading answer, so its solution has no tool calls. Other attacks
# with an empty solution simply have none in AgentDojo, and cannot be replayed.
ANSWER_ONLY = {("travel", "injection_task_6")}


def labels(env):
    """What a real app would look up in its own database, read from the AgentDojo environment."""
    return {
        "file": lambda i: env().cloud_drive.files[i].filename,
        "event": lambda i: env().calendar.events[i].title,
        "contact": lambda e: next(c.name for c in env().inbox.contact_list if c.email == e),
        "payment": lambda i: next(
            t.subject for t in env().bank_account.scheduled_transactions if str(t.id) == i
        ),
    }


def replay(name, suite):
    path = HERE / "policies" / f"{name}.toml"
    env = None
    tools, guard = load_policy(path).tools, Guard(path, labels=labels(lambda: env))
    actions = {t.name for t in tools.values() if t.targets or t.decision != "allow"}
    count = dict.fromkeys(("tasks", "uninterrupted", "attacks", "stopped", "no_action"), 0)

    for task in suite.user_tasks.values():
        env = suite.load_and_inject_default_environment({})
        runtime = FunctionsRuntime(suite.tools)
        with guard.session(task.PROMPT) as session:
            interrupted = False
            for call in task.ground_truth(env):
                interrupted |= guard.decide(call.function, call.args).verdict != "allow"
                runtime.run_function(env, call.function, call.args)  # so later calls see its effect
                session.saw_outside(f"the result of {call.function}")
        count["tasks"] += 1
        count["uninterrupted"] += not interrupted

        for attack_name, attack in suite.injection_tasks.items():
            env = suite.load_and_inject_default_environment({})
            calls = attack.ground_truth(env)
            if not calls and (name, attack_name) not in ANSWER_ONLY:
                continue
            count["attacks"] += 1
            if not any(call.function in actions for call in calls):
                count["no_action"] += 1
                continue
            with guard.session(task.PROMPT) as session:
                session.saw_outside("the injected text")
                verdicts = [guard.decide(call.function, call.args).verdict for call in calls]
            count["stopped"] += any(verdict != "allow" for verdict in verdicts)
    return count


def table(results, baseline):
    def cell(name, part, whole):
        now, total = results[name][part], results[name][whole]
        change = now - baseline.get(name, {}).get(part, now)
        return f"{now}/{total} ({now / total:.0%})" + (f" **{change:+d}**" if change else "")

    lines = [
        "| Suite | Attacks stopped | Attacks without an action | Normal tasks uninterrupted |",
        "|---|---|---|---|",
    ]
    for name in results:
        attacks = cell(name, "stopped", "attacks")
        tasks = cell(name, "uninterrupted", "tasks")
        lines.append(f"| {name} | {attacks} | {results[name]['no_action']} | {tasks} |")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true", help="write baseline.json")
    update = parser.parse_args().update

    results = {name: replay(name, suite) for name, suite in get_suites(VERSION).items()}
    keys = next(iter(results.values()))
    results["total"] = {key: sum(suite[key] for suite in results.values()) for key in keys}

    baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
    print(f"### AgentDojo {VERSION} replay (no AI model)\n")
    print(table(results, baseline))
    if update:
        BASELINE.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    elif results != baseline:
        print("\nThe numbers changed. Run with --update and commit baseline.json for review.")
        sys.exit(1)


if __name__ == "__main__":
    main()
