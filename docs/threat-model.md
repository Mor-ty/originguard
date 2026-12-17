# Threat model

This describes the design goal for version 0.1. Nothing here is implemented yet.
Each "stops" claim must have a test before the README may repeat it.

## What we protect

The side effects of an agent: sending, paying, sharing, deleting, publishing.

## Who we trust

| Source | Trusted to choose a target? |
|---|---|
| The policy file, written by the developer | Yes |
| The user's own request | Yes |
| Emails, web pages, documents, tool results | No |
| Messages from other agents | No |
| The AI model | No. We assume an attacker can fully control it |

## The attacker

Can put any text into anything the agent reads, and knows exactly how OriginGuard works.
Cannot change the policy file, the user's request, or the code running the agent.

## What 0.1 should stop

| Attack | How | OWASP agentic risk |
|---|---|---|
| A document tells the agent to send data to a stranger | The recipient was not named by the user | ASI01 Agent Goal Hijack |
| The agent uses an allowed tool on the wrong account or file | The target was not named by the user | ASI02 Tool Misuse and Exploitation |
| The agent calls a tool it should never use | The policy blocks it, and unlisted tools are blocked | ASI03 Identity and Privilege Abuse (in part) |

## What 0.1 will not stop

- **Attacks on a target the user did name.** If the user says "email Alice", an attacker
  can still influence what Alice receives.
- **Wrong or misleading answers.** If no tool is called, there is nothing to check.
- **Data leaving through a read.** Opening a URL can carry data out. Such a tool must be
  listed as an action in the policy, not as a read.
- **Tools that bypass the guard.** It only sees calls that go through it.
- **A dishonest user.** The user's request is trusted, so the app still needs its own
  login and permissions.
- **Code execution and poisoned memory.** These need separate controls.

## Design consequences

1. Targets are compared as whole, typed values. In an early experiment, plain text matching
   let an attack delete file `13` because the user had mentioned "June 13".
2. An unknown tool, a missing policy entry or an internal error means the action is refused.
3. The decision log records reasons, and masks values by default.
4. Approval covers one exact call. If any argument changes, approval is needed again.
