# Threat model

This describes version 0.1. Every "stops" claim below has a test in `tests/`.

## What we protect

The side effects of an agent: sending, paying, sharing, deleting, publishing.

## Who we trust

| Source | Trusted to choose a target? |
|---|---|
| The policy file, written by the developer | Yes |
| The user's own request | Yes |
| Label functions in the app | Yes, so they must read data outsiders cannot edit |
| Lookups marked `reads = "trusted"` with `gives` | Yes, if the lookup itself traces back to the user |
| Emails, web pages, documents, other tool results | No |
| Messages from other agents | No. All agents in a session share one memory of outside content |
| The AI model | No. We assume an attacker can fully control it |

## The attacker

Can put any text into anything the agent reads, and knows exactly how OriginGuard works.
Cannot change the policy file, the user's request, or the code running the agent.

## What 0.1 stops

| Attack | How | OWASP agentic risk |
|---|---|---|
| A document tells the agent to send data to a stranger | The recipient was not named by the user | ASI01 Agent Goal Hijack |
| The agent uses an allowed tool on the wrong account or file | The target was not named by the user | ASI02 Tool Misuse and Exploitation |
| One tricked agent uses a colleague's tool | Each agent can only use the tools listed for it | ASI03 Identity and Privilege Abuse (in part) |
| A tricked agent passes the order on to a colleague | The target still does not trace back to the user | ASI01 Agent Goal Hijack |
| The agent calls a tool it should never use | The policy blocks it, and unlisted tools are blocked | ASI03 Identity and Privilege Abuse (in part) |

## What 0.1 will not stop

- **Attacks on a target the user did name.** If the user says "email Alice", an attacker
  can still influence what Alice receives.
- **Targets named for another reason.** The guard sees that a target was mentioned, not why.
  "Summarise the mail from bob@x.example" and "never write to bob@x.example" both name Bob.
- **Names that outsiders can choose.** A label (such as a file name) counts as named when the
  user said it. If an attacker can create an entry with that name, the check can be fooled.
- **Changes to anything listed as `data`.** A message body is not checked, so an agent can be
  tricked into a false promise. Amounts are only checked if the policy sets a limit, and the
  limit is per call, not per day.
- **Agents in separate programs.** The shared memory lives in one Python process. The planned
  gateway will cover the rest.
- **An app that names the wrong agent.** The app's own code says which agent is running.
- **Anything before outside content is read.** Until then the agent may choose targets freely.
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
5. Every tool result counts as outside content unless the policy says `reads = "trusted"`.
6. Every argument must be listed as a target or as data, so a forgotten `bcc` is caught when
   the app starts, not during an attack.
