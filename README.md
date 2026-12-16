# vcr

Small Python command-line tools. Each is one file and needs only the standard library.

| Tool | What it does |
|---|---|
| [`agent_guard.py`](#agent-guard) | Finds n8n AI agents that a stranger could talk into spending money, posting, running code or changing data |
| `downloads_cleanup.py` | Sorts a Downloads folder by rules. Dry run by default, with undo |
| `fractal_forest.py` | Grows animated fractal trees in the terminal |
| `maze_quest.py` | Generates mazes to walk yourself or watch BFS, DFS and A* solve |

## Agent Guard

### The problem

Marketing and ad ops teams are connecting AI agents to ad accounts, inboxes and CRMs. Anyone who
can get text in front of an agent can try to instruct it. If that agent can also change a campaign
budget, and nobody has to approve the change, a chat message can become ad spend.

Agent Guard reads exported n8n workflows and traces that route: **who can feed the agent → what it
can do → whether a human approves**.

### Try it

```
$ python3 agent_guard.py examples/agent_guard/risky.json

  [CRITICAL] AG001  Agent 'Campaign agent' can spend or move money via 'Change campaign budget'
      path: Public chat -> Campaign agent -> Change campaign budget
```

`safer.json` is the same idea with a login on the chat, a Slack approval in front of the budget
tool and no email tool. It comes back clean.

To scan your own, use **Download** in the n8n workflow menu, or `n8n export:workflow --all` if you
self-host. Exports can contain secrets, so do not commit them without checking.

```
python3 agent_guard.py exports/
python3 agent_guard.py exports/ --format markdown > report.md
python3 agent_guard.py exports/ --ignore "AG003:Support Bot"   # a risk you have accepted
```

Scan related workflows together: when one calls another as a tool, Agent Guard follows the call.

### What it checks

| Rule | Finding | Severity |
|---|---|---|
| AG001 | Agent can take a risky action with no human approval | low to critical, by who can reach it and what it can do |
| AG002 | Untrusted data may reach a shell command or SQL query | critical / high |
| AG003 | Agent reachable from a URL with no authentication | medium |
| AG004 | Credential pasted into the workflow | high |
| AG005 | TLS certificate checking switched off | medium |

"Spend" covers payment providers and write calls to the Meta, Google Ads, DV360, Campaign Manager,
Google Ad Manager, TikTok, Amazon Ads, Snapchat, X, LinkedIn, Pinterest, Reddit, The Trade Desk and
FreeWheel APIs.

### Limits

- It reads configuration and never runs anything. No findings does not mean secure.
- It cannot judge checks you built yourself, such as an IF node that compares a user ID or verifies
  a signature. Those workflows are still reported; review them and use `--ignore`.
- It sees that an approval step exists, not that a rejection is handled correctly afterwards.
- A POST to an API it does not know is reported as "cannot see", not guessed.
- Community nodes are not classified.

### How it was tested

Unit tests, plus 2,427 public workflows from
[Zie619/n8n-workflows](https://github.com/Zie619/n8n-workflows) and
[enescingoz/awesome-n8n-templates](https://github.com/enescingoz/awesome-n8n-templates). Reading a
sample of those results by hand exposed several wrong classifications, which were fixed and are
now covered by tests. Accuracy has not been measured against a labelled set.

### Alternatives

n8n's built-in `n8n audit` covers the whole instance and is worth running as well. For broader
rule sets see [FlowGuard](https://github.com/MohibShaikh/FlowGuard) and
[FlowSentry](https://pypi.org/project/flowsentry/). Agent Guard is deliberately narrower: agents,
approvals and ad spend.

## Tests

```
python3 -m unittest discover -s tests
```
