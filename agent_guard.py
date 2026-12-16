#!/usr/bin/env python3
"""
agent_guard.py — find n8n AI agents that a stranger could talk into spending
money, posting publicly, running code or changing data.

Point it at exported n8n workflow JSON. For every AI agent it answers:

    Who can feed this agent text?  ->  What can it do?  ->  Does a human approve?

and prints the actual path through the workflow when the answer is bad.

What it does NOT do:
  - It never connects to n8n, never runs a workflow, never sends data anywhere.
  - It reads configuration, not behaviour. A clean report means "none of these
    patterns were found", not "this workflow is secure".

Rules:
  AG001  Agent can take a risky action with no human approval step
  AG002  Untrusted data may reach a shell command or SQL query
  AG003  Agent is reachable from a URL with no authentication
  AG004  Credential pasted into the workflow instead of n8n's credential store
  AG005  TLS certificate checking is switched off

Usage:
    python3 agent_guard.py workflow.json
    python3 agent_guard.py exports/                       # every .json below it
    python3 agent_guard.py exports/ --format markdown > report.md
    python3 agent_guard.py exports/ --fail-on critical    # for CI
    python3 agent_guard.py exports/ --ignore "AG003:Support Bot"

Exit codes: 0 = nothing at/above --fail-on, 1 = findings, 2 = could not scan.
Needs Python 3.9+ and nothing else.
"""

import argparse
import json
import re
import sys
from collections import deque
from pathlib import Path

SEVERITIES = ["low", "medium", "high", "critical"]

# ---------------------------------------------------------------- who can talk

# Triggers whose URL is open to anyone when `authentication` is "none" (n8n's
# default, and n8n leaves default values out of exports).
URL_TRIGGERS = {"webhook", "formTrigger", "chatTrigger", "mcpTrigger"}

# Triggers where n8n knows the sender's platform, but any outsider can still
# write the content.
OUTSIDER_TRIGGERS = {
    "gmailTrigger", "emailReadImap", "microsoftOutlookTrigger", "telegramTrigger",
    "whatsAppTrigger", "twilioTrigger", "facebookTrigger", "facebookLeadAdsTrigger",
    "typeformTrigger", "jotFormTrigger", "surveyMonkeyTrigger", "wufooTrigger",
    "formstackTrigger", "formIoTrigger", "rssFeedReadTrigger", "zendeskTrigger",
    "helpScoutTrigger", "calendlyTrigger", "calTrigger", "googleBusinessProfileTrigger",
}

# Nodes that pull in text someone else wrote (indirect prompt injection).
READERS = {
    "httpRequest", "toolHttpRequest", "rssFeedRead", "gmail", "microsoftOutlook",
    "toolSerpApi", "toolSearXng", "reddit", "hackerNews", "jinaAi", "perplexity",
}

EXPOSURE_TEXT = {
    "open": "anyone with the URL",
    "outsider": "any outsider who can message or submit to it",
    "ingested": "whoever writes the content it reads",
    "internal": "internal users or a schedule",
}

# --------------------------------------------------------------- what it can do

POWER_TEXT = {
    "code": "run commands on a server",
    "spend": "spend or move money",
    "publish": "send or publish messages",
    "data": "change or delete data",
    "opaque": "do things this scan cannot see",
}

SEVERITY = {  # (exposure, power) -> severity; a missing pair is not reported
    ("open", "code"): "critical", ("open", "spend"): "critical",
    ("open", "publish"): "high", ("open", "data"): "high", ("open", "opaque"): "medium",
    ("outsider", "code"): "critical", ("outsider", "spend"): "critical",
    ("outsider", "publish"): "high", ("outsider", "data"): "high",
    ("outsider", "opaque"): "medium",
    ("ingested", "code"): "high", ("ingested", "spend"): "high",
    ("ingested", "publish"): "medium", ("ingested", "data"): "medium",
    ("ingested", "opaque"): "low",
    ("internal", "code"): "medium", ("internal", "spend"): "medium",
}

MESSAGING = {
    "gmail", "microsoftOutlook", "emailSend", "slack", "telegram", "discord",
    "whatsApp", "twilio", "microsoftTeams", "twitter", "linkedIn", "facebook",
    "sendGrid", "mailgun", "mailjet", "mattermost", "matrix", "reddit",
}
# Nodes that have an `operation` but only transform data or call a model.
HARMLESS = {
    "html", "markdown", "xml", "dateTime", "crypto", "jwt", "compression", "editImage",
    "itemLists", "convertToFile", "extractFromFile", "readPdf", "spreadsheetFile", "merge",
    "filter", "switch", "removeDuplicates", "aggregate", "summarize", "form", "guardrails",
    "openAi", "openAiAssistant", "anthropic", "googleGemini", "ollama", "mistralAi",
    "evaluation",
}
# These change the user's own account but reach nobody else.
PRIVATE_RESOURCES = {"draft", "label", "folder", "reaction", "star", "contact", "calendar", "event"}
SEND_VERBS = re.compile(r"^(send|post|reply|create|make|upload|forward|retweet|update|edit)", re.I)
PAYMENTS = {"stripe", "payPal", "paddle", "chargebee", "wise"}
SQL = {"postgres", "mySql", "microsoftSql", "snowflake", "crateDb", "questDb",
       "timescaleDb", "oracleDatabase", "databricks"}

# n8n omits a parameter from the export when it equals the default, so a Gmail
# tool with no `operation` really means "send". Checked against
# n8n-nodes-base 3.6.4. Keyed by node, then resource ("" = default resource).
DEFAULT_OPERATION = {
    "gmail": {"": "send", "draft": "create", "label": "getAll", "thread": "getAll"},
    "microsoftOutlook": {"": "send", "calendar": "getAll", "contact": "getAll",
                         "draft": "create", "event": "getAll", "folder": "create",
                         "folderMessage": "getAll", "messageAttachment": "add"},
    "slack": {"": "post", "channel": "create", "file": "upload", "reaction": "add",
              "star": "add", "user": "info", "userGroup": "create"},
    "telegram": {"": "sendMessage", "chat": "get", "file": "get"},
    "discord": {"": "create", "member": "getAll", "message": "send"},
    "microsoftTeams": {"": "create", "chatMember": "getAll"},
    "twitter": {"": "create", "user": "searchUser"},
    "stripe": {"": "get", "coupon": "create", "meterEvent": "create", "token": "create"},
    "paddle": {"": "create", "payment": "getAll", "plan": "get", "product": "getAll",
               "user": "getAll"},
    "payPal": {"": "create", "payoutItem": "get"},
    "airtable": {"": "get", "base": "getMany"},
    "baserow": {"": "getAll"},
    "nocoDb": {"": "get", "linkrow": "list"},
    "mongoDb": {"": "find"},
    "redis": {"": "info"},
    "googleSheets": {"": "read", "spreadsheet": "create"},
    "googleCalendar": {"": "create", "calendar": "availability"},
    "googleDrive": {"": "upload", "fileFolder": "search"},
    "notion": {"": "create", "block": "append", "database": "get",
               "dataSource": "get", "user": "get"},
    "dataTable": {"": "insert", "table": "list"},
    "github": {"": "create", "organization": "getRepositories",
               "repository": "getIssues", "user": "getRepositories"},
    "hubspot": {"": "upsert"},
    "mailchimp": {"": "create", "campaign": "getAll", "listGroup": "getAll"},
}
# Nodes whose default operation writes.
WRITES_BY_DEFAULT = SQL | {"supabase", "shopify", "wooCommerce", "jira", "googleDocs",
                           "awsS3", "emailSend", "whatsApp", "twilio", "linkedIn"}

READ_VERBS = re.compile(
    r"^(get|list|read|search|find|info|availability|lookup|count|select|download|"
    r"history|member|permalink|replies|query|aggregate|keys|exists|rowExists|rowNotExists|limit|"
    r"sendAndWait)", re.I)

# Writing to these hosts can move advertising budget.
AD_HOSTS = re.compile(
    r"googleads\.googleapis\.com|displayvideo\.googleapis\.com|dfareporting|"
    r"admanager\.googleapis\.com|business-api\.tiktok\.com|advertising-api[\w-]*\.amazon\.com|"
    r"adsapi\.snapchat\.com|ads-api\.(twitter|x)\.com|api\.linkedin\.com/rest/ad|"
    r"api\.pinterest\.com/v\d+/ad_accounts|ads-api\.reddit\.com|api\.thetradedesk\.com|"
    r"api\.freewheel\.tv", re.I)
PAY_HOSTS = re.compile(r"api\.stripe\.com|api(-m)?\.paypal\.com", re.I)
META_HOST = re.compile(r"graph\.facebook\.com", re.I)
META_ORGANIC = re.compile(
    r"(^|/)(feed|photos|videos|media|media_publish|messages|comments|replies)/?([?\s}\"']|$)", re.I)

# An expression that carries runtime data (as opposed to $now, $env, ...).
DYNAMIC = re.compile(r"\$json|\$input|\$node\b|\$\(|\$items|\$fromAI|\$binary")
FROM_AI = re.compile(r"\$fromAI\s*\(")

SECRET_PATTERNS = [
    ("Anthropic API key", re.compile(r"sk-ant-[\w-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,}")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[\w-]{35}")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{60,})")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("Meta access token", re.compile(r"\bEAA[A-Za-z0-9]{60,}")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[\w-]{33}\b")),
    ("Discord webhook URL", re.compile(r"discord(?:app)?\.com/api/webhooks/\d{17,}/[\w-]{50,}")),
    ("Bearer token", re.compile(r"\bBearer\s+(?=[\w.-]*\d)[A-Za-z0-9_.-]{24,}")),
]


# ------------------------------------------------------------------- utilities

def clean(text):
    """Node names come from the file being scanned. Strip control characters so
    a hostile name cannot drive the terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def short_type(node):
    """'n8n-nodes-base.gmailTool' -> 'gmail'; leaves 'toolCode' alone."""
    name = str(node.get("type", "")).split(".")[-1]
    return name[:-4] if name.endswith("Tool") and not name.endswith("HitlTool") else name


def strings(value, path=""):
    """Every string inside a parameter tree, with its dotted path."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from strings(item, f"{path}[{index}]")


def params(node):
    value = node.get("parameters")
    return value if isinstance(value, dict) else {}


def operation(node):
    p, kind = params(node), short_type(node)
    if isinstance(p.get("operation"), str):
        return p["operation"]
    table = DEFAULT_OPERATION.get(kind, {})
    return table.get(str(p.get("resource", "")), table.get("", ""))


def is_dynamic(text):
    return text.startswith("=") and bool(DYNAMIC.search(text))


class Workflow:
    """Nodes plus forward/backward edges, split into 'main' and 'ai_tool'."""

    def __init__(self, data, source):
        self.source = source
        self.name = clean(data.get("name") or Path(source).stem)
        self.id = str(data.get("id") or "")
        self.nodes = {
            n["name"]: n for n in data["nodes"]
            if isinstance(n, dict) and isinstance(n.get("name"), str) and not n.get("disabled")
        }
        self.out = {"main": {}, "ai_tool": {}}
        self.into = {"main": {}, "ai_tool": {}}
        connections = data.get("connections")
        for src, kinds in (connections.items() if isinstance(connections, dict) else []):
            if src not in self.nodes or not isinstance(kinds, dict):
                continue
            for kind in self.out:
                for group in kinds.get(kind) or []:
                    for link in group or []:
                        dst = link.get("node") if isinstance(link, dict) else None
                        if dst in self.nodes:
                            self.out[kind].setdefault(src, []).append(dst)
                            self.into[kind].setdefault(dst, []).append(src)

    def walk(self, start, edges, stop=lambda node: False):
        """Breadth-first. Returns {reached node: path from start}."""
        paths, queue = {start: [start]}, deque([start])
        while queue:
            here = queue.popleft()
            if here != start and stop(self.nodes[here]):
                continue
            for table in edges:
                for nxt in table.get(here, []):
                    if nxt not in paths:
                        paths[nxt] = paths[here] + [nxt]
                        queue.append(nxt)
        return paths


# -------------------------------------------------------------- classification

def is_hitl(node):
    return str(node.get("type", "")).endswith("HitlTool")


def is_approval(node):
    """A main-path step that pauses for a person."""
    if params(node).get("operation") == "sendAndWait":
        return True
    return short_type(node) == "wait" and params(node).get("resume") in ("webhook", "form")


def exposure_of(node):
    """How an untrusted person reaches this node, or None if it is no source."""
    kind, p = short_type(node), params(node)
    if kind in URL_TRIGGERS:
        if kind == "chatTrigger" and p.get("public") is not True:
            return "internal"
        options = p.get("options") if isinstance(p.get("options"), dict) else {}
        if p.get("authentication", "none") != "none" or options.get("ipWhitelist"):
            return "internal"
        return "open"
    if kind == "telegramTrigger":
        extra = p.get("additionalFields") if isinstance(p.get("additionalFields"), dict) else {}
        if extra.get("userIds") or extra.get("chatIds"):
            return "internal"
    if kind in OUTSIDER_TRIGGERS:
        return "outsider"
    if kind in READERS:
        if kind in ("gmail", "microsoftOutlook") and not READ_VERBS.match(operation(node)):
            return None
        return "ingested"
    return None


def http_power(url, method):
    if method in ("GET", "HEAD", "OPTIONS"):
        return None
    if AD_HOSTS.search(url) or PAY_HOSTS.search(url):
        return "spend"
    if META_HOST.search(url):
        return "publish" if META_ORGANIC.search(url) else "spend"
    # Plenty of APIs use POST just to search or generate, so do not guess.
    return "opaque" if method == "POST" else "data"


def power_of(node, library, seen=()):
    """The most serious thing this node can do, or None if it only reads."""
    kind, p = short_type(node), params(node)
    if kind in ("executeCommand", "ssh"):
        return "code"
    if kind in ("code", "toolCode", "function", "functionItem"):
        body = " ".join(text for _, text in strings(p))
        return "code" if re.search(r"child_process|\beval\s*\(|new Function|subprocess|os\.system",
                                   body) else None
    if kind in ("httpRequest", "toolHttpRequest"):
        method = str(p.get("method") or p.get("requestMethod") or "GET").upper()
        return http_power(str(p.get("url", "")), method)
    if kind == "facebookGraphApi":
        if str(p.get("httpRequestMethod", "GET")).upper() == "GET":
            return None
        return "publish" if META_ORGANIC.search(f"{p.get('node', '')}/{p.get('edge', '')}") else "spend"
    if kind in ("toolWorkflow", "executeWorkflow"):
        return subworkflow_power(p, library, seen)
    if kind == "mcpClient":
        return "opaque"
    if kind in SQL:
        if operation(node) == "executeQuery":
            query = str(p.get("query", ""))
            fixed = not (query.startswith("=") and DYNAMIC.search(query))
            return None if fixed and re.match(r"\s*=?\s*select\b", query, re.I) else "data"
        return None if operation(node) == "select" else "data"

    if kind in HARMLESS:
        return None
    op = operation(node)
    if op:
        if READ_VERBS.match(op):
            return None
    elif kind not in WRITES_BY_DEFAULT:
        return None
    if kind in PAYMENTS:
        return "spend"
    if kind in MESSAGING:
        private = p.get("resource") in PRIVATE_RESOURCES and not re.match("send|reply", op)
        return "publish" if SEND_VERBS.match(op or "send") and not private else "data"
    return "data"


def subworkflow_power(p, library, seen):
    """Follow 'Call n8n Workflow' tools when the target was scanned too."""
    ref = p.get("workflowId")
    ref = str(ref.get("value", "") if isinstance(ref, dict) else ref or "")
    target = library.get(ref)
    if p.get("source") == "parameter":
        try:
            target = Workflow(json.loads(p.get("workflowJson", "")), "inline")
        except (ValueError, TypeError, KeyError):
            return "opaque"
    if target is None or target.source in seen:
        return "opaque"
    starts = [n for n in target.nodes if short_type(target.nodes[n]) == "executeWorkflowTrigger"]
    if not starts:
        return "opaque"
    found = set()
    for start in starts:
        reached = target.walk(start, [target.out["main"]], stop=is_approval)
        found |= {power_of(target.nodes[n], library, (*seen, target.source)) for n in reached}
    return next((power for power in POWER_TEXT if power in found), None)


# ----------------------------------------------------------------------- rules

def finding(wf, rule, severity, node, title, why, fix, path=()):
    return {"rule": rule, "severity": severity, "file": wf.source, "workflow": wf.name,
            "node": clean(node), "title": clean(title), "why": clean(why), "fix": fix,
            "path": [clean(step) for step in path]}


def agent_sources(wf, agent, tools):
    """Worst exposure for an agent, with the path that text takes to reach it."""
    best = ("internal", [agent])
    order = ["internal", "ingested", "outsider", "open"]
    # An agent used as another agent's tool inherits the parent's exposure.
    for name, path in wf.walk(agent, [wf.into["main"], wf.out["ai_tool"]],
                              stop=is_hitl).items():
        level = exposure_of(wf.nodes[name])
        if level and order.index(level) > order.index(best[0]):
            best = (level, path[::-1])
    for tool in tools:
        if best[0] == "internal" and exposure_of(wf.nodes[tool]) == "ingested":
            best = ("ingested", [tool, agent])
    return best


def check_agents(wf, library):
    agents = [n for n in wf.nodes
              if not is_hitl(wf.nodes[n])
              and (wf.into["ai_tool"].get(n) or short_type(wf.nodes[n]) == "agent")]
    for agent in agents:
        attached = wf.into["ai_tool"].get(agent, [])
        # A tool behind a human-review node links to that node, not to the
        # agent, so everything in `direct` runs without approval.
        direct = [t for t in attached if not is_hitl(wf.nodes[t]) and not wf.into["ai_tool"].get(t)]
        behind = [t for h in attached if is_hitl(wf.nodes[h]) for t in wf.into["ai_tool"].get(h, [])]
        exposure, path = agent_sources(wf, agent, direct + behind)

        if exposure == "open":
            yield finding(
                wf, "AG003", "medium", agent,
                f"MCP server '{agent}' is open to anyone" if path[0] == agent
                else f"'{path[0]}' lets anyone reach agent '{agent}'",
                "No authentication on the entry point: strangers can run up model costs and try "
                "prompt injection.",
                "Set Authentication on the trigger. If it must be public, add rate limiting and "
                "keep only read-only tools on the agent.", path)

        for tool in direct:
            power = power_of(wf.nodes[tool], library)
            severity = SEVERITY.get((exposure, power))
            if severity:
                yield agent_finding(wf, agent, tool, exposure, power, severity, path + [tool])

        # Fixed steps after the agent act on its output without it choosing to.
        # Only money is reported; AG002 covers commands and queries.
        for name, onward in wf.walk(agent, [wf.out["main"]], stop=is_approval).items():
            if name == agent or is_approval(wf.nodes[name]):
                continue
            if power_of(wf.nodes[name], library) == "spend":
                severity = SEVERITY[(exposure, "spend")]
                yield agent_finding(wf, agent, name, exposure, "spend", severity,
                                    path + onward[1:])


def agent_finding(wf, agent, target, exposure, power, severity, path):
    chosen = sorted({key.split(".")[-1].split("[")[0]
                     for key, text in strings(params(wf.nodes[target])) if FROM_AI.search(text)})
    why = f"Input comes from {EXPOSURE_TEXT[exposure]}; no approval step sits in between."
    if chosen:
        why += f" The model fills in: {', '.join(chosen)}."
    if power == "opaque":
        fix = ("Check what this tool really does. Scan the sub-workflow alongside this one, limit "
               "MCP tools to the ones needed, and add human review if it changes anything.")
    else:
        fix = ("Add a human review step between the agent and this tool, or fix the recipient, "
               "amount or target in the node so the model cannot choose it.")
    return finding(wf, "AG001", severity, target,
                   f"Agent '{agent}' can {POWER_TEXT[power]} via '{target}'", why, fix, path)


def check_injection(wf):
    sinks = {}
    for name, node in wf.nodes.items():
        kind, p = short_type(node), params(node)
        if kind in ("executeCommand", "ssh"):
            text, what, level = str(p.get("command", "")), "shell command", "critical"
        elif kind in SQL and operation(node) == "executeQuery":
            text, what, level = str(p.get("query", "")), "SQL query", "high"
        else:
            continue
        if is_dynamic(text):
            sinks[name] = (what, level)
    for source, node in wf.nodes.items():
        exposure = exposure_of(node)
        if not sinks or exposure not in ("open", "outsider"):
            continue
        for name, path in wf.walk(source, [wf.out["main"]], stop=is_approval).items():
            if name in sinks:
                what, level = sinks.pop(name)
                yield finding(
                    wf, "AG002", level, name, f"Untrusted data may reach a {what} in '{name}'",
                    f"Input comes from {EXPOSURE_TEXT[exposure]} and the {what} is built from an "
                    "expression.",
                    "Use query parameters ($1, $2) for SQL. For commands, map input to a fixed "
                    "list of allowed values.", path)


def check_settings(wf):
    for name, node in wf.nodes.items():
        reported = set()
        for key, text in strings(params(node)):
            for label, pattern in SECRET_PATTERNS:
                match = pattern.search(text)
                if match and label not in reported and not re.search(
                        r"your|example|x{6,}|placeholder|redacted|\*{4}", match.group(), re.I):
                    reported.add(label)
                    yield finding(
                        wf, "AG004", "high", name, f"{label} pasted into '{name}'",
                        f"Found in {key}, starting '{match.group().replace('Bearer', '').strip()[:4]}...'. Anyone who gets this "
                        "export gets the key.",
                        "Revoke the key, issue a new one, and store it as an n8n credential.")
                    break
        options = params(node).get("options")
        if params(node).get("allowUnauthorizedCerts") is True or (
                isinstance(options, dict) and options.get("allowUnauthorizedCerts") is True):
            yield finding(
                wf, "AG005", "medium", name, f"'{name}' accepts invalid TLS certificates",
                "Traffic, including credentials, can be intercepted.",
                "Turn off 'Ignore SSL Issues' and fix the certificate.")


def scan(workflows):
    library = {wf.id: wf for wf in workflows if wf.id}
    found = []
    for wf in workflows:
        found += [*check_agents(wf, library), *check_injection(wf), *check_settings(wf)]
    return sorted(found, key=lambda f: (-SEVERITIES.index(f["severity"]), f["file"], f["rule"]))


# ---------------------------------------------------------------- input/output

def load(paths):
    """Returns (workflows, skipped, unreadable). Accepts single exports and the
    array that `n8n export:workflow --all` writes."""
    files = []
    for path in map(Path, paths):
        if path.is_dir():
            files += sorted(path.rglob("*.json"))
        else:
            files.append(path)
    workflows, skipped, unreadable = [], [], []
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, RecursionError) as err:
            unreadable.append(f"{file}: {err}")
            continue
        items = [d for d in (data if isinstance(data, list) else [data])
                 if isinstance(d, dict) and isinstance(d.get("nodes"), list)]
        if not items:
            skipped.append(str(file))
        for index, item in enumerate(items):
            workflows.append(Workflow(item, str(file) if len(items) == 1 else f"{file}#{index}"))
    return workflows, skipped, unreadable


def counts(found):
    return {s: sum(f["severity"] == s for f in found) for s in reversed(SEVERITIES)}


def summary(found, workflows):
    tally = ", ".join(f"{n} {s}" for s, n in counts(found).items() if n) or "no findings"
    return f"{len(workflows)} workflow(s) scanned: {tally}"


def as_text(found, workflows):
    lines, current = [], None
    for f in sorted(found, key=lambda f: f["file"]):
        if f["file"] != current:
            current = f["file"]
            lines += ["", f"{f['workflow']}  ({clean(current)})"]
        lines.append(f"  [{f['severity'].upper()}] {f['rule']}  {f['title']}")
        if len(f["path"]) > 1:
            lines.append(f"      path: {' -> '.join(f['path'])}")
        lines += [f"      why:  {f['why']}", f"      fix:  {f['fix']}"]
    return "\n".join([*lines, "", summary(found, workflows)]).lstrip("\n")


def as_markdown(found, workflows):
    def cell(text):
        return re.sub(r"([\\|<>\[\]`*_])", r"\\\1", clean(text))
    lines = ["# Agent Guard report", "", summary(found, workflows) + ".", ""]
    if found:
        lines += ["| Severity | Rule | Workflow | Finding | Path | Fix |", "|---|---|---|---|---|---|"]
        lines += ["| " + " | ".join(cell(x) for x in (
            f["severity"], f["rule"], f["workflow"], f"{f['title']}. {f['why']}",
            " → ".join(f["path"]), f["fix"])) + " |" for f in found]
    return "\n".join(lines)


def ignored(f, rules):
    return any(f["rule"] == rule and (not node or f["node"] == node)
               for rule, _, node in (r.partition(":") for r in rules))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Find n8n AI agents that can act on untrusted input without approval.")
    parser.add_argument("paths", nargs="+", help="workflow .json files or folders of them")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="high",
                        help="exit 1 at or above this severity (default: high)")
    parser.add_argument("--ignore", action="append", default=[], metavar="RULE[:NODE]",
                        help="accept a risk you have reviewed; repeatable")
    args = parser.parse_args(argv)

    workflows, skipped, unreadable = load(args.paths)
    for problem in unreadable:
        print(f"could not read {clean(problem)}", file=sys.stderr)
    if skipped:
        print(f"skipped {len(skipped)} JSON file(s) that are not n8n workflows", file=sys.stderr)
    if not workflows:
        print("no n8n workflows found", file=sys.stderr)
        return 2

    found = [f for f in scan(workflows) if not ignored(f, args.ignore)]
    if args.format == "json":
        print(json.dumps({"scanned": len(workflows), "counts": counts(found),
                          "findings": found}, indent=2))
    else:
        print((as_markdown if args.format == "markdown" else as_text)(found, workflows))
    if args.fail_on != "never" and any(
            SEVERITIES.index(f["severity"]) >= SEVERITIES.index(args.fail_on) for f in found):
        return 1
    return 2 if unreadable else 0


if __name__ == "__main__":
    sys.exit(main())
