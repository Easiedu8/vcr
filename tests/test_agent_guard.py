"""Run with: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent_guard as ag  # noqa: E402

BASE, LANG = "n8n-nodes-base.", "@n8n/n8n-nodes-langchain."
AGENT = ("Agent", LANG + "agent", {})
CHAT = ("Chat", LANG + "chatTrigger", {"public": True})
GMAIL = ("Mail", BASE + "gmailTool", {})


def workflow(nodes, main=(), tools=(), source="test.json", wf_id="", disabled=()):
    connections = {}
    for kind, links in (("main", main), ("ai_tool", tools)):
        for src, dst in links:
            connections.setdefault(src, {}).setdefault(kind, [[]])[0].append({"node": dst})
    return ag.Workflow({
        "id": wf_id, "name": source, "connections": connections,
        "nodes": [{"name": n, "type": t, "parameters": p, "disabled": n in disabled}
                  for n, t, p in nodes]}, source)


def results(*workflows):
    return {(f["rule"], f["severity"], f["node"]) for f in ag.scan(list(workflows))}


def agent_with(tool, trigger=CHAT):
    """trigger -> Agent <- tool"""
    return workflow([trigger, AGENT, tool], [(trigger[0], "Agent")], [(tool[0], "Agent")])


class Exposure(unittest.TestCase):
    def severity(self, trigger):
        return {s for r, s, _ in results(agent_with(GMAIL, trigger)) if r == "AG001"}

    def test_missing_authentication_means_open(self):
        self.assertEqual(self.severity(("Hook", BASE + "webhook", {})), {"high"})

    def test_authenticated_ip_limited_and_private_triggers_are_internal(self):
        for trigger in [
            ("Hook", BASE + "webhook", {"authentication": "headerAuth"}),
            ("Hook", BASE + "webhook", {"options": {"ipWhitelist": "10.0.0.1"}}),
            ("Chat", LANG + "chatTrigger", {}),
            ("TG", BASE + "telegramTrigger", {"additionalFields": {"userIds": "42"}}),
            ("Cron", BASE + "scheduleTrigger", {}),
        ]:
            with self.subTest(trigger=trigger):
                self.assertEqual(self.severity(trigger), set())

    def test_outsider_can_write_the_content(self):
        self.assertEqual(self.severity(("TG", BASE + "telegramTrigger", {})), {"high"})

    def test_content_fetched_mid_workflow_counts(self):
        wf = workflow([("Cron", BASE + "scheduleTrigger", {}), ("Page", BASE + "httpRequest", {}),
                       AGENT, GMAIL],
                      [("Cron", "Page"), ("Page", "Agent")], [("Mail", "Agent")])
        self.assertIn(("AG001", "medium", "Mail"), results(wf))

    def test_disabled_trigger_is_ignored(self):
        wf = workflow([CHAT, AGENT, GMAIL], [("Chat", "Agent")], [("Mail", "Agent")],
                      disabled=("Chat",))
        self.assertEqual(results(wf), set())

    def test_nested_agent_inherits_parent_exposure(self):
        wf = workflow([CHAT, AGENT, ("Helper", LANG + "agentTool", {}), GMAIL],
                      [("Chat", "Agent")], [("Helper", "Agent"), ("Mail", "Helper")])
        self.assertIn(("AG001", "high", "Mail"), results(wf))

    def test_open_mcp_server(self):
        wf = workflow([("MCP", LANG + "mcpTrigger", {}), GMAIL], tools=[("Mail", "MCP")])
        self.assertEqual(results(wf), {("AG003", "medium", "MCP"), ("AG001", "high", "Mail")})


class Power(unittest.TestCase):
    def power(self, kind, **parameters):
        return ag.power_of({"type": BASE + kind, "parameters": parameters}, {})

    def test_operations(self):
        for expected, kind, parameters in [
            ("publish", "gmailTool", {}),  # default operation is send
            (None, "gmailTool", {"operation": "getAll"}),
            ("data", "gmailTool", {"operation": "addLabels"}),
            ("data", "gmailTool", {"resource": "draft"}),
            ("data", "microsoftOutlookTool", {"resource": "event", "operation": "create"}),
            ("spend", "stripeTool", {"resource": "charge", "operation": "create"}),
            (None, "stripeTool", {}),
            (None, "html", {"operation": "extractHtmlContent"}),
            (None, "airtableTool", {}),
            ("data", "airtableTool", {"operation": "deleteRecord"}),
            ("code", "executeCommandTool", {}),
            (None, "postgresTool", {"operation": "executeQuery", "query": "SELECT 1"}),
            ("data", "postgresTool", {"operation": "executeQuery", "query": "={{ $fromAI('q') }}"}),
            ("data", "postgresTool", {}),  # default operation is insert
        ]:
            with self.subTest(kind=kind, parameters=parameters):
                self.assertEqual(self.power(kind, **parameters), expected)

    def test_ad_platform_calls(self):
        meta = "https://graph.facebook.com/v23.0/"
        for expected, method, url in [
            ("spend", "POST", meta + "123"),
            ("publish", "POST", meta + "123/feed"),
            (None, "GET", meta + "act_1/insights"),
            ("spend", "POST", "https://googleads.googleapis.com/v20/customers/1/campaignBudgets:mutate"),
            ("opaque", "POST", "https://api.example.com/search"),
            ("data", "DELETE", "https://api.example.com/item/1"),
        ]:
            with self.subTest(method=method, url=url):
                self.assertEqual(self.power("httpRequestTool", method=method, url=url), expected)


class Approval(unittest.TestCase):
    ADS = ("Budget", BASE + "facebookGraphApiTool", {"httpRequestMethod": "POST", "node": "123"})

    def test_unapproved_spend_is_critical(self):
        self.assertIn(("AG001", "critical", "Budget"), results(agent_with(self.ADS)))

    def test_human_review_step_clears_it(self):
        wf = workflow([CHAT, AGENT, ("Review", BASE + "slackHitlTool", {}), self.ADS],
                      [("Chat", "Agent")], [("Review", "Agent"), ("Budget", "Review")])
        self.assertEqual(results(wf), {("AG003", "medium", "Agent")})

    def test_spend_after_the_agent_on_the_main_path(self):
        nodes = [("Cron", BASE + "scheduleTrigger", {}), AGENT,
                 ("Ask", BASE + "slack", {"operation": "sendAndWait"}), self.ADS]
        direct = workflow(nodes, [("Cron", "Agent"), ("Agent", "Budget")])
        approved = workflow(nodes, [("Cron", "Agent"), ("Agent", "Ask"), ("Ask", "Budget")])
        self.assertEqual(results(direct), {("AG001", "medium", "Budget")})
        self.assertEqual(results(approved), set())


class SubWorkflows(unittest.TestCase):
    TOOL = ("Sub", LANG + "toolWorkflow", {"workflowId": {"value": "w2"}})

    def target(self, *extra):
        return workflow([("Start", BASE + "executeWorkflowTrigger", {}), *extra],
                        [("Start", extra[0][0])], source="sub.json", wf_id="w2")

    def test_unknown_target_is_reported_as_unseen(self):
        self.assertIn(("AG001", "medium", "Sub"), results(agent_with(self.TOOL)))

    def test_target_in_the_same_scan_is_followed(self):
        sub = self.target(("Pay", BASE + "stripe", {"operation": "create"}))
        self.assertIn(("AG001", "critical", "Sub"), results(agent_with(self.TOOL), sub))

    def test_read_only_target_is_fine(self):
        sub = self.target(("Read", BASE + "googleSheets", {}))
        self.assertEqual(results(agent_with(self.TOOL), sub), {("AG003", "medium", "Agent")})

    def test_self_referencing_workflow_terminates(self):
        sub = self.target(self.TOOL)
        self.assertIn(("AG001", "medium", "Sub"), results(agent_with(self.TOOL), sub))


class OtherRules(unittest.TestCase):
    def injection(self, query):
        return results(workflow(
            [("Hook", BASE + "webhook", {}),
             ("DB", BASE + "postgres", {"operation": "executeQuery", "query": query})],
            [("Hook", "DB")]))

    def test_injection(self):
        self.assertEqual(self.injection("=SELECT * FROM t WHERE id={{ $json.id }}"),
                         {("AG002", "high", "DB")})
        self.assertEqual(self.injection("SELECT * FROM t WHERE id=$1"), set())
        self.assertEqual(self.injection("=SELECT '{{ $now }}'"), set())

    def test_secret_is_found_but_not_printed(self):
        key = "sk-ant-" + "a1B2" * 10
        wf = workflow([("Call", BASE + "httpRequest", {"headers": {"x-api-key": key}})])
        found = ag.scan([wf])
        self.assertEqual([f["rule"] for f in found], ["AG004"])
        self.assertNotIn(key[:12], json.dumps(found))

    def test_placeholder_secret_is_ignored(self):
        wf = workflow([("Call", BASE + "httpRequest", {"h": "Bearer YOUR_API_KEY_1234567890123456"})])
        self.assertEqual(results(wf), set())

    def test_tls_check_disabled(self):
        wf = workflow([("Call", BASE + "httpRequest", {"options": {"allowUnauthorizedCerts": True}})])
        self.assertEqual(results(wf), {("AG005", "medium", "Call")})


class CommandLine(unittest.TestCase):
    EXAMPLES = ROOT / "examples" / "agent_guard"

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = ag.main([str(a) for a in args])
        return code, out.getvalue()

    def test_examples(self):
        self.assertEqual(self.run_cli(self.EXAMPLES / "risky.json")[0], 1)
        code, out = self.run_cli(self.EXAMPLES / "safer.json")
        self.assertEqual((code, "no findings" in out), (0, True))

    def test_ignore_and_fail_on(self):
        risky = self.EXAMPLES / "risky.json"
        self.assertEqual(self.run_cli(risky, "--fail-on", "never")[0], 0)
        self.assertEqual(self.run_cli(risky, "--ignore", "AG001")[0], 0)
        self.assertEqual(self.run_cli(risky, "--ignore", "AG001:Email client")[0], 1)

    def test_bad_input_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(self.run_cli(folder)[0], 2)
            Path(folder, "broken.json").write_text("{")
            self.assertEqual(self.run_cli(folder, self.EXAMPLES / "safer.json")[0], 2)

    def test_hostile_names_cannot_control_the_terminal_or_table(self):
        tool = ("\x1b[2Jx|y", BASE + "gmailTool", {})
        wf = agent_with(tool)
        found = ag.scan([wf])
        self.assertNotIn("\x1b", ag.as_text(found, [wf]))
        self.assertIn("x\\|y", ag.as_markdown(found, [wf]))


if __name__ == "__main__":
    unittest.main()
