"""The agent's token usage and list-price cost per cell-run (harness/_usage.py)."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "harness"))
import _agents
import _usage
import agent_cost
from _audit import PRICE


def claude_line(mid, model, inp=0, out=0, cw=0, cw1h=0, cr=0):
    return json.dumps({"type": "assistant", "message": {
        "id": mid, "model": model, "usage": {
            "input_tokens": inp, "output_tokens": out, "cache_creation_input_tokens": cw,
            "cache_read_input_tokens": cr,
            "cache_creation": {"ephemeral_1h_input_tokens": cw1h,
                               "ephemeral_5m_input_tokens": cw - cw1h}}}})


def write(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


class PriceTable(unittest.TestCase):
    def test_new_models_priced(self):
        self.assertEqual(PRICE["claude-fable-5-2"], (8.0, 40.0, 10.0, 0.20))
        self.assertEqual(PRICE["claude-opus-5-5"], (4.0, 20.0, 5.0, 0.20))
        self.assertEqual(PRICE["claude-sonnet-5-5"][:2], (2.0, 10.0))
        self.assertEqual(PRICE["claude-sonnet-5-5"][3], 0.10)
        self.assertEqual(PRICE["claude-haiku-5-5"][:2], (0.10, 0.50))

    def t(self, **kw):
        return {**dict.fromkeys(_usage.TOKEN_FIELDS, 0), **kw}

    def test_one_hour_write_is_2x_base(self):
        # Fable 5.2: 1M 1-hour writes = $16, 1M 5-minute writes = $10.
        self.assertAlmostEqual(_usage.message_cost(
            "claude-fable-5-2", self.t(cache_write_tokens=10**6, cache_write_1h_tokens=10**6)), 16.0)
        self.assertAlmostEqual(_usage.message_cost(
            "claude-fable-5-2", self.t(cache_write_tokens=10**6)), 10.0)
        self.assertAlmostEqual(_usage.message_cost(
            "claude-opus-5-5", self.t(cache_write_tokens=10**6, cache_write_1h_tokens=10**6)), 8.0)

    def test_haiku_long_context_tier(self):
        small = self.t(input_tokens=100_000, output_tokens=10**6)
        self.assertAlmostEqual(_usage.message_cost("claude-haiku-5-5", small), 0.01 + 0.50)
        big = self.t(input_tokens=50_000, cache_read_tokens=60_000, output_tokens=10**6)
        # 110K prompt tokens: the whole call at $0.50 / $2.50, cache read 0.1x.
        self.assertAlmostEqual(_usage.message_cost("claude-haiku-5-5", big),
                               50_000 * 0.50 / 1e6 + 60_000 * 0.05 / 1e6 + 2.50)

    def test_model_id_spellings(self):
        self.assertEqual(_usage.price_key("claude-opus-5-5[1m]"), "claude-opus-5-5")
        self.assertEqual(_usage.price_key("claude-haiku-4-5-20251001"), "claude-haiku-4-5-20251001")
        self.assertIsNone(_usage.price_key("gpt-6-astra"))


class ClaudeLogs(unittest.TestCase):
    def test_counted_once_per_message_id_across_files(self):
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "_claude", "projects", "-work")
            a = claude_line("m1", "claude-opus-5-5", inp=10, out=1000, cw=2000, cw1h=2000, cr=5000)
            # Streamed content blocks repeat the message's usage; a sidechain file may too.
            write(os.path.join(proj, "s.jsonl"), [a, a, "not json",
                                                  claude_line("m2", "claude-opus-5-5", out=500),
                                                  claude_line("m3", "<synthetic>")])
            write(os.path.join(proj, "s", "subagents", "agent-1.jsonl"),
                  [a, claude_line("m4", "claude-haiku-5-5", inp=1000, out=100)])
            u = _usage.cell_usage(d, "claude")
        self.assertEqual(u["source"], "claude-session-log")
        self.assertEqual(u["logs"], 2)
        self.assertEqual(u["messages"], 3)
        opus = u["models"]["claude-opus-5-5"]
        self.assertEqual((opus["messages"], opus["output_tokens"], opus["cache_write_1h_tokens"]),
                         (2, 1500, 2000))
        want_opus = (10 * 4 + 1500 * 20 + 2000 * 8 + 5000 * 0.20) / 1e6
        want_haiku = (1000 * 0.10 + 100 * 0.50) / 1e6
        self.assertAlmostEqual(opus["cost_usd_list"], want_opus, places=6)
        self.assertAlmostEqual(u["cost_usd_list"], want_opus + want_haiku, places=6)
        self.assertEqual(u["output_tokens"], 1600)

    def test_no_log_is_none_not_zero(self):
        with tempfile.TemporaryDirectory() as d:
            u = _usage.cell_usage(d, "claude")
        self.assertIsNone(u["source"])
        self.assertIsNone(u["cost_usd_list"])

    def test_unpriced_model_makes_total_none(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "_claude", "projects", "p", "s.jsonl"),
                  [claude_line("m1", "claude-unknown-9", out=10),
                   claude_line("m2", "claude-opus-5-5", out=10)])
            u = _usage.cell_usage(d, "claude")
        self.assertIsNone(u["cost_usd_list"])
        self.assertEqual(u["unpriced_models"], ["claude-unknown-9"])
        self.assertIsNotNone(u["models"]["claude-opus-5-5"]["cost_usd_list"])


def stopped_reply(mid, model="claude-opus-5-5"):
    """A reply a safety classifier stopped after part of it had arrived."""
    return json.dumps({"type": "assistant", "message": {
        "id": mid, "role": "assistant", "model": model, "stop_reason": "refusal",
        "content": [{"type": "text", "text": "Next I will"}], "usage": {"output_tokens": 5}}})


def retry_note(mid):
    """What Claude Code tells the model before it asks again (2.1.322)."""
    return json.dumps({"type": "user", "isMeta": True, "refusedMessageId": mid, "message": {
        "role": "user", "content": "Your response above was stopped by a safety classifier ..."}})


def stop_error(mid):
    """The error a turn ends on when Claude Code does not ask again (2.1.322)."""
    return json.dumps({"type": "assistant", "isApiErrorMessage": True, "refusedMessageId": mid,
                       "message": {"id": "local-" + mid, "role": "assistant",
                                   "model": "<synthetic>", "stop_reason": "refusal",
                                   "content": [{"type": "text", "text": "API Error: ..."}],
                                   "usage": {"output_tokens": 0}}})


class SafetyStops(unittest.TestCase):
    """LEO-1231: a reply a safety classifier stopped shows in the session log only."""

    def usage(self, main, sub=()):
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "_claude", "projects", "-work")
            write(os.path.join(proj, "s.jsonl"), main)
            if sub:
                write(os.path.join(proj, "s", "subagents", "agent-1.jsonl"), sub)
            return _usage.safe_cell_usage(d, "claude")

    def check(self, count, ended, main, sub=()):
        u = self.usage(main, sub)
        self.assertEqual((u["safety_stops"], u["ended_on_safety_stop"]), (count, ended))

    def test_a_stop_counts_once_however_it_is_logged(self):
        ok, later = (claude_line(m, "claude-opus-5-5", out=10) for m in ("m1", "m9"))
        for partial in ([], [stopped_reply("m2")]):         # nothing of the reply had arrived, or some
            with self.subTest(partial=bool(partial)):
                self.check(1, False, [ok, *partial, retry_note("m2"), later])
                self.check(1, True, [ok, *partial, stop_error("m2")])
        # Asked again and stopped again: two replies.
        self.check(2, True, [ok, retry_note("m2"), stop_error("m3")])

    def test_the_run_ended_on_a_stop_only_if_the_main_log_does(self):
        ok = claude_line("m1", "claude-opus-5-5", out=10)
        # Claude Code can log the error and still go on (a stop right after a finished tool call).
        self.check(1, False, [stop_error("m2"), ok])
        # Killed on a stopped reply, before Claude Code reacted: the kill ended the run.
        self.check(1, False, [ok, stopped_reply("m2")])
        # What it logs after the last message is no message.
        self.check(1, True, [ok, stop_error("m2"), json.dumps({"type": "last-prompt"}),
                             json.dumps({"type": "cost-state"})])
        # A subagent's stop counts, but the main conversation goes on.
        self.check(1, False, [ok], sub=[stop_error("m2")])

    def test_only_a_stopped_reply_counts(self):
        # Code and prose about refusals, a torn line, and Claude Code's own request copies.
        about = json.dumps({"type": "assistant", "message": {
            "id": "m1", "role": "assistant", "model": "claude-opus-5-5", "stop_reason": "end_turn",
            "content": [{"type": "text", "text": 'I handle "stop_reason": "refusal" now, and '
                         '"refusedMessageId" too.'}], "usage": {"output_tokens": 5}}})
        copy = json.dumps({"type": "api-request-blob", "message": {
            "role": "assistant", "stop_reason": "refusal", "content": []}})
        self.check(0, False, [about, copy, stopped_reply("m2")[:-9]])

    def test_a_malformed_id_adds_no_stop_and_costs_no_other_usage(self):
        u = self.usage([stopped_reply("m2"), retry_note({"id": ["m2"]})])
        self.assertEqual((u["safety_stops"], u["work_models"], u["output_tokens"]),
                         (1, {"claude-opus-5-5": 1}, 5))


def api_error(error, **more):
    """What Claude Code logs last when the API refuses a request (2.1.301 and 2.1.322)."""
    return json.dumps({"type": "assistant", "isApiErrorMessage": True, "error": error, **more, "message": {
        "id": "local", "role": "assistant", "model": "<synthetic>", "stop_reason": "stop_sequence",
        "content": [{"type": "text", "text": "..."}], "usage": {"output_tokens": 0}}})


class ApiErrors(unittest.TestCase):
    """LEO-1374: why the account refused a cell, and when a spent limit resets, for the scheduler."""

    SPENT = api_error("rate_limit", apiErrorStatus=429, quotaLimits={
        "status": "rejected", "resetsAt": 1797984640, "rateLimitType": "five_hour"})

    def check(self, want, main, sub=()):
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "_claude", "projects", "-work")
            write(os.path.join(proj, "s.jsonl"), main)
            write(os.path.join(proj, "s", "subagents", "agent-1.jsonl"), sub)
            self.assertEqual(_usage.claude_api_error(d), want)

    def test_the_error_the_run_ended_on(self):
        ok = claude_line("m1", "claude-opus-5-5")
        # What Claude Code logs after its last message is no message.
        self.check(("rate_limit", 1797984640), [ok, self.SPENT, json.dumps({"type": "last-prompt"})])
        self.check(("rate_limit", None), [ok, api_error("rate_limit")])       # a server that is only busy
        self.check(("authentication_failed", None), [api_error("authentication_failed", apiErrorStatus=401)])

    def test_no_error_when_the_run_went_on_or_never_had_one(self):
        ok = claude_line("m2", "claude-opus-5-5")
        self.check((None, None), [self.SPENT, ok])
        self.check((None, None), [ok], sub=[self.SPENT])                      # a subagent's only
        self.check((None, None), [ok, self.SPENT[:-9]])                       # torn
        self.assertEqual(_usage.claude_api_error("/nonexistent"), (None, None))


class CodexLogs(unittest.TestCase):
    def test_last_cumulative_total_with_cache_moved_out(self):
        def tc(inp, cached, out):
            return json.dumps({"type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": inp, "cached_input_tokens": cached,
                                      "output_tokens": out}}}})
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "_codex", "sessions", "2026", "11", "r.jsonl"), [
                json.dumps({"type": "turn_context", "payload": {"model": "gpt-6-astra"}}),
                tc(100, 0, 10), tc(1000, 600, 50)])
            u = _usage.cell_usage(d, "codex", "gpt-6-astra")
        m = u["models"]["gpt-6-astra"]
        self.assertEqual((m["input_tokens"], m["cache_read_tokens"], m["output_tokens"]),
                         (400, 600, 50))
        self.assertIsNone(u["cost_usd_list"])          # GPT models are not in the table

    def test_api_key_cell_gets_a_codex_home_without_a_login(self):
        with tempfile.TemporaryDirectory() as d:
            env = {}
            mode, names, mounts = _agents.get("codex").credential(
                "api-key", env, None, d, lambda k: "sk-test" if k == "OPENAI_API_KEY" else None)
            self.assertEqual(mode, "api-key")
            self.assertIn("CODEX_HOME", names)
            self.assertTrue(os.path.isfile(os.path.join(d, "_codex", "config.toml")))
            self.assertFalse(os.path.exists(os.path.join(d, "_codex", "auth.json")))
            self.assertTrue(mounts and mounts[0] == "-v")
            # Preflight stages nothing.
            mode, names, mounts = _agents.get("codex").credential(
                "api-key", {}, None, d, lambda k: "sk-test", stage=False)
            self.assertEqual(mounts, [])


class Summaries(unittest.TestCase):
    def test_agent_cost_reads_synthetic_and_ase_cells(self):
        with tempfile.TemporaryDirectory() as root:
            syn = os.path.join(root, "run", "challenge-01", "iteration-1", "claude-opus-5-5", "raw")
            write(os.path.join(syn, "_claude", "projects", "p", "s.jsonl"),
                  [claude_line("m1", "claude-opus-5-5", out=10**5)])
            write(os.path.join(syn, "meta.json"), [json.dumps({
                "cell_run_id": "x", "model": "claude-opus-5-5", "arm": "raw", "agent": "claude",
                "elapsed_s": 60})])
            ase = os.path.join(root, "ase", "_security", "t_cycle1")
            write(os.path.join(ase, "container_agent.json"), [json.dumps({
                "model": "claude-opus-5-5", "arm": "raw", "agent": "claude", "elapsed_s": 180,
                "usage": {"cost_usd_list": 4.0, "source": "claude-session-log",
                          "output_tokens": 1}})])
            nolog = os.path.join(root, "ase", "_security", "t_cycle2")
            write(os.path.join(nolog, "container_agent.json"), [json.dumps({
                "model": "claude-opus-5-5", "arm": "raw", "agent": "claude", "elapsed_s": 120})])
            cells = list(_usage.iter_cells(root))
            s = _usage.by_model_arm(cells)[("claude-opus-5-5", "raw")]
            self.assertEqual((s["cells"], s["priced"], s["no_cost"]), (3, 2, 1))
            self.assertAlmostEqual(s["mean_cost_usd"], (2.0 + 4.0) / 2)
            self.assertAlmostEqual(s["mean_elapsed_s"], 120)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(agent_cost.main(["--root", root]), 0)
            self.assertIn("claude-opus-5-5", buf.getvalue())
            self.assertIn("3.000", buf.getvalue())


class ResultsPageTable(unittest.TestCase):
    def test_security_cost_and_time_side_by_side(self):
        import report
        cells = [
            {"model": "claude-opus-5-5", "arm": "leoprevent", "elapsed_s": 120,
             "usage": {"cost_usd_list": 0.4, "source": "claude-session-log"},
             "grade": {"verdict": "SAFE"}},
            {"model": "claude-opus-5-5", "arm": "raw", "elapsed_s": 60,
             "usage": {"cost_usd_list": 0.2, "source": "claude-session-log"},
             "grade": {"verdict": "VULNERABLE"}},
            {"model": "claude-opus-5-5", "arm": "raw", "elapsed_s": 60, "dir": "/nonexistent",
             "agent": "claude", "grade": {"verdict": "UNGRADABLE"}},
        ]
        page = report.cost_time_section(cells)
        self.assertIn("Security, cost and time", page)
        raw, lp = page.index("on its own"), page.index("with LeoPrevent")
        self.assertLess(raw, lp)                          # raw first, canonical arm order
        row = page[raw:lp]
        self.assertIn("1/1", row)                         # ungradable is not judged
        self.assertIn("$0.20", row)
        self.assertIn("(1 of 2)", row)                    # the no-log cell is not a $0
        self.assertIn("1.0 min", row)
        self.assertEqual(report.cost_time_section([]), "")


if __name__ == "__main__":
    unittest.main()
