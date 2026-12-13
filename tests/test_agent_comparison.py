"""Offline regressions for measurement. No user repository or provider key needed."""
import json

import pytest

from codesentry.semantic.credentials import StartupCredentials
from codesentry.semantic.transport import SemanticTransportError, TransportResponse
from evals import agent_comparison as pilot
from evals.agent_tool_probe import EXTRA, intervention
from evals.agent_scoring import MODES, score_report, score_turn, static_scores, summarize


CASE = {"target": "logic.py:transform", "values": ["7", "8", "9", "10"],
        "anchors": ["logic.py:2", "main.py:4"], "sites": {"main.py:4": "logic.py:1", "logic.py:2": None}}
FILES = {"main.py": "from logic import transform\n\ndef run(x):\n    return transform(x)\n",
         "logic.py": "def transform(x):\n    return int(x) + 1\n"}


def response(content):
    return TransportResponse(200, json.dumps({
        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(content)}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }).encode())


@pytest.fixture
def example(monkeypatch):
    def load_files(repository, root, spec):
        root.mkdir()
        for name, code in FILES.items():
            (root / name).write_bytes(code.encode())
        return FILES

    monkeypatch.setattr(pilot, "snapshot", load_files)
    dataset = {"id": "unit", "format": "return two lines",
               "cases": [{"id": "test", "question": "inspect run", "before": "old", "after": "new",
                          "direct": [["main.py", 1, 4]]}]}
    gold = {"id": "unit", "cases": {"test": CASE}}
    plan = pilot.prepare(None, dataset, gold)
    key = StartupCredentials("offline-test-key", "env_file")
    def run(transport, *, question=None, autonomous=False, **kwargs):
        if question is not None:
            dataset["cases"][0]["question"] = question
        if autonomous:
            del dataset["cases"][0]["direct"]  # The autonomous runner never needs manual excerpts.
        if question is not None or autonomous:
            current = pilot.prepare(None, dataset, gold, autonomous=autonomous)
        else:
            current = plan
        return pilot.run(None, dataset, current, key, transport, **kwargs)

    return run, gold


def test_cold_agent_only_measures_observed_model_actions(example):
    run, gold = example

    class Fake:
        def send(self, body, **kwargs):
            payload = json.loads(json.loads(body)["messages"][-1]["content"])
            steps = payload.get("tool_results", [])
            assert payload["remaining_tool_calls"] == 5 - len(steps)
            if not steps:
                assert payload["context"]["sources"] == []
                return response({"tool": "trace_calls", "arguments": {"path": "main.py", "line": 3}})
            if len(steps) == 1:
                edge, = steps[0]["matches"]
                return response({"tool": "read_source", "arguments": {
                    "path": edge["path"], "start_line": edge["line"], "end_line": edge["end_line"]}})
            return response({"answer": "logic.py:transform\n7|8|9|10", "citations": [{"source_id": "S1"}]})

    report = run(Fake(), question="核对 run 的调用链", autonomous=True)
    assert not report["stopped"] and report["request_cap"] == 6
    row, = report["turns"]
    assert not row["initial_sources"] and [c["source_bytes"] == 0 for c in row["requests"]] == [True, True, False]
    assert row["tools"][1]["sources"] == [["logic.py", 1, 2]]
    summary = pilot.score_autonomous(report, gold)["summary"]
    assert summary["task_completion"]["hits"] == summary["multi_step_tasks"] == 1
    assert summary["effective_tools"]["hits"] == 2
    assert summary["requests"] == 3 and summary["tokens"]["total_tokens"] == 45
    row["tools"][0]["trigger"] = "task"
    with pytest.raises(ValueError, match="trajectory"):
        pilot.score_autonomous(report, gold)


def test_autonomous_meter_refuses_injected_or_substituted_action():
    meter = pilot.Meter(None, 6, lambda row: None)
    row = {"requests": [], "initial_sources": [], "mode": "agent"}
    meter.start(row, FILES, "inspect run", autonomous=True)
    payload = {"question": "inspect run", "context": {"sources": [], "files": list(FILES), "coverage": {}},
               "remaining_excerpts": pilot.MAX_TURN_EXCERPTS, "remaining_source_bytes": pilot.MAX_TURN_SOURCE_BYTES,
               "remaining_tool_calls": 4, "tool_results": [{"tool": "run_crap"}]}
    body = json.dumps({"model": pilot.MODEL, "messages": [{}, {"content": json.dumps(payload)}]}).encode()
    with pytest.raises(ValueError, match="unexpected_agent_action"):
        meter.send(body)
    row["requests"].append({})
    meter.pending = ("search_code", {"query": "run"})
    with pytest.raises(ValueError, match="unexpected_agent_action"):
        meter.send(body)
    assert meter.count == 0


@pytest.mark.parametrize("bad_at", [0, 1])
def test_bad_decision_costs_a_turn_but_never_selects_a_tool(example, bad_at):
    run, gold = example

    class Fake:
        count = 0

        def send(self, body, **kwargs):
            assert b"invalid-payload" not in body
            request = json.loads(body)
            data = json.loads(request["messages"][-1]["content"])
            assert data["remaining_tool_calls"] == 5 - self.count
            assert request["thinking"]["type"] == ("enabled" if data["context"]["sources"] else "disabled")
            self.count += 1
            if self.count == bad_at + 1:
                env = json.loads(response({}).body)
                env["choices"][0]["message"]["content"] = '{"tool":"invalid-payload"'
                return TransportResponse(200, json.dumps(env).encode())
            if self.count == bad_at + 2:
                assert data["decision_error"] == "invalid_chat_json"
            if not data["context"]["sources"]:
                return response({"tool": "search_code", "arguments": {"use_question": True}})
            return response({"answer": "logic.py:transform\n7|8|9|10", "citations": [{"source_id": "S1"}]})

    report = run(Fake(), autonomous=True)
    assert not report["stopped"] and "invalid-payload" not in json.dumps(report)
    row, = report["turns"]
    step, = row["tools"]
    assert step["request"] == (2 if bad_at == 0 else 1)
    assert step["arguments"] == {"use_question": True} and step["trigger"] == "model"
    assert len(row["requests"]) == 3 and row["requests"][bad_at]["decision_error"] == "invalid_chat_json"
    assert pilot.score_autonomous(report, gold)["summary"]["tokens"]["total_tokens"] == 45


def test_repeated_empty_json_stops_after_one_redecision(example):
    run, gold = example

    class Blank:
        def send(self, *args, **kwargs):
            env = json.loads(response({}).body)
            env["choices"][0]["message"]["content"] = " "
            return TransportResponse(200, json.dumps(env).encode())

    report = run(Blank(), autonomous=True)
    row, = report["turns"]
    assert row["status"] == "failed" and not row["tools"] and len(row["requests"]) == 2
    assert pilot.score_autonomous(report, gold)["summary"]["task_completion"]["hits"] == 0


def test_paired_production_agent_and_controls(example):
    run, gold = example

    class Fake:
        def send(self, body, live_guard, **kwargs):
            live_guard()
            request = json.loads(body)
            assert b"7|8|9|10" not in body and b"offline-test-key" not in body
            payload = json.loads(request["messages"][1]["content"])
            if "trace_calls" in request["messages"][0]["content"]:
                if not payload.get("tool_results"):
                    return response({"tool": "trace_calls", "arguments": {"path": "main.py", "line": 3}})
                assert payload["tool_results"][0]["matches"][0]["path"] == "logic.py"
            return response({"answer": "logic.py:transform\n7|8|9|10", "citations": [{"source_id": "S1"}],
                             "followups": []})

    report = run(Fake())
    assert not report["stopped"]
    assert [row["mode"] for row in report["turns"]] == list(MODES)
    summary = score_report(report, gold)["summary"]
    assert summary["agent"]["tokens"]["total_tokens"] == 30
    assert summary["agent"]["effective_tools"]["rate"] == 1
    assert summary["direct"]["effective_tools"]["rate"] is None
    assert summary["direct"]["anchor_coverage"]["rate"] == .5
    assert summary["retrieval"]["task_completion"]["rate"] == 1
    assert report["turns"][1]["initial_sources"] == report["turns"][2]["initial_sources"]
    report["turns"].pop()
    with pytest.raises(ValueError):
        score_report(report, gold)


def test_failed_answers_count_and_usage_is_not_lost(example):
    run, gold = example

    class Invalid:
        def send(self, *args, **kwargs):
            return response({"answer": "logic.py:transform\n7|8|9|10",
                             "citations": [{"source_id": "S99"}], "followups": []})

    report = run(Invalid())
    for summary in score_report(report, gold)["summary"].values():
        assert summary["tokens"]["total_tokens"] == 15
        assert summary["task_completion"]["rate"] == 0
        assert summary["citation_precision"]["rate"] is None
        assert summary["anchor_coverage"]["rate"] == 0
    report["turns"][0]["requests"][0]["usage"] = None
    assert score_report(report, gold)["summary"]["direct"]["tokens"] is None


def test_missing_suggestions_alone_do_not_discard_a_valid_answer(example):
    run, gold = example

    class WithoutSuggestions:
        def send(self, *args, **kwargs):
            return response({"answer": "logic.py:transform\n7|8|9|10", "citations": [{"source_id": "S1"}]})

    report = run(WithoutSuggestions())
    assert all(row["status"] == "completed" and len(row["requests"]) == 1 for row in report["turns"])
    assert score_report(report, gold)["summary"]["agent"]["task_completion"]["rate"] == 1


@pytest.mark.parametrize("fields", [
    {}, {"citations": None}, {"citations": [], "followups": None},
    {"citations": [{"source_id": "S404"}]}, {"citations": [], "extra": "unknown"},
])
def test_missing_suggestions_never_relax_answer_or_citation_validation(fields):
    with pytest.raises(pilot.InvalidOutput):
        pilot.ConversationService._validate({"answer": "evidence", **fields}, [])


@pytest.mark.parametrize("plan_only", [True, False])
def test_explicit_trace_has_provenance_and_never_publishes_only_a_plan(example, plan_only):
    run, gold = example

    class Fake:
        def send(self, body, **kwargs):
            payload = json.loads(json.loads(body)["messages"][-1]["content"])
            steps = payload.get("tool_results", [])
            if steps:
                assert steps[0]["tool"] == "trace_calls"
                if len(steps) == 1 or plan_only:
                    return response({"answer": "我先读取对应的函数实现。", "citations": [], "followups": []})
            return response({"answer": "logic.py:transform\n7|8|9|10", "citations": [], "followups": []})

    report = run(Fake(), question="核对 run 的调用链")
    assert not report["stopped"]
    agent = report["turns"][-1]
    assert len(agent["requests"]) == 2
    assert agent["tools"][0]["trigger"] == "task"
    assert agent["tools"][0]["sources"] == []
    assert agent["tools"][0]["edges"] == [["main.py:4", "logic.py:1"]]
    assert len(agent["tools"]) == 2
    assert (agent["status"] == "failed") == plan_only
    assert "我先" not in agent["answer"]
    assert score_report(report, gold)["summary"]["agent"]["task_completion"]["hits"] == int(not plan_only)


def test_no_further_requests_after_provider_denial(example):
    run, _ = example

    class Limited:
        def send(self, *args, **kwargs):
            raise SemanticTransportError("http_429")

    report = run(Limited())
    assert report["stopped"] == "http_429"
    assert len(report["turns"]) == 1


def test_checkpoints_survive_interruption_and_cap_prevents_extra_calls(example, tmp_path):
    run, _ = example

    class Counter:
        count = 0

        def send(self, *args, **kwargs):
            self.count += 1
            if self.count > 1:
                raise RuntimeError("interrupted")
            return response({"answer": "unknown", "citations": [], "followups": []})

    path = tmp_path / "pilot.json"
    with path.open("x", encoding="utf-8") as out, pytest.raises(RuntimeError, match="interrupted"):
        run(Counter(), output=out)
    partial = json.loads(path.read_text(encoding="utf-8"))
    assert partial["stopped"] == "incomplete"
    assert partial["in_progress"]["mode"] == "retrieval"
    assert len(partial["in_progress"]["requests"]) == 1
    assert partial["turns"][0]["requests"][0]["usage"]["total_tokens"] == 15
    transport = Counter()
    assert run(transport, limit=1)["stopped"] == "request_cap"
    assert transport.count == 1


def test_meter_saves_provider_usage_before_publication(example, monkeypatch, tmp_path):
    run, _ = example

    class Reply:
        def send(self, *args, **kwargs):
            return response({"answer": "unpublished", "citations": [], "followups": []})

    def interrupted(*args):
        raise RuntimeError("post-response interruption")

    monkeypatch.setattr(pilot.ConversationService, "_validate", interrupted)
    path = tmp_path / "partial.json"
    with path.open("x", encoding="utf-8") as out, pytest.raises(RuntimeError, match="post-response"):
        run(Reply(), output=out)
    partial = json.loads(path.read_text(encoding="utf-8"))
    assert not partial["turns"]
    assert partial["in_progress"]["requests"][0]["usage"]["total_tokens"] == 15
    assert "unpublished" not in path.read_text(encoding="utf-8")


def test_irrelevant_repeated_and_unavailable_tools_do_not_earn_credit():
    row = {"id": "test", "mode": "agent", "status": "completed",
           "answer": "a.py:t logic.py:transform\n7|8|9|10", "initial_sources": [["logic.py", 1, 2]],
           "citations": [["logic.py", 1, 1], ["main.py", 4, 4]], "tools": [
               {"tool": "read_source", "status": "completed", "sources": [["logic.py", 2, 2]]},
               {"tool": "search_code", "status": "completed", "sources": [["main.py", 1, 4]]},
               {"tool": "trace_calls", "status": "already_called", "edges": [], "sources": []},
               {"tool": "read_source", "status": "unavailable", "sources": []}]}
    score = score_turn(row, CASE)
    assert score["rank"] == 2 and score["values_correct"] and not score["completed"]
    assert score["citation_precision"]["rate"] == .5
    assert [s["effective"] for s in score["tools"]] == [False, True, False, False]
    row["answer"] = "logic.py:transform\n7|8|9|11"
    assert not score_turn(row, CASE)["completed"]


def test_static_probe_penalizes_wrong_target_and_false_positive():
    plan = {"cases": {"test": {"edges": [["main.py:4", "logic.py:2"], ["logic.py:2", "main.py:3"]]}}}
    scores = static_scores(plan, {"cases": {"test": CASE}})
    assert json.loads(json.dumps(scores)) == scores
    assert scores["precision"]["rate"] == scores["recall"]["rate"] == 0
    assert len(scores["missing"]) == 1 and len(scores["extra"]) == 2


def test_snapshot_rejects_traversal_before_blob_read(monkeypatch, tmp_path):
    monkeypatch.setattr(pilot, "git", lambda *args: b"a" * 40)
    with pytest.raises(ValueError, match="source path"):
        pilot.snapshot(None, tmp_path, {"before": "a" * 40, "after": "b" * 40, "paths": ["../file.py"]})


def test_history_pilot_can_be_rescored_without_git_credentials_or_transport():
    prefix = pilot.DATA.parent.parent / "reports" / "agent_history_20261213"

    def read(name):
        return json.loads(prefix.with_name(prefix.name + "_" + name + ".json").read_bytes())

    paired = read("live")
    assert paired["plan"] == read("plan")
    scored = read("scored")
    assert scored.pop("live_sha256") == pilot.digest(prefix.with_name(prefix.name + "_live.json"))
    assert score_report(paired, json.loads(pilot.GOLD.read_bytes())) == scored
    data = json.loads(pilot.DATA.read_bytes())
    modified, plan = intervention(data, paired)
    assert modified["format"] == data["format"] + "\n" + EXTRA
    probe = read("tool_probe")
    assert probe["plan"]["paired_sha256"] == pilot.digest(prefix.with_name(prefix.name + "_live.json"))
    rubric = json.loads(pilot.GOLD.read_bytes())["cases"]
    scores = [score_turn(row, rubric[row["id"]]) for row in probe["turns"]]
    assert len(scores) == len(data["cases"]) and scores == probe["scores"]
    assert summarize(probe["turns"], scores) == probe["summary"]
    for key, case in plan["cases"].items():
        assert case["order"] == ["agent"]
        assert case["initial_sources"]["agent"] == paired["plan"]["cases"][key]["initial_sources"]["retrieval"]
        assert len(paired["plan"]["cases"][key]["order"]) == 3


@pytest.mark.parametrize("version", ["", "v2_", "v3_", "v4_", "v4_repeat_"])
def test_autonomous_runs_preserve_the_six_snapshots_and_strict_scores(version):
    root = pilot.DATA.parent.parent / "reports"
    base = json.loads((root / "agent_history_v2_20261213_plan.json").read_bytes())
    prefix = f"agent_history_autonomous_{version}20261213"
    live = root / f"{prefix}_live.json"
    report = json.loads(live.read_bytes())
    plan = json.loads((root / f"{prefix.replace('_repeat', '')}_plan.json").read_bytes())
    scored = json.loads((root / f"{prefix}_scored.json").read_bytes())
    assert plan == report["plan"] and report["request_cap"] == plan["max_requests"] == 36
    assert scored.pop("live_sha256") == pilot.digest(live)
    gold = json.loads(pilot.GOLD.read_bytes())
    assert pilot.score_autonomous(report, gold) == scored
    for field in ("dataset_sha256", "gold_sha256", "scoring_sha256", "model"):
        assert plan[field] == base[field]
    tasks = json.loads(pilot.DATA.read_bytes())["cases"]
    for turn, score, spec in zip(report["turns"], scored["turns"], tasks, strict=True):
        key = spec["id"]
        assert key == turn["id"] == score["id"]
        for field in ("before", "after", "sha256"):
            assert plan["cases"][key][field] == base["cases"][key][field]
        assert set(plan["cases"][key]["sha256"]) == set(spec["paths"])
        assert not turn["initial_sources"] and not turn["requests"][0]["source_bytes"]
        for step in turn["tools"]:
            assert step["trigger"] == "model"
            assert all(src[0] in spec["paths"] for src in step["sources"])
        if version.startswith("v4"):
            for request in turn["requests"]:
                assert request["thinking"] == ("enabled" if request["source_bytes"] else "disabled")
            assert not plan["cases"][key]["edges"]


@pytest.mark.parametrize("version", ["optimized", "v2"])
def test_optimized_history_runs_keep_identical_tasks_and_gold(version):
    root = pilot.DATA.parent.parent / "reports"
    prefix = f"agent_history_{version}_20261213"
    base = json.loads((root / "agent_history_20261213_plan.json").read_bytes())
    plan = json.loads((root / f"{prefix}_plan.json").read_bytes())
    live = root / f"{prefix}_live.json"
    report = json.loads(live.read_bytes())
    scored = json.loads((root / f"{prefix}_scored.json").read_bytes())
    assert scored.pop("live_sha256") == pilot.digest(live)
    assert report["plan"] == plan and report["stopped"] is None
    assert score_report(report, json.loads(pilot.GOLD.read_bytes())) == scored
    for field in ("dataset_sha256", "gold_sha256", "scoring_sha256", "model"):
        assert plan[field] == base[field]
    for key, case in plan["cases"].items():
        old = base["cases"][key]
        for field in ("before", "after", "order", "sha256"):
            assert case[field] == old[field]
        assert case["initial_sources"]["direct"] == old["initial_sources"]["direct"]
        assert case["initial_sources"]["agent"] == case["initial_sources"]["retrieval"]
