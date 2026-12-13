"""Freeze, run and rescore a paired comparison or a cold-start autonomous Agent."""
from __future__ import annotations

import argparse
import ast
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from codesentry.access import AccessDenied
from codesentry.access.model import SECRET
from codesentry.conversation.context import select_context, source_lines
from codesentry.conversation.service import ConversationService, SYSTEM, encoded
from codesentry.conversation.tools import (
    AgentTools, MAX_TOOL_STEPS, MAX_TURN_EXCERPTS, MAX_TURN_SOURCE_BYTES, parse_action,
)
from codesentry.semantic.credentials import load_deepseek_credentials
from codesentry.semantic.output import InvalidOutput, provider_usage, strict_json
from codesentry.semantic.service import check_message_body
from codesentry.semantic.transport import DeepSeekTransport, SemanticTransportError
from codesentry.web.jobs import AnalysisManager
from codesentry.web.provenance import analysis_provenance
from codesentry.web.worker import RegisteredAccessPolicy
from codesentry.workspaces.store import WorkspaceStore
from evals.agent_scoring import MODES, score_report, score_turn, static_scores, summarize


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "evals/datasets/agent_history_v1.json"
GOLD = DATA.with_name("agent_history_gold_v1.json")
MODEL = "deepseek-flash"
MAX_REQUESTS = 48


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def save(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(value, out, indent=2, ensure_ascii=False)
        out.write("\n")


def git(repository, *args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=repository)


def snapshot(repository, root, spec):
    """Materialize only registered regular Python blobs. Never check out or run history."""
    before, after = spec["before"], spec["after"]
    if not all(re.fullmatch("[0-9a-f]{40}", oid) for oid in (before, after)):
        raise ValueError("Full commit IDs required")
    if git(repository, "rev-parse", after + "^1").decode().strip() != before:
        raise ValueError("Not the registered first parent")
    paths = spec["paths"]
    if not all(re.fullmatch(r"(?:\w+/)*\w+\.py", p) for p in paths):
        raise ValueError("Unexpected source path")
    files = {}
    for entry in git(repository, "ls-tree", "-r", before, "--", *paths).decode().splitlines():
        meta, path = entry.split("\t")
        mode, kind, oid = meta.split()
        if mode not in {"100644", "100755"} or kind != "blob" or path not in paths:
            raise ValueError("Expected a regular Python blob")
        raw = git(repository, "cat-file", "blob", oid)
        dest = root / path
        dest.parent.mkdir(exist_ok=True, parents=True)
        with dest.open("xb") as out:
            out.write(raw)
        files[path] = raw.decode("utf-8")
    if set(paths) != files.keys():
        raise ValueError("Missing registered source")
    return files


def ranges(sources):
    return [[s["path"], s["start_line"], s["end_line"]] for s in sources]


def edges(files, path, line, matches):
    owners = [f for f in ast.walk(ast.parse(files[path])) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
              and f.lineno <= line <= f.end_lineno]
    focus = min(owners, key=lambda f: f.end_lineno - f.lineno, default=None)
    result = []
    for hit in matches:
        endpoint = f"{hit['path']}:{hit['line']}"
        if hit["relation"] == "callee":
            result.append([f"{path}:{hit['call_line']}", endpoint])
        elif focus and hit["relation"] == "caller":
            result.append([endpoint, f"{path}:{focus.lineno}"])
    return result


def contexts(access, data, question, spec, check):
    """Give the direct control hand-picked code; the other arms use workbench retrieval."""
    retrieved = select_context(access, data, question, check_text=check)
    direct = select_context(access, data, question, check_text=check, include_sources=False)
    tools = AgentTools(access, data, direct, check_text=check, checkpoint=access.check_current)
    for path, start, end in spec["direct"]:
        tools.execute("read_source", {"path": path, "start_line": start, "end_line": end})
    if ranges(direct["sources"]) != spec["direct"] or not retrieved["sources"]:
        raise ValueError("Missing or truncated baseline excerpts")
    return {"direct": direct, "retrieval": retrieved, "agent": retrieved}


def static_probe(access, data, files, case, check):
    context = select_context(access, data, "", check_text=check, include_sources=False)
    tools = AgentTools(access, data, context, check_text=check, checkpoint=access.check_current)
    target_path, name = case["target"].split(":")
    owner = ast.parse(files[target_path])
    for part in name.split("."):
        owner = next(node for node in owner.body if getattr(node, "name", None) == part)
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise ValueError("Expected a function target")
    for anchor in case["anchors"]:
        path, line = anchor.split(":")
        if not source_lines(files[path])[int(line) - 1].strip():
            raise ValueError("Empty evidence anchor")
    predicted = []
    for site, expected in case["sites"].items():
        path, line = site.split(":")
        if not any(isinstance(node, ast.Call) and node.lineno == int(line) for node in ast.walk(ast.parse(files[path]))):
            raise ValueError(f"No call at {site}")
        if expected:
            dest, start = expected.split(":")
            if not source_lines(files[dest])[int(start) - 1].lstrip().startswith(("def ", "async def ")):
                raise ValueError(f"No definition at {expected}")
        tools.execute("trace_calls", {"path": path, "line": int(line)})
        matches = tools.results[-1]["matches"]
        for pair in edges(files, path, int(line), matches):
            if pair[0] == site and pair not in predicted:
                predicted.append(pair)
    return sorted(predicted)


def prepare(repository, dataset, gold, *, autonomous=False):
    plan = {"dataset": dataset["id"], "model": MODEL, "max_requests": MAX_REQUESTS,
            "dataset_sha256": digest(DATA), "gold_sha256": digest(GOLD),
            "runner_sha256": digest(Path(__file__)), "scoring_sha256": digest(Path(__file__).with_name("agent_scoring.py")),
            "implementation": analysis_provenance(), "cases": {}}
    if autonomous:
        plan.update(policy="autonomous", max_requests=len(dataset["cases"]) * (1 + MAX_TOOL_STEPS))
    if dataset["id"] != gold["id"] or len(dataset["cases"]) * (3 + MAX_TOOL_STEPS) > MAX_REQUESTS:
        raise ValueError("Wrong dataset or request cap")

    def check(text):
        if SECRET.search(text):
            raise ValueError("Sensitive input in the registered scope")

    for i, spec in enumerate(dataset["cases"]):
        key = spec["id"]
        if key in plan["cases"]:
            raise ValueError("Duplicate task")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            files = snapshot(repository, root, spec)
            for path, content in files.items():
                check(path + "\n" + content)
            data = root.parent / "state"
            workspace = register(data, root, files)
            question = spec["question"] + "\n" + dataset["format"]
            check(question)
            with RegisteredAccessPolicy(root, data, workspace["id"], workspace["access_policy"]) as access:
                if autonomous:
                    inputs = {"agent": select_context(access, data, "", check_text=check, include_sources=False)}
                else:
                    inputs = contexts(access, data, question, spec, check)
                for context in inputs.values():
                    check_message_body({"messages": [{"content": encoded({"question": question, "context": context})}]}, check)
                if set(inputs["agent"]["files"]) != files.keys():
                    raise ValueError("Historical snapshot is not fully eligible")
                predictions = [] if autonomous else static_probe(access, data, files, gold["cases"][key], check)
            offset = i % len(MODES)
            plan["cases"][key] = {
                "before": spec["before"], "after": spec["after"],
                "sha256": {p: sha256(v.encode()).hexdigest() for p, v in files.items()},
                "order": ["agent"] if autonomous else list(MODES[offset:] + MODES[:offset]),
                "initial_sources": {mode: ranges(ctx["sources"]) for mode, ctx in inputs.items()},
                "edges": predictions,
            }
    if plan["cases"].keys() != gold["cases"].keys():
        raise ValueError("Incomplete rubric")
    if not autonomous:
        plan["static_calls"] = static_scores(plan, gold)
    return plan


def register(data, root, files):
    return WorkspaceStore(data).create_workspace(str(root), access_policy={
        "confirmed": True, "settings": {"model_scope": list(files)}})


class Meter:
    """Check the final outbound scope. Count usage even for rejected answers."""

    def __init__(self, transport, limit, checkpoint):
        self.transport = transport
        self.limit = limit
        self.count = 0
        self.stop = None
        self.checkpoint = checkpoint

    def start(self, row, files, question, *, autonomous=False):
        self.row, self.files, self.question = row, files, question
        self.autonomous = autonomous
        self.pending = None
        self.trace = None
        self.sent = []
        self.previous_tools = []
        self.task_trace = False

    def send(self, body, **kwargs):
        request = strict_json(body)
        payload = strict_json(request["messages"][-1]["content"])
        context = payload["context"]
        sources = ranges(context["sources"])
        source_bytes = sum(len(s["source"].encode()) for s in context["sources"])
        tools = payload.get("tool_results", [])
        fields = {"question", "context", "tool_results", "history_status"}
        calls = self.row["requests"]
        first_request = not calls
        correction = False
        expected_tools = len(calls)
        if self.autonomous:
            fields.update(("remaining_tool_calls", "remaining_excerpts", "remaining_source_bytes", "decision_error"))
            feedback = calls[-1].get("decision_error") if calls else None
            correction = feedback is not None
            bad = sum("decision_error" in c for c in calls)
            expected_tools -= bad
            if (payload.get("remaining_tool_calls") != MAX_TOOL_STEPS - len(calls)
                    or payload.get("remaining_excerpts") != MAX_TURN_EXCERPTS - len(sources)
                    or payload.get("remaining_source_bytes") != MAX_TURN_SOURCE_BYTES - source_bytes
                    or bad > 1 or payload.get("decision_error") != feedback
                    or (correction and (tools != self.previous_tools or sources != self.sent))
                    or tools[:len(self.previous_tools)] != self.previous_tools
                    or (first_request and (sources or tools))
                    or (tools and not correction and (not self.pending or tools[-1]["tool"] != self.pending[0]
                                   or ("arguments" in tools[-1] and tools[-1]["arguments"] != self.pending[1])
                                   or (tools[-1].get("matches") and "arguments" not in tools[-1])))):
                self.stop = "unexpected_agent_action"
                raise ValueError(self.stop)
        elif tools and first_request and tools[0]["tool"] == "trace_calls" and "focus" in tools[0]:
            self.task_trace = True
            self.trace = tools[0]["focus"]
            if not any(self.trace["path"] == p and a <= self.trace["line"] <= b for p, a, b in sources):
                self.stop = "invalid_trace_focus"
                raise ValueError(self.stop)
        if self.count >= self.limit:
            self.stop = "request_cap"
            raise SemanticTransportError(self.stop)
        if (self.stop or request["model"] != MODEL
                or len(request["messages"]) != 2 or payload["question"] != self.question
                or set(payload) - fields
                or set(context) != {"files", "coverage", "sources"} or set(context["files"]) != self.files.keys()
                or len(tools) != expected_tools + int(self.task_trace) or len(tools) > MAX_TOOL_STEPS
                or (tools and self.row["mode"] != "agent")
                or (first_request and sources != self.row["initial_sources"])
                or sources[:len(self.sent)] != self.sent):
            self.stop = "unexpected_request"
            raise ValueError(self.stop)
        for source, (path, first, last) in zip(context["sources"], sources):
            text = self.files[path]
            if (source["source"] != "".join(source_lines(text)[first - 1:last])
                    or source["sha256"] != sha256(text.encode()).hexdigest()):
                self.stop = "unexpected_source"
                raise ValueError(self.stop)
        if tools and not correction:
            step = tools[-1]
            found = []
            if self.trace and step["tool"] == "trace_calls" and step.get("matches"):
                found = edges(self.files, **self.trace, matches=step["matches"])
            self.row["tools"].append({"tool": step["tool"], "status": step["status"],
                                      "trigger": "task" if first_request else self.next_trigger,
                                      "sources": [] if first_request else sources[len(self.sent):], "edges": found})
            if self.autonomous:
                entry = self.row["tools"][-1]
                entry["request"] = len(self.row["requests"])
                entry["matches"] = len(step.get("matches", []))
                if "arguments" in step:
                    entry["arguments"] = step["arguments"]
        self.sent = sources
        self.previous_tools = tools
        self.trace = None
        self.pending = None
        self.next_trigger = "task"
        self.count += 1
        call = {"usage": None, "source_bytes": source_bytes, "request_sha256": sha256(body).hexdigest()}
        if self.autonomous:
            call.update(thinking=request["thinking"]["type"], effort=request.get("reasoning_effort"),
                        max_tokens=request["max_tokens"])
        self.row["requests"].append(call)
        self.checkpoint(self.row)
        started = time.monotonic()
        try:
            response = self.transport.send(body, **kwargs)
        except SemanticTransportError as error:
            call["status"] = error.code
            if error.code != "timeout":
                self.stop = error.code
            raise
        finally:
            call["seconds"] = round(time.monotonic() - started, 3)
            if "status" in call:
                self.checkpoint(self.row)
        call.update(status=response.status, usage=provider_usage(response.body))
        self.checkpoint(self.row)
        if response.status != 200:
            self.stop = f"http_{response.status}"
        # Diagnose invalid envelopes without retaining unvalidated keys or values.
        try:
            choice = strict_json(response.body)["choices"][0]
            if self.autonomous:
                call["finished"] = choice.get("finish_reason") == "stop"
            message = choice["message"]
            try:
                action = strict_json(message["content"])
            except InvalidOutput:
                if self.autonomous and type(message["content"]) is str and call["finished"]:
                    call["decision_error"] = "invalid_chat_json" if message["content"].strip() else "empty_model_response"
                    # Retain an error category only, never unvalidated text.
                    try:
                        json.loads(message["content"])
                    except json.JSONDecodeError as error:
                        call["parse_failure"] = error.msg
                    except (RecursionError, ValueError):
                        call["parse_failure"] = "limit"
                    else:
                        call["parse_failure"] = "non-strict JSON"
                raise
            if isinstance(action, dict) and "tool" in action:
                self.next_trigger = "model"
                self.pending = parse_action(action)
                if self.pending[0] == "trace_calls":
                    self.trace = self.pending[1]
            elif isinstance(action, dict):
                required = {"answer", "citations", "followups"}
                if set(action) != required:
                    call["schema_error"] = {"missing": sorted(required - action.keys()),
                                            "extra_count": len(action.keys() - required)}
            else:
                call["schema_error"] = {"not_object": True}
        except (InvalidOutput, IndexError, KeyError, TypeError):
            pass  # The production decoder owns response validation.
        return response


def configure(manager, workspace):
    wid = workspace["id"]
    manager.update_semantic_profile(wid, {"enabled": True, "model": MODEL},
                                    expected_revision=manager.semantic.read_profile(wid)["revision"])
    chat = manager.conversations
    settings = chat.settings(workspace)
    return chat.save_settings(workspace, consent=True, context="", expected_revision=settings["revision"],
                              expected_policy_version=settings["policy_version"],
                              expected_profile_revision=settings["profile_revision"])


def agent_turn(chat, workspace, settings, question, *, autonomous=False):
    wid = workspace["id"]
    cid = chat.create(wid, "Git history pilot")["id"]
    conversation = chat.submit(workspace, cid, question, None, settings["revision"],
                               mode="autonomous" if autonomous else "assisted")
    deadline = time.monotonic() + 210
    while conversation["turns"][0]["status"] == "running":
        if time.monotonic() >= deadline:
            chat.cancel(wid, cid)
            raise TimeoutError("Agent turn did not complete")
        time.sleep(.05)
        conversation = chat.read(wid, cid)
    turn = conversation["turns"][0]
    return turn["status"], turn["answer"], turn["citations"], turn["error"]


def baseline(manager, workspace, settings, access, question, context):
    def guard():
        access.check_current()
        current = manager.conversations.settings(workspace)
        if not current["consent"] or current["revision"] != settings["revision"]:
            raise ValueError("Consent changed")

    payload = {"question": question, "context": context,
               "history_status": "历史模型回答未验证；源码变化时已略去对应旧回答"}
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": encoded(payload)}]
    try:
        result, _ = manager.semantic.complete_chat(workspace["id"], messages, cancel_event=threading.Event(),
                                                   live_guard=guard, expected_revision=settings["profile_revision"])
        answer, citations, _ = ConversationService._validate(result, context["sources"])
        return "completed", answer, citations, None
    except (SemanticTransportError, InvalidOutput) as error:
        return "failed", "", [], error.code
    except AccessDenied:
        return "failed", "", [], "access_denied"


def run_case(repository, spec, task, question, meter, credentials, record, *, autonomous=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "source"
        files = snapshot(repository, root, spec)
        if {p: sha256(v.encode()).hexdigest() for p, v in files.items()} != task["sha256"]:
            raise ValueError("Snapshot drift")
        data = root.parent / "state"
        workspace = register(data, root, files)
        wid = workspace["id"]
        with closing(AnalysisManager(WorkspaceStore(data), semantic_transport=meter,
                                     configured_api_key=credentials.api_key,
                                     configured_key_source=credentials.source)) as manager, \
                RegisteredAccessPolicy(root, data, wid, workspace["access_policy"]) as access:
            settings = configure(manager, workspace)
            if not autonomous:
                inputs = contexts(access, data, question, spec, lambda text: manager.semantic.check_chat_text(wid, text))
            for mode in task["order"]:
                row = {"id": spec["id"], "mode": mode, "initial_sources": task["initial_sources"][mode],
                       "requests": [], "tools": []}
                meter.start(row, files, question, autonomous=autonomous)
                if mode == "agent":
                    result = agent_turn(manager.conversations, workspace, settings, question, autonomous=autonomous)
                else:
                    result = baseline(manager, workspace, settings, access, question, inputs[mode])
                status, answer, citations, error = result
                row.update(status=status, error=error, answer=answer,
                           citations=[[c["path"], c["line"], c["end_line"]] for c in citations])
                record(row)
                print(spec["id"], mode, status, len(row["requests"]), flush=True)
                if meter.stop:
                    break


def run(repository, dataset, plan, credentials, transport, *, limit=MAX_REQUESTS, output=None):
    if not 1 <= limit <= MAX_REQUESTS:
        raise ValueError("Request limit out of range")
    autonomous = plan.get("policy") == "autonomous"
    if autonomous:
        limit = min(limit, plan["max_requests"])
    report = {"plan": plan, "request_cap": limit, "turns": [], "stopped": "incomplete"}

    def persist():
        if output is not None:
            output.seek(0)
            json.dump(report, output, ensure_ascii=False, indent=2)
            output.write("\n")
            output.truncate()
            output.flush()

    def record(row):
        report.pop("in_progress", None)
        report["turns"].append(row)
        persist()

    def checkpoint(row):
        # A rejected response still costs tokens. Preserve counts before
        # output validation, and before dispatching a further tool round.
        report["in_progress"] = row
        persist()

    meter = Meter(transport, limit, checkpoint)
    for spec in dataset["cases"]:
        task = plan["cases"][spec["id"]]
        question = spec["question"] + "\n" + dataset["format"]
        run_case(repository, spec, task, question, meter, credentials, record, autonomous=autonomous)
        if meter.stop:
            break
    report["stopped"] = meter.stop
    persist()
    return report


def score_autonomous(report, gold):
    plan, rows = report["plan"], report["turns"]
    if (plan.get("policy") != "autonomous" or report["stopped"] or len(rows) != len(gold["cases"])
            or {row["id"] for row in rows} != gold["cases"].keys()
            or sum(len(row["requests"]) for row in rows) > report["request_cap"]):
        raise ValueError("Need a complete autonomous run")
    for row in rows:
        task = plan["cases"][row["id"]]
        calls = row["requests"]
        decisions = [i for i, c in enumerate(calls, 1) if "decision_error" not in c]
        used = [s["request"] for s in row["tools"]]
        if (row["mode"] != "agent" or row["initial_sources"] or task["order"] != ["agent"]
                or task["initial_sources"] != {"agent": []}
                or (calls and calls[0]["source_bytes"]) or len(calls) > MAX_TOOL_STEPS + 1
                or len(row["tools"]) > MAX_TOOL_STEPS or used != decisions[:len(used)]
                or any(step["trigger"] != "model" for step in row["tools"])
                or (row["status"] == "completed" and (decisions != used + [len(calls)]
                                                      or len(calls) - len(decisions) > 1))):
            raise ValueError("Invalid autonomous trajectory")
    scores = [score_turn(row, gold["cases"][row["id"]]) for row in rows]
    summary = summarize(rows, scores)
    summary["tasks_using_tools"] = sum(bool(r["tools"]) for r in rows)
    summary["multi_step_tasks"] = sum(len(r["tools"]) >= 2 for r in rows)
    summary["tool_counts"] = {}
    for row in rows:
        for step in row["tools"]:
            name = step["tool"]
            summary["tool_counts"][name] = summary["tool_counts"].get(name, 0) + 1
    return {"dataset": gold["id"], "model": plan["model"], "policy": "autonomous",
            "formal_acceptance": False, "summary": summary, "turns": scores}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("freeze", "live", "score"):
        command = commands.add_parser(action)
        if action == "freeze":
            command.add_argument("--autonomous", action="store_true", help="Only run Agent, initially without excerpts")
        if action != "score":
            command.add_argument("--repo", type=Path, required=True)
        if action == "live":
            command.add_argument("--max-requests", type=int, default=MAX_REQUESTS)
        if action != "freeze":
            command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output path")
    dataset = strict_json(DATA.read_bytes())
    gold = strict_json(GOLD.read_bytes())
    if args.action == "score":
        report = strict_json(args.input.read_bytes())
        if report["stopped"] or report["plan"]["gold_sha256"] != digest(GOLD) or report["plan"]["dataset_sha256"] != digest(DATA):
            parser.error("Interrupted run or different dataset")
        if report["plan"]["scoring_sha256"] != digest(Path(__file__).with_name("agent_scoring.py")):
            parser.error("Scorer does not match the frozen version")
        if report["plan"].get("policy") == "autonomous":
            result = score_autonomous(report, gold)
        else:
            result = score_report(report, gold)
        result["live_sha256"] = digest(args.input)
        save(args.output, result)
        print(json.dumps(result["summary"], indent=2))
        return
    frozen = None if args.action == "freeze" else strict_json(args.input.read_bytes())
    autonomous = args.autonomous if frozen is None else frozen.get("policy") == "autonomous"
    plan = prepare(args.repo, dataset, gold, autonomous=autonomous)
    if args.action == "freeze":
        save(args.output, plan)
        print(json.dumps({"max_requests": plan["max_requests"]} if autonomous else plan["static_calls"], indent=2))
        return
    if plan != frozen:
        parser.error("The frozen data, implementation or context has changed")
    credentials = load_deepseek_credentials(environ={})
    if not credentials.api_key:
        parser.error("Configure the workbench .env")
    with args.output.open("x", encoding="utf-8", newline="\n") as output:
        report = run(args.repo, dataset, plan, credentials, DeepSeekTransport(),
                     limit=args.max_requests, output=output)
    if report["stopped"]:
        raise SystemExit(report["stopped"])


if __name__ == "__main__":
    main()
