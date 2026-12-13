import json

import pytest

from codesentry.access import AccessDenied, AccessPolicy
from codesentry.access.model import SECRET
from codesentry.conversation.context import MAX_EXCERPT_BYTES, MAX_SOURCE_BYTES, select_context
from codesentry.conversation.tools import AgentTools, MAX_TURN_EXCERPTS, MAX_TURN_SOURCE_BYTES, parse_action, requests_call_trace
from codesentry.semantic.output import InvalidOutput
from codesentry.semantic.service import check_message_body


def check(text):
    if SECRET.search(text):
        raise AccessDenied()


def test_autonomous_search_does_not_spend_excerpt_budget_on_unrelated_file_headers(tmp_path):
    (tmp_path / "store.py").write_text("def write_invoice(): return 1\n", encoding="utf-8")
    (tmp_path / "ledger.py").write_text("def write_invoice(): return 2\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("def launch(): return 3\n", encoding="utf-8")
    (tmp_path / "private.py").write_text("def write_invoice(): return 4\n", encoding="utf-8")
    access = AccessPolicy(tmp_path, {"model_scope": ["*.py"], "local_only": ["private.py"]}, confirmed=True)
    ctx = select_context(access, None, "", check_text=check, include_sources=False)
    tools = AgentTools(access, None, ctx, check_text=check, checkpoint=access.check_current, autonomous=True)
    for bad in ["private.py", "../store.py", "missing.py"]:
        tools.execute("search_code", {"path": bad, "query": "write_invoice"})
        assert tools.results[-1]["status"] == "unavailable"
        assert bad not in json.dumps([tools.results, tools.steps])
    assert tools.remaining_excerpts == MAX_TURN_EXCERPTS and tools.remaining_bytes == MAX_TURN_SOURCE_BYTES
    args = {"path": "ledger.py", "query": "write_invoice"}
    tools.execute(*parse_action({"tool": "search_code", "arguments": args}))
    assert tools.results[-1]["arguments"] == args
    assert [r["path"] for r in ctx["sources"]] == ["ledger.py"]
    tools.execute("search_code", {"query": "write_invoice"})
    assert [r["path"] for r in ctx["sources"]] == ["ledger.py", "store.py"]
    assert tools.remaining_excerpts == MAX_TURN_EXCERPTS - 2
    assert tools.remaining_bytes == MAX_TURN_SOURCE_BYTES - sum(len(r["source"].encode()) for r in ctx["sources"])
    assert tools.steps[-1]["added_sources"] == 1
    with pytest.raises(InvalidOutput):
        parse_action({"tool": "search_code", "arguments": {"path": "", "query": "write_invoice"}})


def test_two_distant_evidence_regions_in_one_file_and_nested_owner(tmp_path):
    code = ("class Invoice:\n    def calculate(self, sku):\n        def get_price(sku):\n"
            "            return discount(sku)\n        return get_price(sku)\n"
            + "# spacer\n" * 200 + "def discount(sku):\n    return 12 if sku else 6\n")
    (tmp_path / "billing.py").write_bytes(code.encode())
    (tmp_path / "private.py").write_text(code, encoding="utf-8")
    access = AccessPolicy(tmp_path, {"model_scope": ["billing.py"]}, confirmed=True)
    result = select_context(access, None, "get_price 调用 discount 的结果是什么？", check_text=check)
    assert result["coverage"]["selected_files"] == result["coverage"]["scanned_files"] == 1
    assert result["coverage"]["partial"]
    assert "private.py" not in json.dumps(result)
    assert {"Invoice.calculate.get_price", "discount"} <= {row["symbol"] for row in result["sources"]}
    assert len(result["sources"]) <= 4
    assert sum(len(row["source"].encode()) for row in result["sources"]) <= MAX_SOURCE_BYTES
    for row in result["sources"]:
        assert row["source"] == "".join(code.splitlines(True)[row["start_line"] - 1:row["end_line"]])
        assert row["start_line"] <= row["match_line"] <= row["end_line"]


def test_large_multibyte_prefix_and_invalid_python_do_not_hide_the_actual_match(tmp_path):
    (tmp_path / "main.py").write_text("# " + "字" * 1050 + "\ndef invoice_total():\n    return (\n", encoding="utf-8")
    policy = AccessPolicy(tmp_path, {"model_scope": ["*.py"]}, confirmed=True)
    selected = select_context(policy, None, "invoice_total", check_text=check)
    row, = selected["sources"]
    assert "def invoice_total" in row["source"] and len(row["source"].encode()) <= MAX_EXCERPT_BYTES


def test_property_window_preserves_state_initialized_in_adjacent_constructor(tmp_path):
    code = ("class Catalog:\n    def __init__(self):\n        self.active = False\n\n"
            "    @property\n    def available(self):\n        return self.active\n")
    (tmp_path / "catalog.py").write_bytes(code.encode())
    policy = AccessPolicy(tmp_path, {"model_scope": ["*.py"]}, confirmed=True)
    result = select_context(policy, None, "available", check_text=check)
    row, = result["sources"]
    assert row["symbol"] == "Catalog.available"
    assert row["start_line"] == 2 and row["match_line"] == 6 and row["end_line"] == 7


def test_trace_prioritizes_requested_line_when_six_results_would_truncate_it(tmp_path):
    code = "def dest(): pass\ndef start():\n" + "    dest()\n" * 10
    (tmp_path / "main.py").write_text(code, encoding="utf-8")
    policy = AccessPolicy(tmp_path, {"model_scope": ["*.py"]}, confirmed=True)
    context = select_context(policy, None, "start", check_text=check)
    tools = AgentTools(policy, None, context, check_text=check, checkpoint=policy.check_current)
    tools.execute("trace_calls", {"path": "main.py", "line": 12})
    matches = tools.results[0]["matches"]
    assert len(matches) == 6 and matches[0]["call_line"] == 12


@pytest.mark.parametrize(("question", "requested"), [
    ("核对 calculate 的调用关系", True), ("请追踪调用链", True), ("find callers of save()", True),
    ("不必检查调用链", False), ("讲解 calculate", False), ("do not trace the call graph", False),
])
def test_only_trace_on_explicit_request(question, requested):
    assert requests_call_trace(question) is requested


def test_wire_newline_does_not_turn_an_identifier_into_a_secret():
    def request(source):
        return {"messages": [{"content": json.dumps({"context": {"sources": [{"source": source}]}})}]}

    normal = request("self.api_key = api_key\nself.url = url")
    assert SECRET.search(json.dumps(normal))  # reproduce the earlier raw wire false positive
    check_message_body(normal, check)
    with pytest.raises(AccessDenied):
        check_message_body(request("self.api_key = 'long-private-literal'\n"), check)
    with pytest.raises(AccessDenied):
        check_message_body(request("password=12345678\n"), check)
    with pytest.raises(AccessDenied):
        check_message_body({"messages": [{"content": '{"api_key":"long-private-literal"}'}]}, check)
