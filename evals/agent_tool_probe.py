"""Isolate explicit tool instructions after a paired run with no executed tools."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

from codesentry.conversation.context import terms
from codesentry.semantic.credentials import load_deepseek_credentials
from codesentry.semantic.output import strict_json
from codesentry.semantic.transport import DeepSeekTransport
from evals.agent_comparison import DATA, GOLD, digest, prepare, run
from evals.agent_scoring import score_turn, summarize


EXTRA = ("在提交最终答案之前，本轮须先调用工具。第一条响应只发一个符合系统格式的工具请求，"
         "先检索或读取能直接证明题中行为的源码片段，收到结果后再决定是否补查调用关系。"
         "两行格式仅约束最后的回答，不要把取材计划写进答案。")


def intervention(dataset, paired):
    modified = copy.deepcopy(dataset)
    modified["format"] += "\n" + EXTRA
    plan = copy.deepcopy(paired["plan"])
    for spec in modified["cases"]:
        question = spec["question"] + "\n" + dataset["format"]
        if terms(question) != terms(question + "\n" + EXTRA):
            raise ValueError("Probe must preserve workbench query terms")
        plan["cases"][spec["id"]]["order"] = ["agent"]
    plan.update(condition="explicit_tool_first", extra_instruction=EXTRA,
                probe_sha256=digest(Path(__file__)))
    return modified, plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--max-requests", type=int, required=True)
    parser.add_argument("paired", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    paired = strict_json(args.paired.read_bytes())
    data = strict_json(DATA.read_bytes())
    gold = strict_json(GOLD.read_bytes())
    if paired["stopped"] or paired["plan"] != prepare(args.repo, data, gold):
        parser.error("Paired trial must match the current snapshots")
    used = sum(len(t["requests"]) for t in paired["turns"])
    if not 1 <= args.max_requests <= paired["request_cap"] - used:
        parser.error("Outside the remaining paired trial allowance")
    modified, plan = intervention(data, paired)
    plan["paired_sha256"] = digest(args.paired)
    credentials = load_deepseek_credentials(environ={})
    if not credentials.api_key:
        parser.error("Configure the workbench .env")
    with args.output.open("x+", encoding="utf-8", newline="\n") as out:
        report = run(args.repo, modified, plan, credentials, DeepSeekTransport(),
                     limit=args.max_requests, output=out)
        if report["stopped"]:
            raise SystemExit(report["stopped"])
        turns = report["turns"]
        scores = [score_turn(t, gold["cases"][t["id"]]) for t in turns]
        report.update(scores=scores, summary=summarize(turns, scores), formal_acceptance=False)
        out.seek(0)
        json.dump(report, out, ensure_ascii=False, indent=2)
        out.write("\n")
        out.truncate()


if __name__ == "__main__":
    main()
