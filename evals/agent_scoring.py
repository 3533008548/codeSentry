"""Deterministic scoring for the paired, single-target Python chat pilot."""
from __future__ import annotations

import re


MODES = ("direct", "retrieval", "agent")


def fraction(hits, total):
    return {"hits": hits, "total": total, "rate": hits / total if total else None}


def static_scores(plan, gold):
    expected = {(case, site, target) for case, spec in gold["cases"].items()
                for site, target in spec["sites"].items() if target is not None}
    actual = {(case, site, target) for case, task in plan["cases"].items() for site, target in task["edges"]}
    hits = len(actual & expected)
    return {"precision": fraction(hits, len(actual)), "recall": fraction(hits, len(expected)),
            "extra": [list(item) for item in sorted(actual - expected)],
            "missing": [list(item) for item in sorted(expected - actual)]}


def covered(ranges, anchors):
    return {f"{path}:{line}" for path, start, end in ranges for line in range(start, end + 1)} & anchors


def tool_scores(row, anchors, edges):
    # A location returned by trace_calls does not give the model the source.
    seen = covered(row["initial_sources"], anchors)
    traced, scores = set(), []
    for step in row["tools"]:
        added = covered(step["sources"], anchors) - seen
        seen.update(added)
        discovered = set()
        if step["tool"] == "trace_calls":
            for site, target in step["edges"]:
                if edges.get(site) == target and site not in traced:
                    discovered.add(site)
            traced.update(discovered)
        scores.append({"tool": step["tool"], "status": step["status"],
                       "new_anchors": sorted(added), "new_call_sites": sorted(discovered),
                       "effective": step["status"] == "completed" and bool(added or discovered)})
    return scores


def score_turn(row, case):
    published = row["status"] == "completed"
    lines = row["answer"].strip().splitlines() if published else []
    ranking = lines[0].split() if lines else []
    valid_rank = (1 <= len(ranking) <= 3 and len(set(ranking)) == len(ranking)
                  and all(re.fullmatch(r"(?:\w+/)*\w+\.py:\w+(?:\.\w+)*", item) for item in ranking))
    rank = ranking.index(case["target"]) + 1 if valid_rank and case["target"] in ranking else None
    values = [s.strip() for s in lines[1].split("|")] if len(lines) == 2 else []
    right = values == case["values"]
    anchors = set(case["anchors"])
    citations = row["citations"] if published else []
    supported = sum(bool(covered([item], anchors)) for item in citations)
    first = covered(row["initial_sources"], anchors)
    added = covered([src for step in row["tools"] for src in step["sources"]], anchors)
    return {"id": row["id"], "mode": row["mode"], "published": published,
            "rank": rank, "values_correct": right, "completed": rank == 1 and right,
            "initial_coverage": fraction(len(first), len(anchors)),
            "final_coverage": fraction(len(first | added), len(anchors)),
            "citation_precision": fraction(supported, len(citations)),
            "anchor_coverage": fraction(len(covered(citations, anchors)), len(anchors)),
            "tools": tool_scores(row, anchors, case["sites"])}


def summarize(rows, scores):
    n = len(rows)
    requests = [call for row in rows for call in row["requests"]]
    metered = [call["usage"] for call in requests if call["usage"] is not None]
    tools = [tool for score in scores for tool in score["tools"]]

    def pooled(key):
        return fraction(sum(s[key]["hits"] for s in scores), sum(s[key]["total"] for s in scores))

    return {
        "published": fraction(sum(s["published"] for s in scores), n),
        "recall_at_1": fraction(sum(s["rank"] == 1 for s in scores), n),
        "recall_at_3": fraction(sum(s["rank"] is not None for s in scores), n),
        "values_correct": fraction(sum(s["values_correct"] for s in scores), n),
        "task_completion": fraction(sum(s["completed"] for s in scores), n),
        "initial_coverage": pooled("initial_coverage"),
        "final_coverage": pooled("final_coverage"),
        "citation_precision": pooled("citation_precision"),
        "anchor_coverage": pooled("anchor_coverage"),
        "tasks_with_citations": sum(bool(s["citation_precision"]["total"]) for s in scores),
        "effective_tools": fraction(sum(t["effective"] for t in tools), len(tools)),
        "requests": len(requests), "metered_requests": len(metered),
        "tokens": {k: sum(u[k] for u in metered) for k in ("prompt_tokens", "completion_tokens", "total_tokens")}
                  if requests and len(metered) == len(requests) else None,
    }


def score_report(report, gold):
    plan = report["plan"]
    rows = report["turns"]
    expected = {(case, mode) for case in gold["cases"] for mode in MODES}
    if len(rows) != len(expected) or {(r["id"], r["mode"]) for r in rows} != expected:
        raise ValueError("Need one turn per case and mode, including failures")
    scores = [score_turn(row, gold["cases"][row["id"]]) for row in rows]
    summary = {mode: summarize([r for r in rows if r["mode"] == mode],
                               [s for s in scores if s["mode"] == mode]) for mode in MODES}
    return {"dataset": gold["id"], "model": plan["model"], "formal_acceptance": False,
            "static_calls": static_scores(plan, gold), "summary": summary, "turns": scores}
