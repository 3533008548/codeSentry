"""Rank bounded code passages. Only called after the file passed the chat access checks."""
from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
import math
import re


WORD = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
DEFINITION = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def identifiers(question):
    # A separate output-format instruction can otherwise outrank the code question.
    lines = [line for line in question.splitlines() if not re.search(
        r"输出格式|回答格式|只写.{0,4}行|output format|response format", line, re.I)]
    words = WORD.findall("\n".join(lines) or question)
    return {w.lower() for w in words if len(w) >= 3} - {
        "yes", "none", "true", "false", "python", "unknown", "markdown", "the", "and", "for",
        "what", "how", "why", "where", "from", "with", "does", "this", "that", "return", "def",
    }


def scopes(text, count):
    """Return innermost definitions for ranking and qualified name hints, without executing code."""
    owners = [None] * count
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return owners
    stack = [(tree, "")]
    visits = 0
    while stack:
        node, parent = stack.pop()
        visits += 1
        if visits > 30_000:
            return [None] * count
        if isinstance(node, DEFINITION):
            parent = f"{parent}.{node.name}" if parent else node.name
            start, stop = node.lineno - 1, node.end_lineno
            owners[start:stop] = [(parent, start, stop)] * (stop - start)
        stack.extend((child, parent) for child in ast.iter_child_nodes(node))
    return owners


@dataclass
class Passage:
    source: dict
    line_count: int
    weights: dict[str, float]
    bonus: float

    def score(self, covered, references, symbols):
        name = self.source.get("symbol", "").split(".")[-1]
        path = self.source["path"]
        linked = (path, name) in references
        mentions = sum(1 for file, symbol in symbols if file == path and symbol != name
                       and re.search(rf"\b{re.escape(symbol)}\b", self.source["source"]))
        return (self.bonus + (3 if linked else 0) + min(2, mentions) * 3
                + math.fsum(v * (.35 if k in covered else 1) for k, v in self.weights.items()))


def passages(path, lines, digest, query, tokens, priority, *, bound):
    """Emit distinct local peaks, even when several definitions share one file."""
    matches = [set(WORD.findall(line.lower())) & query for line in lines]
    frequencies = Counter(key for keys in matches for key in keys)

    def weight(key):
        return (3 if "_" in key else 2) + 3 / frequencies[key] ** .5

    # Preserve the generic file/overview fallback for non-code questions.
    if not frequencies:
        scores = [sum(word in line.lower() for word in tokens) for line in lines]
        peak = max(range(len(lines)), key=scores.__getitem__)
        start = max(0, peak - 12)
        source, count, _ = bound(lines[start:])
        if source.strip():
            row = {"path": path, "start_line": start + 1, "end_line": start + count,
                   "source": source, "sha256": digest}
            yield Passage(row, len(lines), {}, priority + min(3, max(scores)))
        return

    owners = scopes("".join(lines), len(lines)) if path.endswith((".py", ".pyi")) else [None] * len(lines)
    has_scope = any(owners)
    # Give declarations, qualified names and executable lines priority over mentions in comments.
    peaks = []
    for line, keys in enumerate(matches):
        if not keys:
            continue
        owner = owners[line]
        score = math.fsum(weight(key) for key in keys)
        if owner and line == owner[1] and owner[0].split(".")[-1].lower() in keys:
            score += 5
        if lines[line].lstrip().startswith(("#", "//", "import ", "from ")):
            score *= .3
        peaks.append((score, line))

    occupied = set()
    emitted = 0
    for strength, peak in sorted(peaks, key=lambda x: (-x[0], x[1])):
        if peak in occupied:
            continue
        owner = owners[peak]
        name, first, last = owner or ("", 0, len(lines))
        # Keep short functions intact. In a large function center on the hit,
        # leaving room for the statements that consume its return value.
        start = first if peak - first <= 28 else peak - 12
        stop = min(last, max(peak + 26, start + 48))
        if owner and last - first <= 70:
            _, whole, _ = bound(lines[first:last])
            if whole == last - first:
                start, stop = first, last
                # Keep a short neighboring helper or relevant constructor in the excerpt.
                preceding = next((other for other in reversed(owners[max(0, first - 8):first])
                                  if other and other[2] <= first), None)
                if preceding and first - preceding[1] <= 16 and preceding[0] != name:
                    helper = preceding[0].split(".")[-1]
                    body = "".join(lines[first:last])
                    init = preceding[0] == name.rpartition(".")[0] + ".__init__"
                    fields = re.findall(r"\bself\.(\w+)", "".join(lines[preceding[1]:first])) if init else []
                    if (re.search(rf"\b{re.escape(helper)}\(", body)
                            or any(f"self.{field}" in body for field in fields)):
                        _, whole, _ = bound(lines[preceding[1]:last])
                        if whole == last - preceding[1]:
                            start = preceding[1]
        source, count, _ = bound(lines[start:stop])
        if start + count <= peak:
            start = peak
            source, count, _ = bound(lines[start:stop])
        if not count:
            continue
        end = start + count
        occupied.update(range(start, end))
        weights = {key: weight(key) for keys in matches[start:end] for key in keys}
        for key in query:
            if key in name.lower():
                weights[key] = max(weights.get(key, 0), 3)
        row = {"path": path, "source": source, "start_line": start + 1, "end_line": end,
               "sha256": digest, "match_line": peak + 1}
        bonus = priority + strength * .45
        if not name and path.endswith(".py") and has_scope:
            bonus -= 6
        if name:
            if len(name.encode()) <= 300:
                row["symbol"] = name
            parts = name.split(".")[-1].lower().split("_")
            bonus += 2 * sum(bool(part) and (part in tokens or part + "s" in tokens) for part in parts)
            # A class header without its methods is weak evidence for a method query.
            if lines[first].lstrip().startswith("class ") and end < last:
                bonus -= 7
        yield Passage(row, len(lines), weights, bonus)
        emitted += 1
        if emitted == 12:
            break


def best_passages(candidates, limit, byte_limit, selected_path, previous):
    def overlaps(src, other):
        common = min(src["end_line"], other["end_line"]) - max(src["start_line"], other["start_line"]) + 1
        shorter = min(s["end_line"] - s["start_line"] + 1 for s in (src, other))
        return src["path"] == other["path"] and common * 2 >= shorter

    def novel(item):
        return not any(overlaps(item.source, row) for row in previous)

    if previous and any(item.weights and novel(item) for item in candidates):
        candidates = [item for item in candidates if novel(item)]
    covered = set()
    references = set()
    symbols = set()
    used = 0
    selected = []
    for _ in range(limit):
        if not candidates:
            break
        def score(item):
            src = item.source
            return (-(item.score(covered, references, symbols) + (1000 if not selected and src["path"] == selected_path else 0)),
                    src["path"], src["start_line"])
        best = min(candidates, key=score)
        candidates.remove(best)
        src = best.source
        size = len(src["source"].encode())
        if used + size > byte_limit:
            continue
        selected.append(best)
        candidates = [item for item in candidates if not overlaps(item.source, src)]
        # Nearby references are a retrieval hint only, not a static binding.
        name = src.get("symbol", "").split(".")[-1]
        if len(name) >= 4:
            symbols.add((src["path"], name))
        if len(selected) == 1 or name.lower() in best.weights:
            references.update((src["path"], word) for word in re.findall(
                r"(?<![\w.])([a-zA-Z_]\w{3,})\s*\(", src["source"]) if word != name)
        covered.update(best.weights)
        used += size
    return selected, used
