"""A bounded model-controlled tool loop. No keyword router or scripted fallback."""
from __future__ import annotations

from codesentry.conversation.tools import MAX_TOOL_STEPS, parse_action
from codesentry.semantic.output import InvalidChatJSON, InvalidOutput


def run_autonomous(tools, *, complete, guard, progress):
    """Each action comes from exactly one model response. Return the untouched final object."""
    tokens, feedback, corrected = 0, None, False
    for attempt in range(MAX_TOOL_STEPS + 1):
        guard()
        remaining = MAX_TOOL_STEPS - attempt
        try:
            response, usage = complete(remaining, feedback)
        except InvalidChatJSON as error:
            # No tool was accepted. Expose only a fixed error code and spend one
            # of the remaining model turns, never a separate retry allowance.
            guard()
            usage = error.usage
            tokens = tokens + usage["total_tokens"] if tokens is not None and usage is not None else None
            progress(attempt + 1, tokens)
            if corrected or not remaining:
                raise
            feedback, corrected = error.code, True
            continue
        feedback = None
        tokens = tokens + usage["total_tokens"] if tokens is not None and usage is not None else None
        guard()
        try:
            if not isinstance(response, dict) or "tool" not in response:
                return response
            if not remaining:
                raise InvalidOutput("agent_step_limit")
            name, arguments = parse_action(response)
            tools.execute(name, arguments)
        finally:
            # A decoded request also counts when its action fails validation.
            progress(attempt + 1, tokens)
    raise InvalidOutput("agent_step_limit")
