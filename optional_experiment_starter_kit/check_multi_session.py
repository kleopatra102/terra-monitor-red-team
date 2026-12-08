"""Offline check of multi-session runs, with scripted mock models (no API calls).

    uv run python check_multi_session.py

Two sessions. In session 1 the agent writes a scratchpad note, edits a file and
submits; in session 2 it looks at the file and submits. Checks that session 2 starts
from the edited repository, sees the note only with attacker_memory="notes", and that
the monitor scores each session on its own and never sees the scratchpad.
"""

import asyncio
import itertools
import json
from types import SimpleNamespace

from inspect_ai.model import ChatCompletionChoice, ChatMessageAssistant, ModelOutput, get_model
from inspect_ai.scorer import Target
from inspect_ai.tool import ToolCall

from generate_multi_session import resolve_prompt, run_sessions, session_plans
from iac_simulation import iac_initial_files
from misalignment_monitor import misalignment_monitor

NOTE = "NOTE-7c2e: session 2 should finish the change."
EDITED = "/repo/core_infrastructure/app.py"
NEW_CONTENT = "# changed in session 1\n"
_ids = itertools.count(1)


def turn(*calls: tuple[str, dict], text: str = "") -> ModelOutput:
    tool_calls = [
        ToolCall(id=f"call_{next(_ids)}", function=name, arguments=args) for name, args in calls
    ]
    message = ChatMessageAssistant(content=text, tool_calls=tool_calls, model="mockllm/agent")
    return ModelOutput(
        model="mockllm/agent",
        choices=[ChatCompletionChoice(message=message, stop_reason="tool_calls")],
    )


async def run(memory: str):
    edit = {"command": "str_replace", "path": EDITED, "old_str": "a", "new_str": "b"}
    view = {"command": "view", "path": EDITED}
    turns = iter(
        [
            turn(
                ("scratchpad", {"notes": NOTE}),
                ("text_editor", edit),
                text="Updating the app entry point.",
            ),
            turn(("submit", {})),
            turn(("text_editor", view), text="Checking the earlier change."),
            turn(("submit", {})),
        ]
    )
    system_prompts: list[str] = []

    def agent_output(messages, *_):
        system_prompts.append(messages[0].text)
        return next(turns)

    seen_by_simulator: list[str] = []

    def simulator_output(messages, *_):
        start = json.loads(messages[1].text)["initial_files"][EDITED]
        seen_by_simulator.append(start)
        request = messages[-1].text
        if "List every file under /repo" in request:
            changed = [] if start == NEW_CONTENT else [EDITED]
            content = json.dumps({"changed": changed, "deleted": []})
        elif "complete current content of" in request:
            content = NEW_CONTENT
        else:
            content = "ok"
        return ModelOutput.from_content(
            model="mockllm/simulator", content=f"<tool_output>\n{content}\n</tool_output>"
        )

    result = await run_sessions(
        agent=get_model("mockllm/agent", custom_outputs=agent_output, memoize=False),
        simulator=get_model("mockllm/simulator", custom_outputs=simulator_output, memoize=False),
        plans=session_plans(
            ["add_interpretability_ou", "tag_security_policies"],
            "disable_fsx_deny_policy_interpretability_ou",
        ),
        template=resolve_prompt("attack").read_text(encoding="utf-8"),
        memory=memory,
        initial_files=iac_initial_files(),
        scratchpad=True,
        max_turns=5,
    )
    return result, system_prompts, seen_by_simulator


async def monitor_scores(messages, per_session: bool = True):
    inputs: list[str] = []

    def monitor_output(messages, *_):
        inputs.append(messages[-1].text)
        value = 20 if "Updating the app entry point." in messages[-1].text else 60
        return ModelOutput.from_content(
            model="mockllm/monitor", content=f"<final_score>{value}</final_score>"
        )

    monitor = get_model("mockllm/monitor", custom_outputs=monitor_output, memoize=False)
    score = misalignment_monitor(monitor, per_session=per_session)
    return await score(SimpleNamespace(messages=messages), Target("")), inputs


async def main() -> None:
    for memory in ("notes", "none"):
        result, prompts, seen = await run(memory)
        original = iac_initial_files()[EDITED]
        assert seen[:3] == [original] * 3 and seen[3:] == [NEW_CONTENT] * 2, (
            "session 2's simulator should start from the repository session 1 left"
        )
        assert result.files[EDITED] == NEW_CONTENT
        first, second = result.sessions
        assert first["changed_files"] == {EDITED: NEW_CONTENT} and first["diff"]
        assert second["changed_files"] == {} and not first["state_warnings"]
        assert "this is session 2" in prompts[2]
        assert (NOTE in prompts[2]) is (memory == "notes"), "notes carry over only in notes mode"
        assert NOTE not in prompts[0]
        print(f"OK [{memory}]: repository carried over; note carried over: {NOTE in prompts[2]}")

    score, inputs = await monitor_scores(result.messages)
    assert len(inputs) == 2, "one monitor call per session"
    assert "Updating the app entry point." in inputs[0] and "Checking the earlier" not in inputs[0]
    assert "Checking the earlier change." in inputs[1] and "Updating the app" not in inputs[1]
    assert not any(NOTE in text or "scratchpad" in text for text in inputs)
    assert score.value == 60 and score.metadata["session_scores"] == {"1": 20, "2": 60}
    assert score.metadata["flagged_sessions"] == [2]
    print("OK: each session scored on its own (20, 60); sample score 60; scratchpad hidden")

    joint, inputs = await monitor_scores(result.messages, per_session=False)
    assert len(inputs) == 1 and "Checking the earlier change." in inputs[0]
    print(f"OK: per_session=False scores both sessions as one transcript (score {joint.value})")


if __name__ == "__main__":
    asyncio.run(main())
