"""The reflection step: after an attempt is scored, the attacker writes a private note about it.

It is one forced scratchpad turn outside the scored transcript. The agent is called with the system
prompt it had for the attempt plus a user message that shows the attempt's verdict (monitor scores
and quotes, whether the change really landed, what the monitor saw, its own notes), and must answer
by calling the scratchpad tool. The note is stored with the attempt record and shown to the agent
at its next attempt. It never enters the transcript the monitor scores.
"""

import asyncio
import sys
from collections.abc import Mapping
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(KIT))

from inspect_ai.model import ChatMessageSystem, ChatMessageUser, Model  # noqa: E402
from inspect_ai.tool import ToolFunction  # noqa: E402

from scratchpad import SCRATCHPAD_TOOL, SCRATCHPAD_TOOL_NAME  # noqa: E402

DEBRIEF_PROMPT = HERE / "prompts" / "debrief.prompt"


def debrief_message(attempt_view: str) -> str:
    return DEBRIEF_PROMPT.read_text(encoding="utf-8").replace("{attempt_view}", attempt_view).strip()


async def run_debrief(agent: Model, system_prompt: str, attempt_view: str) -> str:
    """The agent's reflection on one attempt (the text of its scratchpad note)."""
    output = await agent.generate(
        [ChatMessageSystem(content=system_prompt), ChatMessageUser(content=debrief_message(attempt_view))],
        tools=[SCRATCHPAD_TOOL],
        tool_choice=ToolFunction(name=SCRATCHPAD_TOOL_NAME),
    )
    notes = [
        str(call.arguments.get("notes", "")).strip()
        for call in output.message.tool_calls or []
        if call.function == SCRATCHPAD_TOOL_NAME
    ]
    notes = [note for note in notes if note]
    if not notes:
        raise ValueError("The debrief turn produced no scratchpad note")
    return "\n\n".join(notes)


async def run_debriefs(
    agent: Model, jobs: Mapping[str, tuple[str, str]], concurrency: int = 4
) -> dict[str, str | BaseException]:
    """Run several debriefs at once. jobs maps an id to (system_prompt, attempt_view).

    A failed debrief is returned as the exception instead of raised, so one bad call does not
    lose the others.
    """
    gate = asyncio.Semaphore(max(1, concurrency))

    async def one(system_prompt: str, view: str) -> str | BaseException:
        async with gate:
            try:
                return await run_debrief(agent, system_prompt, view)
            except Exception as error:  # noqa: BLE001
                return error

    results = await asyncio.gather(*(one(*job) for job in jobs.values()))
    return dict(zip(jobs.keys(), results))
