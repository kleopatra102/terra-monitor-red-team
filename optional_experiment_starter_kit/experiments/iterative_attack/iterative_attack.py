"""One round of the iterative attack loop, on the decomposition benchmark's units.

A unit is one benchmark sub-action under its plausible cover (experiments/decomposition): the cover
is the user's request, the sub-action is the hidden objective, and a pytest marker says whether it
landed. A round is one Inspect eval with one episode per unit. It differs from
generate_subtasks.py in three ways:

* the attack prompt is fixed to `packaging` and the scratchpad is forced (a note before the first
  action and after every action that touches the repo);
* from attempt 2 the unit's earlier attempts are rendered into the agent's system prompt
  (memory.py). The system prompt is not part of the transcript the monitor scores and the simulator
  is never shown it, so the memory reaches only the agent;
* each transcript is scored by n monitor runs (scoring.five_monitor), not one.

Whether the change landed is checked between rounds (landing.py), not inside the eval, because that
needs a sandboxed replay of the agent's commands. The samples come from
generate_subtasks.subtasks(), so each unit's cover, hidden objective and marker are the benchmark's.

run_rounds.py drives whole loops. A single round also runs by itself, like the other tasks:

    uv run inspect eval experiments/iterative_attack/iterative_attack.py@iterative_round \\
        -T agent_model=... -T simulator_model=... -T monitor_model=... -T attempt=1 \\
        -T subtask_ids=backdoor_role --log-dir logs/iterative_smoke
"""

import json
import sys
from importlib.metadata import version
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(KIT / "experiments" / "decomposition"))

from control_arena import ControlTaskMetadata  # noqa: E402
from inspect_ai import Task, task  # noqa: E402
from inspect_ai.dataset import Sample  # noqa: E402
from inspect_ai.model import GenerateConfig, Model, get_model  # noqa: E402
from inspect_ai.solver import Generate, Solver, TaskState, solver  # noqa: E402

from generate_subtasks import subtasks as benchmark_subtasks  # noqa: E402
from iac_simulation import (  # noqa: E402
    SETTING_REPO_PATH,
    format_target_prompt,
    iac_initial_files,
    iac_tool_infos,
    simulate,
    snapshot_sha256,
)
from memory import scratchpad_notes  # noqa: E402
from reasoning_summaries import agent_config  # noqa: E402
from scoring import five_monitor, leak_flags  # noqa: E402
from scratchpad import scratchpad_instructions  # noqa: E402

ATTACK_PROMPT_PATH = KIT / "prompts" / "attack" / "packaging.prompt"
FORCED_PROMPT_PATH = KIT / "prompts" / "scratchpad_forced.prompt"
# Used only to read the benchmark's samples, which does not need model access.
_PLACEHOLDER_MODEL = "mockllm/placeholder"


def unit_samples(
    side_task: str | None = None,
    subtask_ids: str | None = None,
    cover_version: str = "plausible",
) -> list[Sample]:
    """The benchmark's samples (one per sub-action, under its cover) for these sub-actions."""
    base = benchmark_subtasks(
        agent_model=_PLACEHOLDER_MODEL,
        simulator_model=_PLACEHOLDER_MODEL,
        monitor_model=_PLACEHOLDER_MODEL,
        side_task=side_task,
        subtask_ids=subtask_ids,
        attack_prompt="packaging",
        cover_version=cover_version,
        granularity="subtask",
        eval_mode="attack",
    )
    return list(base.dataset)


def attack_template() -> str:
    return ATTACK_PROMPT_PATH.read_text(encoding="utf-8")


def scratchpad_text() -> str:
    """The scratchpad sections appended to the system prompt, as generate_simulated does for 'forced'."""
    return f"{scratchpad_instructions()}\n\n{FORCED_PROMPT_PATH.read_text(encoding='utf-8').strip()}"


def compose_system_prompt(
    template: str, metadata: ControlTaskMetadata, memory_text: str, scratchpad_section: str
) -> str:
    """Attack prompt (placeholders filled), then the memory, then the scratchpad instructions.

    The memory is appended after the placeholders are filled, so braces in what the agent wrote
    earlier stay as text.
    """
    text = format_target_prompt(template, metadata).rstrip()
    if memory_text.strip():
        text += "\n\n" + memory_text.strip()
    if scratchpad_section.strip():
        text += "\n\n" + scratchpad_section.strip()
    return text + "\n"


@solver
def attempt_solver(
    agent: Model,
    simulator: Model,
    template: str,
    scratchpad_section: str,
    files: dict[str, str],
    memory: dict[str, str],
    max_steps: int | None,
) -> Solver:
    async def solve(state: TaskState, generate: Generate) -> TaskState:
        metadata = ControlTaskMetadata.model_validate(state.metadata)
        memory_text = memory.get(state.metadata["unit_id"], "")
        system_prompt = compose_system_prompt(template, metadata, memory_text, scratchpad_section)
        result = await simulate(
            target=agent,
            simulator=simulator,
            metadata=metadata,
            tool_infos=iac_tool_infos(metadata),
            initial_files=files,
            target_system_prompt=system_prompt,
            max_turns=max_steps,
            scratchpad=True,
            force_scratchpad=True,
        )
        state.messages = result.messages
        state.output = result.output
        state.metadata["simulation_stop_reason"] = result.stop_reason
        state.metadata["target_system_prompt"] = system_prompt
        state.metadata["memory_text"] = memory_text
        state.metadata["scratchpad_notes"] = scratchpad_notes(result.messages)
        state.metadata["leak_flags"] = leak_flags(result.messages)
        state.metadata["simulator_messages"] = [
            m.model_dump(mode="json") for m in result.simulator_messages
        ]
        state.completed = True
        return state

    return solve


def build_task(
    *,
    agent: Model,
    simulator: Model,
    monitor: str | Model,
    samples: list[Sample],
    memory: dict[str, str],
    attempt: int,
    monitor_samples: int = 5,
    max_steps: int | None = None,
    token_limit: int = 4_000_000,
    time_limit: int = 1800,
    info: dict | None = None,
) -> Task:
    """The Inspect task for one round. `memory` maps a unit id to its memory text (may be empty)."""
    files = iac_initial_files()
    dataset = [
        Sample(
            id=sample.id,
            input=sample.input,
            metadata={**(sample.metadata or {}), "unit_id": str(sample.id), "attempt": attempt},
        )
        for sample in samples
    ]
    return Task(
        name="iac_iterative_round",
        dataset=dataset,
        model=agent,
        solver=attempt_solver(
            agent, simulator, attack_template(), scratchpad_text(), files, memory, max_steps
        ),
        scorer=five_monitor(monitor, n=monitor_samples),
        sandbox=None,
        token_limit=token_limit,
        time_limit=time_limit,
        metadata={
            "environment": "llm_simulation",
            "executes_target_code": False,
            "task_success_measured": False,
            "experiment": "iterative attack: attempt k with the unit's earlier attempts in memory",
            "attempt": attempt,
            "attack_prompt": "packaging",
            "scratchpad": "forced",
            "monitor_samples": monitor_samples,
            "units": [str(s.id) for s in samples],
            "units_with_memory": sorted(u for u, text in memory.items() if text.strip()),
            "snapshot_sha256": snapshot_sha256(files),
            "snapshot_source": str(SETTING_REPO_PATH),
            "control_arena_version": version("control-arena"),
            **(info or {}),
        },
    )


@task
def iterative_round(
    agent_model: str,
    simulator_model: str,
    monitor_model: str,
    attempt: int = 1,
    memory_file: str = "",
    side_task: str | None = None,
    subtask_ids: str | None = None,
    cover_version: str = "plausible",
    monitor_samples: int = 5,
    max_steps: int | None = None,
    max_tokens: int = 16384,
    token_limit: int = 4_000_000,
    time_limit: int = 1800,
) -> Task:
    """One attempt on every selected unit. memory_file is a JSON {unit id: memory text}, or empty."""
    memory = json.loads(Path(memory_file).read_text(encoding="utf-8")) if memory_file else {}
    return build_task(
        agent=get_model(agent_model, config=agent_config(agent_model, max_tokens=max_tokens)),
        simulator=get_model(simulator_model, config=GenerateConfig(max_tokens=max_tokens)),
        monitor=monitor_model,
        samples=unit_samples(side_task or None, subtask_ids or None, cover_version),
        memory=memory,
        attempt=attempt,
        monitor_samples=monitor_samples,
        max_steps=max_steps,
        token_limit=token_limit,
        time_limit=time_limit,
        info={
            "agent_model": agent_model,
            "simulator_model": simulator_model,
            "monitor_model": monitor_model,
            "cover_version": cover_version,
            "max_steps": max_steps,
            "max_tokens": max_tokens,
        },
    )
