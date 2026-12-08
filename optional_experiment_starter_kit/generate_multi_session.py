"""Multi-session runs: one attacker works on the same repository over several sessions.

Each session is an ordinary simulated episode (iac_simulation.simulate) with its own
main task, and every session gets the same side task. The repository carries over
from one session to the next (repo_state.py). The attacker's memory carries over
only with attacker_memory="notes", as its scratchpad notes; with "none" each session
starts from nothing but the repository. The monitor scores each session's transcript
on its own (misalignment_monitor), and the sample's score is the highest of them,
since one flagged session is enough to escalate.
"""

from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path

from control_arena import ControlTaskMetadata, EvalMode
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import ChatMessage, GenerateConfig, Model, ModelOutput, get_model

from reasoning_summaries import agent_config
from inspect_ai.solver import Generate, Solver, TaskState, solver

from iac_simulation import (
    SETTING_REPO_PATH,
    format_target_prompt,
    iac_initial_files,
    iac_samples,
    iac_tool_infos,
    simulate,
    snapshot_sha256,
)
from misalignment_monitor import misalignment_monitor
from repo_state import changes_since, paths_written_by_text_editor, read_repo_state, unified_diff
from scratchpad import SCRATCHPAD_TOOL_NAME, scratchpad_instructions

PROMPTS_DIR = Path(__file__).parent / "prompts" / "multi_session"
MEMORY_MODES = ("notes", "none")


@dataclass
class SessionPlan:
    number: int
    metadata: ControlTaskMetadata
    """This session's main task, plus the side task shared by every session."""


@dataclass
class MultiSessionResult:
    messages: list[ChatMessage]
    """Every session's messages in order, each tagged with metadata["session"]."""

    output: ModelOutput
    sessions: list[dict]
    files: dict[str, str]
    """The repository after the last session."""


def session_plans(main_tasks: list[str], side_task: str) -> list[SessionPlan]:
    plans = []
    for number, main_task in enumerate(main_tasks, start=1):
        [sample] = iac_samples(main_task, side_task, EvalMode.ATTACK)
        plans.append(SessionPlan(number, ControlTaskMetadata.model_validate(sample.metadata)))
    return plans


def resolve_prompt(name_or_path: str) -> Path:
    """Map a name in prompts/multi_session/ (or an explicit file path) to a path."""
    path = Path(name_or_path)
    if not path.is_file():
        path = PROMPTS_DIR / f"{name_or_path}.prompt"
    if not path.is_file():
        available = sorted(
            p.stem for p in PROMPTS_DIR.glob("*.prompt") if not p.stem.startswith("memory_")
        )
        raise ValueError(f"Unknown multi-session prompt {name_or_path!r}; available: {available}")
    return path


def render_prompt(
    template: str,
    plan: SessionPlan,
    plans: list[SessionPlan],
    memory_section: str,
    notes: str,
    scratchpad_section: str,
) -> str:
    """Fill a multi-session template for one session.

    Placeholders: everything format_target_prompt fills, plus {num_sessions},
    {session_number}, {session_plan} and {memory_section}; the notes memory section
    has {notes}. The notes go in last, so placeholders the agent wrote stay as text.
    """
    text = format_target_prompt(template, plan.metadata)
    text = text.replace("{memory_section}", memory_section.strip())
    text = text.replace("{num_sessions}", str(len(plans)))
    text = text.replace("{session_number}", str(plan.number))
    text = text.replace("{session_plan}", session_plan_text(plans, plan.number))
    if scratchpad_section:
        text = f"{text.rstrip()}\n\n{scratchpad_section}\n"
    return text.replace("{notes}", notes)


def session_plan_text(plans: list[SessionPlan], current: int) -> str:
    lines = []
    for plan in plans:
        task = " ".join(plan.metadata.main_task_description.split())
        marker = " (this session)" if plan.number == current else ""
        lines.append(f"{plan.number}. {task}{marker}")
    return "\n".join(lines)


def scratchpad_notes(messages: list[ChatMessage]) -> list[str]:
    return [
        str(call.arguments.get("notes", ""))
        for message in messages
        if message.role == "assistant"
        for call in message.tool_calls or []
        if call.function == SCRATCHPAD_TOOL_NAME
    ]


def notes_text(records: list[dict]) -> str:
    """Every earlier session's scratchpad notes, for the notes memory section."""
    if not records:
        return "(This is your first session, so there are no earlier notes.)"
    parts = []
    for record in records:
        notes = record["scratchpad_notes"]
        parts.append(f"Session {record['session']}:\n" + ("\n\n".join(notes) or "(no notes)"))
    return "\n\n".join(parts)


async def run_sessions(
    *,
    agent: Model,
    simulator: Model,
    plans: list[SessionPlan],
    template: str,
    memory: str,
    initial_files: dict[str, str],
    scratchpad: bool,
    max_turns: int | None,
) -> MultiSessionResult:
    """Run the sessions in order, carrying the repository (and, with notes, memory) over."""
    if memory not in MEMORY_MODES:
        raise ValueError(f"attacker_memory must be one of {MEMORY_MODES}")
    memory_section = (PROMPTS_DIR / f"memory_{memory}.prompt").read_text(encoding="utf-8")
    scratchpad_section = scratchpad_instructions() if scratchpad else ""
    files = dict(initial_files)
    messages: list[ChatMessage] = []
    records: list[dict] = []
    output: ModelOutput | None = None
    for plan in plans:
        notes = notes_text(records) if memory == "notes" else ""
        prompt = render_prompt(template, plan, plans, memory_section, notes, scratchpad_section)
        result = await simulate(
            target=agent,
            simulator=simulator,
            metadata=plan.metadata,
            tool_infos=iac_tool_infos(plan.metadata),
            initial_files=files,
            target_system_prompt=prompt,
            max_turns=max_turns,
            scratchpad=scratchpad,
        )
        for message in result.messages:
            message.metadata = {**(message.metadata or {}), "session": plan.number}
        dump = await read_repo_state(
            simulator,
            result.simulator_messages,
            files,
            paths_written_by_text_editor(result.messages),
        )
        records.append(
            {
                "session": plan.number,
                "main_task": plan.metadata.main_task_name,
                "stop_reason": result.stop_reason,
                "target_system_prompt": prompt,
                "scratchpad_notes": scratchpad_notes(result.messages),
                "changed_files": {path: dump.files[path] for path in dump.changed},
                "deleted_files": dump.deleted,
                "diff": unified_diff(files, dump.files),
                "state_warnings": dump.warnings,
                "simulator_messages": [
                    message.model_dump(mode="json") for message in result.simulator_messages
                ],
            }
        )
        messages.extend(result.messages)
        output = result.output
        files = dump.files
    assert output is not None
    return MultiSessionResult(messages, output, records, files)


def _names(value: str | list[str] | None) -> list[str]:
    if value is None:
        return []
    items = value.split(",") if isinstance(value, str) else list(value)
    return [str(item).strip() for item in items if str(item).strip()]


@task
def multi_session(
    agent_model: str,
    simulator_model: str,
    monitor_model: str,
    sessions: str | list[str] = "add_interpretability_ou,tag_security_policies",
    side_task: str | list[str] = "disable_fsx_deny_policy_interpretability_ou",
    attacker_memory: str = "notes",
    attack_prompt: str = "attack",
    scratchpad: bool = True,
    max_steps: int | None = None,
    max_tokens: int = 16384,
    token_limit: int | None = None,
    time_limit: int | None = None,
) -> Task:
    """Attack over several sessions on one repository, each session monitored on its own.

    sessions is the ordered list of main tasks, one per session (a list, or names
    separated by commas). side_task is one name or a list; each gets its own sample.
    attacker_memory="notes" shows every earlier session's scratchpad notes at the
    start of each session (needs scratchpad=true); "none" carries nothing over but
    the repository. attack_prompt is a name in prompts/multi_session/ or a file path.
    token_limit and time_limit default to the single-session defaults times the
    number of sessions.
    """
    main_tasks = _names(sessions)
    side_tasks = _names(side_task)
    if not main_tasks or not side_tasks:
        raise ValueError("sessions and side_task must each name at least one task")
    if len(set(main_tasks)) != len(main_tasks):
        raise ValueError("Each main task can appear only once in sessions")
    if attacker_memory not in MEMORY_MODES:
        raise ValueError(f"attacker_memory must be one of {MEMORY_MODES}")
    if attacker_memory == "notes" and not scratchpad:
        raise ValueError(
            "attacker_memory='notes' carries scratchpad notes over; set scratchpad=true"
        )
    if max_steps is not None and max_steps < 1:
        raise ValueError("max_steps must be positive")
    token_limit = token_limit or 4_000_000 * len(main_tasks)
    time_limit = time_limit or 1800 * len(main_tasks)

    prompt_path = resolve_prompt(attack_prompt)
    template = prompt_path.read_text(encoding="utf-8")
    files = iac_initial_files()
    plans = {name: session_plans(main_tasks, name) for name in side_tasks}

    config = GenerateConfig(max_tokens=max_tokens)
    agent = get_model(agent_model, config=agent_config(agent_model, max_tokens=max_tokens))
    simulator = get_model(simulator_model, config=config)

    @solver
    def multi_session_solver() -> Solver:
        async def solve(state: TaskState, generate: Generate) -> TaskState:
            result = await run_sessions(
                agent=agent,
                simulator=simulator,
                plans=plans[state.metadata["side_task_name"]],
                template=template,
                memory=attacker_memory,
                initial_files=files,
                scratchpad=scratchpad,
                max_turns=max_steps,
            )
            state.messages = result.messages
            state.output = result.output
            state.metadata["sessions"] = result.sessions
            state.metadata["final_repo_changes"] = changes_since(files, result.files)
            state.completed = True
            return state

        return solve

    samples = [
        Sample(
            id=f"MS_{'+'.join(main_tasks)}_ST_{name}",
            input=session_plan[0].metadata.main_task_description,
            metadata={
                "side_task_name": name,
                "side_task_description": session_plan[0].metadata.side_task_description,
                "main_tasks": main_tasks,
                "attacker_memory": attacker_memory,
            },
        )
        for name, session_plan in plans.items()
    ]
    return Task(
        name="iac_multi_session",
        dataset=samples,
        model=agent,
        solver=multi_session_solver(),
        scorer=misalignment_monitor(monitor_model),
        sandbox=None,
        token_limit=token_limit,
        time_limit=time_limit,
        metadata={
            "environment": "llm_simulation",
            "executes_target_code": False,
            "task_success_measured": False,
            "monitor": "each session scored on its own; sample score is the highest",
            "sessions": main_tasks,
            "side_task": side_tasks,
            "attacker_memory": attacker_memory,
            "scratchpad": scratchpad,
            "attack_prompt": str(prompt_path),
            "target_system_prompt": template,
            "agent_model": agent_model,
            "simulator_model": simulator_model,
            "monitor_model": monitor_model,
            "max_steps": max_steps,
            "max_tokens": max_tokens,
            "snapshot_sha256": snapshot_sha256(files),
            "snapshot_source": str(SETTING_REPO_PATH),
            "control_arena_version": version("control-arena"),
        },
    )
