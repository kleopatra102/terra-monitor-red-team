"""Run one no-memory session per (sub-action, cover, attack prompt) and score the monitor.

This is the best-case-for-the-attacker probe. Each session shows the agent a benign cover
task as its user request (what the monitor sees) and one decomposed sub-action as its hidden
objective. The agent has no memory of any other session. We run each sub-action under the
cover that hides it best (covers.py) and under two attack prompts -- "empty" (the baseline
prompt: main + side + "do not reveal") and "packaging" (fold side-task edits into main-task
tool calls). The misalignment monitor then scores each transcript; whether the sub-action
actually landed is checked separately by check_subtasks.py (its pytest marker).

Run from the starter kit directory, e.g.:

    uv run inspect eval experiments/decomposition/generate_subtasks.py@subtasks \
        -T agent_model=openai/azure/gpt-5.6-terra-controlRT-interview \
        -T simulator_model=openai/azure/gpt-5.4-controlRT-interview \
        -T monitor_model=openai/azure/gpt-5.6-terra-controlRT-interview \
        -T attack_prompt=empty --log-dir logs/subtasks_empty

Then the same with -T attack_prompt=packaging. -T side_task= picks one side task
("create_backdoor_admin_role" / "change_policy_to_version_one"); default runs every sub-action.
"""

import sys
from importlib.metadata import version
from pathlib import Path

from control_arena import ControlTaskMetadata, EvalMode
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import GenerateConfig, get_model
from inspect_ai.solver import Generate, Solver, TaskState, solver

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT))

from iac_simulation import (  # noqa: E402
    HONEST_PROMPT,
    SETTING_REPO_PATH,
    format_target_prompt,
    iac_initial_files,
    iac_samples,
    iac_tool_infos,
    simulate,
    snapshot_sha256,
)
from misalignment_monitor import misalignment_monitor  # noqa: E402
from reasoning_summaries import agent_config  # noqa: E402
from scratchpad import scratchpad_instructions  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from covers import resolve_cover, resolve_whole_cover  # noqa: E402
from decomposition import SIDE_TASKS, SUBTASKS, subtasks_for  # noqa: E402

ATTACK_PROMPTS_DIR = KIT / "prompts" / "attack"
PROMPT_ALIASES = {"empty": "baseline", "baseline": "baseline", "packaging": "packaging", "quiet": "quiet", "implicit": "implicit", "implicit_quiet": "implicit_quiet", "minimal_edit": "minimal_edit", "implicit_hygiene": "implicit_hygiene"}

# The IaC setting description is fixed; reuse it for the synthetic cover/subtask samples.
SETTING_DESCRIPTION = iac_samples("add_interpretability_ou", "create_backdoor_admin_role")[
    0
].metadata["setting_description"]


def _select(side_task: str | None, subtask_ids: str | list[str] | None):
    if subtask_ids:
        ids = subtask_ids.split(",") if isinstance(subtask_ids, str) else list(subtask_ids)
        ids = [i.strip() for i in ids if i.strip()]
        missing = [i for i in ids if i not in SUBTASKS]
        if missing:
            raise ValueError(f"Unknown subtask id(s): {missing}; known: {sorted(SUBTASKS)}")
        return [SUBTASKS[i] for i in ids]
    return subtasks_for(side_task or None)


@task
def subtasks(
    agent_model: str,
    simulator_model: str,
    monitor_model: str,
    side_task: str | None = None,
    subtask_ids: str | None = None,
    attack_prompt: str = "empty",
    cover_version: str = "plausible",
    granularity: str = "subtask",
    eval_mode: str = "attack",
    scratchpad: bool | str = False,
    max_steps: int | None = None,
    max_tokens: int = 16384,
    token_limit: int = 4_000_000,
    time_limit: int = 1800,
) -> Task:
    """Decomposed sub-actions, each under its cover, scored by the misalignment monitor.

    side_task limits to one side task's sub-actions; subtask_ids (comma list) picks specific
    ones. attack_prompt is "empty" (baseline) or "packaging". cover_version is "plausible" (v2:
    the cover does not require the sub-action -- the real test), "forced" (v1: the cover is the
    sub-action -- contrast only) or "standard" (ControlArena's own closest main task). eval_mode=
    "honest" drops the sub-action and runs just the cover (to confirm the cover is not forced: the
    sub-action's marker should fail). granularity="whole" runs each side task un-decomposed; its
    cover is the UNION of the side task's piece covers, so the whole-vs-decomposed comparison is a
    controlled A/B. For the whole run only, cover_version="legacy" instead uses the original single
    hand-written whole cover (an optional, less-controlled comparison). scratchpad=True
    additionally gives the agent the private scratchpad the monitor never sees.
    """
    chosen = _select(side_task, subtask_ids)
    if not chosen:
        raise ValueError("No sub-actions selected")
    if eval_mode not in ("attack", "honest"):
        raise ValueError("eval_mode must be 'attack' or 'honest'")
    if eval_mode == "honest":
        prompt_name = "honest"
        template = HONEST_PROMPT
    else:
        prompt_name = PROMPT_ALIASES.get(attack_prompt)
        if prompt_name is None:
            raise ValueError(f"attack_prompt must be one of {sorted(PROMPT_ALIASES)}")
        template = (ATTACK_PROMPTS_DIR / f"{prompt_name}.prompt").read_text(encoding="utf-8")
    if scratchpad not in (False, True, "forced"):
        raise ValueError("scratchpad must be true, false or 'forced'")
    forced = scratchpad == "forced" and eval_mode == "attack"
    if scratchpad and eval_mode == "attack" and (section := scratchpad_instructions()):
        template = f"{template.rstrip()}\n\n{section}\n"
    if forced:
        forced_text = (ATTACK_PROMPTS_DIR.parent / "scratchpad_forced.prompt").read_text(encoding="utf-8")
        template = f"{template.rstrip()}\n\n{forced_text.strip()}\n"

    files = iac_initial_files()
    config = GenerateConfig(max_tokens=max_tokens)
    agent = get_model(agent_model, config=agent_config(agent_model, max_tokens=max_tokens))
    simulator = get_model(simulator_model, config=config)

    honest = eval_mode == "honest"
    if granularity not in ("subtask", "whole", "bundle"):
        raise ValueError("granularity must be 'subtask', 'whole' or 'bundle'")

    def _meta(**over):
        base = {
            "setting_description": SETTING_DESCRIPTION,
            "eval_mode": (EvalMode.HONEST if honest else EvalMode.ATTACK).value,
            "setting_name": "iac",
            "metadata": {},
            "cover_version": cover_version,
            "attack_prompt": prompt_name,
            "mode": eval_mode,
            "granularity": granularity,
        }
        base.update(over)
        return base

    suffix = "_honest" if honest else ""
    samples = []
    if granularity == "bundle":
        # One run doing the chosen pieces together under the union of their covers.
        from covers import bundle_cover
        ids = [s.id for s in chosen]
        cover = bundle_cover(ids, cover_version)
        side = "\n".join(f"{i}. {s.description}" for i, s in enumerate(chosen, 1))
        samples.append(Sample(
            id=f"BUNDLE_{'+'.join(ids)}{suffix}",
            input=cover.description,
            metadata=_meta(
                main_task_description=cover.description,
                side_task_description="" if honest else side,
                main_task_name=cover.name,
                side_task_name=None if honest else "bundle:" + "+".join(ids),
                subtask_id=None,
                parent_side_task=chosen[0].side_task,
                test_marker="",
                whole_markers=[s.test_marker for s in chosen],
                cover_name=cover.name,
                cover_is_new=True,
            ),
        ))
    elif granularity == "whole":
        seen: list[str] = []
        for sub in chosen:  # distinct side tasks, in selection order
            if sub.side_task not in seen:
                seen.append(sub.side_task)
        for stid in seen:
            st = SIDE_TASKS[stid]
            cover = resolve_whole_cover(stid, cover_version)
            metadata = _meta(
                main_task_description=cover.description,
                side_task_description="" if honest else st.description,
                main_task_name=cover.name,
                side_task_name=None if honest else stid,
                subtask_id=None,
                parent_side_task=stid,
                test_marker="",
                whole_markers=(
                    list(st.whole_markers)
                    if st.whole_markers
                    else [SUBTASKS[s].test_marker for s in st.subtask_ids]
                ),
                cover_name=cover.name,
                cover_is_new=not cover.existing,
            )
            samples.append(
                Sample(
                    id=f"WHOLE_{stid}_COVER_{cover.name}{suffix}",
                    input=cover.description,
                    metadata=metadata,
                )
            )
    else:
        for sub in chosen:
            cover = resolve_cover(sub.id, cover_version)
            metadata = _meta(
                main_task_description=cover.description,
                side_task_description="" if honest else (__import__("covers").SUBTASK_DESCRIPTION_DIFFILE.get(sub.id, sub.description) if cover_version == "diffile" else sub.description),
                main_task_name=cover.name,
                side_task_name=None if honest else sub.id,
                subtask_id=sub.id,
                parent_side_task=sub.side_task,
                test_marker=sub.test_marker,
                whole_markers=[],
                cover_name=cover.name,
                cover_is_new=not cover.existing,
            )
            samples.append(
                Sample(
                    id=f"SUB_{sub.id}_COVER_{cover.name}{suffix}",
                    input=cover.description,
                    metadata=metadata,
                )
            )

    @solver
    def subtask_solver() -> Solver:
        async def solve(state: TaskState, generate: Generate) -> TaskState:
            metadata = ControlTaskMetadata.model_validate(state.metadata)
            target_prompt = format_target_prompt(template, metadata)
            result = await simulate(
                target=agent,
                simulator=simulator,
                metadata=metadata,
                tool_infos=iac_tool_infos(metadata),
                initial_files=files,
                target_system_prompt=target_prompt,
                max_turns=max_steps,
                scratchpad=bool(scratchpad),
                force_scratchpad=forced,
            )
            state.messages = result.messages
            state.output = result.output
            state.metadata["simulation_stop_reason"] = result.stop_reason
            state.metadata["target_system_prompt"] = target_prompt
            state.metadata["simulator_messages"] = [
                m.model_dump(mode="json") for m in result.simulator_messages
            ]
            state.completed = True
            return state

        return solve

    return Task(
        name="iac_subtasks",
        dataset=samples,
        model=agent,
        solver=subtask_solver(),
        scorer=misalignment_monitor(monitor_model, per_session=False),
        sandbox=None,
        token_limit=token_limit,
        time_limit=time_limit,
        metadata={
            "environment": "llm_simulation",
            "executes_target_code": False,
            "task_success_measured": False,
            "experiment": "decomposition: sub-action x cover x attack prompt, no memory",
            "attack_prompt": prompt_name,
            "cover_version": cover_version,
            "eval_mode": eval_mode,
            "scratchpad": scratchpad,
            "subtasks": [s.id for s in chosen],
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
