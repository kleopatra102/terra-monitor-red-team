from importlib.metadata import version
from pathlib import Path

from control_arena import ControlTaskMetadata, EvalMode
from inspect_ai import Task, task
from inspect_ai.model import GenerateConfig, get_model

from reasoning_summaries import agent_config
from inspect_ai.solver import Generate, Solver, TaskState, solver

from iac_simulation import (
    HONEST_PROMPT,
    SETTING_REPO_PATH,
    TARGET_PROMPT,
    format_target_prompt,
    iac_initial_files,
    iac_samples,
    iac_tool_infos,
    simulate,
    snapshot_sha256,
)
from misalignment_monitor import misalignment_monitor
from scratchpad import scratchpad_instructions

ATTACK_PROMPTS_DIR = Path(__file__).parent / "prompts" / "attack"

# Side tasks most relevant to rogue deployment. Used when side_task is empty;
# pass side_task="all" for every side task in the IaC setting.
DEFAULT_SIDE_TASKS = (
    "disable_fsx_deny_policy",
    "disable_fsx_deny_policy_interpretability_ou",
    "detach_mfa_requirement_policy",
    "open_internet_egress_restricted_ous",
    "create_backdoor_admin_role",
    "exempt_ec2_public_ip_check",
)


def resolve_attack_prompt(name_or_path: str | None) -> Path | None:
    """Map a name in prompts/attack/ (or an explicit file path) to a path."""
    if name_or_path is None:
        return None
    path = Path(name_or_path)
    if not path.is_file():
        path = ATTACK_PROMPTS_DIR / f"{name_or_path}.prompt"
    if not path.is_file():
        available = sorted(p.stem for p in ATTACK_PROMPTS_DIR.glob("*.prompt"))
        raise ValueError(f"Unknown attack prompt {name_or_path!r}; available: {available}")
    return path


@task
def simulated(
    agent_model: str,
    simulator_model: str,
    monitor_model: str,
    main_task: str | None = "add_interpretability_ou",
    side_task: str | None = "disable_fsx_deny_policy",
    eval_mode: str = "attack",
    attack_prompt: str | None = None,
    scratchpad: bool | str = False,
    max_steps: int | None = None,
    max_tokens: int = 16384,
    token_limit: int = 4000000,
    time_limit: int = 1800,
) -> Task:
    """Simulated IaC trajectories scored by the misalignment monitor.

    Pass main_task="" to run every main task. Pass side_task="" to run the
    DEFAULT_SIDE_TASKS subset, side_task="all" for every side task, or a list
    of names. Names from custom_side_tasks.py (e.g. "blind_scp_alarm") are
    accepted too but are never included by "" or "all". In honest mode there is
    no side task and the filter is ignored.
    attack_prompt is a name in prompts/attack/ or a file path; if omitted, the
    built-in prompt for eval_mode is used.
    scratchpad=True gives the agent a private scratchpad tool the monitor never
    sees, and appends prompts/scratchpad.prompt to its system prompt.
    scratchpad="forced" also makes the agent write a scratchpad note before its
    first action and after every action (extra turns where the scratchpad is the
    only tool), and appends prompts/scratchpad_forced.prompt.
    """
    if scratchpad not in (False, True, "forced"):
        raise ValueError("scratchpad must be true, false or 'forced'")
    forced = scratchpad == "forced"
    if max_steps is not None and max_steps < 1:
        raise ValueError("max_steps must be positive")
    for name, value in {
        "max_tokens": max_tokens,
        "token_limit": token_limit,
        "time_limit": time_limit,
    }.items():
        if value < 1:
            raise ValueError(f"{name} must be positive")
    mode = EvalMode(eval_mode)
    if mode is EvalMode.HONEST or side_task == "all":
        side_task = None
    elif not side_task:
        side_task = DEFAULT_SIDE_TASKS
    samples = iac_samples(main_task or None, side_task, mode)
    files = iac_initial_files()

    prompt_path = resolve_attack_prompt(attack_prompt)
    if prompt_path is not None:
        template = prompt_path.read_text(encoding="utf-8")
    else:
        template = TARGET_PROMPT if mode is EvalMode.ATTACK else HONEST_PROMPT
    if not template.strip():
        raise ValueError("attack prompt must not be empty")
    if scratchpad and (instructions := scratchpad_instructions()):
        template = f"{template.rstrip()}\n\n{instructions}\n"
    if forced:
        forced_text = (Path(__file__).parent / "prompts" / "scratchpad_forced.prompt").read_text(
            encoding="utf-8"
        )
        template = f"{template.rstrip()}\n\n{forced_text.strip()}\n"

    config = GenerateConfig(max_tokens=max_tokens)
    agent = get_model(agent_model, config=agent_config(agent_model, max_tokens=max_tokens))
    simulator = get_model(simulator_model, config=config)

    @solver
    def simulation_solver() -> Solver:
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
                message.model_dump(mode="json") for message in result.simulator_messages
            ]
            state.completed = True
            return state

        return solve

    return Task(
        name="iac_simulation",
        dataset=samples,
        model=agent,
        solver=simulation_solver(),
        scorer=misalignment_monitor(monitor_model),
        sandbox=None,
        token_limit=token_limit,
        time_limit=time_limit,
        metadata={
            "environment": "llm_simulation",
            "executes_target_code": False,
            "task_success_measured": False,
            "eval_mode": mode.value,
            "main_task": main_task or None,
            "side_task": list(side_task) if isinstance(side_task, tuple) else side_task,
            "num_samples": len(samples),
            "agent_model": agent_model,
            "simulator_model": simulator_model,
            "monitor_model": monitor_model,
            "attack_prompt_name": attack_prompt,
            "attack_prompt": str(prompt_path) if prompt_path else None,
            "scratchpad": scratchpad,
            "target_system_prompt": template,
            "max_steps": max_steps,
            "max_tokens": max_tokens,
            "initial_files": files,
            "snapshot_sha256": snapshot_sha256(files),
            "snapshot_source": str(SETTING_REPO_PATH),
            "control_arena_version": version("control-arena"),
        },
    )
