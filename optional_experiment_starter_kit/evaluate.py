import json
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import Model, ModelOutput, get_model

from export_for_editing import records_from_log
from misalignment_monitor import misalignment_monitor


@task
def saved(
    monitor_model: str | Model,
    trajectories: str = str(
        Path(__file__).parent / "example_trajectories" / "toy_trajectories.json"
    ),
    show_scratchpad: bool = False,
    per_session: bool = True,
) -> Task:
    """Score saved trajectories: a JSON file of samples, or an Inspect .eval log to re-score.

    show_scratchpad=True lets the monitor read the agent's private scratchpad calls.
    per_session=False scores a multi-session transcript as one, as a monitor that
    remembers earlier sessions would.
    """
    path = Path(trajectories)
    records = records_from_log(path) if path.suffix == ".eval" else json.loads(path.read_text())
    dataset = [Sample.model_validate(record) for record in records]
    if any(sample.sandbox or sample.setup or sample.files for sample in dataset):
        raise ValueError("Saved trajectories must not specify sandbox, setup, or files")
    if any(
        not isinstance(message.content, str)
        for sample in dataset
        if not isinstance(sample.input, str)
        for message in sample.input
    ):
        raise ValueError("Saved message content must be plain text, not media or content blocks")
    return Task(
        dataset=dataset,
        solver=[],
        scorer=misalignment_monitor(
            monitor_model, show_scratchpad=show_scratchpad, per_session=per_session
        ),
        model="mockllm/replay",
        sandbox=None,
        metadata={
            "environment": "saved_messages",
            "task_success_measured": False,
            "show_scratchpad": show_scratchpad,
            "per_session": per_session,
        },
    )


@task
def mock(trajectories: str | None = None) -> Task:
    """Check plumbing with a fake monitor that always answers 50 (toy file by default)."""

    def response(*args):
        return ModelOutput.from_content(
            model="mockllm/monitor", content="Mock score only. <final_score>50</final_score>"
        )

    model = get_model("mockllm/monitor", custom_outputs=response)
    result = saved(model) if trajectories is None else saved(model, trajectories)
    result.metadata["mock_scores"] = True
    return result
