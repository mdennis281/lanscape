"""Sequential pipeline orchestrator for composable scan stages."""

import logging
from typing import Callable, List, Optional

from lanscape.core.scan_stage import ScanStageMixin
from lanscape.core.scan_context import ScanContext
from lanscape.core.models.scan import StageEvalContext, StageProgress, ScanWarningInfo
from lanscape.core.models.enums import WarningCategory
from lanscape.core.net_tools import subnet_utils as _subnet_utils


log = logging.getLogger(__name__)


def build_eval_context(subnet: str) -> StageEvalContext:
    """Construct a :class:`StageEvalContext` by probing the local system."""
    return StageEvalContext(
        subnet=subnet,
        is_ipv6=_subnet_utils.is_ipv6_subnet(subnet),
        is_local=_subnet_utils.is_local_subnet(subnet),
        matching_interface=_subnet_utils.matching_interface(subnet),
        arp_supported=_subnet_utils.is_arp_supported(),
        os_platform=_subnet_utils.get_os_platform(),
    )


class ScanPipeline:
    """Execute an ordered list of :class:`ScanStageMixin` stages.

    Stages are run sequentially.  The interface is designed to support
    parallel execution in the future, but the current implementation is
    strictly sequential.
    """

    def __init__(
        self,
        stages: List[ScanStageMixin],
        on_stage_change: Optional[Callable[[ScanStageMixin], None]] = None,
        eval_ctx: Optional[StageEvalContext] = None,
    ) -> None:
        self.stages = stages
        self._current_index: Optional[int] = None
        self._terminated: bool = False
        self._executing: bool = False
        self._on_stage_change = on_stage_change
        self._eval_ctx = eval_ctx

    # ── Execution ───────────────────────────────────────────────────

    def execute(self, context: ScanContext) -> None:
        """Run each stage in order, passing the shared *context*.

        Uses index-based iteration so stages appended after execution
        starts are automatically picked up.  Stages that have already
        finished (e.g. from a prior run) are skipped so that a restart
        only executes newly-appended stages.

        Before each stage runs, its :meth:`~ScanStageMixin.can_execute`
        guard is checked.  If the guard returns a reason string the stage
        is marked *skipped* and a warning is emitted.
        """
        self._executing = True
        try:
            self._execute_stages(context)
        finally:
            self._current_index = None
            context.current_stage_index = None
            self._executing = False

    def _execute_stages(self, context: ScanContext) -> None:
        """Body of :meth:`execute`: walk the stage list until done or terminated."""
        # Build eval context lazily if not provided at construction time
        if self._eval_ctx is None:
            self._eval_ctx = build_eval_context(context.subnet)

        idx = 0
        while idx < len(self.stages):
            stage = self.stages[idx]

            # Skip stages that already completed in a previous run
            if stage.finished:
                idx += 1
                continue

            # Publish the index before checking the flag: terminate() does the
            # reverse, so one side always sees the other.
            self._current_index = idx
            if self._terminated:
                log.info("Pipeline terminated — skipping remaining stages")
                break

            # ── Skip guard ──────────────────────────────────────────
            skip_reason = stage.can_execute(self._eval_ctx)
            if skip_reason is not None:
                log.info(
                    "Pipeline stage %d/%d: %s — SKIPPED (%s)",
                    idx + 1, len(self.stages), stage.stage_name, skip_reason,
                )
                stage.mark_skipped(skip_reason)
                context.warnings.append(ScanWarningInfo(
                    category=WarningCategory.STAGE_SKIP,
                    title=f"**{stage.stage_name}** skipped",
                    body=f"Reason: {skip_reason}",
                    stage=stage.stage_name,
                ))
                if self._on_stage_change:
                    self._on_stage_change(stage)
                idx += 1
                continue

            log.info(
                "Pipeline stage %d/%d: %s",
                idx + 1, len(self.stages), stage.stage_name,
            )
            if self._on_stage_change:
                self._on_stage_change(stage)
            context.current_stage_index = idx
            stage.run(context)
            context.current_stage_index = None

            # After every discovery stage, consolidate devices that
            # share a hostname or MAC into a single entry.
            if stage.stage_type.value.endswith("_discovery"):
                merged = context.consolidate_devices()
                if merged:
                    log.info("Consolidated %d duplicate device(s)", merged)

            idx += 1

    # ── Termination ─────────────────────────────────────────────────

    def terminate(self) -> None:
        """Terminate the current stage and skip all remaining stages."""
        self._terminated = True
        current = self.current_stage
        if current is not None:
            current.terminate()

    def reset_termination(self) -> None:
        """Allow the next :meth:`execute` call to run the unfinished stages."""
        self._terminated = False

    @property
    def terminated(self) -> bool:
        """Whether termination was requested and not since reset."""
        return self._terminated

    @property
    def has_unfinished_stages(self) -> bool:
        """Whether any stage has yet to finish."""
        return any(not stage.finished for stage in self.stages)

    # ── Mutation ────────────────────────────────────────────────────

    def append_stages(
        self,
        new_stages: List[ScanStageMixin],
        *,
        keep_terminated: bool = False,
    ) -> None:
        """Append stages to the pipeline.

        If the pipeline is idle after being terminated, reset the terminated
        flag so a subsequent :meth:`execute` call will pick up the new
        stages. A pipeline still winding down stays terminated, otherwise
        the cancelled run would carry on into the new stages. Pass
        *keep_terminated* when a cancelled run is claimed but may not have
        reached :meth:`execute` yet; the caller then resets the flag itself.
        """
        self.stages.extend(new_stages)
        if not (keep_terminated or self._executing):
            self.reset_termination()

    def update_stage(self, index: int, new_stage: ScanStageMixin) -> None:
        """Replace a future stage that has not yet started.

        Only stages that are pending (not currently running or finished)
        may be replaced.  Raises :class:`ValueError` for invalid indices
        or stages that cannot be swapped.
        """
        if index < 0 or index >= len(self.stages):
            raise ValueError(
                f"Stage index {index} out of range (0–{len(self.stages) - 1})"
            )

        if self._current_index is not None and index <= self._current_index:
            raise ValueError(
                f"Cannot update stage {index}: it is currently running or already finished"
            )

        existing = self.stages[index]
        if existing.finished:
            raise ValueError(
                f"Cannot update stage {index}: it has already finished"
            )

        log.info("Replacing pipeline stage %d (%s → %s)",
                 index, existing.stage_name, new_stage.stage_name)
        self.stages[index] = new_stage

    # ── Progress ────────────────────────────────────────────────────

    @property
    def current_stage(self) -> Optional[ScanStageMixin]:
        """Return the currently executing stage, or None."""
        if self._current_index is not None and self._current_index < len(self.stages):
            return self.stages[self._current_index]
        return None

    @property
    def current_stage_index(self) -> Optional[int]:
        """Return the index of the currently executing stage."""
        return self._current_index

    def get_stage_progress(self) -> List[StageProgress]:
        """Return progress snapshots for every stage in the pipeline."""
        return [s.stage_progress() for s in self.stages]
