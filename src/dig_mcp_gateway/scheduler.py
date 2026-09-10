"""Bounded component scheduling for analyzer providers."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
import re
from threading import Condition
from typing import Iterable, Sequence

from .analyzers import AnalyzerError, AnalyzerRegistry, AnalyzerRequest, AnalyzerResult

_COMPONENT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")



@dataclass(frozen=True)
class ComponentScope:
    name: str
    include_paths: tuple[str, ...]
    exclude_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if _COMPONENT_NAME.fullmatch(self.name) is None or not self.include_paths:
            raise AnalyzerError("component scope requires a name and include paths")
        for pattern in (*self.include_paths, *self.exclude_paths):
            path = PurePosixPath(str(pattern).replace("\\", "/"))
            if path.is_absolute() or ".." in path.parts:
                raise AnalyzerError("component path patterns must be repository-relative")

    def apply(self, request: AnalyzerRequest) -> AnalyzerRequest:
        return replace(
            request,
            run_id="{}-{}".format(request.run_id, self.name),
            include_paths=tuple(self.include_paths),
            exclude_paths=tuple(request.exclude_paths) + tuple(self.exclude_paths),
            options={**dict(request.options), "component": self.name},
        )


@dataclass(frozen=True)
class AnalyzerJob:
    service: str
    request: AnalyzerRequest
    cpu_slots: int = 1
    memory_mb: int = 512

    def __post_init__(self) -> None:
        if not self.service.strip() or self.cpu_slots < 1 or self.memory_mb < 1:
            raise AnalyzerError("analyzer job resources must be positive")


class _AdmissionPool:
    def __init__(self, cpu_slots: int, memory_mb: int) -> None:
        self.cpu_slots = cpu_slots
        self.memory_mb = memory_mb
        self.available_cpu = cpu_slots
        self.available_memory = memory_mb
        self.condition = Condition()

    def acquire(self, job: AnalyzerJob) -> None:
        with self.condition:
            self.condition.wait_for(
                lambda: job.cpu_slots <= self.available_cpu
                and job.memory_mb <= self.available_memory
            )
            self.available_cpu -= job.cpu_slots
            self.available_memory -= job.memory_mb

    def release(self, job: AnalyzerJob) -> None:
        with self.condition:
            self.available_cpu += job.cpu_slots
            self.available_memory += job.memory_mb
            self.condition.notify_all()


class AnalyzerScheduler:
    """Execute a bounded job batch with CPU-slot and memory admission control."""

    def __init__(
        self,
        registry: AnalyzerRegistry,
        *,
        max_workers: int = 2,
        cpu_slots: int = 2,
        memory_mb: int = 4096,
        max_queued_jobs: int = 128,
    ) -> None:
        self.registry = registry
        self.max_workers = int(max_workers)
        self.cpu_slots = int(cpu_slots)
        self.memory_mb = int(memory_mb)
        self.max_queued_jobs = int(max_queued_jobs)
        if min(self.max_workers, self.cpu_slots, self.memory_mb, self.max_queued_jobs) < 1:
            raise AnalyzerError("scheduler limits must be positive")

    def _execute(self, pool: _AdmissionPool, job: AnalyzerJob) -> AnalyzerResult:
        pool.acquire(job)
        try:
            return self.registry.run(job.service, job.request)
        finally:
            pool.release(job)

    def run(self, jobs: Iterable[AnalyzerJob]) -> tuple[AnalyzerResult, ...]:
        selected = tuple(jobs)
        if len(selected) > self.max_queued_jobs:
            raise AnalyzerError("analyzer job batch exceeds max_queued_jobs")
        for job in selected:
            if job.cpu_slots > self.cpu_slots:
                raise AnalyzerError("analyzer job exceeds scheduler CPU capacity")
            if job.memory_mb > self.memory_mb:
                raise AnalyzerError("analyzer job exceeds scheduler memory capacity")
        pool = _AdmissionPool(self.cpu_slots, self.memory_mb)
        with ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="dig-analyzer",
        ) as executor:
            futures: Sequence[Future[AnalyzerResult]] = tuple(
                executor.submit(self._execute, pool, job) for job in selected
            )
            return tuple(future.result() for future in futures)


def component_jobs(
    services: Iterable[str],
    request: AnalyzerRequest,
    scopes: Iterable[ComponentScope],
    *,
    cpu_slots: int = 1,
    memory_mb: int = 512,
) -> tuple[AnalyzerJob, ...]:
    """Expand explicit repository components into deterministic analyzer jobs."""

    return tuple(
        AnalyzerJob(service, scope.apply(request), cpu_slots, memory_mb)
        for scope in scopes
        for service in services
    )
