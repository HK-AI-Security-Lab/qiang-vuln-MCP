"""Strict, symlink-aware source reads for agent-visible repositories."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Literal


FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class SourceRootViolation(ValueError):
    """Raised when a source path is outside the configured repository root."""


class SourceBudgetExceeded(ValueError):
    """Raised when a source snapshot or source read exceeds its configured budget."""


class SourceSnapshotMismatch(ValueError):
    """Raised when an immutable source snapshot changes after it is loaded."""


def is_unsafe_link(path: Path, metadata: object | None = None) -> bool:
    """Treat POSIX symlinks and Windows reparse points as unsafe indirections."""
    try:
        if Path(path).is_symlink():
            return True
        details = metadata if metadata is not None else Path(path).lstat()
    except OSError:
        return False
    return bool(getattr(details, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


@dataclass(frozen=True)
class SourceSnapshotEntry:
    path: str
    content_hash: str
    size: int


@dataclass(frozen=True)
class SourceSnapshotOmission:
    """An intentionally excluded path in a parser-safe source copy."""

    path: str
    reason: str


@dataclass(frozen=True)
class SourceSnapshot:
    """Bounded file manifest used to avoid re-reading a visible source tree."""

    root: Path
    entries: tuple[SourceSnapshotEntry, ...]
    content_hash: str
    omissions: tuple[SourceSnapshotOmission, ...] = ()

    def _entry(self, relative_path: str) -> SourceSnapshotEntry:
        for entry in self.entries:
            if entry.path == relative_path:
                return entry
        raise SourceSnapshotMismatch("source path is not part of the loaded snapshot")

    def contains(self, relative_path: str) -> bool:
        """Return whether a relative file belonged to this immutable snapshot."""
        return any(entry.path == relative_path for entry in self.entries)

    def verify_metadata(self) -> None:
        """Rehash all known source files to detect any snapshot mutation."""
        for entry in self.entries:
            content = self._read_entry_bytes(entry)
            if len(content) != entry.size or sha256(content).hexdigest() != entry.content_hash:
                raise SourceSnapshotMismatch("source snapshot changed after loading")

    def _read_entry_bytes(self, entry: SourceSnapshotEntry) -> bytes:
        candidate = self.root / entry.path
        try:
            if is_unsafe_link(candidate) or not candidate.is_file():
                raise SourceSnapshotMismatch("source snapshot file is unavailable")
            with candidate.open("rb") as handle:
                content = handle.read(entry.size + 1)
        except OSError as exc:
            raise SourceSnapshotMismatch("source snapshot file is unavailable") from exc
        if len(content) > entry.size:
            raise SourceSnapshotMismatch("source snapshot changed after loading")
        return content

    def read_bytes(self, relative_path: str, *, max_file_bytes: int) -> bytes:
        entry = self._entry(relative_path)
        if entry.size > max_file_bytes:
            raise SourceBudgetExceeded("source file exceeds the configured size limit")
        content = self._read_entry_bytes(entry)
        if sha256(content).hexdigest() != entry.content_hash:
            raise SourceSnapshotMismatch("source snapshot changed after loading")
        return content

    def read_text(self, relative_path: str, *, max_file_bytes: int) -> str:
        candidate = resolve_source_path(self.root, relative_path)
        relative = candidate.relative_to(self.root).as_posix()
        if is_unsafe_link(self.root / relative):
            raise SourceSnapshotMismatch("source snapshot file is unavailable")
        self._entry(relative)
        self.verify_metadata()
        content = self.read_bytes(relative, max_file_bytes=max_file_bytes)
        try:
            return content.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeDecodeError as exc:
            raise SourceRootViolation("source file is not UTF-8 text") from exc


def resolve_source_path(repository_root: Path, relative_path: str) -> Path:
    """Resolve a relative source path and reject every route outside ``repository_root``."""

    if not isinstance(relative_path, str) or not relative_path.strip():
        raise SourceRootViolation("source path must be a non-empty relative path")
    requested = Path(relative_path)
    if requested.is_absolute() or ".." in requested.parts:
        raise SourceRootViolation("source path must be relative and must not contain '..'")

    try:
        root = Path(repository_root).resolve(strict=True)
        if is_unsafe_link(root / requested):
            raise SourceRootViolation("source path is an unsafe link")
        candidate = (root / requested).resolve(strict=True)
    except OSError as exc:
        raise SourceRootViolation("source path cannot be resolved") from exc

    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise SourceRootViolation("source path escapes the configured root") from exc
    if not candidate.is_file():
        raise SourceRootViolation("source path is not a regular file")
    return candidate


def read_source_file(
    repository_root: Path, relative_path: str, *, max_file_bytes: int | None = None
) -> str:
    """Read UTF-8 source text after resolving it under the repository root."""

    try:
        source = resolve_source_path(repository_root, relative_path)
        if max_file_bytes is not None and source.stat().st_size > max_file_bytes:
            raise SourceBudgetExceeded("source file exceeds the configured size limit")
        return source.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise SourceRootViolation("source file is not UTF-8 text") from exc


def _iter_directory_entries(directory: Path):
    """Yield directory entries without materializing an unbounded fanout."""
    try:
        with os.scandir(directory) as scan:
            yield from scan
    except OSError as exc:
        raise SourceRootViolation("source snapshot directory cannot be read") from exc


def capture_source_snapshot(
    repository_root: Path,
    *,
    max_file_bytes: int | None = None,
    max_visible_files: int | None = None,
    max_tree_bytes: int | None = None,
    max_directories: int | None = None,
    max_depth: int | None = None,
    symlink_policy: Literal["reject", "omit"] = "reject",
) -> SourceSnapshot:
    """Capture a symlink-free, bounded immutable source manifest."""
    if symlink_policy not in {"reject", "omit"}:
        raise ValueError("symlink_policy must be reject or omit")
    if max_directories is not None and max_directories < 1:
        raise ValueError("max_directories must be positive or None")
    if max_depth is not None and max_depth < 0:
        raise ValueError("max_depth must be non-negative or None")
    try:
        root = Path(repository_root).resolve(strict=True)
    except OSError as exc:
        raise SourceRootViolation("source root cannot be resolved") from exc
    entries: list[SourceSnapshotEntry] = []
    omissions: list[SourceSnapshotOmission] = []
    tree_size = 0
    pending_directories = [root]
    directory_count = 1
    while pending_directories:
        directory = pending_directories.pop()
        for item in _iter_directory_entries(directory):
            candidate = Path(item.path)
            try:
                relative = candidate.relative_to(root)
            except ValueError as exc:
                raise SourceRootViolation("source snapshot escapes the configured root") from exc
            relative_path = relative.as_posix()
            if max_depth is not None and len(relative.parts) > max_depth:
                raise SourceBudgetExceeded("visible source tree depth limit exceeded")
            if relative.parts and relative.parts[0] == ".git":
                if len(relative.parts) == 1:
                    omissions.append(SourceSnapshotOmission(relative_path, "git_metadata"))
                continue
            try:
                metadata = item.stat(follow_symlinks=False)
            except OSError as exc:
                raise SourceRootViolation("source snapshot file cannot be read") from exc
            if is_unsafe_link(candidate, metadata):
                if symlink_policy == "reject":
                    raise SourceRootViolation("source snapshot contains an unsafe link")
                omissions.append(
                    SourceSnapshotOmission(
                        relative_path,
                        "reparse_point" if getattr(metadata, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT else "symlink",
                    )
                )
                continue
            try:
                if item.is_dir(follow_symlinks=False):
                    if max_directories is not None and directory_count >= max_directories:
                        raise SourceBudgetExceeded("visible source directory count limit exceeded")
                    directory_count += 1
                    pending_directories.append(candidate)
                    continue
                if not item.is_file(follow_symlinks=False):
                    continue
            except OSError as exc:
                raise SourceRootViolation("source snapshot file cannot be read") from exc
            if max_file_bytes is not None and metadata.st_size > max_file_bytes:
                raise SourceBudgetExceeded("visible source file limit exceeded")
            if max_visible_files is not None and len(entries) >= max_visible_files:
                raise SourceBudgetExceeded("visible source file count limit exceeded")
            tree_size += metadata.st_size
            if max_tree_bytes is not None and tree_size > max_tree_bytes:
                raise SourceBudgetExceeded("visible source tree size limit exceeded")
            try:
                with candidate.open("rb") as handle:
                    content = handle.read(metadata.st_size + 1)
            except OSError as exc:
                raise SourceRootViolation("source snapshot file cannot be read") from exc
            if len(content) != metadata.st_size:
                raise SourceSnapshotMismatch("source snapshot changed while loading")
            entries.append(
                SourceSnapshotEntry(
                    path=relative_path,
                    content_hash=sha256(content).hexdigest(),
                    size=metadata.st_size,
                )
            )
    entries.sort(key=lambda entry: entry.path)
    canonical_entries = [
        {"path": entry.path, "content_hash": entry.content_hash} for entry in entries
    ]
    return SourceSnapshot(
        root=root,
        entries=tuple(entries),
        content_hash=sha256(
            json.dumps(
                canonical_entries,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest(),
        omissions=tuple(sorted(omissions, key=lambda omission: (omission.path, omission.reason))),
    )


def source_snapshot_hash(repository_root: Path) -> str:
    """Return a stable hash of regular source files rooted at ``repository_root``."""
    return capture_source_snapshot(repository_root).content_hash


def repository_identity(repository_root: Path) -> str:
    """Return a location-bound identifier for one verified repository root."""
    try:
        root = Path(repository_root).resolve(strict=True)
    except OSError as exc:
        raise SourceRootViolation("repository root cannot be resolved") from exc
    return sha256(str(root).encode("utf-8")).hexdigest()
