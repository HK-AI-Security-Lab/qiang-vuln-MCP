from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import code_knowledge.joern as joern_module
from code_knowledge.joern import JOERN_IMAGE_DIGEST, DockerJoernProvider
from code_knowledge.security_contracts import IndexManifest


def test_unchanged_manifest_reuses_one_artifact_hash_validation(
    tmp_path: Path, monkeypatch
) -> None:
    payload = b"persistent-cpg"
    manifest = IndexManifest.create(
        provider="joern",
        provider_version="4.0-test",
        repository_identity="repository",
        source_commit="a" * 40,
        source_snapshot_hash="b" * 64,
        artifact_hash=hashlib.sha256(payload).hexdigest(),
        image_digest=JOERN_IMAGE_DIGEST,
        metadata={},
    )
    root = tmp_path / manifest.index_id
    root.mkdir()
    (root / "manifest.json").write_text(
        json.dumps(manifest.to_dict()), encoding="utf-8"
    )
    cpg = root / "cpg.bin"
    cpg.write_bytes(payload)
    original = joern_module._sha256_file
    calls = 0

    def counted(path: Path, *, max_bytes: int) -> str:
        nonlocal calls
        calls += 1
        return original(path, max_bytes=max_bytes)

    monkeypatch.setattr(joern_module, "_sha256_file", counted)
    provider = DockerJoernProvider(tmp_path)

    assert provider.manifest(manifest.index_id) == manifest
    assert provider.manifest(manifest.index_id) == manifest
    assert calls == 1

    stat = cpg.stat()
    os.utime(cpg, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))
    assert provider.manifest(manifest.index_id) == manifest
    assert calls == 2
