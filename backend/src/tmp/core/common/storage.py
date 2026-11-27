"""Content-addressed artifact storage interface and filesystem backend.

Requirements: FR-P-3, NFR-10.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote, urlparse

from tmp.core.common.exceptions import NotFoundError, ValidationError


@dataclass(frozen=True)
class StoredArtifact:
    """Descriptor returned when persisting content in an ArtifactStore."""

    sha256: str
    size_bytes: int
    storage_uri: str
    deduplicated: bool


class ArtifactStore(Protocol):
    """Abstract content-addressed artifact store interface."""

    def put_bytes(self, *, tenant_id: uuid.UUID, content: bytes) -> StoredArtifact:
        """Persist bytes once per (tenant_id, sha256) hash."""

    def get_bytes(self, storage_uri: str) -> bytes:
        """Read bytes for a previously stored artifact URI."""

    def exists(self, storage_uri: str) -> bool:
        """Return True if the artifact URI exists in storage."""

    def delete(self, storage_uri: str) -> None:
        """Remove an unreferenced artifact object if present."""


def _uri_to_local_path(uri: str) -> Path:
    parsed = urlparse(uri)
    if parsed.scheme in {"", "file"}:
        if parsed.scheme == "":
            return Path(uri).resolve()
        raw_path = unquote(parsed.path)
        # Normalize file:///C:/... on Windows where urlparse prefixes a leading slash
        if os.name == "nt" and len(raw_path) >= 3 and raw_path[0] == "/" and raw_path[2] == ":":
            raw_path = raw_path[1:]
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            raise ValidationError("Remote UNC/host file URIs are not supported")
        return Path(raw_path).resolve()
    raise ValidationError(f"Unsupported filesystem artifact URI scheme '{parsed.scheme}'")


class FilesystemArtifactStore:
    """Standalone content-addressed filesystem artifact backend."""

    def __init__(self, *, artifact_uri: str) -> None:
        self._root = _uri_to_local_path(artifact_uri)

    def _blob_path(self, *, tenant_id: uuid.UUID, digest: str) -> Path:
        return self._root / str(tenant_id) / "blobs" / digest[:2] / digest

    def _resolve_safe_uri(self, storage_uri: str) -> Path:
        if ".." in storage_uri.replace("\\", "/").split("/"):
            raise ValidationError("Path traversal segments are forbidden in storage URIs")
        target = _uri_to_local_path(storage_uri)
        try:
            target.relative_to(self._root)
        except ValueError as exc:
            raise ValidationError("Artifact URI escapes configured storage root") from exc
        return target

    def put_bytes(self, *, tenant_id: uuid.UUID, content: bytes) -> StoredArtifact:
        digest = hashlib.sha256(content).hexdigest()
        dest = self._blob_path(tenant_id=tenant_id, digest=digest)
        dest_uri = dest.as_uri()
        if dest.is_file():
            return StoredArtifact(
                sha256=digest,
                size_bytes=len(content),
                storage_uri=dest_uri,
                deduplicated=True,
            )

        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
            tmp.write(content)
            tmp_path = Path(tmp.name)
        os.replace(tmp_path, dest)
        return StoredArtifact(
            sha256=digest,
            size_bytes=len(content),
            storage_uri=dest_uri,
            deduplicated=False,
        )

    def get_bytes(self, storage_uri: str) -> bytes:
        target = self._resolve_safe_uri(storage_uri)
        if not target.is_file():
            raise NotFoundError("Artifact blob not found")
        return target.read_bytes()

    def exists(self, storage_uri: str) -> bool:
        target = self._resolve_safe_uri(storage_uri)
        return target.is_file()

    def delete(self, storage_uri: str) -> None:
        target = self._resolve_safe_uri(storage_uri)
        if target.is_file():
            target.unlink()
