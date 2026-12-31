"""Worker-side file operations with strict per-workspace path confinement.

This module is deliberately transport-agnostic. The authenticated coordinator must
supply an explicitly granted workspace root and operation; this module never
accepts an arbitrary root from an untrusted request.
"""
from __future__ import annotations

import difflib
import os
import tempfile
from pathlib import Path
from typing import Iterable

MAX_READ_BYTES = 2 * 1024 * 1024
MAX_WRITE_BYTES = 2 * 1024 * 1024
MAX_TREE_ENTRIES = 500
MAX_SEARCH_RESULTS = 200
MAX_DEPTH = 8


class FileOperationError(PermissionError):
    pass


def _root_path(root: str | Path) -> Path:
    path = Path(root).expanduser().resolve(strict=True)
    if not path.is_dir():
        raise FileOperationError("Granted workspace root is not a directory.")
    return path


def resolve_workspace_path(root: str | Path, relative_path: str, *, must_exist: bool = False) -> Path:
    """Resolve a relative path inside one granted root, rejecting traversal and symlinks."""
    base = _root_path(root)
    raw = str(relative_path or "").strip()
    if not raw or Path(raw).is_absolute() or Path(raw).drive or Path(raw).root or "\x00" in raw:
        raise FileOperationError("A non-empty relative workspace path is required.")
    candidate = Path(raw)
    if any(part in ("..", "") for part in candidate.parts):
        raise FileOperationError("Parent traversal is not allowed.")
    current = base
    for part in candidate.parts:
        if part in (".",):
            continue
        current = current / part
        if current.is_symlink():
            raise FileOperationError("Symlinks are not allowed in remote workspace paths.")
    resolved = current.resolve(strict=must_exist)
    if resolved != base and base not in resolved.parents:
        raise FileOperationError("Path escapes the granted workspace.")
    return resolved


def list_tree(root: str | Path, relative_path: str = ".", max_depth: int = 4,
              max_entries: int = 200) -> dict:
    base = _root_path(root)
    target = base if relative_path in ("", ".") else resolve_workspace_path(base, relative_path, must_exist=True)
    if not target.is_dir():
        raise NotADirectoryError(relative_path)
    depth_limit = max(0, min(int(max_depth), MAX_DEPTH))
    entry_limit = max(1, min(int(max_entries), MAX_TREE_ENTRIES))
    entries = []
    truncated = False

    def walk(folder: Path, depth: int):
        nonlocal truncated
        if depth > depth_limit:
            return
        try:
            children = sorted(folder.iterdir(), key=lambda item: (not item.is_dir(), item.name.casefold()))
        except OSError:
            return
        for item in children:
            if item.name.startswith(".") or item.is_symlink():
                continue
            if len(entries) >= entry_limit:
                truncated = True
                return
            try:
                stat = item.stat()
            except OSError:
                continue
            entries.append({
                "path": item.relative_to(base).as_posix(),
                "name": item.name,
                "type": "directory" if item.is_dir() else "file",
                "size_bytes": int(stat.st_size) if item.is_file() else None,
            })
            if item.is_dir() and depth < depth_limit:
                walk(item, depth + 1)
            if truncated:
                return

    walk(target, 0)
    return {"root": str(base), "path": "." if target == base else target.relative_to(base).as_posix(),
            "entries": entries, "truncated": truncated}


def search_workspace(root: str | Path, relative_path: str, query: str,
                     mode: str = "name", max_results: int = 100) -> dict:
    if not query:
        raise ValueError("query cannot be empty")
    if mode not in ("name", "content"):
        raise ValueError("mode must be name or content")
    base = _root_path(root)
    target = base if relative_path in ("", ".") else resolve_workspace_path(base, relative_path, must_exist=True)
    if not target.is_dir():
        raise NotADirectoryError(relative_path)
    limit = max(1, min(int(max_results), MAX_SEARCH_RESULTS))
    needle = query.casefold()
    results = []
    for folder, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = [name for name in dirs if not name.startswith(".") and not (Path(folder) / name).is_symlink()]
        for name in files:
            path = Path(folder) / name
            if name.startswith(".") or path.is_symlink():
                continue
            rel = path.relative_to(base).as_posix()
            if mode == "name":
                if needle in name.casefold():
                    results.append({"path": rel, "match": "name"})
            else:
                try:
                    if path.stat().st_size > MAX_READ_BYTES:
                        continue
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for line_no, line in enumerate(text.splitlines(), 1):
                    if needle in line.casefold():
                        results.append({"path": rel, "line": line_no, "text": line[:500]})
                        if len(results) >= limit:
                            break
            if len(results) >= limit:
                break
        if len(results) >= limit:
            break
    return {"results": results, "truncated": len(results) >= limit}


def read_workspace_file(root: str | Path, relative_path: str) -> dict:
    target = resolve_workspace_path(root, relative_path, must_exist=True)
    if not target.is_file():
        raise FileOperationError("Requested path is not a regular file.")
    size = target.stat().st_size
    if size > MAX_READ_BYTES:
        raise FileOperationError(f"File exceeds the {MAX_READ_BYTES}-byte read limit.")
    raw = target.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FileOperationError("Only UTF-8 text files can be read by this operation.") from exc
    return {"path": Path(relative_path).as_posix(), "content": text, "bytes": len(raw)}


def write_workspace_file(root: str | Path, relative_path: str, content: str) -> dict:
    target = resolve_workspace_path(root, relative_path)
    raw = str(content).encode("utf-8")
    if len(raw) > MAX_WRITE_BYTES:
        raise FileOperationError(f"Content exceeds the {MAX_WRITE_BYTES}-byte write limit.")
    target.parent.mkdir(parents=True, exist_ok=True)
    # Re-resolve after parent creation to catch a symlink introduced in the path.
    target = resolve_workspace_path(root, relative_path)
    fd, temp_name = tempfile.mkstemp(prefix=".robist-write-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
    return {"path": Path(relative_path).as_posix(), "bytes": len(raw), "status": "written"}


def edit_workspace_file(root: str | Path, relative_path: str, old_text: str, new_text: str) -> dict:
    if not old_text:
        raise ValueError("old_text cannot be empty")
    current = read_workspace_file(root, relative_path)["content"]
    if old_text not in current:
        raise ValueError("old_text not found in file")
    updated = current.replace(old_text, new_text, 1)
    return write_workspace_file(root, relative_path, updated)


def diff_workspace_files(root: str | Path, relative_path: str, proposed_content: str) -> dict:
    current = read_workspace_file(root, relative_path)["content"].splitlines(keepends=True)
    proposed = str(proposed_content).splitlines(keepends=True)
    diff = "".join(difflib.unified_diff(current, proposed, fromfile=relative_path, tofile=relative_path))
    return {"path": Path(relative_path).as_posix(), "diff": diff, "changed": current != proposed}
