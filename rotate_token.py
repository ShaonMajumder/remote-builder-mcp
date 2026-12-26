import argparse
import os
import re
import secrets
import sys
import tempfile
from pathlib import Path

PLACEHOLDER_VALUES = {
    "",
    "replace_with_new_client_secret",
    "replace_with_new_auth_token",
    "replace_with_tunnel_token",
    "changeme",
    "change_me",
}


def _extract_existing_value(lines: list[str], key: str) -> str | None:
    pattern = re.compile(rf"^\s*(?:export\s+)?{re.escape(key)}\s*=(.*)$")
    for line in lines:
        match = pattern.match(line)
        if match:
            val = match.group(1).strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1].strip()
            return val
    return None


def _is_effectively_empty(value: str | None, keep_placeholders: bool) -> bool:
    if value is None or value.strip() == "":
        return True
    if keep_placeholders:
        return False
    return value.strip().lower() in PLACEHOLDER_VALUES


def rotate_secret(
    env_path: Path,
    key: str,
    nbytes: int,
    force: bool,
    keep_placeholders: bool,
    dry_run: bool,
) -> str | None:
    line_pattern = re.compile(rf"^(\s*(?:export\s+)?{re.escape(key)}\s*=).*$")

    if env_path.exists():
        raw = env_path.read_text(encoding="utf-8")
        newline = "\r\n" if "\r\n" in raw else "\n"
        lines = raw.splitlines()
        existing = _extract_existing_value(lines, key)
        if not force and not _is_effectively_empty(existing, keep_placeholders):
            return None
    else:
        newline = "\n"
        lines = []

    secret = secrets.token_urlsafe(nbytes)
    replacement = f"{key}={secret}"

    updated = False
    new_lines: list[str] = []
    for line in lines:
        if line_pattern.match(line):
            new_lines.append(replacement)
            updated = True
        else:
            new_lines.append(line)

    if not updated:
        new_lines.append(replacement)

    content = newline.join(new_lines) + newline if new_lines else f"{replacement}\n"

    if dry_run:
        return secret

    env_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".env.", suffix=".tmp", dir=str(env_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        os.replace(tmp_path, env_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    return secret


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Populate or rotate MCP_OAUTH_CLIENT_SECRET in .env"
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(__file__).resolve().parent / ".env",
        help="Path to .env file (default: <script_dir>/.env)",
    )
    parser.add_argument(
        "--key",
        default="MCP_OAUTH_CLIENT_SECRET",
        help="Environment variable name to update (default: MCP_OAUTH_CLIENT_SECRET)",
    )
    parser.add_argument(
        "--nbytes",
        type=int,
        default=32,
        help="Random byte length passed to secrets.token_urlsafe (default: 32)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite even if the secret is already set to a non-placeholder value",
    )
    parser.add_argument(
        "--keep-placeholders",
        action="store_true",
        help="Treat REPLACE_WITH_* strings as already set unless --force is given",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Generate a secret without modifying .env",
    )
    args = parser.parse_args()

    secret = rotate_secret(
        env_path=args.env_file,
        key=args.key,
        nbytes=args.nbytes,
        force=args.force,
        keep_placeholders=args.keep_placeholders,
        dry_run=args.dry_run,
    )
    if secret is None:
        print(f"[SKIP] {args.key} is already set in {args.env_file}", file=sys.stderr)
        return

    print(f"[OK] Updated {args.key} in {args.env_file}", file=sys.stderr)
    print(secret)


if __name__ == "__main__":
    main()
