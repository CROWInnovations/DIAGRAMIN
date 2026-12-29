# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Hardened Local, Multi-Host Git, Monorepo & Air-Gapped Archive Ingestor.

Security invariants:
1. Local workspaces strictly sandboxed inside configured allowed_roots using
   os.path.realpath() containment (blocking symlink traversal & `..` escapes).
2. Multi-host Git cloning (`github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`,
   and operator-allowlisted hosts) protected by DNS SSRF validation, strict regexes
   (zero `--upload-pack` git option injection), `-c core.symlinks=false`,
   `-c submodule.recurse=false`, `-c core.hooksPath=/dev/null`, `-c http.followRedirects=false`,
   and ephemeral `GIT_CONFIG_*` header auth (PAT never touches argv or `.git/config`).
3. Air-gapped `.zip`/`.tar.gz` archive uploads unpacked via zip-bomb & symlink guard.
4. OPSEC Secret Shield blocks reading `.env`, private keys, and vaults, and scrubs
   inline token patterns before code inspection or LLM prompt generation.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .security import (
    DEFAULT_PUBLIC_GIT_HOSTS,
    extract_archive_safely,
    reject_control_chars,
    validate_git_host_ssrf,
    validate_git_ref,
    validate_subpath,
)

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,78}[A-Za-z0-9])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
LOCAL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "bower_components",
    ".venv",
    "venv",
    "env",
    ".tox",
    "dist",
    "build",
    "out",
    "target",
    "bin/Debug",
    "bin/Release",
    "obj",
    ".next",
    ".nuxt",
    ".idea",
    ".vscode",
    "coverage",
}

SECRET_FILENAME_PATTERNS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.pfx",
    "*.p12",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.pqc.json",
    "*.pqc.json.bak",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "*credentials*.json",
    "*secret*.json",
    "*secret*.yaml",
    "*secret*.yml",
    "*secret*.env",
    "master_identity.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
)

SECRET_DIR_NAMES = {"keys", "secrets", ".ssh", ".gnupg", "issued-certs", "private"}

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".xz",
    ".bz2",
    ".whl",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".bin",
    ".pyc",
    ".pyo",
    ".class",
    ".jar",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".mp3",
    ".mp4",
    ".wav",
    ".ogg",
    ".webm",
    ".gguf",
    ".safetensors",
    ".pt",
    ".pth",
    ".onnx",
    ".sqlite",
    ".sqlite3",
    ".db",
}

INLINE_SECRET_PATTERNS = [
    (re.compile(r"\b(gh" + r"[pousr]_[A-Za-z0-9_]{20,255})\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\b(github" + r"_pat_[A-Za-z0-9_]{20,255})\b"), "[REDACTED_GITHUB_PAT]"),
    (re.compile(r"\b(gl" + r"pat-[A-Za-z0-9_-]{20,255})\b"), "[REDACTED_GITLAB_PAT]"),
    (re.compile(r"\b(s" + r"k-[A-Za-z0-9_-]{20,255})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(AK" + r"IA[0-9A-Z]{16})\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*" + r"PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY_BLOCK]",
    ),
]


def is_secret_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip("/")
    if not norm:
        return False
    parts = [p.lower() for p in norm.split("/")]
    for part in parts[:-1]:
        if part in SECRET_DIR_NAMES:
            return True
    fname = parts[-1]
    for pat in SECRET_FILENAME_PATTERNS:
        if fnmatch.fnmatch(fname, pat.lower()):
            return True
    return False


def scrub_inline_secrets(text: str) -> str:
    out = text
    for regex, repl in INLINE_SECRET_PATTERNS:
        out = regex.sub(repl, out)
    return out


@dataclass
class ResolvedRepo:
    source: str  # "local" | "github" | "git" | "archive"
    display_name: str
    slug: str
    root_path: Path
    scan_path: Path
    subpath: str
    owner: str
    repo: str
    branch: str
    github_url: str
    commit_hash: str
    git_host: str = "github.com"


class RepoIngestor:
    """Sandboxed local workspace, multi-host Git, monorepo subpath, and archive ingestor."""

    def __init__(self, allowed_local_roots: list[Path], cache_dir: Path) -> None:
        self.allowed_roots = [Path(os.path.realpath(str(p))) for p in allowed_local_roots]
        self.cache_dir = Path(os.path.realpath(str(cache_dir)))
        self.repos_cache_dir = self.cache_dir / "repos"
        self.archives_cache_dir = self.cache_dir / "archives"
        self.repos_cache_dir.mkdir(parents=True, exist_ok=True)
        self.archives_cache_dir.mkdir(parents=True, exist_ok=True)
        self._cached_gh_login: tuple[float, str] | None = None

    @property
    def extra_allowed_git_hosts(self) -> set[str]:
        raw = os.environ.get("DIAGRAMIN_ALLOWED_GIT_HOSTS", "")
        return {h.strip().lower() for h in raw.split(",") if h.strip()}

    @property
    def allow_private_git_hosts(self) -> bool:
        return os.environ.get("DIAGRAMIN_ALLOW_PRIVATE_GIT_HOSTS", "") == "1"

    def get_local_gh_auth(self, allow_cli: bool = True) -> tuple[str, str]:
        if not allow_cli or not shutil.which("gh"):
            return ("", "")
        token = ""
        user = ""
        try:
            tok_proc = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if tok_proc.returncode == 0:
                token = tok_proc.stdout.strip()
        except Exception:
            token = ""

        now = time.time()
        if self._cached_gh_login and (now - self._cached_gh_login[0] < 300):
            user = self._cached_gh_login[1]
        else:
            try:
                st_proc = subprocess.run(
                    ["gh", "auth", "status"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
                combined = f"{st_proc.stdout}\n{st_proc.stderr}"
                m = re.search(
                    r"Logged in to github\.com (?:as|account)\s+([A-Za-z0-9_.-]+)",
                    combined,
                )
                if m:
                    user = m.group(1).strip()
            except Exception:
                user = ""
            self._cached_gh_login = (now, user)
        return (user, token)

    def list_local_projects(self) -> list[dict[str, Any]]:
        projects: list[dict[str, Any]] = []
        seen: set[str] = set()
        for root in self.allowed_roots:
            if not root.is_dir():
                continue
            for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
                if child.name.startswith(".") or child.is_symlink():
                    continue
                real_child = Path(os.path.realpath(str(child)))
                if not self._is_within_allowed_roots(real_child) or not real_child.is_dir():
                    continue
                if str(real_child) in seen:
                    continue
                has_git = (real_child / ".git").exists()
                has_code = any(
                    (real_child / marker).exists()
                    for marker in (
                        "README.md",
                        "pyproject.toml",
                        "requirements.txt",
                        "package.json",
                        "Cargo.toml",
                        "go.mod",
                        "install.sh",
                        "app",
                        "src",
                        "bin",
                    )
                )
                if not (has_git or has_code):
                    continue
                seen.add(str(real_child))
                remote_owner, remote_repo = self._read_git_origin_slug(real_child)
                projects.append(
                    {
                        "name": child.name,
                        "owner": remote_owner or "local",
                        "repo": remote_repo or child.name,
                        "display_name": (
                            f"{remote_owner}/{remote_repo}"
                            if remote_owner and remote_repo
                            else f"local/{child.name}"
                        ),
                        "has_git": has_git,
                        "updated_at": int(real_child.stat().st_mtime),
                    }
                )
        return projects

    def list_github_repos(
        self, github_token: str = "", allow_cli: bool = True, limit: int = 36
    ) -> list[dict[str, Any]]:
        if github_token and not allow_cli:
            try:
                req = urllib.request.Request(
                    f"https://api.github.com/user/repos?sort=updated&per_page={min(limit, 50)}",
                    headers={
                        "Authorization": f"Bearer {github_token}",
                        "Accept": "application/vnd.github+json",
                        "User-Agent": "DIAGRAMIN-Local/2.0",
                    },
                )
                with urllib.request.urlopen(req, timeout=6.0) as resp:
                    items = json.loads(resp.read().decode("utf-8"))
                    return [
                        {
                            "full_name": str(it["full_name"]),
                            "private": bool(it.get("private", False)),
                            "updated_at": str(it.get("updated_at", "")),
                        }
                        for it in items
                        if isinstance(it, dict) and it.get("full_name")
                    ]
            except Exception:
                return []

        if allow_cli and shutil.which("gh"):
            try:
                proc = subprocess.run(
                    [
                        "gh",
                        "repo",
                        "list",
                        "--limit",
                        str(min(limit, 50)),
                        "--json",
                        "nameWithOwner,isPrivate,updatedAt",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=6,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    raw_list = json.loads(proc.stdout)
                    return [
                        {
                            "full_name": str(r["nameWithOwner"]),
                            "private": bool(r.get("isPrivate", False)),
                            "updated_at": str(r.get("updatedAt", "")),
                        }
                        for r in raw_list
                        if isinstance(r, dict) and r.get("nameWithOwner")
                    ]
            except Exception:
                pass
        return []

    def ingest_uploaded_archive(self, filename: str, raw_bytes: bytes) -> ResolvedRepo:
        """Unpack an air-gapped `.zip` or `.tar.gz` archive safely into an isolated sandbox."""
        digest = hashlib.sha384(raw_bytes).hexdigest()[:16]
        stem = re.sub(r"[^A-Za-z0-9_.-]+", "-", Path(filename or "archive").stem)
        if stem.endswith(".tar"):
            stem = stem[:-4]
        stem = stem.strip("-.")[:48] or "archive"
        slug = f"archive__{stem}__{digest}"
        dest_dir = self.archives_cache_dir / slug
        if dest_dir.exists():
            shutil.rmtree(dest_dir, ignore_errors=True)
        unpacked_root = extract_archive_safely(raw_bytes, filename, dest_dir)
        return ResolvedRepo(
            source="archive",
            display_name=f"archive/{stem}",
            slug=slug,
            root_path=unpacked_root,
            scan_path=unpacked_root,
            subpath="",
            owner="archive",
            repo=stem,
            branch="snapshot",
            github_url="",
            commit_hash=digest[:12],
            git_host="",
        )

    def resolve_target(
        self,
        target: str,
        source_mode: str = "auto",
        branch: str = "",
        github_token: str = "",
        force_refresh: bool = False,
        subpath: str = "",
        host_tokens: dict[str, str] | None = None,
    ) -> ResolvedRepo:
        """Resolve a local project, archive slug, `owner/repo`, or multi-host Git URL."""
        cleaned = reject_control_chars((target or "").strip(), "target", max_len=320)
        if not cleaned:
            raise ValueError("Repository target cannot be empty")
        if ".." in cleaned or "\\" in cleaned:
            raise ValueError("Invalid characters or path traversal in target")

        clean_branch = validate_git_ref(branch, allow_empty=True)
        clean_subpath = validate_subpath(subpath)

        # Resolve previously uploaded air-gapped archive
        if cleaned.startswith("archive/") or cleaned.startswith("archive__"):
            return self._resolve_existing_archive(cleaned, clean_subpath)

        cleaned = cleaned.split("?", 1)[0].split("#", 1)[0].strip()

        git_host = "github.com"
        if "://" in cleaned:
            parsed = urlparse(cleaned)
            if parsed.scheme != "https":
                raise ValueError("Only HTTPS Git repository URLs are supported (plain HTTP is prohibited)")
            raw_host = (parsed.netloc or "").strip().lower()
            if raw_host in {"gitdiagram.com", "www.gitdiagram.com"}:
                git_host = "github.com"
            else:
                git_host = validate_git_host_ssrf(
                    raw_host,
                    extra_allowed_hosts=self.extra_allowed_git_hosts,
                    allow_private_ips=self.allow_private_git_hosts,
                )
            cleaned = (parsed.path or "").strip("/")
        else:
            for known_h in sorted(DEFAULT_PUBLIC_GIT_HOSTS | self.extra_allowed_git_hosts, key=len, reverse=True):
                if cleaned.lower().startswith(f"{known_h}/"):
                    git_host = validate_git_host_ssrf(
                        known_h,
                        extra_allowed_hosts=self.extra_allowed_git_hosts,
                        allow_private_ips=self.allow_private_git_hosts,
                    )
                    cleaned = cleaned[len(known_h) + 1 :]
                    break
            if cleaned.lower().startswith("gitdiagram.com/"):
                cleaned = cleaned[len("gitdiagram.com/") :]

        cleaned = cleaned.strip("/")
        if cleaned.endswith(".git"):
            cleaned = cleaned[:-4]
        if cleaned.endswith(".md"):
            cleaned = cleaned[:-3]

        # Extract `/tree/<branch>/<optional_subpath>` or `/-/tree/<branch>/<optional_subpath>` (GitLab)
        for seg in ("/-/tree/", "/-/blob/", "/tree/", "/blob/", "/commits/"):
            if seg in cleaned:
                base_part, rest = cleaned.split(seg, 1)
                cleaned = base_part.strip("/")
                if rest:
                    seg_parts = [p for p in rest.split("/") if p]
                    if seg_parts and not clean_branch:
                        clean_branch = validate_git_ref(seg_parts[0], allow_empty=True)
                    if len(seg_parts) > 1 and not clean_subpath and seg in {"/-/tree/", "/tree/"}:
                        clean_subpath = validate_subpath("/".join(seg_parts[1:]))
                break

        parts_all = [p for p in cleaned.split("/") if p]
        if len(parts_all) > 2 and parts_all[2].lower() in {
            "pulls",
            "pull",
            "issues",
            "actions",
            "releases",
            "wiki",
            "security",
            "pulse",
            "-",
        }:
            parts_all = parts_all[:2]

        if len(parts_all) == 1:
            return self._apply_subpath(self._resolve_local_by_name(parts_all[0]), clean_subpath)

        if len(parts_all) == 2 and parts_all[0].lower() == "local":
            return self._apply_subpath(self._resolve_local_by_name(parts_all[1]), clean_subpath)

        # Support `owner/repo/sub/dir` monorepo shorthand when >2 segments are provided
        if len(parts_all) > 2 and not clean_subpath:
            clean_subpath = validate_subpath("/".join(parts_all[2:]))
            parts_all = parts_all[:2]

        if len(parts_all) != 2:
            raise ValueError(
                "Target must be a local project, 'local/<project>', or '<owner>/<repo>'"
            )

        owner, repo = parts_all[0], parts_all[1]
        self._validate_owner_repo(owner, repo)

        if source_mode == "local":
            return self._apply_subpath(
                self._resolve_local_matching_owner_repo(owner, repo), clean_subpath
            )

        if source_mode == "auto" and git_host == "github.com":
            try:
                return self._apply_subpath(
                    self._resolve_local_matching_owner_repo(owner, repo), clean_subpath
                )
            except FileNotFoundError:
                pass

        # Re-verify DNS SSRF guard even on default `github.com` right before network clone
        validate_git_host_ssrf(
            git_host,
            extra_allowed_hosts=self.extra_allowed_git_hosts,
            allow_private_ips=self.allow_private_git_hosts,
        )
        effective_tok = github_token if git_host == "github.com" else (host_tokens or {}).get(git_host, "")

        resolved = self._clone_or_refresh_git(
            git_host=git_host,
            owner=owner,
            repo=repo,
            branch=clean_branch,
            auth_token=effective_tok,
            force_refresh=force_refresh,
        )
        return self._apply_subpath(resolved, clean_subpath)

    def _apply_subpath(self, resolved: ResolvedRepo, subpath: str) -> ResolvedRepo:
        if not subpath:
            return resolved
        base_real = Path(os.path.realpath(str(resolved.root_path)))
        cand = base_real / subpath
        if cand.is_symlink():
            raise PermissionError("Symlink monorepo subpath blocked")
        sub_real = Path(os.path.realpath(str(cand)))
        if sub_real != base_real and base_real not in sub_real.parents:
            raise PermissionError("Monorepo subpath escapes repository root")
        if not sub_real.is_dir():
            raise FileNotFoundError(f"Monorepo subpath not found: {subpath}")

        return ResolvedRepo(
            source=resolved.source,
            display_name=f"{resolved.display_name}/{subpath}",
            slug=f"{resolved.slug}__sub_{subpath.replace('/', '_')}",
            root_path=base_real,
            scan_path=sub_real,
            subpath=subpath,
            owner=resolved.owner,
            repo=resolved.repo,
            branch=resolved.branch,
            github_url=resolved.github_url,
            commit_hash=resolved.commit_hash,
            git_host=resolved.git_host,
        )

    def _resolve_existing_archive(self, archive_ref: str, subpath: str) -> ResolvedRepo:
        key = archive_ref.split("/", 1)[-1]
        for child in self.archives_cache_dir.iterdir():
            if child.is_dir() and (child.name == key or f"archive__{key}" in child.name):
                top_entries = [p for p in child.iterdir() if not p.name.startswith(".")]
                root_p = (
                    Path(os.path.realpath(str(top_entries[0])))
                    if len(top_entries) == 1 and top_entries[0].is_dir()
                    else Path(os.path.realpath(str(child)))
                )
                parts = child.name.split("__")
                repo_lbl = parts[1] if len(parts) >= 2 else child.name
                commit_h = parts[2][:12] if len(parts) >= 3 else ""
                base = ResolvedRepo(
                    source="archive",
                    display_name=f"archive/{repo_lbl}",
                    slug=child.name,
                    root_path=root_p,
                    scan_path=root_p,
                    subpath="",
                    owner="archive",
                    repo=repo_lbl,
                    branch="snapshot",
                    github_url="",
                    commit_hash=commit_h,
                    git_host="",
                )
                return self._apply_subpath(base, subpath)
        raise FileNotFoundError(f"Archive snapshot not found: {archive_ref}")

    def list_git_refs(self, resolved: ResolvedRepo) -> dict[str, Any]:
        """List validated tags and branches for time-travel & architecture diff comparison."""
        git_dir = resolved.root_path / ".git"
        if not git_dir.is_dir() or git_dir.is_symlink():
            return {"branches": [], "tags": [], "head": resolved.commit_hash}

        def _run_git(args: list[str]) -> list[str]:
            try:
                p = subprocess.run(
                    ["git", "-C", str(resolved.root_path), *args],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if p.returncode != 0:
                    return []
                out = []
                for ln in p.stdout.splitlines():
                    s = ln.strip()
                    if s and not s.startswith("-") and ".." not in s:
                        try:
                            out.append(validate_git_ref(s, allow_empty=False))
                        except ValueError:
                            continue
                return out[:30]
            except Exception:
                return []

        tags = _run_git(["tag", "--sort=-creatordate"])
        branches = _run_git(["for-each-ref", "--format=%(refname:short)", "refs/heads/", "refs/remotes/origin/"])
        clean_branches = []
        for b in branches:
            b_short = b[7:] if b.startswith("origin/") else b
            if b_short != "HEAD" and b_short not in clean_branches:
                clean_branches.append(b_short)

        commits = []
        try:
            cp = subprocess.run(
                ["git", "-C", str(resolved.root_path), "log", "-n", "15", "--format=%h|%s"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if cp.returncode == 0:
                for ln in cp.stdout.splitlines():
                    if "|" in ln:
                        sha, subj = ln.split("|", 1)
                        sha = sha.strip()
                        if re.match(r"^[0-9a-f]{6,40}$", sha):
                            commits.append({"sha": sha, "subject": subj.strip()[:80]})
        except Exception:
            pass

        return {
            "current_branch": resolved.branch,
            "head": resolved.commit_hash,
            "branches": clean_branches[:20],
            "tags": tags[:25],
            "recent_commits": commits,
        }

    def diff_git_refs(
        self, resolved: ResolvedRepo, base_ref: str, head_ref: str = "HEAD"
    ) -> dict[str, str]:
        """Return `{rel_path: status}` ('added'|'modified'|'removed') between two validated git refs."""
        git_dir = resolved.root_path / ".git"
        if not git_dir.is_dir() or git_dir.is_symlink():
            raise ValueError("Repository does not have git history for diffing")

        b_clean = validate_git_ref(base_ref, allow_empty=False)
        h_clean = validate_git_ref(head_ref or "HEAD", allow_empty=False)

        proc = subprocess.run(
            [
                "git",
                "-C",
                str(resolved.root_path),
                "diff",
                "--name-status",
                b_clean,
                h_clean,
                "--",
            ],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(
                f"Git diff failed for {b_clean}..{h_clean} (shallow clone may contain only latest commit)"
            )

        changes: dict[str, str] = {}
        sub_prefix = f"{resolved.subpath}/" if resolved.subpath else ""
        for ln in proc.stdout.splitlines():
            parts = ln.strip().split("\t")
            if len(parts) < 2:
                continue
            code = parts[0][0].upper()
            fpath = parts[-1].strip()
            if sub_prefix:
                if not fpath.startswith(sub_prefix):
                    continue
                fpath = fpath[len(sub_prefix) :]
            if code == "A":
                changes[fpath] = "added"
            elif code == "D":
                changes[fpath] = "removed"
            else:
                changes[fpath] = "modified"
        return changes

    def read_safe_file(
        self, resolved: ResolvedRepo, rel_path: str, max_bytes: int = 180_000
    ) -> dict[str, Any]:
        clean_rel = reject_control_chars(rel_path or "", "path", max_len=400).replace("\\", "/").strip("/")
        if clean_rel == ".." or clean_rel.startswith("../") or "/../" in f"/{clean_rel}/":
            raise PermissionError("Path traversal blocked")

        base_real = Path(os.path.realpath(str(resolved.scan_path)))
        candidate = (base_real / clean_rel) if clean_rel else base_real
        if candidate.is_symlink():
            raise PermissionError("Symlink inspection blocked")
        target_real = Path(os.path.realpath(str(candidate)))
        if target_real != base_real and base_real not in target_real.parents:
            raise PermissionError("Resolved path escapes repository root")

        computed_rel = (
            ""
            if target_real == base_real
            else target_real.relative_to(base_real).as_posix()
        )
        if computed_rel.startswith(".git/") or computed_rel == ".git":
            raise PermissionError("Direct .git internal read blocked")

        if is_secret_path(computed_rel):
            return {
                "path": computed_rel,
                "kind": "redacted",
                "redacted": True,
                "content": (
                    "# [OPSEC SECRET SHIELD]\n"
                    "# This file matches DIAGRAMIN's secret/key protection policy\n"
                    "# (.env, private keys, certificates, or encrypted vault files)\n"
                    "# and is never read, displayed, or sent to any model."
                ),
                "line_count": 4,
                "size_bytes": 0,
            }

        if not target_real.exists():
            raise FileNotFoundError(f"Path not found: {computed_rel}")

        if target_real.is_dir():
            entries = []
            for item in sorted(
                target_real.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())
            ):
                if item.name in IGNORED_DIRS or item.name == ".git" or item.is_symlink():
                    continue
                item_rel = item.relative_to(base_real).as_posix()
                entries.append(
                    {
                        "name": item.name,
                        "path": item_rel,
                        "kind": "dir" if item.is_dir() else "file",
                        "redacted": is_secret_path(item_rel),
                        "size_bytes": 0 if item.is_dir() else item.stat().st_size,
                    }
                )
            return {
                "path": computed_rel or "/",
                "kind": "dir",
                "redacted": False,
                "entries": entries[:400],
            }

        ext = target_real.suffix.lower()
        size_bytes = target_real.stat().st_size
        if ext in BINARY_EXTENSIONS:
            return {
                "path": computed_rel,
                "kind": "binary",
                "redacted": False,
                "content": f"# Binary asset ({ext}, {size_bytes:,} bytes)",
                "line_count": 1,
                "size_bytes": size_bytes,
            }

        with target_real.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
        truncated = len(raw) > max_bytes
        if truncated:
            raw = raw[:max_bytes]
        if b"\x00" in raw[:4096]:
            return {
                "path": computed_rel,
                "kind": "binary",
                "redacted": False,
                "content": f"# Binary file ({size_bytes:,} bytes)",
                "line_count": 1,
                "size_bytes": size_bytes,
            }

        text = scrub_inline_secrets(raw.decode("utf-8", errors="replace"))
        return {
            "path": computed_rel,
            "kind": "file",
            "redacted": False,
            "truncated": truncated,
            "content": text,
            "line_count": text.count("\n") + (1 if text else 0),
            "size_bytes": size_bytes,
        }

    def _validate_owner_repo(self, owner: str, repo: str) -> None:
        if owner.startswith(("-", ".")) or not OWNER_RE.match(owner):
            raise ValueError(f"Invalid repository owner: {owner!r}")
        if repo.startswith(("-", ".")) or repo in {".", ".."} or not REPO_RE.match(repo):
            raise ValueError(f"Invalid repository name: {repo!r}")

    def _resolve_local_by_name(self, name: str) -> ResolvedRepo:
        if name.startswith(("-", ".")) or not LOCAL_NAME_RE.match(name):
            raise ValueError(f"Invalid local project name: {name!r}")
        for root in self.allowed_roots:
            if not root.is_dir():
                continue
            for child in root.iterdir():
                if child.is_symlink() or not child.is_dir():
                    continue
                if child.name.lower() == name.lower():
                    real_child = Path(os.path.realpath(str(child)))
                    if not self._is_within_allowed_roots(real_child):
                        raise PermissionError("Local project escapes allowed workspace root")
                    r_owner, r_repo = self._read_git_origin_slug(real_child)
                    branch, commit = self._read_git_head(real_child)
                    disp = f"{r_owner}/{r_repo}" if r_owner and r_repo else f"local/{child.name}"
                    gh_url = f"https://github.com/{r_owner}/{r_repo}" if r_owner and r_repo else ""
                    return ResolvedRepo(
                        source="local",
                        display_name=disp,
                        slug=f"local__{child.name}",
                        root_path=real_child,
                        scan_path=real_child,
                        subpath="",
                        owner=r_owner or "local",
                        repo=r_repo or child.name,
                        branch=branch or "HEAD",
                        github_url=gh_url,
                        commit_hash=commit,
                    )
        raise FileNotFoundError(f"Local project {name!r} not found under allowed workspaces")

    def _resolve_local_matching_owner_repo(self, owner: str, repo: str) -> ResolvedRepo:
        gh_user, _ = self.get_local_gh_auth(allow_cli=True)
        for root in self.allowed_roots:
            if not root.is_dir():
                continue
            for child in root.iterdir():
                if child.is_symlink() or not child.is_dir():
                    continue
                real_child = Path(os.path.realpath(str(child)))
                if not self._is_within_allowed_roots(real_child):
                    continue
                r_owner, r_repo = self._read_git_origin_slug(real_child)
                if r_owner and r_repo:
                    if r_owner.lower() == owner.lower() and r_repo.lower() == repo.lower():
                        branch, commit = self._read_git_head(real_child)
                        return ResolvedRepo(
                            source="local",
                            display_name=f"{r_owner}/{r_repo}",
                            slug=f"local__{child.name}",
                            root_path=real_child,
                            scan_path=real_child,
                            subpath="",
                            owner=r_owner,
                            repo=r_repo,
                            branch=branch or "main",
                            github_url=f"https://github.com/{r_owner}/{r_repo}",
                            commit_hash=commit,
                        )
                elif child.name.lower() == repo.lower() and (
                    owner.lower() in {"local", (gh_user or "").lower()} and owner != ""
                ):
                    branch, commit = self._read_git_head(real_child)
                    return ResolvedRepo(
                        source="local",
                        display_name=f"{owner}/{child.name}",
                        slug=f"local__{child.name}",
                        root_path=real_child,
                        scan_path=real_child,
                        subpath="",
                        owner=owner,
                        repo=child.name,
                        branch=branch or "main",
                        github_url=f"https://github.com/{owner}/{child.name}",
                        commit_hash=commit,
                    )
        raise FileNotFoundError(f"No matching local workspace for {owner}/{repo}")

    def _clone_or_refresh_git(
        self,
        git_host: str,
        owner: str,
        repo: str,
        branch: str,
        auth_token: str,
        force_refresh: bool,
    ) -> ResolvedRepo:
        host_slug = re.sub(r"[^a-z0-9]+", "_", git_host.lower())
        slug = f"git__{host_slug}__{owner.lower()}__{repo.lower()}" + (
            f"__{branch.replace('/', '_')}" if branch else ""
        )
        dest = Path(os.path.realpath(str(self.repos_cache_dir))) / slug
        if self.repos_cache_dir not in dest.parents:
            raise PermissionError("Invalid repository cache destination")

        src_type = "github" if git_host == "github.com" else "git"
        repo_web_url = f"https://{git_host}/{owner}/{repo}"

        if dest.exists() and (dest / ".git").exists() and not force_refresh:
            age_sec = time.time() - dest.stat().st_mtime
            if age_sec < 600:
                cur_branch, commit = self._read_git_head(dest)
                return ResolvedRepo(
                    source=src_type,
                    display_name=f"{owner}/{repo}" if git_host == "github.com" else f"{git_host}/{owner}/{repo}",
                    slug=slug,
                    root_path=dest,
                    scan_path=dest,
                    subpath="",
                    owner=owner,
                    repo=repo,
                    branch=branch or cur_branch or "main",
                    github_url=repo_web_url,
                    commit_hash=commit,
                    git_host=git_host,
                )

        tmp_dest = dest.with_name(f".tmp_{slug}_{os.getpid()}")
        if tmp_dest.exists():
            shutil.rmtree(tmp_dest, ignore_errors=True)

        url = f"https://{git_host}/{owner}/{repo}.git"
        cmd = [
            "git",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "http.followRedirects=false",
            "-c",
            "core.symlinks=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "submodule.recurse=false",
            "-c",
            "credential.helper=",
            "clone",
            "--depth",
            "20",
            "--single-branch",
        ]
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend(["--", url, str(tmp_dest)])

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.cache_dir),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "/bin/false",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "LC_ALL": "C.UTF-8",
        }
        if auth_token:
            user_prefix = "oauth2" if "gitlab" in git_host else "x-access-token"
            basic = base64.b64encode(f"{user_prefix}:{auth_token}".encode("utf-8")).decode("ascii")
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = f"http.https://{git_host}/.extraheader"
            env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"

        try:
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            if proc.returncode != 0:
                stderr_clean = scrub_inline_secrets(proc.stderr or proc.stdout or "").strip()
                raise RuntimeError(f"Git fetch failed for {git_host}/{owner}/{repo}: {stderr_clean[:240]}")
            if dest.exists():
                shutil.rmtree(dest, ignore_errors=True)
            os.replace(str(tmp_dest), str(dest))
            os.utime(str(dest), None)
        finally:
            if tmp_dest.exists():
                shutil.rmtree(tmp_dest, ignore_errors=True)

        cur_branch, commit = self._read_git_head(dest)
        return ResolvedRepo(
            source=src_type,
            display_name=f"{owner}/{repo}" if git_host == "github.com" else f"{git_host}/{owner}/{repo}",
            slug=slug,
            root_path=dest,
            scan_path=dest,
            subpath="",
            owner=owner,
            repo=repo,
            branch=branch or cur_branch or "main",
            github_url=repo_web_url,
            commit_hash=commit,
            git_host=git_host,
        )

    def _is_within_allowed_roots(self, candidate: Path) -> bool:
        real = Path(os.path.realpath(str(candidate)))
        return any(real == root or root in real.parents for root in self.allowed_roots)

    def _read_git_origin_slug(self, repo_dir: Path) -> tuple[str, str]:
        cfg = repo_dir / ".git" / "config"
        if not cfg.is_file() or cfg.is_symlink():
            return ("", "")
        try:
            text = cfg.read_text(encoding="utf-8", errors="replace")
            m = re.search(
                r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?\s*$",
                text,
                re.MULTILINE,
            )
            if m:
                return (m.group(1), m.group(2))
        except Exception:
            pass
        return ("", "")

    def _read_git_head(self, repo_dir: Path) -> tuple[str, str]:
        git_dir = repo_dir / ".git"
        if not git_dir.is_dir() or git_dir.is_symlink():
            return ("", "")
        try:
            head_text = (git_dir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
            if head_text.startswith("ref: "):
                ref_rel = head_text[5:].strip()
                branch = ref_rel.split("/")[-1]
                ref_file = git_dir / ref_rel
                commit = (
                    ref_file.read_text(encoding="utf-8", errors="replace").strip()[:12]
                    if ref_file.is_file()
                    else ""
                )
                return (branch, commit)
            return ("detached", head_text[:12])
        except Exception:
            return ("", "")
