"""Hardened Local & GitHub Repository Ingestor with OPSEC Secret Shield.

Security invariants:
1. Local workspaces strictly sandboxed inside configured allowed_roots using
   os.path.realpath() containment (blocking symlink traversal & `..` escapes).
2. GitHub cloning fixed exclusively to `https://github.com/<owner>/<repo>.git`
   with strict identifier regexes (zero SSRF, zero `--upload-pack` git option
   injection), `-c core.symlinks=false`, `-c submodule.recurse=false`, and
   ephemeral `GIT_CONFIG_*` header auth (PAT never touches argv or `.git/config`).
3. OPSEC Secret Shield blocks reading `.env`, private keys (`.pem`, `.key`,
   `.pfx`, `id_ed25519`), vaults, and scrubs inline token patterns so private
   credentials never leak into Mermaid diagrams, code previews, or LLM prompts.
"""

from __future__ import annotations

import base64
import fnmatch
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

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,78}[A-Za-z0-9])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,119}$")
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
    """Return True if a relative repository path matches OPSEC secret/key rules."""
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
    """Redact accidental inline tokens or private keys from file text."""
    out = text
    for regex, repl in INLINE_SECRET_PATTERNS:
        out = regex.sub(repl, out)
    return out


@dataclass
class ResolvedRepo:
    source: str  # "local" | "github"
    display_name: str  # e.g. "pallets/click" or "local/my-service"
    slug: str  # cache key e.g. "local__my-service" or "github__pallets__click"
    root_path: Path
    owner: str
    repo: str
    branch: str
    github_url: str
    commit_hash: str


class RepoIngestor:
    """Sandboxed local workspace discovery & authenticated private/public GitHub cloner."""

    def __init__(self, allowed_local_roots: list[Path], cache_dir: Path) -> None:
        self.allowed_roots = [Path(os.path.realpath(str(p))) for p in allowed_local_roots]
        self.cache_dir = Path(os.path.realpath(str(cache_dir)))
        self.repos_cache_dir = self.cache_dir / "repos"
        self.repos_cache_dir.mkdir(parents=True, exist_ok=True)
        self._cached_gh_login: tuple[float, str] | None = None

    def get_local_gh_auth(self, allow_cli: bool = True) -> tuple[str, str]:
        """Return (username, token) from local `gh` CLI if authenticated and permitted."""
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
        """Discover local repositories/projects under allowed roots."""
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
                # Must look like a software project (git repo, README, or code dirs)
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
        """List authenticated user's private & public GitHub repositories locally."""
        # 1. If a dedicated PAT is sealed in PQC vault, query api.github.com directly
        if github_token and not allow_cli:
            try:
                req = urllib.request.Request(
                    f"https://api.github.com/user/repos?sort=updated&per_page={min(limit, 50)}",
                    headers={
                        "Authorization": f"Bearer {github_token}",
                        "Accept": "application/vnd.github+json",
                        "User-Agent": "DIAGRAMIN-Local/1.0",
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

        # 2. Otherwise use local authenticated `gh repo list` if allowed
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

    def resolve_target(
        self,
        target: str,
        source_mode: str = "auto",
        branch: str = "",
        github_token: str = "",
        force_refresh: bool = False,
    ) -> ResolvedRepo:
        """Resolve a local project name, `owner/repo`, or GitHub URL to a sandboxed directory."""
        cleaned = (target or "").strip()
        if not cleaned:
            raise ValueError("Repository target cannot be empty")
        if "\x00" in cleaned or ".." in cleaned or "\\" in cleaned:
            raise ValueError("Invalid characters or path traversal in target")

        # Strip query string or fragment from pasted browser URLs
        cleaned = cleaned.split("?", 1)[0].split("#", 1)[0].strip()

        # Strip https://github.com/ or gitdiagram.com/ URL prefixes cleanly (reject any other http(s) host for SSRF safety!)
        matched_prefix = False
        for prefix in (
            "https://github.com/",
            "http://github.com/",
            "https://www.github.com/",
            "github.com/",
            "https://gitdiagram.com/",
            "http://gitdiagram.com/",
            "gitdiagram.com/",
        ):
            if cleaned.lower().startswith(prefix):
                cleaned = cleaned[len(prefix) :]
                matched_prefix = True
                break

        if not matched_prefix and "://" in cleaned:
            raise ValueError("Only github.com repository URLs or owner/repo targets are supported")

        cleaned = cleaned.strip("/")
        if cleaned.endswith(".git"):
            cleaned = cleaned[:-4]
        if cleaned.endswith(".md"):
            cleaned = cleaned[:-3]

        # Support `/tree/<branch>/...`, `/blob/<branch>/...`, `/commits/<branch>`, `/pulls`, `/issues` in pasted GitHub URLs
        for seg in ("/tree/", "/blob/", "/commits/"):
            if seg in cleaned:
                base_part, rest = cleaned.split(seg, 1)
                cleaned = base_part.strip("/")
                if not branch and rest:
                    cand_branch = rest.split("/", 1)[0].strip()
                    if cand_branch and BRANCH_RE.match(cand_branch):
                        branch = cand_branch
                break

        parts_all = [p for p in cleaned.split("/") if p]
        if len(parts_all) > 2 and parts_all[2].lower() in {"pulls", "pull", "issues", "actions", "releases", "wiki", "security", "pulse"}:
            parts_all = parts_all[:2]
        cleaned = "/".join(parts_all)

        if branch:
            if branch.startswith("-") or ".." in branch or not BRANCH_RE.match(branch):
                raise ValueError("Invalid branch name")

        parts = [p for p in cleaned.split("/") if p]
        if len(parts) == 1:
            return self._resolve_local_by_name(parts[0])

        if len(parts) == 2 and parts[0].lower() == "local":
            return self._resolve_local_by_name(parts[1])

        if len(parts) != 2:
            raise ValueError(
                "Target must be a local project name, 'local/<project>', or '<owner>/<repo>'"
            )

        owner, repo = parts[0], parts[1]
        self._validate_owner_repo(owner, repo)

        if source_mode == "local":
            return self._resolve_local_matching_owner_repo(owner, repo)

        if source_mode == "auto":
            # Prefer instant local disk repository if it exists in allowed workspaces
            try:
                return self._resolve_local_matching_owner_repo(owner, repo)
            except FileNotFoundError:
                pass

        return self._clone_or_refresh_github(
            owner=owner,
            repo=repo,
            branch=branch,
            github_token=github_token,
            force_refresh=force_refresh,
        )

    def read_safe_file(
        self, resolved: ResolvedRepo, rel_path: str, max_bytes: int = 180_000
    ) -> dict[str, Any]:
        """Read a file or directory listing inside a resolved repo with strict containment & OPSEC shield."""
        clean_rel = (rel_path or "").replace("\\", "/").strip("/")
        if "\x00" in clean_rel or clean_rel == ".." or clean_rel.startswith("../") or "/../" in f"/{clean_rel}/":
            raise PermissionError("Path traversal blocked")

        base_real = Path(os.path.realpath(str(resolved.root_path)))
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
        if (
            owner.startswith("-")
            or owner.startswith(".")
            or not OWNER_RE.match(owner)
        ):
            raise ValueError(f"Invalid repository owner: {owner!r}")
        if (
            repo.startswith("-")
            or repo.startswith(".")
            or repo in {".", ".."}
            or not REPO_RE.match(repo)
        ):
            raise ValueError(f"Invalid repository name: {repo!r}")

    def _resolve_local_by_name(self, name: str) -> ResolvedRepo:
        if name.startswith("-") or name.startswith(".") or not LOCAL_NAME_RE.match(name):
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
                    disp = (
                        f"{r_owner}/{r_repo}"
                        if r_owner and r_repo
                        else f"local/{child.name}"
                    )
                    gh_url = (
                        f"https://github.com/{r_owner}/{r_repo}"
                        if r_owner and r_repo
                        else ""
                    )
                    return ResolvedRepo(
                        source="local",
                        display_name=disp,
                        slug=f"local__{child.name}",
                        root_path=real_child,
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
                        owner=owner,
                        repo=child.name,
                        branch=branch or "main",
                        github_url=f"https://github.com/{owner}/{child.name}",
                        commit_hash=commit,
                    )
        raise FileNotFoundError(f"No matching local workspace for {owner}/{repo}")

    def _clone_or_refresh_github(
        self,
        owner: str,
        repo: str,
        branch: str,
        github_token: str,
        force_refresh: bool,
    ) -> ResolvedRepo:
        slug = f"github__{owner.lower()}__{repo.lower()}" + (
            f"__{branch.replace('/', '_')}" if branch else ""
        )
        dest = Path(os.path.realpath(str(self.repos_cache_dir))) / slug
        if self.repos_cache_dir not in dest.parents:
            raise PermissionError("Invalid repository cache destination")

        # Reuse fresh clone within 10 minutes unless force_refresh=True
        if dest.exists() and (dest / ".git").exists() and not force_refresh:
            age_sec = time.time() - dest.stat().st_mtime
            if age_sec < 600:
                cur_branch, commit = self._read_git_head(dest)
                return ResolvedRepo(
                    source="github",
                    display_name=f"{owner}/{repo}",
                    slug=slug,
                    root_path=dest,
                    owner=owner,
                    repo=repo,
                    branch=branch or cur_branch or "main",
                    github_url=f"https://github.com/{owner}/{repo}",
                    commit_hash=commit,
                )

        tmp_dest = dest.with_name(f".tmp_{slug}_{os.getpid()}")
        if tmp_dest.exists():
            shutil.rmtree(tmp_dest, ignore_errors=True)

        url = f"https://github.com/{owner}/{repo}.git"
        cmd = [
            "git",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "core.symlinks=false",
            "-c",
            "submodule.recurse=false",
            "-c",
            "credential.helper=",
            "clone",
            "--depth",
            "1",
            "--single-branch",
            "--no-tags",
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
        if github_token:
            basic = base64.b64encode(
                f"x-access-token:{github_token}".encode("utf-8")
            ).decode("ascii")
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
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
                raise RuntimeError(
                    f"GitHub fetch failed for {owner}/{repo}: {stderr_clean[:260]}"
                )
            if dest.exists():
                shutil.rmtree(dest, ignore_errors=True)
            os.replace(str(tmp_dest), str(dest))
            os.utime(str(dest), None)
        finally:
            if tmp_dest.exists():
                shutil.rmtree(tmp_dest, ignore_errors=True)

        cur_branch, commit = self._read_git_head(dest)
        return ResolvedRepo(
            source="github",
            display_name=f"{owner}/{repo}",
            slug=slug,
            root_path=dest,
            owner=owner,
            repo=repo,
            branch=branch or cur_branch or "main",
            github_url=f"https://github.com/{owner}/{repo}",
            commit_hash=commit,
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
