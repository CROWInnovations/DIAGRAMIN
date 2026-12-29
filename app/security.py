# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Defense-in-Depth Input Validation, SSRF Guard, Safe Archive Unpacker & Rate Limiter."""

from __future__ import annotations

import html
import io
import ipaddress
import math
import os
import re
import socket
import stat
import tarfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
STRICT_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,120}[a-z0-9])?(?::[0-9]{2,5})?$")
STRICT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,119}$")
STRICT_SUBPATH_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,15}$")
STRICT_VIEW_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:()-]{0,63}$")
STRICT_NODE_ID_RE = re.compile(r"^(?:ND|FN|ACT|GRP)_[A-Za-z0-9_]{1,32}$")

UNSAFE_MERMAID_PATTERNS = re.compile(
    r"(?:^\s*click\s+|%%\{|<\s*script|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|\bon[a-z]{2,20}\s*=)",
    re.IGNORECASE | re.MULTILINE,
)

DEFAULT_PUBLIC_GIT_HOSTS = frozenset(
    {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}
)

MAX_ARCHIVE_COMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_ARCHIVE_ENTRIES = 2500
MAX_ARCHIVE_RATIO = 25.0


def reject_control_chars(value: str, field_name: str, max_len: int = 500) -> str:
    """Validate string type, length cap, and absence of control/null bytes."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if len(value) > max_len:
        raise ValueError(f"{field_name} exceeds maximum length ({max_len})")
    if "\x00" in value or CONTROL_CHARS_RE.search(value):
        raise ValueError(f"{field_name} contains prohibited control characters")
    return value


def validate_git_ref(ref: str, allow_empty: bool = True) -> str:
    """Validate a git branch, tag, or commit hash, blocking leading-dash option injection."""
    cleaned = reject_control_chars(ref, "git_ref", max_len=120).strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError("Git reference cannot be empty")
    if (
        cleaned.startswith(("-", "."))
        or ".." in cleaned
        or "@{" in cleaned
        or "\\" in cleaned
        or cleaned.endswith((".lock", "/"))
        or not STRICT_REF_RE.match(cleaned)
    ):
        raise ValueError(f"Invalid git reference: {cleaned!r}")
    return cleaned


def validate_subpath(subpath: str) -> str:
    """Validate an optional monorepo relative directory subpath."""
    raw_stripped = reject_control_chars(subpath, "subpath", max_len=240).strip()
    if not raw_stripped:
        return ""
    if raw_stripped.startswith(("/", "\\", "-")) or "\\" in raw_stripped:
        raise ValueError("Invalid monorepo subpath")
    cleaned = raw_stripped.strip("/")
    if not cleaned or ".." in cleaned.split("/") or any(p.startswith("-") for p in cleaned.split("/")):
        raise ValueError("Invalid monorepo subpath")
    if not STRICT_SUBPATH_RE.match(cleaned):
        raise ValueError("Subpath contains unsupported characters")
    return cleaned


def validate_view_name(name: str) -> str:
    cleaned = reject_control_chars(name, "view_name", max_len=64).strip()
    if not cleaned or not STRICT_VIEW_NAME_RE.match(cleaned):
        raise ValueError("View name must be 1-64 alphanumeric/punctuation characters")
    return cleaned


def validate_plain_note(note: str, max_len: int = 600) -> str:
    """Validate plain-text sticky note (allow newlines, strip control chars)."""
    if not isinstance(note, str):
        raise ValueError("Note must be text")
    if len(note) > max_len:
        raise ValueError(f"Note exceeds {max_len} characters")
    if "\x00" in note or CONTROL_CHARS_RE.search(note):
        raise ValueError("Note contains prohibited control characters")
    return note.strip()


def validate_finite_coord(val: Any, lo: float = -5000.0, hi: float = 15000.0) -> float:
    """Validate finite numeric canvas coordinates, rejecting NaN/Infinity."""
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError("Coordinate must be numeric") from exc
    if not math.isfinite(num):
        raise ValueError("Coordinate must be finite")
    hi_safe = max(lo, hi)
    return max(lo, min(hi_safe, round(num, 2)))


def sanitize_mermaid_block(mermaid_text: str) -> str:
    """Sanitize Mermaid source against XSS directives (`click`, `%%{init`, `<script`, `javascript:`)."""
    checked = reject_control_chars(mermaid_text, "mermaid", max_len=32000)
    safe_lines: list[str] = []
    for ln in checked.splitlines():
        if UNSAFE_MERMAID_PATTERNS.search(ln):
            continue
        safe_lines.append(ln)
    result = "\n".join(safe_lines).strip()
    if not result:
        raise ValueError("Mermaid source is empty after sanitization")
    return result


def escape_json_for_html_script(payload_json: str) -> str:
    """Escape JSON string for safe embedding inside an HTML `<script type='application/json'>` block."""
    return (
        payload_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def escape_xml_attr(text: str) -> str:
    return html.escape(str(text or ""), quote=True)


def validate_git_host_ssrf(
    host_raw: str,
    extra_allowed_hosts: set[str] | None = None,
    allow_private_ips: bool = False,
) -> str:
    """Validate Git HTTPS hostname against allowlist and DNS SSRF resolution rules."""
    host_clean = reject_control_chars(host_raw, "git_host", max_len=128).strip().lower()
    if host_clean.startswith("www."):
        host_clean = host_clean[4:]
    if not STRICT_HOST_RE.match(host_clean):
        raise ValueError(f"Invalid Git hostname: {host_raw!r}")

    allowed = set(DEFAULT_PUBLIC_GIT_HOSTS)
    if extra_allowed_hosts:
        allowed.update(h.strip().lower() for h in extra_allowed_hosts if h.strip())

    if host_clean not in allowed:
        raise PermissionError(
            f"Git host {host_clean!r} is not in DIAGRAMIN_ALLOWED_GIT_HOSTS allowlist"
        )

    hostname_only, _, port_str = host_clean.partition(":")
    port = int(port_str) if port_str else 443
    if port not in {443, 8443, 3000} and not allow_private_ips:
        raise PermissionError(f"Disallowed Git HTTPS port: {port}")

    # Resolve all A/AAAA DNS records and block loopback, metadata, multicast, and private ranges
    try:
        infos = socket.getaddrinfo(hostname_only, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve Git host {hostname_only!r}") from exc

    if not infos:
        raise ValueError(f"No DNS records returned for {hostname_only!r}")

    for family, _stype, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped

        # Cloud metadata (169.254.0.0/16), loopback (127.0.0.0/8, ::1), multicast, unspecified ALWAYS blocked
        if (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            raise PermissionError(
                f"SSRF protection blocked internal/metadata IP resolution for {hostname_only!r}"
            )
        if not allow_private_ips and (ip_obj.is_private or ip_obj.is_reserved):
            raise PermissionError(
                f"SSRF protection blocked private IP resolution for {hostname_only!r}"
            )

    return host_clean


def extract_archive_safely(raw_bytes: bytes, filename: str, dest_dir: Path) -> Path:
    """Unpack an uploaded `.zip` or `.tar.gz`/`.tgz` archive with strict zip-bomb & symlink guards."""
    if not raw_bytes:
        raise ValueError("Uploaded archive is empty")
    comp_len = len(raw_bytes)
    if comp_len > MAX_ARCHIVE_COMPRESSED_BYTES:
        raise ValueError(
            f"Archive exceeds {MAX_ARCHIVE_COMPRESSED_BYTES // (1024 * 1024)} MiB upload limit"
        )

    fname_low = reject_control_chars(filename or "upload.zip", "filename", 180).lower()
    dest_real = Path(os.path.realpath(str(dest_dir)))
    dest_real.mkdir(parents=True, exist_ok=True)

    total_uncompressed = 0
    file_count = 0

    def _safe_member_target(member_path: str) -> Path | None:
        norm = member_path.replace("\\", "/").strip("/")
        if not norm or norm.startswith("/") or "\x00" in norm:
            return None
        parts = [p for p in norm.split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            raise PermissionError("Archive path traversal blocked")
        if parts[0] == ".git" or ".git" in parts:
            return None
        cand = dest_real.joinpath(*parts)
        cand_parent_real = Path(os.path.realpath(str(cand.parent)))
        if cand_parent_real != dest_real and dest_real not in cand_parent_real.parents:
            raise PermissionError("Archive entry escapes sandbox directory")
        return cand

    if fname_low.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                for zinfo in zf.infolist():
                    file_count += 1
                    if file_count > MAX_ARCHIVE_ENTRIES:
                        raise ValueError("Archive exceeds maximum entry count (2,500)")
                    # Detect Unix symlink mode inside Zip external_attr
                    unix_mode = (zinfo.external_attr >> 16) & 0xFFFF
                    if unix_mode and stat.S_ISLNK(unix_mode):
                        raise PermissionError("Symlinks inside ZIP archives are prohibited")
                    if zinfo.is_dir():
                        continue
                    total_uncompressed += zinfo.file_size
                    if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                        raise ValueError("Archive exceeds 64 MiB uncompressed size cap")
                    if comp_len > 0 and (total_uncompressed / max(comp_len, 1024)) > MAX_ARCHIVE_RATIO:
                        raise ValueError("Archive compression ratio exceeds 25:1 safety threshold")

                    target_file = _safe_member_target(zinfo.filename)
                    if target_file is None:
                        continue
                    target_file.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(zinfo, "r") as src, target_file.open("wb") as dst:
                        written = 0
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > zinfo.file_size + 1024 or written > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                                raise ValueError("ZIP stream exceeded declared size")
                            dst.write(chunk)
                    os.chmod(str(target_file), 0o600)
        except zipfile.BadZipFile as exc:
            raise ValueError("Malformed ZIP archive") from exc

    elif fname_low.endswith((".tar.gz", ".tgz", ".tar")):
        mode = "r:gz" if fname_low.endswith((".tar.gz", ".tgz")) else "r:"
        try:
            with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode=mode) as tf:
                for tinfo in tf:
                    file_count += 1
                    if file_count > MAX_ARCHIVE_ENTRIES:
                        raise ValueError("Archive exceeds maximum entry count (2,500)")
                    if tinfo.issym() or tinfo.islnk() or tinfo.isdev() or tinfo.isfifo() or tinfo.ischr() or tinfo.isblk():
                        raise PermissionError("Symlinks, hardlinks, and special files in TAR archives are prohibited")
                    if tinfo.isdir():
                        continue
                    if not tinfo.isfile():
                        continue
                    total_uncompressed += tinfo.size
                    if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                        raise ValueError("Archive exceeds 64 MiB uncompressed size cap")
                    if comp_len > 0 and (total_uncompressed / max(comp_len, 1024)) > MAX_ARCHIVE_RATIO:
                        raise ValueError("Archive compression ratio exceeds 25:1 safety threshold")

                    target_file = _safe_member_target(tinfo.name)
                    if target_file is None:
                        continue
                    target_file.parent.mkdir(parents=True, exist_ok=True)
                    extracted = tf.extractfile(tinfo)
                    if extracted is None:
                        continue
                    with extracted, target_file.open("wb") as dst:
                        written = 0
                        while True:
                            chunk = extracted.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                                raise ValueError("TAR stream exceeded uncompressed cap")
                            dst.write(chunk)
                    os.chmod(str(target_file), 0o600)
        except tarfile.TarError as exc:
            raise ValueError("Malformed TAR archive") from exc
    else:
        raise ValueError("Unsupported archive format (use .zip, .tar.gz, or .tgz)")

    # Unwrap single top-level wrapper folder (standard GitHub/GitLab archive structure)
    top_entries = [p for p in dest_real.iterdir() if not p.name.startswith(".")]
    if len(top_entries) == 1 and top_entries[0].is_dir() and not top_entries[0].is_symlink():
        return Path(os.path.realpath(str(top_entries[0])))
    return dest_real


class SlidingRateLimiter:
    """Thread-safe per-client token-bucket rate limiter."""

    def __init__(self, rate_per_min: int = 120, burst: int = 40) -> None:
        self.rate_per_sec = rate_per_min / 60.0
        self.burst = float(burst)
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, client_key: str, cost: float = 1.0) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > 2048:
                self._buckets.clear()
            tokens, last_t = self._buckets.get(client_key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last_t) * self.rate_per_sec)
            if tokens < cost:
                self._buckets[client_key] = (tokens, now)
                return False
            self._buckets[client_key] = (tokens - cost, now)
            return True


def verify_same_origin_request(headers: Any) -> bool:
    """Defend localhost mutating endpoints against cross-site browser drive-by CSRF."""
    sec_site = (headers.get("sec-fetch-site") or "").strip().lower()
    if sec_site and sec_site not in {"same-origin", "none"}:
        return False

    origin = (headers.get("origin") or "").strip()
    host = (headers.get("host") or "").strip().lower()
    if origin and host:
        parsed = urlparse(origin)
        origin_host = (parsed.netloc or "").strip().lower()
        if origin_host and origin_host != host:
            return False
    return True
