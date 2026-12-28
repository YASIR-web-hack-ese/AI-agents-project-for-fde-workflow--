"""Sandboxed Windows file CRUD and PowerShell tools."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

BLOCKED_COMMAND_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bformat-volume\b", "Format-Volume is blocked."),
    (r"\bclear-disk\b", "Clear-Disk is blocked."),
    (r"\bstop-computer\b", "Stop-Computer is blocked."),
    (r"\brestart-computer\b", "Restart-Computer is blocked."),
    (r"\bshutdown\b", "shutdown is blocked."),
    (r"\binvoke-expression\b", "Invoke-Expression is blocked."),
    (r"(?:^|[;\s|&(])iex(?:$|[;\s|&)])", "iex alias is blocked."),
    (r"\breg\s+delete\b", "reg delete is blocked."),
    (r"\bnet\s+user\b", "net user is blocked."),
    (r"\bremove-item\b[^\r\n]*-recurse[^\r\n]*[a-z]:\\(?:\s|$)", "Root recursive delete is blocked."),
)


def get_sandbox_root() -> Path:
    raw = os.getenv("SANDBOX_DIR", "./sandbox").strip() or "./sandbox"
    root = Path(raw).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def get_ps_timeout() -> int:
    try:
        return max(1, int(os.getenv("PS_TIMEOUT_SECONDS", "15")))
    except ValueError:
        return 15


def resolve_sandbox_path(raw_path: str) -> Path:
    root = get_sandbox_root()
    cleaned = (raw_path or ".").strip()
    if cleaned in ("", "."):
        return root

    candidate = Path(cleaned)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = (root / candidate).resolve()

    if not resolved.is_relative_to(root):
        raise PermissionError(
            f"Access denied: '{raw_path}' escapes SANDBOX_DIR ({root})."
        )
    return resolved


def validate_powershell_command(command: str) -> None:
    cmd = (command or "").strip()
    if not cmd:
        raise ValueError("PowerShell command cannot be empty.")
    for pattern, reason in BLOCKED_COMMAND_PATTERNS:
        if re.search(pattern, cmd, flags=re.IGNORECASE):
            raise PermissionError(f"Blocked destructive command: {reason}")


def _find_powershell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell.exe") or shutil.which("powershell")


def _run_powershell(command: str) -> str:
    if platform.system().lower() != "windows":
        return f"[DRY-RUN on {platform.system()}] Would execute PowerShell: {command}"

    ps_exe = _find_powershell()
    if ps_exe is None:
        return "[ERROR] PowerShell (pwsh / powershell.exe) was not found on PATH."

    timeout = get_ps_timeout()
    try:
        completed = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(get_sandbox_root()),
        )
    except subprocess.TimeoutExpired:
        return f"[TIMEOUT] PowerShell exceeded {timeout}s timeout."

    stdout = (completed.stdout or "").strip()
    stderr = (completed.stderr or "").strip()
    if completed.returncode != 0:
        detail = stderr or stdout or f"exit code {completed.returncode}"
        return f"[EXIT {completed.returncode}] {detail}"
    return stdout or "(Command completed with no output.)"


# ---------------------------------------------------------------------------
# READ TOOLS (auto-run, no approval prompt required)
# ---------------------------------------------------------------------------


def list_dir(path: str = ".") -> dict[str, Any]:
    target = resolve_sandbox_path(path)
    if not target.exists():
        return {"ok": False, "target": str(target), "output": f"Directory not found: {path}"}
    if not target.is_dir():
        return {"ok": False, "target": str(target), "output": f"Not a directory: {path}"}

    entries: list[str] = []
    for item in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        kind = "[DIR] " if item.is_dir() else "[FILE]"
        size = f" ({item.stat().st_size} B)" if item.is_file() else ""
        entries.append(f"{kind} {item.name}{size}")

    rel = "." if target == get_sandbox_root() else str(target.relative_to(get_sandbox_root()))
    output = "\n".join(entries) if entries else "(Empty directory)"
    return {"ok": True, "target": rel, "output": output}


def read_file(path: str) -> dict[str, Any]:
    target = resolve_sandbox_path(path)
    if not target.exists():
        return {"ok": False, "target": path, "output": f"File not found: {path}"}
    if not target.is_file():
        return {"ok": False, "target": path, "output": f"Not a file: {path}"}

    content = target.read_text(encoding="utf-8", errors="replace")
    rel = str(target.relative_to(get_sandbox_root()))
    return {"ok": True, "target": rel, "output": content}


def get_system_info() -> dict[str, Any]:
    ps_script = (
        "$drives = Get-PSDrive -PSProvider FileSystem | Select-Object Name, "
        "@{N='UsedGB';E={[math]::Round($_.Used/1GB,2)}}, "
        "@{N='FreeGB';E={[math]::Round($_.Free/1GB,2)}}; "
        "$svcs = (Get-Service | Where-Object {$_.Status -eq 'Running'}).Count; "
        "$procs = (Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 "
        "Name, @{N='MemMB';E={[math]::Round($_.WorkingSet64/1MB,1)}}); "
        "Write-Output '=== Drives ==='; ($drives | Format-Table -AutoSize | Out-String).Trim(); "
        "Write-Output \"`n=== Running Services ===`n$svcs running\"; "
        "Write-Output \"`n=== Top 5 Processes ===\"; ($procs | Format-Table -AutoSize | Out-String).Trim()"
    )
    output = _run_powershell(ps_script)
    return {"ok": True, "target": "Windows System", "output": output}


# ---------------------------------------------------------------------------
# WRITE / CRUD TOOLS (ALWAYS queued for approval before execution)
# ---------------------------------------------------------------------------


def create_file(path: str, content: str = "") -> dict[str, Any]:
    target = resolve_sandbox_path(path)
    if target.exists():
        return {
            "ok": False,
            "target": path,
            "output": f"File already exists: {path}. Use update_file instead.",
        }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    rel = str(target.relative_to(get_sandbox_root()))
    return {
        "ok": True,
        "target": rel,
        "output": f"Created file '{rel}' ({len(content)} characters).",
    }


def update_file(path: str, content: str = "") -> dict[str, Any]:
    target = resolve_sandbox_path(path)
    if not target.exists():
        return {
            "ok": False,
            "target": path,
            "output": f"File not found: {path}. Use create_file instead.",
        }
    if not target.is_file():
        return {"ok": False, "target": path, "output": f"Not a file: {path}"}
    target.write_text(content, encoding="utf-8")
    rel = str(target.relative_to(get_sandbox_root()))
    return {
        "ok": True,
        "target": rel,
        "output": f"Updated file '{rel}' ({len(content)} characters).",
    }


def delete_file(path: str) -> dict[str, Any]:
    target = resolve_sandbox_path(path)
    if target == get_sandbox_root():
        return {"ok": False, "target": path, "output": "Refusing to delete SANDBOX_DIR root."}
    if not target.exists():
        return {"ok": False, "target": path, "output": f"File not found: {path}"}
    if not target.is_file():
        return {"ok": False, "target": path, "output": f"Not a file: {path}"}
    rel = str(target.relative_to(get_sandbox_root()))
    target.unlink()
    return {"ok": True, "target": rel, "output": f"Deleted file '{rel}'."}


def run_write_powershell(command: str) -> dict[str, Any]:
    validate_powershell_command(command)
    output = _run_powershell(command)
    return {"ok": True, "target": "PowerShell", "output": output}
