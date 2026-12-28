"""LLM router, deterministic fallback, approval queue, and audit logger."""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

import httpx

from tools import web_tools, windows_crud

APPROVAL_TTL_SECONDS = 300
MAX_AUDIT_LOGS = 200

SYSTEM_PROMPT = """You are a careful Windows CRUD assistant operating strictly inside a sandbox folder.
Always respond with a single JSON object matching:
{"tool": "<tool_name>", "args": {<arguments>}, "reason": "<short explanation>"}

Available tools:
- list_dir: {"path": "."} (READ, auto-run)
- read_file: {"path": "notes.txt"} (READ, auto-run)
- get_system_info: {} (READ, auto-run)
- web_search: {"query": "...", "max_results": 5} (READ, auto-run)
- fetch_url: {"url": "https://example.com"} (READ, auto-run)
- create_file: {"path": "notes.txt", "content": "..."} (WRITE, requires approval)
- update_file: {"path": "notes.txt", "content": "..."} (WRITE, requires approval)
- delete_file: {"path": "notes.txt"} (WRITE, requires approval)
- run_write_powershell: {"command": "..."} (WRITE, requires approval)
- reply: {"message": "..."} (plain answer, no tool execution)
"""

WRITE_TOOL_OPERATION: dict[str, str] = {
    "create_file": "CREATE",
    "update_file": "UPDATE",
    "delete_file": "DELETE",
    "run_write_powershell": "SHELL_WRITE",
}

READ_TOOLS = {"list_dir", "read_file", "get_system_info", "web_search", "fetch_url"}

_PENDING_ACTIONS: dict[str, dict[str, Any]] = {}
_AUDIT_LOGS: deque[dict[str, Any]] = deque(maxlen=MAX_AUDIT_LOGS)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _record_log(
    operation: str,
    target: str,
    status: str,
    result: str,
    action_id: str | None = None,
) -> dict[str, Any]:
    entry = {
        "timestamp": _utc_now(),
        "action_id": action_id,
        "operation": operation,
        "target": target,
        "status": status,
        "result": result,
    }
    _AUDIT_LOGS.appendleft(entry)
    return entry


def get_audit_logs(limit: int = 50) -> list[dict[str, Any]]:
    return list(_AUDIT_LOGS)[: max(1, min(limit, MAX_AUDIT_LOGS))]


def _prune_expired() -> None:
    now = time.time()
    expired = [
        aid for aid, item in _PENDING_ACTIONS.items() if now >= item["expires_at"]
    ]
    for aid in expired:
        item = _PENDING_ACTIONS.pop(aid)
        _record_log(
            operation=item["operation"],
            target=item["target"],
            status="expired",
            result="Approval request expired after 5 minutes.",
            action_id=aid,
        )


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.S).strip()
    return json.loads(cleaned)


def _call_gemini(message: str, api_key: str) -> dict[str, Any]:
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.5-flash:generateContent?key={api_key}"
    )
    payload = {
        "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": message}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    with httpx.Client(timeout=20.0) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
    raw = data["candidates"][0]["content"]["parts"][0]["text"]
    return _extract_json(raw)


def _call_openrouter(message: str, api_key: str) -> dict[str, Any]:
    url = "https://openrouter.ai/api/v1/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": "meta-llama/llama-3.3-70b-instruct:free",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": message},
        ],
        "response_format": {"type": "json_object"},
        "temperature": 0.1,
    }
    with httpx.Client(timeout=20.0) as client:
        resp = client.post(url, headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
    raw = data["choices"][0]["message"]["content"]
    return _extract_json(raw)


def _fallback_route(message: str) -> dict[str, Any]:
    msg = message.strip()
    lower = msg.lower()

    # Fetch URL via Jina Reader
    fetch_match = re.search(
        r"^(?:fetch|read\s+url|open\s+url|scrape)\s+(https?://\S+)",
        msg,
        flags=re.I,
    )
    if fetch_match:
        return {
            "tool": "fetch_url",
            "args": {"url": fetch_match.group(1).strip()},
            "reason": f"Fetch clean Markdown from '{fetch_match.group(1).strip()}'.",
        }

    # Web search
    search_match = re.search(
        r"^(?:web\s+search|search(?:\s+the\s+web)?(?:\s+for)?)\s*:?\s+(.+)$",
        msg,
        flags=re.I | re.S,
    )
    if search_match:
        return {
            "tool": "web_search",
            "args": {"query": search_match.group(1).strip(), "max_results": 5},
            "reason": f"Search the web for '{search_match.group(1).strip()}'.",
        }

    # PowerShell command requests
    ps_match = re.search(
        r"^(?:run\s+(?:powershell|pwsh|ps|command)|powershell|pwsh)\s*:?\s+(.+)$",
        msg,
        flags=re.I | re.S,
    )
    if ps_match:
        return {
            "tool": "run_write_powershell",
            "args": {"command": ps_match.group(1).strip()},
            "reason": "Execute requested PowerShell command (approval required).",
        }

    # System info
    if any(k in lower for k in ("system info", "sysinfo", "drives", "processes", "services")):
        return {
            "tool": "get_system_info",
            "args": {},
            "reason": "Gather read-only Windows system information.",
        }

    # Delete file
    del_match = re.search(
        r"(?:delete|remove|rm)\s+(?:file\s+)?['\"]?([^\s'\"]+)['\"]?",
        msg,
        flags=re.I,
    )
    if del_match and lower.startswith(("delete", "remove", "rm")):
        return {
            "tool": "delete_file",
            "args": {"path": del_match.group(1)},
            "reason": f"Delete sandbox file '{del_match.group(1)}' (approval required).",
        }

    # Create file
    create_match = re.search(
        r"(?:create|make|new)\s+(?:file\s+)?['\"]?([^\s'\"]+)['\"]?(?:\s+(?:with|containing|content)\s*:?\s*(.+))?$",
        msg,
        flags=re.I | re.S,
    )
    if create_match and lower.startswith(("create", "make", "new")):
        content = (create_match.group(2) or "").strip()
        if (content.startswith('"') and content.endswith('"')) or (
            content.startswith("'") and content.endswith("'")
        ):
            content = content[1:-1]
        return {
            "tool": "create_file",
            "args": {"path": create_match.group(1), "content": content},
            "reason": f"Create sandbox file '{create_match.group(1)}' (approval required).",
        }

    # Update file
    update_match = re.search(
        r"(?:update|edit|overwrite|write)\s+(?:file\s+)?['\"]?([^\s'\"]+)['\"]?(?:\s+(?:with|to|containing|content)\s*:?\s*(.+))?$",
        msg,
        flags=re.I | re.S,
    )
    if update_match and lower.startswith(("update", "edit", "overwrite", "write")):
        content = (update_match.group(2) or "").strip()
        if (content.startswith('"') and content.endswith('"')) or (
            content.startswith("'") and content.endswith("'")
        ):
            content = content[1:-1]
        return {
            "tool": "update_file",
            "args": {"path": update_match.group(1), "content": content},
            "reason": f"Update sandbox file '{update_match.group(1)}' (approval required).",
        }

    # Read file
    read_match = re.search(
        r"(?:read|show|cat|view|open)\s+(?:file\s+)?['\"]?([^\s'\"]+)['\"]?",
        msg,
        flags=re.I,
    )
    if read_match and lower.startswith(("read", "show", "cat", "view", "open")):
        return {
            "tool": "read_file",
            "args": {"path": read_match.group(1)},
            "reason": f"Read sandbox file '{read_match.group(1)}'.",
        }

    # List directory
    if any(k in lower for k in ("list", "dir", "ls", "files", "folder")):
        dir_match = re.search(
            r"(?:list|dir|ls)\s+(?:dir|directory|folder|files\s+in)?\s*['\"]?([^\s'\"]+)['\"]?",
            msg,
            flags=re.I,
        )
        path = dir_match.group(1) if dir_match else "."
        if path.lower() in ("dir", "directory", "folder", "files", "sandbox"):
            path = "."
        return {
            "tool": "list_dir",
            "args": {"path": path},
            "reason": f"List sandbox directory '{path}'.",
        }

    return {
        "tool": "reply",
        "args": {
            "message": (
                "Try commands like: 'list files', 'system info', "
                "'create hello.txt with Hello World', 'read hello.txt', "
                "'update hello.txt with Updated text', 'delete hello.txt', "
                "or 'run powershell Get-Date'."
            )
        },
        "reason": "Provide quick usage guide.",
    }


def route_message(message: str) -> tuple[dict[str, Any], str]:
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key:
        try:
            return _call_gemini(message, gemini_key), "gemini-2.5-flash"
        except Exception:
            pass

    openrouter_key = os.getenv("OPENROUTER_API_KEY", "").strip()
    if openrouter_key:
        try:
            return _call_openrouter(message, openrouter_key), "openrouter-free"
        except Exception:
            pass

    return _fallback_route(message), "deterministic-fallback"


def _build_preview(tool: str, args: dict[str, Any]) -> tuple[str, str, str]:
    if tool == "create_file":
        path = str(args.get("path", ""))
        content = str(args.get("content", ""))
        cmd = f"Set-Content -Path '{path}' -Value <{len(content)} chars>"
        return path, content or "(empty file)", cmd
    if tool == "update_file":
        path = str(args.get("path", ""))
        content = str(args.get("content", ""))
        cmd = f"Set-Content -Path '{path}' -Value <{len(content)} chars> (overwrite)"
        return path, content or "(empty content)", cmd
    if tool == "delete_file":
        path = str(args.get("path", ""))
        cmd = f"Remove-Item -Path '{path}'"
        return path, f"Permanently delete file '{path}' inside sandbox.", cmd
    command = str(args.get("command", ""))
    return "PowerShell", command, command


def handle_chat(message: str) -> dict[str, Any]:
    _prune_expired()
    decision, provider = route_message(message)
    tool = str(decision.get("tool", "reply"))
    args = decision.get("args") if isinstance(decision.get("args"), dict) else {}
    reason = str(decision.get("reason", ""))

    if tool == "reply":
        reply_text = str(args.get("message", "How can I help with your Windows sandbox?"))
        return {"status": "completed", "provider": provider, "tool": "reply", "reply": reply_text}

    # READ tools execute immediately
    if tool in READ_TOOLS:
        try:
            if tool == "list_dir":
                res = windows_crud.list_dir(str(args.get("path", ".")))
            elif tool == "read_file":
                res = windows_crud.read_file(str(args.get("path", "")))
            elif tool == "web_search":
                res = web_tools.web_search(
                    str(args.get("query", "")),
                    int(args.get("max_results", 5) or 5),
                )
            elif tool == "fetch_url":
                res = web_tools.fetch_url(str(args.get("url", "")))
            else:
                res = windows_crud.get_system_info()
            status_label = "executed" if res.get("ok") else "error"
            _record_log(tool.upper(), str(res.get("target", "")), status_label, str(res.get("output", "")))
            return {
                "status": "completed",
                "provider": provider,
                "tool": tool,
                "reason": reason,
                "target": res.get("target"),
                "reply": res.get("output"),
                "ok": bool(res.get("ok")),
            }
        except PermissionError as exc:
            _record_log(tool.upper(), str(args.get("path", "")), "blocked", str(exc))
            return {
                "status": "blocked",
                "provider": provider,
                "tool": tool,
                "reply": str(exc),
                "ok": False,
            }

    # WRITE tools: validate safety first, then queue for approval
    if tool in WRITE_TOOL_OPERATION:
        operation = WRITE_TOOL_OPERATION[tool]
        target, preview, command = _build_preview(tool, args)

        try:
            if tool == "run_write_powershell":
                windows_crud.validate_powershell_command(command)
            else:
                windows_crud.resolve_sandbox_path(target)
        except (PermissionError, ValueError) as exc:
            _record_log(operation, target, "blocked", str(exc))
            return {
                "status": "blocked",
                "provider": provider,
                "tool": tool,
                "operation": operation,
                "target": target,
                "reply": str(exc),
                "ok": False,
            }

        action_id = str(uuid.uuid4())
        _PENDING_ACTIONS[action_id] = {
            "action_id": action_id,
            "tool": tool,
            "args": args,
            "operation": operation,
            "target": target,
            "preview": preview,
            "command": command,
            "reason": reason,
            "provider": provider,
            "expires_at": time.time() + APPROVAL_TTL_SECONDS,
        }
        return {
            "status": "approval_required",
            "provider": provider,
            "action_id": action_id,
            "operation": operation,
            "target": target,
            "preview": preview,
            "command": command,
            "reason": reason,
        }

    return {
        "status": "completed",
        "provider": provider,
        "tool": "reply",
        "reply": f"Unsupported tool requested: {tool}",
    }


def handle_approval(action_id: str, approved: bool) -> dict[str, Any]:
    _prune_expired()
    item = _PENDING_ACTIONS.pop(action_id, None)
    if item is None:
        return {
            "status": "not_found",
            "ok": False,
            "reply": "Action not found or expired (5-minute approval window).",
        }

    if not approved:
        msg = f"Denied {item['operation']} on '{item['target']}'. No changes were made."
        _record_log(item["operation"], item["target"], "denied", msg, action_id=action_id)
        return {
            "status": "denied",
            "ok": True,
            "action_id": action_id,
            "operation": item["operation"],
            "target": item["target"],
            "reply": msg,
        }

    tool = item["tool"]
    args = item["args"]
    try:
        if tool == "create_file":
            res = windows_crud.create_file(str(args.get("path", "")), str(args.get("content", "")))
        elif tool == "update_file":
            res = windows_crud.update_file(str(args.get("path", "")), str(args.get("content", "")))
        elif tool == "delete_file":
            res = windows_crud.delete_file(str(args.get("path", "")))
        elif tool == "run_write_powershell":
            res = windows_crud.run_write_powershell(str(args.get("command", "")))
        else:
            res = {"ok": False, "target": item["target"], "output": f"Unknown tool: {tool}"}
    except (PermissionError, ValueError) as exc:
        _record_log(item["operation"], item["target"], "blocked", str(exc), action_id=action_id)
        return {
            "status": "blocked",
            "ok": False,
            "action_id": action_id,
            "operation": item["operation"],
            "target": item["target"],
            "reply": str(exc),
        }

    status_label = "approved_executed" if res.get("ok") else "approved_failed"
    _record_log(
        item["operation"],
        str(res.get("target", item["target"])),
        status_label,
        str(res.get("output", "")),
        action_id=action_id,
    )
    return {
        "status": "executed" if res.get("ok") else "error",
        "ok": bool(res.get("ok")),
        "action_id": action_id,
        "operation": item["operation"],
        "target": res.get("target", item["target"]),
        "reply": res.get("output", ""),
    }


def reset_state() -> None:
    """Clear in-memory queues and logs (used by tests)."""
    _PENDING_ACTIONS.clear()
    _AUDIT_LOGS.clear()
