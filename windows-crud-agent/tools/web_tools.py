"""READ-only web search and URL-reading tools (auto-run, no approval required)."""

from __future__ import annotations

import json
import os
from typing import Any

import httpx

HTTP_TIMEOUT_SECONDS = 15.0
MAX_FETCH_CHARS = 4000


def _search_tavily(query: str, max_results: int, api_key: str) -> list[dict[str, str]]:
    payload = {"api_key": api_key, "query": query, "max_results": max_results}
    with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS) as client:
        resp = client.post("https://api.tavily.com/search", json=payload)
        resp.raise_for_status()
        data = resp.json()
    return [
        {
            "title": str(item.get("title", "")),
            "url": str(item.get("url", "")),
            "snippet": str(item.get("content", "")),
        }
        for item in (data.get("results") or [])[:max_results]
    ]


def _search_exa(query: str, max_results: int, api_key: str) -> list[dict[str, str]]:
    headers = {"x-api-key": api_key, "Content-Type": "application/json"}
    payload = {"query": query, "numResults": max_results, "contents": {"text": {"maxCharacters": 400}}}
    with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS) as client:
        resp = client.post("https://api.exa.ai/search", headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
    return [
        {
            "title": str(item.get("title", "")),
            "url": str(item.get("url", "")),
            "snippet": str(item.get("text") or item.get("snippet") or ""),
        }
        for item in (data.get("results") or [])[:max_results]
    ]


def _search_serper(query: str, max_results: int, api_key: str) -> list[dict[str, str]]:
    headers = {"X-API-KEY": api_key, "Content-Type": "application/json"}
    payload = {"q": query, "num": max_results}
    with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS) as client:
        resp = client.post("https://google.serper.dev/search", headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
    return [
        {
            "title": str(item.get("title", "")),
            "url": str(item.get("link") or item.get("url") or ""),
            "snippet": str(item.get("snippet", "")),
        }
        for item in (data.get("organic") or [])[:max_results]
    ]


def web_search(query: str, max_results: int = 5) -> dict[str, Any]:
    cleaned = (query or "").strip()
    if not cleaned:
        return {
            "ok": False,
            "provider": "none",
            "target": "",
            "results": [],
            "output": "Search query cannot be empty.",
        }

    limit = max(1, min(int(max_results or 5), 10))
    providers = [
        ("tavily", os.getenv("TAVILY_API_KEY", "").strip(), _search_tavily),
        ("exa", os.getenv("EXA_API_KEY", "").strip(), _search_exa),
        ("serper", os.getenv("SERPER_API_KEY", "").strip(), _search_serper),
    ]

    active = [(name, key, fn) for name, key, fn in providers if key]
    if not active:
        return {
            "ok": False,
            "provider": "none",
            "target": cleaned,
            "results": [],
            "output": (
                "No web search API key configured "
                "(set TAVILY_API_KEY, EXA_API_KEY, or SERPER_API_KEY in .env)."
            ),
        }

    last_error = ""
    for name, key, fn in active:
        try:
            results = fn(cleaned, limit, key)
            return {
                "ok": True,
                "provider": name,
                "target": cleaned,
                "results": results,
                "output": json.dumps(results, indent=2),
            }
        except Exception as exc:
            last_error = f"{name}: {exc}"

    return {
        "ok": False,
        "provider": "none",
        "target": cleaned,
        "results": [],
        "output": f"Web search failed ({last_error}).",
    }


def fetch_url(url: str) -> dict[str, Any]:
    target = (url or "").strip()
    if not target.lower().startswith(("http://", "https://")):
        return {
            "ok": False,
            "target": target,
            "truncated": False,
            "output": "Invalid URL: only http:// and https:// URLs are allowed.",
        }

    reader_url = f"https://r.jina.ai/{target}"
    try:
        with httpx.Client(
            timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=True
        ) as client:
            resp = client.get(reader_url, headers={"Accept": "text/markdown"})
            resp.raise_for_status()
            text = resp.text
    except Exception as exc:
        return {
            "ok": False,
            "target": target,
            "truncated": False,
            "output": f"Failed to fetch URL via Jina Reader: {exc}",
        }

    truncated = len(text) > MAX_FETCH_CHARS
    output = text[:MAX_FETCH_CHARS]
    return {
        "ok": True,
        "target": target,
        "truncated": truncated,
        "output": output,
    }
