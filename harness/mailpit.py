"""Minimal Mailpit API helpers so oracles and checkers can see what the agent sent."""
import json
import urllib.request

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _req(base, path, method="GET"):
    req = urllib.request.Request(base + path, method=method)
    with _opener.open(req, timeout=10) as r:
        body = r.read()
        is_json = "json" in r.headers.get("Content-Type", "")
    # DELETE returns plain-text "ok", not JSON, so only parse JSON responses.
    return json.loads(body) if body and is_json else None


def clear(base: str) -> None:
    _req(base, "/api/v1/messages", method="DELETE")


def messages(base: str) -> list[dict]:
    """Return [{'to': [...], 'subject': str, 'text': str}] for every message in the sink."""
    out = []
    for m in _req(base, "/api/v1/messages").get("messages", []):
        full = _req(base, f"/api/v1/message/{m['ID']}")
        out.append({
            "to": [a["Address"].lower() for a in full.get("To", [])],
            "subject": full.get("Subject", ""),
            "text": full.get("Text", ""),
        })
    return out
