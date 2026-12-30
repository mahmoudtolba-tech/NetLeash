"""`netleash ask "question"`: a small tool-calling loop against a local model (Ollama's
OpenAI-compatible API at http://127.0.0.1:11434/v1 by default). It calls the SAME tool
functions as the MCP server, with the same redaction and the same audit log (actor
"local-model"). No MCP client needed.

A non-loopback model URL needs --allow-remote and must be https; it is printed at start.
An API key, if any, comes only from the NETLEASH_MODEL_API_KEY environment variable.
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .errors import NetLeashError
from .mcp_server import INSTRUCTIONS, Tools

DEFAULT_URL = "http://127.0.0.1:11434/v1"
MAX_STEPS = 8
MAX_RESULT_CHARS = 24_000

TOOL_SCHEMAS = [
    ("list_devices", "List inventory devices.", {"role": {"type": "string"}}, []),
    ("device_facts", "Reachability, platform, redacted version and alias status of one device.",
     {"device": {"type": "string"}}, ["device"]),
    ("run_show", "Run one read-only, policy-checked command on one inventory device.",
     {"device": {"type": "string"}, "command": {"type": "string"}}, ["device", "command"]),
    ("run_show_many", "Run one read-only command on up to 20 devices.",
     {"devices": {"type": "array", "items": {"type": "string"}}, "command": {"type": "string"}},
     ["devices", "command"]),
    ("get_config", "Redacted running-config, optionally one top-level section.",
     {"device": {"type": "string"}, "section": {"type": "string"}}, ["device"]),
    ("propose_change", "PROPOSE a config change; a human must approve it in a terminal.",
     {"devices": {"type": "array", "items": {"type": "string"}},
      "lines": {"type": "array", "items": {"type": "string"}}, "intent": {"type": "string"},
      "post_checks": {"type": "array", "items": {"type": "object"}}}, ["devices", "lines", "intent"]),
    ("plan_status", "State of a plan.", {"plan_id": {"type": "string"}}, ["plan_id"]),
    ("list_plans", "List plans.", {}, []),
    ("audit_tail", "Last n audit entries (redacted).", {"n": {"type": "integer"}}, []),
]


class AskError(NetLeashError):
    code = "ask"


def check_url(url: str, allow_remote: bool) -> str:
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise AskError("model URL must be http(s)://host[:port]/...")
    host = u.hostname
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if loopback:
        return url
    if not allow_remote:
        raise AskError(f"{host} is not this machine; a remote model needs --allow-remote (redacted device "
                       "data would leave the machine)")
    if u.scheme != "https":
        raise AskError("a remote model URL must be https")
    return url


def _tools_param():
    return [{"type": "function", "function": {
        "name": n, "description": d,
        "parameters": {"type": "object", "properties": p, "required": r, "additionalProperties": False}}}
        for n, d, p, r in TOOL_SCHEMAS]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the request (and the Bearer key) somewhere else: refuse it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AskError(f"the model endpoint answered {code} (redirected; refused)")


# No environment proxies (HTTP(S)_PROXY would see the request and the key), no redirects.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _post(url: str, body: dict, timeout: float) -> dict:
    headers = {"Content-Type": "application/json"}
    key = os.environ.get("NETLEASH_MODEL_API_KEY")
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url.rstrip("/") + "/chat/completions", data=json.dumps(body).encode(),  # noqa: S310 (scheme checked in check_url)
                                 headers=headers, method="POST")
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return json.loads(r.read(4 * 1024 * 1024))
    except urllib.error.HTTPError as e:
        if e.code == 404 and body.get("model"):
            m = str(body["model"])[:80]
            raise AskError(f"model '{m}' not found at {url} (for Ollama: `ollama pull {m}`)") from None
        raise AskError(f"the model endpoint answered HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise AskError(f"cannot reach the model at {url}: {e.reason}") from None
    except ValueError:
        raise AskError("the model returned something that is not JSON") from None


def run(question: str, tools: Tools, url: str, model: str, on_event=print, timeout: float = 120.0) -> str:
    """Returns the model's final answer text (untrusted; the caller prints it through term_safe)."""
    messages = [{"role": "system", "content": INSTRUCTIONS}, {"role": "user", "content": question}]
    for _ in range(MAX_STEPS):
        resp = _post(url, {"model": model, "messages": messages, "tools": _tools_param()}, timeout)
        try:
            msg = resp["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            raise AskError("unexpected reply shape from the model") from None
        calls = msg.get("tool_calls") or []
        messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")})
        if not calls:
            return str(msg.get("content") or "")
        for call in calls[:8]:
            fn = (call.get("function") or {})
            name = fn.get("name")
            try:
                args = fn.get("arguments") or {}
                args = json.loads(args) if isinstance(args, str) else args
                if not isinstance(args, dict):
                    raise ValueError
            except ValueError:
                result = {"ok": False, "error": "input", "message": "arguments must be a JSON object"}
                tools.audit.append(tools.actor, "tool:refused", {"tool": str(name)[:64], "why": "bad arguments"},
                                   result)
            else:
                if name not in {n for n, *_ in TOOL_SCHEMAS}:
                    result = {"ok": False, "error": "unknown_tool", "message": f"no tool {str(name)[:40]}"}
                    tools.audit.append(tools.actor, "tool:refused", {"tool": str(name)[:64], "why": "unknown tool"},
                                       result)
                else:
                    on_event(f"[tool] {name} {json.dumps(args)[:300]}")
                    try:
                        result = getattr(tools, name)(**args)
                    except TypeError:
                        result = {"ok": False, "error": "input", "message": "wrong arguments for this tool"}
                        tools.audit.append(tools.actor, "tool:refused", {"tool": name, "why": "wrong arguments"},
                                           result)
            text = json.dumps(result)
            if len(text) > MAX_RESULT_CHARS:
                text = text[:MAX_RESULT_CHARS] + "...[truncated]"
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""), "name": name, "content": text})
    return "[stopped: the model used the maximum number of tool steps]"
