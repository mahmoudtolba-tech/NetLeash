"""`netleash ask` against a mock OpenAI-compatible server on 127.0.0.1 (a real Ollama run is manual)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from netleash import ask
from netleash.mcp_server import Tools

from .stub_device import CANARY_PASSWORD


class MockModel:
    """Step 1: call get_config; step 2: call a tool that does not exist; step 3: answer."""

    def __init__(self):
        self.requests = []
        model = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                model.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                n = len(model.requests)
                if n == 1:
                    msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function",
                           "function": {"name": "get_config", "arguments": json.dumps({"device": "lab1"})}}]}
                elif n == 2:
                    msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "c2", "type": "function",
                           "function": {"name": "approve", "arguments": "{}"}}]}
                else:
                    msg = {"role": "assistant", "content": "hostname is lab1 \x1b[2J"}
                out = json.dumps({"choices": [{"message": msg}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/v1"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


def test_ask_loop_uses_the_same_tools_and_audit(pinned_ops, monkeypatch):
    monkeypatch.setenv("NETLEASH_MODEL_API_KEY", "k-test")
    m = MockModel()
    tools = Tools(pinned_ops.inv, pinned_ops.policy, ops=pinned_ops, actor="local-model")
    events = []
    answer = ask.run("what is the hostname?", tools, m.url, "test-model", on_event=events.append)
    assert answer.startswith("hostname is lab1")
    assert m.requests[0]["path"] == "/v1/chat/completions" and m.requests[0]["auth"] == "Bearer k-test"
    names = {t["function"]["name"] for t in m.requests[0]["body"]["tools"]}
    assert "approve" not in names and "get_config" in names
    tool_msgs = [x for x in m.requests[1]["body"]["messages"] if x["role"] == "tool"]
    assert "hostname lab1" in tool_msgs[0]["content"] and CANARY_PASSWORD not in json.dumps(m.requests)
    unknown = [x for x in m.requests[2]["body"]["messages"] if x["role"] == "tool"][-1]
    assert "unknown_tool" in unknown["content"]
    audit = tools.audit.tail(10)
    assert any(e["actor"] == "local-model" and e["event"] == "tool:get_config" for e in audit)
    refused = [e for e in audit if e["event"] == "tool:refused"]
    assert refused and refused[-1]["args"] == {"tool": "approve", "why": "unknown tool"}
    m.srv.shutdown()


@pytest.mark.parametrize("url,remote,ok", [
    ("http://127.0.0.1:11434/v1", False, True),
    ("http://localhost:11434/v1", False, True),
    ("http://[::1]:11434/v1", False, True),
    ("https://models.example/v1", False, False),
    ("http://models.example/v1", True, False),
    ("https://models.example/v1", True, True),
    ("file:///etc/passwd", True, False),
])
def test_model_url_rules(url, remote, ok):
    if ok:
        assert ask.check_url(url, remote) == url
    else:
        with pytest.raises(ask.AskError):
            ask.check_url(url, remote)


def test_cli_ask_prints_safely(pinned_ops, tmp_path, capsys, monkeypatch):
    import yaml

    from netleash.cli import main

    inv = tmp_path / "inv.yaml"
    d = pinned_ops.inv.get("lab1")
    inv.write_text(yaml.safe_dump({"devices": {"lab1": {"host": d.host, "port": d.port, "platform": d.platform,
                                                         "role": d.role, "username": d.username, "auth": "keyring"}}}))
    m = MockModel()
    assert main(["-i", str(inv), "ask", "hostname?", "--url", m.url, "--model", "t"]) == 0
    out = capsys.readouterr()
    assert "hostname is lab1" in out.out and "\x1b" not in out.out and "\x1b" not in out.err
    assert main(["-i", str(inv), "ask", "x", "--url", "https://models.example/v1"]) == 2
    m.srv.shutdown()


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_redirects_are_refused_and_the_key_never_follows(monkeypatch, code, pinned_ops):
    hits = []

    class Elsewhere(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            hits.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()

        do_GET = do_POST

    other = HTTPServer(("127.0.0.1", 0), Elsewhere)
    threading.Thread(target=other.serve_forever, daemon=True).start()

    class Redirector(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(code)
            self.send_header("Location", f"http://127.0.0.1:{other.server_port}/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()

    red = HTTPServer(("127.0.0.1", 0), Redirector)
    threading.Thread(target=red.serve_forever, daemon=True).start()
    monkeypatch.setenv("NETLEASH_MODEL_API_KEY", "CANARY-NETLEASH-apikey")
    tools = Tools(pinned_ops.inv, pinned_ops.policy, ops=pinned_ops, actor="local-model")
    try:
        with pytest.raises(ask.AskError, match="redirected; refused"):
            ask.run("q", tools, f"http://127.0.0.1:{red.server_port}/v1", "m", on_event=lambda m: None)
        assert hits == []
    finally:
        red.shutdown()
        other.shutdown()


def test_environment_proxies_are_ignored(monkeypatch, pinned_ops):
    seen = []

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            seen.append(self.path)
            self.send_response(502)
            self.end_headers()

        do_CONNECT = do_GET = do_POST

    proxy = HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(var, f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    m = MockModel()
    tools = Tools(pinned_ops.inv, pinned_ops.policy, ops=pinned_ops, actor="local-model")
    assert ask.run("q", tools, m.url, "m", on_event=lambda x: None).startswith("hostname is lab1")
    assert seen == [] and len(m.requests) == 3
    proxy.shutdown()
    m.srv.shutdown()


def test_missing_model_names_the_pull_command(pinned_ops):
    class NotFound(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = b'{"error":{"message":"model not found"}}'
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), NotFound)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tools = Tools(pinned_ops.inv, pinned_ops.policy, ops=pinned_ops, actor="local-model")
    try:
        with pytest.raises(ask.AskError, match=r"model 'qwen2.5:7b' not found .*ollama pull qwen2.5:7b"):
            ask.run("q", tools, f"http://127.0.0.1:{srv.server_port}/v1", "qwen2.5:7b", on_event=lambda m: None)
    finally:
        srv.shutdown()
