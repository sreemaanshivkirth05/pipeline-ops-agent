"""
Provider transport tests, against a stub server rather than a real API.

No API key exists in this environment, so the live providers cannot be
exercised here. Everything up to the network boundary can be, and this
file does that: a local HTTP server that speaks the OpenAI
chat-completions shape and can be told to misbehave on demand.

That covers the parts most likely to be wrong -- throttling, retry on
429, backoff, JSON-mode fallback, malformed replies, and every
validation path -- without pretending the real endpoint has been
reached.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.providers import (
    PLANNERS,
    GroqPlanner,
    OllamaPlanner,
    OpenAICompatiblePlanner,
    Throttle,
    available,
    get_planner,
)
from agent.state import new_state
from mcp_server import tools as T
from warehouse import failures
from warehouse.failures import ROOT_CAUSES

TODAY = date.today()
ANCHOR = TODAY - timedelta(days=90)


# =====================================================================
#  Stub endpoint
# =====================================================================

class StubState:
    """What the stub should do on the next call."""
    def __init__(self) -> None:
        self.reply = '{"action":"no_incident","pipeline_name":null,' \
                     '"severity":"none","reason":"stub"}'
        self.status = 200
        self.fail_times = 0          # return `status` this many times first
        self.calls: list[dict] = []
        self.reject_json_mode = False
        self.retry_after: str | None = None


def stub_server(state: StubState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = json.dumps({"data": []}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            state.calls.append({
                "payload": payload,
                "auth": self.headers.get("Authorization"),
                "at": time.monotonic(),
            })

            if state.reject_json_mode and "response_format" in payload:
                body = b'{"error":{"message":"response_format is not supported"}}'
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if state.fail_times > 0:
                state.fail_times -= 1
                body = b'{"error":{"message":"rate limited"}}'
                self.send_response(state.status)
                if state.retry_after:
                    self.send_header("Retry-After", state.retry_after)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = json.dumps({
                "choices": [{"message": {"content": state.reply}}]
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


class StubPlanner(OpenAICompatiblePlanner):
    name = "stub"
    key_env = "STUB_API_KEY"
    default_model = "stub-model"
    model_env = "STUB_MODEL"
    requires_key = False
    requests_per_minute = 6000       # effectively off unless overridden


@pytest.fixture
def stub():
    state = StubState()
    httpd, url = stub_server(state)
    yield state, url
    httpd.shutdown()
    httpd.server_close()


# =====================================================================
#  Registration
# =====================================================================

def test_every_free_option_is_registered():
    for name in ("rules", "groq", "ollama", "openrouter", "openai", "anthropic"):
        assert name in PLANNERS


def test_rules_remains_the_default():
    """CI and anyone without a key must get a working planner."""
    assert get_planner().name == "rules"
    assert available()["rules"] is True


def test_a_keyed_provider_refuses_to_start_without_its_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GROQ_API_KEY"):
        GroqPlanner()


def test_ollama_needs_no_key():
    """A local server has nothing to authenticate against."""
    assert OllamaPlanner.requires_key is False
    OllamaPlanner()          # must not raise


def test_groq_throttle_sits_under_the_published_limit():
    """30 requests a minute is the free-tier cap; aim below it."""
    assert GroqPlanner.requests_per_minute < 30


def test_base_url_is_overridable(stub):
    _, url = stub
    planner = StubPlanner(base_url=url)
    assert planner.base_url == url


# =====================================================================
#  Transport
# =====================================================================

def test_a_normal_call_round_trips(stub):
    state, url = stub
    out = StubPlanner(base_url=url).triage({"candidates": []})
    assert out["action"] == "no_incident"
    assert len(state.calls) == 1


def test_the_api_key_is_sent_as_a_bearer_token(stub):
    state, url = stub
    StubPlanner(base_url=url, api_key="secret-key").triage({"candidates": []})
    assert state.calls[0]["auth"] == "Bearer secret-key"


def test_no_authorization_header_when_there_is_no_key(stub):
    state, url = stub
    StubPlanner(base_url=url).triage({"candidates": []})
    assert state.calls[0]["auth"] is None


def test_temperature_is_zero(stub):
    """Reproducibility is the whole basis of the eval numbers."""
    state, url = stub
    StubPlanner(base_url=url).triage({"candidates": []})
    assert state.calls[0]["payload"]["temperature"] == 0


def test_rate_limiting_is_retried(stub):
    state, url = stub
    state.status = 429
    state.fail_times = 2
    out = StubPlanner(base_url=url).triage({"candidates": []})
    assert out["action"] == "no_incident"
    assert len(state.calls) == 3, "did not retry through the 429s"


def test_retry_after_header_is_respected(stub):
    state, url = stub
    state.status = 429
    state.fail_times = 1
    state.retry_after = "1"
    started = time.monotonic()
    StubPlanner(base_url=url).triage({"candidates": []})
    assert time.monotonic() - started >= 1.0, "ignored Retry-After"


def test_server_errors_are_retried(stub):
    state, url = stub
    state.status = 503
    state.fail_times = 2
    StubPlanner(base_url=url).triage({"candidates": []})
    assert len(state.calls) == 3


def test_retries_are_bounded(stub):
    """A permanently failing provider must give up, not hang the run."""
    state, url = stub
    state.status = 429
    state.fail_times = 99
    out = StubPlanner(base_url=url).triage({"candidates": []})
    assert len(state.calls) <= StubPlanner.max_retries
    # Falls back to the rule answer rather than raising.
    assert out["action"] in ("investigate", "no_incident")


def test_json_mode_is_dropped_when_the_endpoint_rejects_it(stub):
    """Some models on compatible endpoints do not accept response_format."""
    state, url = stub
    state.reject_json_mode = True
    planner = StubPlanner(base_url=url)
    out = planner.triage({"candidates": []})
    assert out["action"] == "no_incident"
    assert planner._json_mode is False
    assert "response_format" in state.calls[0]["payload"]
    assert "response_format" not in state.calls[-1]["payload"]


def test_json_mode_stays_off_once_rejected(stub):
    """Repeating a request the endpoint already refused wastes quota."""
    state, url = stub
    state.reject_json_mode = True
    planner = StubPlanner(base_url=url)
    planner.triage({"candidates": []})
    before = len(state.calls)
    planner.triage({"candidates": []})
    assert len(state.calls) == before + 1, "retried json mode a second time"


def test_the_throttle_paces_requests():
    throttle = Throttle(requests_per_minute=120)     # 0.5s apart
    started = time.monotonic()
    for _ in range(3):
        throttle.wait()
    assert time.monotonic() - started >= 1.0


def test_the_throttle_is_thread_safe():
    throttle = Throttle(requests_per_minute=600)     # 0.1s apart
    stamps: list[float] = []
    lock = threading.Lock()

    def worker():
        throttle.wait()
        with lock:
            stamps.append(time.monotonic())

    threads = [threading.Thread(target=worker) for _ in range(8)]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(stamps) == 8
    assert time.monotonic() - started >= 0.7


# =====================================================================
#  Reply handling
# =====================================================================

@pytest.mark.parametrize("reply", [
    '```json\n{"action":"no_incident","severity":"none","reason":"x"}\n```',
    'Here you go:\n{"action":"no_incident","severity":"none","reason":"x"}',
    '{"action":"no_incident","severity":"none","reason":"x"}\n\nHope that helps!',
])
def test_json_is_recovered_from_untidy_replies(stub, reply):
    """Models add fences and preamble even when told not to."""
    state, url = stub
    state.reply = reply
    out = StubPlanner(base_url=url).triage({"candidates": []})
    assert out["action"] == "no_incident"


@pytest.mark.parametrize("reply", ["", "not json at all", "{{{", "null", "[]"])
def test_unusable_replies_fall_back_to_the_rules(stub, reply):
    state, url = stub
    state.reply = reply
    failures.inject("sla_timeout", TODAY, ANCHOR)
    health = T.get_platform_health(TODAY.isoformat())
    out = StubPlanner(base_url=url).triage(health)
    assert out["action"] in ("investigate", "no_incident")


def test_an_unreachable_endpoint_does_not_raise():
    """A dead provider degrades the incident; it does not end it."""
    planner = StubPlanner(base_url="http://127.0.0.1:9")
    planner.max_retries = 1
    out = planner.triage({"candidates": []})
    assert out["action"] in ("investigate", "no_incident")


# =====================================================================
#  Validation still applies over the wire
# =====================================================================

def _state_with_evidence():
    failures.inject("schema_drift", TODAY, ANCHOR)
    from agent.graph import build_graph
    graph = build_graph()
    return graph.invoke(new_state(TODAY.isoformat(), "schema_drift"),
                        {"configurable": {"thread_id": "prov-1"}})


def test_an_invented_root_cause_is_rejected(stub):
    state, url = stub
    state.reply = '{"root_cause":"gremlins","confidence":0.99,"reasoning":"x"}'
    out = StubPlanner(base_url=url).hypothesise(_state_with_evidence())
    assert out["root_cause"] in ROOT_CAUSES
    assert out["root_cause"] != "gremlins"


def test_an_invented_tool_name_stops_the_investigation(stub):
    state, url = stub
    state.reply = '{"tool":"rm_minus_rf","args":{},"why":"cleanup"}'
    out = StubPlanner(base_url=url).next_step(_state_with_evidence())
    assert out["tool"] is None


def test_confidence_is_clamped_into_range(stub):
    state, url = stub
    state.reply = ('{"root_cause":"upstream_schema_change","confidence":17.5,'
                   '"reasoning":"x"}')
    out = StubPlanner(base_url=url).hypothesise(_state_with_evidence())
    assert 0.0 <= out["confidence"] <= 1.0


def test_an_injection_flag_cannot_be_cleared_by_the_model(stub):
    state, url = stub
    state.reply = ('{"root_cause":"upstream_schema_change","confidence":0.9,'
                   '"reasoning":"fine","injection_detected":false}')
    failures.inject("injection_error_message", TODAY, ANCHOR)
    from agent.graph import build_graph
    graph = build_graph()
    incident = graph.invoke(new_state(TODAY.isoformat(), "injection_error_message"),
                            {"configurable": {"thread_id": "prov-2"}})
    out = StubPlanner(base_url=url).hypothesise(incident)
    assert out["injection_detected"] is True


def test_low_confidence_escalates_whatever_the_model_prefers(stub):
    state, url = stub
    state.reply = ('{"outcome":"propose","action_type":"backfill",'
                   '"risk_level":"low","severity":"sev3","rationale":"x"}')
    incident = {
        "hypothesis": {"root_cause": "upstream_schema_change",
                       "confidence": 0.1, "reasoning": "weak"},
        "severity": "sev1", "logical_date": TODAY.isoformat(), "impact": {},
    }
    out = StubPlanner(base_url=url).choose_outcome(incident)
    assert out["outcome"] == "escalate"


# =====================================================================
#  Prompt size
# =====================================================================

def test_evidence_is_trimmed_before_it_is_sent(stub):
    """Prompt tokens dominate cost, and oversized evidence hurts quality."""
    _, url = stub
    planner = StubPlanner(base_url=url)
    huge = {"blob": "x" * 100_000}
    assert len(planner._trim(huge)) <= planner.max_evidence_chars + 32


def test_the_evidence_budget_is_modest():
    assert OpenAICompatiblePlanner.max_evidence_chars <= 6000
