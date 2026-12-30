"""Phase 12c (§M.10) — LLM payload generation extended to the Phase 12 modules.

Covers: PAYLOAD_MODULES lists sqli/xss/nosqli/ldap/deser/xpath/graphql; the per-module
payload action kind (get_inject / deser post_probe / graphql query_probe); the six deser
gadget markers added to PAYLOAD_DENY (case-insensitive) while the original thirteen
markers stay blocked; the unchanged bounds; a deser POST-probe step and a graphql
query-probe step passing the step payloads to scan() without needing scan_url_params;
and get_inject modules still forwarding step payloads to scan_url_params.
"""
import os
import sys

import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.tools.awptf_scan_tool import (MAX_STEP_PAYLOADS, MODULE_SPECS, PAYLOAD_ACTION_KINDS,
                                           PAYLOAD_DENY, PAYLOAD_MODULES, PAYLOAD_MAX_CHARS,
                                           AwptfScanTool, validated_payloads)
from agentic.tools.base_tool import ExecutionContext

RUN = "run-p12c"
TARGET = "https://x.test"
URL = TARGET + "/item?id=1"

ORIGINAL_DENY = ("into outfile", "into dumpfile", "load_file", "xp_cmdshell", "drop table",
                 "truncate table", "delete from", "insert into", "grant ", "shutdown",
                 "--os-shell", "webshell", "web shell")
DESER_DENY = ("!!python/object/apply", "rO0AB", "ysoserial", "CommonsCollections",
              "InvokerTransformer", "TemplatesImpl")


def _ctx(action_kind):
    return ExecutionContext(run_id=RUN, session=requests.Session(), scope_list=[TARGET],
                            step=1, action_kind=action_kind, timeout=5, tool_timeout=5.0)


# ── PAYLOAD_MODULES + per-module payload action kinds ─────────────────────────

def test_payload_modules_list_the_seven_detection_modules():
    assert PAYLOAD_MODULES == ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")


def test_every_payload_module_has_exactly_one_payload_action_kind():
    assert set(PAYLOAD_ACTION_KINDS) == set(PAYLOAD_MODULES)
    assert PAYLOAD_ACTION_KINDS == {"sqli": "get_inject", "xss": "get_inject",
                                    "nosqli": "get_inject", "ldap": "get_inject",
                                    "xpath": "get_inject", "deser": "post_probe",
                                    "graphql": "query_probe"}


@pytest.mark.parametrize("module,kind", [("nosqli", "get_inject"), ("ldap", "get_inject"),
                                         ("xpath", "get_inject"), ("deser", "post_probe"),
                                         ("graphql", "query_probe")])
def test_new_modules_accept_payloads_on_their_own_action_kind(module, kind):
    AwptfScanTool(module).validate_inputs(
        {"url": URL, "action_kind": kind, "payloads": ["probe '"]})


@pytest.mark.parametrize("module,kind", [("deser", "get_inject"), ("graphql", "get_inject"),
                                         ("nosqli", "post_form"), ("xpath", "post_form")])
def test_new_modules_refuse_payloads_on_another_action_kind(module, kind):
    with pytest.raises(ValueError, match="only accepted for"):
        AwptfScanTool(module).validate_inputs(
            {"url": URL, "action_kind": kind, "payloads": ["probe '"]})


def test_a_payload_on_a_non_payload_module_is_still_refused():
    with pytest.raises(ValueError, match="only accepted for"):
        AwptfScanTool("headers").validate_inputs(
            {"url": URL, "action_kind": "get", "payloads": ["probe '"]})


# ── PAYLOAD_DENY: 6 new deser markers, the original 13 still blocked ──────────

@pytest.mark.parametrize("marker", DESER_DENY)
def test_deser_gadget_markers_are_rejected_case_insensitively(marker):
    with pytest.raises(ValueError, match="exploit-class payload"):
        validated_payloads([f"probe {marker} probe"])
    with pytest.raises(ValueError, match="exploit-class payload"):
        validated_payloads([f"probe {marker.upper()} probe"])


def test_the_original_thirteen_markers_are_still_rejected():
    assert len(PAYLOAD_DENY) == len(ORIGINAL_DENY) + len(DESER_DENY) == 19
    assert all(marker in PAYLOAD_DENY for marker in ORIGINAL_DENY)
    for marker in ORIGINAL_DENY:
        with pytest.raises(ValueError, match="exploit-class payload"):
            validated_payloads([f"' {marker} probe"])


def test_payload_bounds_are_unchanged():
    assert MAX_STEP_PAYLOADS == 5
    assert len(validated_payloads([f"probe {i}" for i in range(MAX_STEP_PAYLOADS)])) == 5
    with pytest.raises(ValueError, match="at most"):
        validated_payloads([f"probe {i}" for i in range(MAX_STEP_PAYLOADS + 1)])
    with pytest.raises(ValueError, match="longer than"):
        validated_payloads(["x" * (PAYLOAD_MAX_CHARS + 1)])
    with pytest.raises(ValueError, match="single printable line"):
        validated_payloads(["a\nb"])


# ── a payload step through the tool: body modules vs get_inject modules ───────

class _FakeBodyModule:
    """Stand-in for deser/graphql: NO scan_url_params; scan() records its payloads."""

    instances = []

    def __init__(self, session, target_url, verbose=False, timeout=5, delay=0.0,
                 custom_payloads=None):
        self.session = session
        self.target = target_url
        self.custom_payloads = list(custom_payloads or [])
        self.scan_calls = 0
        _FakeBodyModule.instances.append(self)

    def scan(self):
        self.scan_calls += 1
        return []


class _FakeGetModule(_FakeBodyModule):
    """Stand-in for nosqli/ldap/xpath: has scan_url_params like the real modules."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.url_param_calls = []

    def scan_url_params(self, url_params):
        self.url_param_calls.append(list(url_params))
        return []


@pytest.mark.parametrize("module,kind", [("deser", "post_probe"), ("graphql", "query_probe")])
def test_body_payload_modules_run_scan_with_the_step_payloads(monkeypatch, module, kind):
    _FakeBodyModule.instances = []
    monkeypatch.setitem(MODULE_SPECS, module,
                        {"cls": _FakeBodyModule, "side_effect": "state_changing"})
    tool = AwptfScanTool(module)
    payloads = ["query { __typename }", "probe-b"]
    result = tool.run({"url": URL, "action_kind": kind, "payloads": payloads}, _ctx(kind))
    assert result["status"] == "ok" and result["error"] is None
    instance = _FakeBodyModule.instances[0]
    assert instance.scan_calls == 1                      # scan() ran; no scan_url_params call
    assert instance.custom_payloads == payloads
    assert result["meta"]["count"] == 0


@pytest.mark.parametrize("module", ["nosqli", "ldap", "xpath"])
def test_get_inject_payload_modules_still_forward_to_scan_url_params(monkeypatch, module):
    _FakeBodyModule.instances = []                       # the shared instance list
    monkeypatch.setitem(MODULE_SPECS, module,
                        {"cls": _FakeGetModule, "side_effect": "state_changing"})
    tool = AwptfScanTool(module)
    result = tool.run({"url": URL, "action_kind": "get_inject", "payloads": ["probe '"]},
                      _ctx("get_inject"))
    assert result["status"] == "ok" and result["error"] is None
    instance = _FakeBodyModule.instances[0]
    assert isinstance(instance, _FakeGetModule)
    assert instance.custom_payloads == ["probe '"]
    assert instance.url_param_calls == [[{"url": URL, "param_name": "id"}]]
