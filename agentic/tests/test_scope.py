"""Tests for core/scope.py (agentic scope predicate)."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from core.scope import is_in_scope


SCOPE = ["https://app.example.test", "http://lab.example.test:8080"]


def test_exact_origin_in_scope():
    assert is_in_scope("https://app.example.test/login?x=1", SCOPE) is True


def test_default_https_port_matches():
    assert is_in_scope("https://app.example.test:443/admin", SCOPE) is True


def test_explicit_nondefault_port_must_match():
    assert is_in_scope("http://lab.example.test:8080/a", SCOPE) is True
    assert is_in_scope("http://lab.example.test/a", SCOPE) is False  # port 80 != 8080


def test_scheme_must_match():
    assert is_in_scope("http://app.example.test/", SCOPE) is False


def test_host_out_of_scope():
    assert is_in_scope("https://evil.example.test/", SCOPE) is False


def test_empty_scope_is_closed():
    assert is_in_scope("https://app.example.test/", []) is False


def test_garbage_url_out_of_scope():
    assert is_in_scope("not a url", SCOPE) is False
    assert is_in_scope("", SCOPE) is False
