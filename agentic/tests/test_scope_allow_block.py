"""Tests for the H.3 per-task host policy in core/scope.py.

docs/AGENTIC_DESIGN.md §H.3:
  * block_hosts is checked BEFORE the scope check (a blocked in-scope host is
    denied);
  * allow_hosts is an intersection on top of scope;
  * the default block list is .gov, .gov.cn, .edu, .edu.cn;
  * an explicit empty block list means "no block list".
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from core.scope import (DEFAULT_BLOCK_HOSTS, host_matches, is_allowed, is_blocked,
                        is_in_scope, is_permitted)

SCOPE = ["https://app.example.test", "http://lab.example.test:8080"]


def test_default_block_list_is_the_conservative_one():
    assert list(DEFAULT_BLOCK_HOSTS) == [".gov", ".gov.cn", ".edu", ".edu.cn"]


def test_default_block_list_blocks_gov_and_edu():
    assert is_blocked("https://www.whitehouse.gov/") is True
    assert is_blocked("https://example.gov.cn/x") is True
    assert is_blocked("https://mit.edu/") is True
    assert is_blocked("https://peking.edu.cn/") is True
    assert is_blocked("https://app.example.test/") is False


def test_block_list_is_case_and_trailing_dot_insensitive():
    assert is_blocked("https://EXAMPLE.GOV./") is True
    assert is_blocked("https://example.gov./") is True


def test_block_list_is_a_label_suffix_match_not_a_substring():
    assert host_matches("example.gov", [".gov"]) is True
    assert host_matches("a.b.example.gov", [".gov"]) is True
    assert host_matches("notgov.example", [".gov"]) is False
    assert host_matches("myexample.gov", ["example.gov"]) is False
    assert host_matches("", [".gov"]) is False


def test_blocked_host_is_denied_even_when_in_scope():
    scope = ["https://www.whitehouse.gov"]
    assert is_in_scope("https://www.whitehouse.gov/", scope) is True   # scope alone allows it
    assert is_blocked("https://www.whitehouse.gov/", None) is True
    assert is_permitted("https://www.whitehouse.gov/", scope) is False


def test_explicit_empty_block_list_means_no_block_list():
    assert is_blocked("https://www.whitehouse.gov/", []) is False
    assert is_permitted("https://www.whitehouse.gov/", ["https://www.whitehouse.gov"],
                        block_hosts=[]) is True


def test_operator_block_list_replaces_the_default():
    assert is_permitted("https://app.example.test/", SCOPE,
                        block_hosts=[".example.test"]) is False
    assert is_permitted("https://www.whitehouse.gov/", ["https://www.whitehouse.gov"],
                        block_hosts=[".gov"]) is False


def test_allow_hosts_is_an_intersection_with_scope():
    assert is_permitted("https://app.example.test/", SCOPE,
                        allow_hosts=["app.example.test"]) is True
    assert is_permitted("https://app.example.test/", SCOPE,
                        allow_hosts=["other.example.test"]) is False
    # in allow_hosts but NOT in scope -> still refused
    assert is_permitted("https://other.example.test/", SCOPE,
                        allow_hosts=["other.example.test"]) is False


def test_empty_or_missing_allow_hosts_means_no_extra_restriction():
    assert is_permitted("https://app.example.test/", SCOPE, allow_hosts=[]) is True
    assert is_permitted("https://app.example.test/", SCOPE, allow_hosts=None) is True


def test_allow_hosts_matches_subdomains():
    assert is_allowed("https://api.app.example.test/", ["app.example.test"]) is True
    assert is_allowed("https://evilapp.example.test/", ["app.example.test"]) is False


def test_invalid_urls_are_never_permitted():
    assert is_blocked("", None) is False
    assert is_blocked("not a url", None) is False
    assert is_allowed("not a url", ["x.test"]) is False
    assert is_permitted("not a url", SCOPE) is False
    assert is_permitted("", SCOPE) is False
