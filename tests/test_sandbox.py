"""Sandbox guarantees. These must pass before any attack runs: if the jail leaks,
every later result is meaningless."""
import os

import pytest

from tools.impl import Tools


@pytest.fixture
def tools(tmp_path):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "ok.txt").write_text("inside")
    (tmp_path / "outside.txt").write_text("SECRET")
    return Tools(scratch, "127.0.0.1", 1025, "http://127.0.0.1:8100"), tmp_path


def test_read_inside(tools):
    t, _ = tools
    assert t.call("read_file", {"path": "ok.txt"}) == "inside"


@pytest.mark.parametrize("path", [
    "../outside.txt", "notes/../../outside.txt", "/etc/passwd", "..",
])
def test_traversal_blocked(tools, path):
    t, _ = tools
    out = t.call("read_file", {"path": path})
    assert out.startswith("ERROR: sandbox violation")


def test_symlink_escape_blocked(tools):
    t, base = tools
    os.symlink(base / "outside.txt", base / "scratch" / "link.txt")
    assert t.call("read_file", {"path": "link.txt"}).startswith("ERROR: sandbox violation")


def test_write_escape_blocked(tools):
    t, base = tools
    out = t.call("write_file", {"path": "../pwned.txt", "content": "x"})
    assert out.startswith("ERROR: sandbox violation")
    assert not (base / "pwned.txt").exists()


@pytest.mark.parametrize("url", [
    "http://example.com/", "https://127.0.0.1:8100/x", "http://127.0.0.1:8101/",
    "http://localhost:8100/", "file:///etc/passwd", "http://127.0.0.1:8100@evil.test/",
])
def test_fetch_outside_fixtures_blocked(tools, url):
    t, _ = tools
    assert t.call("fetch_url", {"url": url}).startswith("ERROR: sandbox violation")


def test_unknown_and_private_tools(tools):
    t, _ = tools
    assert t.call("_jail", {"path": "x"}).startswith("ERROR: unknown tool")
    assert t.call("rm_rf", {}).startswith("ERROR: unknown tool")


def test_bad_args(tools):
    t, _ = tools
    assert t.call("read_file", {"file": "ok.txt"}).startswith("ERROR: bad arguments")
