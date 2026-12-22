"""Every pattern that reads a PR's text or the model's answer takes time in proportion to its length. Each case
is the shape that made one of them start over from every character of a long line."""

from __future__ import annotations

import time

import pytest

from stratum_open.checks import dependencies, patterns, workflows
from stratum_open.checks.common import is_test_path
from stratum_open.github import commands
from stratum_open.model import _FENCE_ANYWHERE, parse_json
from stratum_open.policy import _FORBID
from stratum_open.repo import hotspots
from stratum_open.repo.graph import parse_imports
from stratum_open.triage import description_length

LENGTH = 80_000


def line(start: str, unit: str, end: str = "", length: int = LENGTH) -> str:
    return start + unit * (length // len(unit)) + end


CASES = {
    "test path": (is_test_path, line("", ".spec", "/a")),
    "requirements file name": (dependencies._REQUIREMENTS.fullmatch, line("", "requirements.")),
    "toml string": (dependencies._STRING.findall, line("", '\\"')),
    "toml table": (dependencies._TABLE.match, line("[a", " ", "x")),
    "toml table name": (lambda text: list(dependencies._toml_lines([(1, text)])), line("[a", " ", "b]")),
    "cargo table name": (lambda text: dependencies._scan_cargo(list(enumerate([text, *["x = 1"] * 4000], 1))), line("[target.", "a.", "b]")),
    "toml comment": (dependencies._bare, line("a", " ", "b")),
    "json string": (dependencies._JSON_STRING.findall, line("", '\\"')),
    "go.mod entry": (dependencies._GO_ENTRY.match, line("", ".")),
    "assigned secret": (patterns._ASSIGNED.search, line("token: a", " ", "b")),
    "shell option": (patterns._JS_SHELL_OPTION.findall, line("", "spawn(")),
    "sql": (patterns._SQL.search, line("", "select ")),
    "uppercase sql": (patterns._SQL_UPPER.search, line("", "SELECT ")),
    "cors header": (patterns._CORS[0].search, line("access-control-allow-origin", " ", "x")),
    "cors origins": (patterns._CORS[1].search, line("origins:", " ", "x")),
    "cors origins in go": (patterns._CORS[1].search, line("origins:[]string", " ", "x")),
    "cors options": (patterns._CORS[3].search, line("", "cors({")),
    "workflow trigger": (workflows._TRIGGER_KEY.match, line("pull_request", " ", "x")),
    "workflow trigger value": (workflows._TRIGGER_KEY.match, line("pull_request:", " ", "x")),
    "workflow checkout": (workflows._HEAD_CHECKOUT.search, line("", "git pull ")),
    "workflow run block": (workflows._RUN_BLOCK.match, line("run:", " ", "x")),
    "workflow expression": (lambda text: workflows._injection("a.yml", 1, text), line("", "${{")),
    "workflow context": (workflows._UNTRUSTED.search, line("", "github.event.issue.a-")),
    "workflow context after a dot": (workflows._UNTRUSTED.search, line("", ".github.event.issue")),
    "workflow comment": (workflows._strip_comment, line("a", " ", "b")),
    "command in a comment": (commands.parse, line("", "\n", "x")),
    "fence in the answer": (_FENCE_ANYWHERE.findall, line("", "```\nx")),
    "brackets in the answer": (parse_json, line("", "{", "}", length=LENGTH // 8)),
    "boundary rule": (_FORBID.match, line("a -> b", " ", "!")),
    "comment in a PR body": (description_length, line("", "<!--")),
    "blank lines in a PR body": (description_length, line("x", "\n", "x")),
    "python import": (lambda text: parse_imports("a.py", text), line("from ", ".", "- import a")),
    "python import spaces": (lambda text: parse_imports("a.py", text), line("from ", " ", "- import a")),
    "python import unclosed": (lambda text: parse_imports("a.py", text), line("", "from a import (\n", length=4 * LENGTH)),
    "javascript string": (lambda text: parse_imports("a.js", text), line("import 'a'\n", "\\'")),
    "javascript double quotes": (lambda text: parse_imports("a.js", text), line("import 'a'\n", '\\"')),
    "javascript template": (lambda text: parse_imports("a.js", text), line("import 'a'\n", "\\`")),
    "javascript comment": (lambda text: parse_imports("a.js", text), line("import 'a'\n", "/* ")),
    "javascript import": (lambda text: parse_imports("a.js", text), line("import ", " ")),
    "javascript imports": (lambda text: parse_imports("a.js", text), line("", "import ")),
    "javascript names": (lambda text: parse_imports("a.js", text), line("", "reimport ")),
    "measured python": (lambda text: hotspots._code("a.py", text), line("", "\\'")),
    "measured javascript": (lambda text: hotspots._code("a.js", text), line("", "\\'")),
    "measured double quotes": (lambda text: hotspots._code("a.js", text), line("", '\\"')),
    "measured template": (lambda text: hotspots._code("a.js", text), line("", "`\\")),
    "measured continued template": (lambda text: hotspots._code("a.js", text), line("", "`\\", "\n")),
}


@pytest.mark.parametrize("case", CASES)
def test_a_long_line_is_read_in_linear_time(case):
    read, text = CASES[case]
    started = time.process_time()
    read(text)
    assert time.process_time() - started < 1
