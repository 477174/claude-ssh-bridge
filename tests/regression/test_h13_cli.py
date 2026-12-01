"""H13 regressions: --json unchanged, exit codes unchanged, error rendering with hint."""
import json

import pytest
import typer

from csb.cli.state import State
from csb.errors import BridgeLockedError, HostKeyMismatchError, UnlockFailedError



def test_h13_json_unchanged(capsys):
    st = State(json=True)
    st.out({"b": 1, "a": [2]}, "text", kind="status")
    assert capsys.readouterr().out.strip() == '{"data": {"a": [2], "b": 1}, "ok": true}'
    with pytest.raises(typer.Exit):
        raise st.fail(BridgeLockedError("locked"))
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "bridge_locked", "message": "locked"}, "ok": False}


@pytest.mark.parametrize("exc,code", [(BridgeLockedError, 27), (UnlockFailedError, 28), (HostKeyMismatchError, 22)])
def test_h13_exit_codes_unchanged(exc, code):
    assert State().fail(exc("x")).exit_code == code


def test_h13_error_has_next_hint(capsys):
    State().fail(BridgeLockedError("vault locked"))
    err = capsys.readouterr().err
    assert "error[bridge_locked]: vault locked" in err and "next: csb on" in err


def test_h13_legacy_text_still_works(capsys):
    State().out({}, "hello\nworld")
    assert capsys.readouterr().out == "hello\nworld\n"


def test_h13_table_delegates_plain():
    assert State().table([["a", "bb"]], ["X", "Y"]) == "X  Y\na  bb"
