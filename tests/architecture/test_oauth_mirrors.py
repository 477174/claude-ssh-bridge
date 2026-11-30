"""Domain constants/types mirrored from config.schema / ports (domain may not import them) must stay equal."""
from typing import get_args

from csb import ports
from csb.config import schema
from csb.domain import token_lifecycle, totp


def mirrors() -> list[str]:
    bad = []
    if totp.DIGITS != schema.TOTP_DIGITS: bad.append("DIGITS")
    if totp.PERIOD_S != schema.TOTP_PERIOD_S: bad.append("PERIOD_S")
    if get_args(token_lifecycle.RotateOutcome) != get_args(ports.RotateOutcome): bad.append("RotateOutcome")
    return bad


def test_mirrors_equal(): assert mirrors() == []


def test_control_drift_caught(monkeypatch):
    monkeypatch.setattr(totp, "DIGITS", 8)
    assert mirrors() == ["DIGITS"]
