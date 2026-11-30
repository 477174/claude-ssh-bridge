import re

from hypothesis import given
from hypothesis import strategies as st

from csb.domain import consent


def test_format_and_alphabet():
    for _ in range(200):
        c = consent.new_code()
        assert re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}", c) and not set(c) & set("01OIL")


def test_codes_vary():
    assert len({consent.new_code() for _ in range(50)}) > 40


def test_normalize():
    assert consent.normalize("k7qm-2xpd") == consent.normalize("K7QM2XPD") == consent.normalize(" k7qm 2xpd\n") == "K7QM2XPD"


@given(st.just(None))
def test_roundtrip(_):
    c = consent.new_code()
    assert consent.normalize(c) == consent.normalize(c.lower()) == c.replace("-", "") and len(consent.normalize(c)) == consent.LENGTH
