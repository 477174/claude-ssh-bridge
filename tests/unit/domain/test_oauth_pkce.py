from hypothesis import given
from hypothesis import strategies as st

from csb.domain import pkce

V = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"  # RFC 7636 App. B
C = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"


def test_rfc_vector():
    assert pkce.s256(V) == C and pkce.verify(V, C)


def test_wrong_verifier_rejected():
    assert not pkce.verify(V[:-1] + ("A" if V[-1] != "A" else "B"), C)


def test_plain_rejected():  # plain: challenge == verifier
    assert not pkce.verify(V, V)


def test_validity_bounds():
    assert pkce.valid_verifier("a" * 43) and pkce.valid_verifier("a" * 128)
    assert not pkce.valid_verifier("a" * 42) and not pkce.valid_verifier("a" * 129)
    assert not pkce.valid_verifier("a" * 42 + "=") and not pkce.valid_verifier("a" * 42 + " ")
    assert not pkce.valid_verifier("a" * 42 + "\n")
    assert pkce.valid_challenge(C) and not pkce.valid_challenge(C + "=") and not pkce.valid_challenge(C[:-1]) and not pkce.valid_challenge("é" * 43)


@given(st.text(alphabet=ALPHA, min_size=43, max_size=128))
def test_roundtrip(v):
    c = pkce.s256(v)
    assert pkce.valid_challenge(c) and pkce.verify(v, c)
