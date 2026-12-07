"""Unit tests for leo.jwtaudit.auditor — offline JWT decode and HMAC cracking."""
from __future__ import annotations

import jwt  # PyJWT, a project dependency

from leo.jwtaudit.auditor import crack_hmac_secret, decode_jwt


def _hs256(secret: str, **claims) -> str:
    return jwt.encode(claims or {"role": "user"}, secret, algorithm="HS256")


def test_decode_jwt_valid():
    tok = _hs256("whatever", role="admin", sub="1")
    decoded = decode_jwt(tok)
    assert decoded is not None
    assert decoded["payload"]["role"] == "admin"
    assert decoded["header"]["alg"] == "HS256"
    assert len(decoded["parts"]) == 3


def test_decode_jwt_rejects_non_jwt():
    assert decode_jwt("not-a-token") is None            # 1 part
    assert decode_jwt("only.two") is None               # 2 parts
    assert decode_jwt("aaa.bbb.ccc") is None            # 3 parts but not base64 JSON


def test_crack_hmac_secret_finds_weak_key():
    tok = _hs256("secret123")
    assert crack_hmac_secret(tok, ["nope", "secret123", "other"]) == "secret123"


def test_crack_hmac_secret_returns_none_when_absent():
    tok = _hs256("a-very-strong-unguessable-secret")
    assert crack_hmac_secret(tok, ["password", "123456", "admin"]) is None
