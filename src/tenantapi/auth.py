"""JWT bearer auth. The principal (user, tenant, role) comes only from a verified token."""

from __future__ import annotations

import time
from dataclasses import dataclass

import jwt
from fastapi import Header, HTTPException

SECRET = "dev-only-signing-key-change-me-0123456789"  # demo; load from a secret manager in production
ISSUER, AUDIENCE = "https://auth.invoicer.example", "invoicer-api"
ROLES = ("viewer", "member", "admin")


@dataclass(frozen=True)
class Principal:
    user: str
    tenant: str
    role: str

    def can(self, action: str) -> bool:
        need = {"read": "viewer", "write": "member", "delete": "admin"}[action]
        return ROLES.index(self.role) >= ROLES.index(need)


def issue(user: str, tenant: str, role: str, ttl_s: int = 3600) -> str:
    now = int(time.time())
    return jwt.encode({"sub": user, "tid": tenant, "role": role, "iss": ISSUER, "aud": AUDIENCE,
                       "iat": now, "exp": now + ttl_s}, SECRET, algorithm="HS256")


def principal(authorization: str = Header(default="")) -> Principal:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    try:
        claims = jwt.decode(authorization[7:], SECRET, algorithms=["HS256"],  # pinned: no alg=none / confusion
                            audience=AUDIENCE, issuer=ISSUER, options={"require": ["exp", "sub", "tid", "role"]})
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid token") from None
    if claims["role"] not in ROLES:
        raise HTTPException(401, "invalid token")
    return Principal(claims["sub"], claims["tid"], claims["role"])
