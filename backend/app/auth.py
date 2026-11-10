import os
import secrets

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


bearer = HTTPBearer(auto_error=False)


def require_admin(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    expected = os.environ.get("SIEM_ADMIN_TOKEN", "")

    if len(expected) < 32:
        raise HTTPException(
            status_code=503,
            detail="Admin authentication is not configured",
        )

    supplied = credentials.credentials if credentials else ""

    if not secrets.compare_digest(
        supplied.encode("utf-8"),
        expected.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
