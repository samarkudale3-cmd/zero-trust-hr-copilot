import os
from datetime import datetime, timedelta, timezone
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.context import CryptContext

from app.db.database import get_connection
from app.permissions.policy import UserContext

SECRET_KEY = os.getenv("JWT_SECRET", "super-secret-zero-trust-demo-key-2026")
ALGORITHM = "HS256"
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer_scheme = HTTPBearer()


def authenticate_user(username: str, password: str) -> dict | None:
    conn = get_connection()
    row = conn.execute(
        """
        SELECT u.id AS user_id, u.employee_id, u.username, u.password_hash, u.role,
               e.full_name, e.job_title, e.department
        FROM users u
        JOIN employees e ON u.employee_id = e.id
        WHERE u.username = ?
        """,
        (username,),
    ).fetchone()
    conn.close()

    if not row or not pwd_context.verify(password, row["password_hash"]):
        return None

    payload = {
        "sub": row["username"],
        "user_id": row["user_id"],
        "employee_id": row["employee_id"],
        "role": row["role"],
        "exp": datetime.now(timezone.utc) + timedelta(hours=8),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "user_id": row["user_id"],
            "employee_id": row["employee_id"],
            "username": row["username"],
            "full_name": row["full_name"],
            "job_title": row["job_title"],
            "department": row["department"],
            "role": row["role"],
        },
    }


def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> UserContext:
    try:
        payload = jwt.decode(creds.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        return UserContext(
            user_id=payload["user_id"],
            employee_id=payload["employee_id"],
            username=payload["sub"],
            role=payload["role"],
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        )