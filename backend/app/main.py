from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.auth.jwt_handler import authenticate_user, get_current_user
from app.db.database import get_connection
from app.permissions.policy import UserContext
from app.tools.agent import run_copilot_query

app = FastAPI(title="Zero-Trust HR Copilot API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

FRONTEND_FILE = Path(__file__).resolve().parents[2] / "frontend" / "index.html"


class LoginRequest(BaseModel):
    username: str
    password: str = "Password@123"


class ChatRequest(BaseModel):
    question: str


@app.get("/")
def serve_ui():
    if not FRONTEND_FILE.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Frontend UI not found at {FRONTEND_FILE}. Create frontend/index.html first.",
        )
    return FileResponse(FRONTEND_FILE)


@app.post("/auth/login")
def login(req: LoginRequest):
    auth = authenticate_user(req.username, req.password)
    if not auth:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return auth


@app.get("/users/demo-profiles")
def get_demo_profiles():
    """Returns key personas across roles so the UI can switch users in 1 click during viva."""
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT u.username, u.role, e.id AS employee_id, e.full_name, e.job_title, e.department,
               m.full_name AS manager_name
        FROM users u
        JOIN employees e ON u.employee_id = e.id
        LEFT JOIN employees m ON e.manager_id = m.id
        WHERE e.id IN (1, 2, 4, 5, 6, 11, 15)
        ORDER BY e.id
        """
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/chat")
def chat(req: ChatRequest, current_user: UserContext = Depends(get_current_user)):
    return run_copilot_query(current_user, req.question)


@app.get("/audit/logs")
def get_audit_logs(current_user: UserContext = Depends(get_current_user)):
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT a.id, u.username AS actor, u.role AS actor_role, a.question,
               a.tool_called, t.full_name AS target_employee, a.decision, a.reason, a.created_at
        FROM audit_logs a
        LEFT JOIN users u ON a.user_id = u.id
        LEFT JOIN employees t ON a.target_employee_id = t.id
        ORDER BY a.id DESC
        LIMIT 50
        """
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]