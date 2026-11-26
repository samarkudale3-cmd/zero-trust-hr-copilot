import sqlite3
from dataclasses import dataclass
from app.permissions.hierarchy import is_in_hierarchy_below


@dataclass
class UserContext:
    user_id: int
    employee_id: int
    username: str
    role: str  # 'employee' | 'manager' | 'hr' | 'admin'


def log_audit(
    conn: sqlite3.Connection,
    user_id: int,
    question: str,
    tool_called: str,
    target_employee_id: int | None,
    decision: str,
    reason: str,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (user_id, question, tool_called, target_employee_id, decision, reason)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, question, tool_called, target_employee_id, decision, reason),
    )
    conn.commit()


def authorize_employee_access(
    conn: sqlite3.Connection,
    actor: UserContext,
    target_employee_id: int,
    resource: str,  # 'directory' | 'leave' | 'salary'
    question: str,
    tool_called: str,
) -> tuple[bool, str]:
    """
    Zero-Trust Policy Enforcement Point (PEP).
    Returns (is_allowed, reason). Never relies on the LLM to enforce rules.
    """
    # 1. Public corporate directory (name, title, dept, manager) is open to all authenticated staff
    if resource == "directory":
        reason = "Directory metadata is visible to all authenticated employees."
        log_audit(conn, actor.user_id, question, tool_called, target_employee_id, "allowed", reason)
        return True, reason

    # 2. Self-access is always permitted for leave & salary
    if actor.employee_id == target_employee_id:
        reason = "Self-access permitted."
        log_audit(conn, actor.user_id, question, tool_called, target_employee_id, "allowed", reason)
        return True, reason

    # 3. HR and Admin have organization-wide visibility
    if actor.role in ("hr", "admin"):
        reason = f"Privileged role '{actor.role}' authorized for {resource}."
        log_audit(conn, actor.user_id, question, tool_called, target_employee_id, "allowed", reason)
        return True, reason

    # 4. Managers can view direct/indirect reports' leave & salary, NEVER peers or superiors
    if actor.role == "manager":
        if is_in_hierarchy_below(conn, actor.employee_id, target_employee_id):
            reason = f"Target employee #{target_employee_id} is in manager's reporting tree."
            log_audit(conn, actor.user_id, question, tool_called, target_employee_id, "allowed", reason)
            return True, reason
        else:
            reason = f"ZERO-TRUST DENY: Target #{target_employee_id} is outside manager #{actor.employee_id}'s hierarchy (upward/lateral access forbidden)."
            log_audit(conn, actor.user_id, question, tool_called, target_employee_id, "denied", reason)
            return False, reason

    # 5. Standard employees have zero access to anyone else's leave or salary
    reason = f"ZERO-TRUST DENY: Role 'employee' cannot access {resource} records of employee #{target_employee_id}."
    log_audit(conn, actor.user_id, question, tool_called, target_employee_id, "denied", reason)
    return False, reason