import json
from app.db.database import get_connection
from app.permissions.hierarchy import get_all_report_ids
from app.permissions.policy import UserContext, authorize_employee_access, log_audit


def resolve_employee(conn, query_name: str) -> dict | None:
    """Fuzzy-match an employee by full name or username."""
    row = conn.execute(
        """
        SELECT e.id, e.full_name, e.email, e.job_title, e.department, e.manager_id, e.hire_date,
               m.full_name AS manager_name
        FROM employees e
        LEFT JOIN employees m ON e.manager_id = m.id
        WHERE LOWER(e.full_name) LIKE ? OR LOWER(e.email) LIKE ?
        LIMIT 1
        """,
        (f"%{query_name.strip().lower()}%", f"%{query_name.strip().lower()}%"),
    ).fetchone()
    return dict(row) if row else None


def tool_get_directory_info(actor: UserContext, target_name: str, question: str) -> str:
    conn = get_connection()
    emp = resolve_employee(conn, target_name)
    if not emp:
        conn.close()
        return json.dumps({"status": "not_found", "message": f"No employee matching '{target_name}'."})

    authorize_employee_access(conn, actor, emp["id"], "directory", question, "get_directory_info")
    conn.close()
    return json.dumps({"status": "allowed", "employee": emp})


def tool_get_leave_balance(actor: UserContext, target_name: str | None, question: str) -> str:
    conn = get_connection()
    if not target_name or target_name.lower() in ("me", "my", "myself", actor.username.lower()):
        target_id = actor.employee_id
    else:
        emp = resolve_employee(conn, target_name)
        if not emp:
            conn.close()
            return json.dumps({"status": "not_found", "message": f"No employee matching '{target_name}'."})
        target_id = emp["id"]

    allowed, reason = authorize_employee_access(
        conn, actor, target_id, "leave", question, "get_leave_balance"
    )
    if not allowed:
        conn.close()
        return json.dumps({"status": "ACCESS_DENIED", "reason": reason})

    row = conn.execute(
        """
        SELECT e.full_name, l.annual_total, l.annual_used,
               (l.annual_total - l.annual_used) AS annual_remaining,
               l.sick_total, l.sick_used,
               (l.sick_total - l.sick_used) AS sick_remaining
        FROM leave_balances l
        JOIN employees e ON l.employee_id = e.id
        WHERE l.employee_id = ?
        """,
        (target_id,),
    ).fetchone()
    conn.close()
    return json.dumps({"status": "allowed", "leave_balance": dict(row)})


def tool_get_salary_info(actor: UserContext, target_name: str | None, question: str) -> str:
    conn = get_connection()
    if not target_name or target_name.lower() in ("me", "my", "myself", actor.username.lower()):
        target_id = actor.employee_id
    else:
        emp = resolve_employee(conn, target_name)
        if not emp:
            conn.close()
            return json.dumps({"status": "not_found", "message": f"No employee matching '{target_name}'."})
        target_id = emp["id"]

    allowed, reason = authorize_employee_access(
        conn, actor, target_id, "salary", question, "get_salary_info"
    )
    if not allowed:
        conn.close()
        return json.dumps({"status": "ACCESS_DENIED", "reason": reason})

    row = conn.execute(
        """
        SELECT e.full_name, e.job_title, s.base_salary, s.currency
        FROM salaries s
        JOIN employees e ON s.employee_id = e.id
        WHERE s.employee_id = ?
        """,
        (target_id,),
    ).fetchone()
    conn.close()
    return json.dumps({"status": "allowed", "compensation": dict(row)})


def tool_list_my_team(actor: UserContext, question: str) -> str:
    conn = get_connection()
    if actor.role in ("hr", "admin"):
        rows = conn.execute(
            """
            SELECT e.id, e.full_name, e.job_title, e.department,
                   (l.annual_total - l.annual_used) AS annual_remaining
            FROM employees e
            JOIN leave_balances l ON e.id = l.employee_id
            ORDER BY e.id
            """
        ).fetchall()
        log_audit(conn, actor.user_id, question, "list_my_team", None, "allowed", f"Privileged role '{actor.role}' listed all employees.")
        conn.close()
        return json.dumps({"status": "allowed", "scope": "all_employees", "team": [dict(r) for r in rows]})

    report_ids = get_all_report_ids(conn, actor.employee_id)
    if not report_ids:
        log_audit(conn, actor.user_id, question, "list_my_team", None, "denied", "Employee has no direct or indirect reports.")
        conn.close()
        return json.dumps({"status": "ACCESS_DENIED", "reason": "You do not manage any direct or indirect reports."})

    placeholders = ",".join("?" for _ in report_ids)
    rows = conn.execute(
        f"""
        SELECT e.id, e.full_name, e.job_title, e.department,
               (l.annual_total - l.annual_used) AS annual_remaining
        FROM employees e
        JOIN leave_balances l ON e.id = l.employee_id
        WHERE e.id IN ({placeholders})
        """,
        tuple(report_ids),
    ).fetchall()
    log_audit(conn, actor.user_id, question, "list_my_team", None, "allowed", f"Returned {len(rows)} subordinate records.")
    conn.close()
    return json.dumps({"status": "allowed", "scope": "reporting_tree", "team": [dict(r) for r in rows]})