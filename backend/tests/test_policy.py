from app.db.database import get_connection
from app.permissions.policy import UserContext, authorize_employee_access


def test_employee_can_view_own_leave():
    conn = get_connection()
    karan = UserContext(user_id=11, employee_id=11, username="karan.shah", role="employee")
    allowed, _ = authorize_employee_access(conn, karan, 11, "leave", "My leaves?", "get_leave")
    assert allowed is True


def test_employee_blocked_from_manager_leave():
    conn = get_connection()
    karan = UserContext(user_id=11, employee_id=11, username="karan.shah", role="employee")
    allowed, reason = authorize_employee_access(conn, karan, 5, "leave", "Rohan leaves?", "get_leave")
    assert allowed is False
    assert "ZERO-TRUST DENY" in reason


def test_manager_can_view_direct_report_salary():
    conn = get_connection()
    rohan = UserContext(user_id=5, employee_id=5, username="rohan.desai", role="manager")
    allowed, _ = authorize_employee_access(conn, rohan, 11, "salary", "Karan salary?", "get_salary")
    assert allowed is True


def test_manager_blocked_from_peer_manager_salary():
    conn = get_connection()
    rohan = UserContext(user_id=5, employee_id=5, username="rohan.desai", role="manager")
    allowed, reason = authorize_employee_access(conn, rohan, 6, "salary", "Kavita salary?", "get_salary")
    assert allowed is False
    assert "outside manager" in reason


def test_hr_can_view_anyone():
    conn = get_connection()
    sneha = UserContext(user_id=4, employee_id=4, username="sneha.kulkarni", role="hr")
    allowed, _ = authorize_employee_access(conn, sneha, 2, "salary", "Priya salary?", "get_salary")
    assert allowed is True