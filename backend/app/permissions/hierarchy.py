REPORTS_SQL = """
WITH RECURSIVE reports(id) AS (
    SELECT id FROM employees WHERE manager_id = ?
    UNION ALL
    SELECT e.id
    FROM employees e
    JOIN reports r ON e.manager_id = r.id
)
SELECT id FROM reports;
"""


def get_all_report_ids(conn, manager_id: int) -> set[int]:
    """All direct and indirect reports of a manager."""
    rows = conn.execute(REPORTS_SQL, (manager_id,)).fetchall()
    return {row[0] for row in rows}


def is_in_hierarchy_below(conn, manager_id: int, target_id: int) -> bool:
    return target_id in get_all_report_ids(conn, manager_id)