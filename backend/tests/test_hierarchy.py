import sqlite3
from pathlib import Path

from app.permissions.hierarchy import get_all_report_ids, is_in_hierarchy_below

DB_PATH = Path(__file__).resolve().parents[1] / "app" / "db" / "hr.sqlite3"


def conn():
    return sqlite3.connect(DB_PATH)


def test_vp_has_nine_reports():
    assert len(get_all_report_ids(conn(), 2)) == 9


def test_manager_sees_own_team():
    assert get_all_report_ids(conn(), 5) == {11, 12, 13, 14}


def test_employee_has_no_reports():
    assert get_all_report_ids(conn(), 11) == set()


def test_no_upward_access():
    assert not is_in_hierarchy_below(conn(), 11, 5)   # employee -> own manager
    assert not is_in_hierarchy_below(conn(), 5, 2)    # manager -> VP


def test_no_sideways_access():
    assert not is_in_hierarchy_below(conn(), 5, 15)   # backend mgr -> frontend dev