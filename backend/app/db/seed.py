import random
import sqlite3
from pathlib import Path

from passlib.context import CryptContext

HERE = Path(__file__).resolve().parent
DB_PATH = HERE / "hr.sqlite3"
SCHEMA_PATH = HERE / "schema.sql"
DEMO_PASSWORD = "Password@123"

# (id, name, title, department, manager_id, role)
PEOPLE = [
    (1, "Rajesh Mehta", "CEO", "Executive", None, "admin"),
    (2, "Priya Nair", "VP Engineering", "Engineering", 1, "manager"),
    (3, "Amit Verma", "VP Sales", "Sales", 1, "manager"),
    (4, "Sneha Kulkarni", "Head of HR", "HR", 1, "hr"),
    (5, "Rohan Desai", "Backend Manager", "Engineering", 2, "manager"),
    (6, "Kavita Joshi", "Frontend Manager", "Engineering", 2, "manager"),
    (7, "Vikram Singh", "Sales Manager North", "Sales", 3, "manager"),
    (8, "Neha Patil", "Sales Manager West", "Sales", 3, "manager"),
    (9, "Arjun Rao", "HR Manager Talent", "HR", 4, "manager"),
    (10, "Meera Iyer", "HR Manager Operations", "HR", 4, "manager"),
    (11, "Karan Shah", "Backend Developer", "Engineering", 5, "employee"),
    (12, "Divya Menon", "Backend Developer", "Engineering", 5, "employee"),
    (13, "Aditya Kulkarni", "DevOps Engineer", "Engineering", 5, "employee"),
    (14, "Pooja Reddy", "Backend Developer", "Engineering", 5, "employee"),
    (15, "Siddharth Jain", "Frontend Developer", "Engineering", 6, "employee"),
    (16, "Ananya Gupta", "UI Engineer", "Engineering", 6, "employee"),
    (17, "Rahul Pawar", "Frontend Developer", "Engineering", 6, "employee"),
    (18, "Isha Kapoor", "Sales Executive", "Sales", 7, "employee"),
    (19, "Manish Yadav", "Sales Executive", "Sales", 7, "employee"),
    (20, "Tanvi Bhatt", "Account Manager", "Sales", 7, "employee"),
    (21, "Nikhil Chavan", "Sales Executive", "Sales", 8, "employee"),
    (22, "Ritu Sharma", "Account Manager", "Sales", 8, "employee"),
    (23, "Harsh Vora", "Sales Executive", "Sales", 8, "employee"),
    (24, "Simran Kaur", "Recruiter", "HR", 9, "employee"),
    (25, "Yash Thakur", "Recruiter", "HR", 9, "employee"),
    (26, "Lata Deshmukh", "Talent Partner", "HR", 9, "employee"),
    (27, "Gaurav Mishra", "HR Executive", "HR", 10, "employee"),
    (28, "Payal Sethi", "Payroll Analyst", "HR", 10, "employee"),
    (29, "Omkar Bhosale", "HR Executive", "HR", 10, "employee"),
    (30, "Zoya Khan", "Policy Analyst", "HR", 10, "employee"),
]

SALARY_BAND = {
    "admin": (6000000, 8000000),
    "hr": (2500000, 3500000),
    "manager": (1800000, 3000000),
    "employee": (600000, 1400000),
}


def main():
    random.seed(42)  # same data every run
    pwd_hash = CryptContext(schemes=["bcrypt"]).hash(DEMO_PASSWORD)

    if DB_PATH.exists():
        DB_PATH.unlink()  # fresh start every time

    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))

    for emp_id, name, title, dept, mgr, role in PEOPLE:
        email = name.lower().replace(" ", ".") + "@acme.com"
        hire = f"{random.randint(2015, 2025)}-{random.randint(1, 12):02d}-{random.randint(1, 28):02d}"
        conn.execute(
            "INSERT INTO employees VALUES (?,?,?,?,?,?,?)",
            (emp_id, name, email, title, dept, mgr, hire),
        )
        conn.execute(
            "INSERT INTO users (employee_id, username, password_hash, role) VALUES (?,?,?,?)",
            (emp_id, name.lower().replace(" ", "."), pwd_hash, role),
        )
        conn.execute(
            "INSERT INTO leave_balances VALUES (?,?,?,?,?)",
            (emp_id, 24, random.randint(0, 18), 12, random.randint(0, 6)),
        )
        low, high = SALARY_BAND[role]
        conn.execute(
            "INSERT INTO salaries VALUES (?,?,'INR')",
            (emp_id, round(random.randint(low, high), -3)),
        )

    conn.commit()
    conn.close()
    print(f"Seeded {len(PEOPLE)} employees. Demo password: {DEMO_PASSWORD}")


if __name__ == "__main__":
    main()