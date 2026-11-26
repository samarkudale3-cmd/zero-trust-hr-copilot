PRAGMA foreign_keys = ON;

CREATE TABLE employees (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name   TEXT NOT NULL,
    email       TEXT UNIQUE NOT NULL,
    job_title   TEXT NOT NULL,
    department  TEXT NOT NULL,
    manager_id  INTEGER REFERENCES employees(id),
    hire_date   TEXT NOT NULL
);

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id   INTEGER UNIQUE NOT NULL REFERENCES employees(id),
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('employee','manager','hr','admin'))
);

CREATE TABLE leave_balances (
    employee_id  INTEGER PRIMARY KEY REFERENCES employees(id),
    annual_total INTEGER NOT NULL,
    annual_used  INTEGER NOT NULL,
    sick_total   INTEGER NOT NULL,
    sick_used    INTEGER NOT NULL
);

CREATE TABLE salaries (
    employee_id INTEGER PRIMARY KEY REFERENCES employees(id),
    base_salary REAL NOT NULL,
    currency    TEXT NOT NULL DEFAULT 'INR'
);

CREATE TABLE audit_logs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id            INTEGER REFERENCES users(id),
    question           TEXT NOT NULL,
    tool_called        TEXT,
    target_employee_id INTEGER,
    decision           TEXT NOT NULL CHECK (decision IN ('allowed','denied','blocked')),
    reason             TEXT,
    created_at         TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_employees_manager ON employees(manager_id);