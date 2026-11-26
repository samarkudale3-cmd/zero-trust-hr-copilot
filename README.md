# Zero-Trust HR Copilot

An enterprise AI HR assistant built with **FastAPI**, **SQLite**, **JWT**, and **Groq LLM**, enforcing **Role-Based Access Control (RBAC)**, **Recursive Reporting-Hierarchy Validation**, and **Pre-LLM Prompt Injection Guardrails**.

## Architecture & Security Layers
1. **Identity & Authentication (JWT):** Every request carries a signed Bearer token encoding `user_id`, `employee_id`, and `role` (`employee`, `manager`, `hr`, `admin`).
2. **Pre-LLM Input Guardrail:** Regex-based security filter blocks prompt-injection and privilege-escalation attempts before reaching the LLM.
3. **Policy Enforcement Point (PEP):** Controlled tool functions (`get_leave_balance`, `get_salary_info`, `list_my_team`, `get_directory_info`) validate permissions before querying SQLite.
4. **Recursive Hierarchy Engine (`WITH RECURSIVE`):** Dynamically resolves direct and indirect subordinates so managers can query their reporting tree while blocking upward and lateral snooping.
5. **Live Security Audit Stream:** Logs every `ALLOWED`, `DENIED`, and `BLOCKED` event in real time.

## Quickstart
1. Create and activate a virtual environment (`python -m venv .venv` and `source .venv/Scripts/activate`).
2. Install dependencies (`pip install -r requirements.txt`).
3. Copy `.env.example` to `.env` and add your `GROQ_API_KEY`.
4. Start the server from `backend/` using `uvicorn app.main:app --reload --port 8000` and open `http://127.0.0.1:8000`.
