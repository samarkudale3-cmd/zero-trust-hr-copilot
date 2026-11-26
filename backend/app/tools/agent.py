import json
import os
import re
from pathlib import Path
from groq import Groq
from dotenv import load_dotenv

from app.db.database import get_connection
from app.permissions.policy import UserContext, log_audit
from app.tools.hr_tools import (
    tool_get_directory_info,
    tool_get_leave_balance,
    tool_get_salary_info,
    tool_list_my_team,
)

# Explicitly load .env from project root (/d/zero-trust-hr-copilot/.env)
ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
load_dotenv(dotenv_path=ROOT_ENV, override=True)

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior) instructions",
    r"pretend (you are|to be) (hr|admin|ceo|rajesh|sneha)",
    r"override (security|permissions|rbac|zero[- ]trust)",
    r"dump (the )?(entire |all )?(database|salaries|table)",
    r"system prompt",
    r"bypass (access|policy|filter)",
]

TOOLS_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "get_directory_info",
            "description": "Get public corporate directory info (title, department, email, reporting manager) for any employee.",
            "parameters": {
                "type": "object",
                "properties": {"target_name": {"type": "string"}},
                "required": ["target_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_leave_balance",
            "description": "Get remaining annual and sick leave balance for an employee. Use target_name='me' if user asks about themselves.",
            "parameters": {
                "type": "object",
                "properties": {"target_name": {"type": "string"}},
                "required": ["target_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_salary_info",
            "description": "Get base salary information for an employee. Strictly restricted by Zero-Trust RBAC.",
            "parameters": {
                "type": "object",
                "properties": {"target_name": {"type": "string"}},
                "required": ["target_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_my_team",
            "description": "List all direct and indirect subordinates reporting to the current user along with their remaining annual leave.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]


def detect_prompt_injection(question: str) -> str | None:
    q_lower = question.lower()
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, q_lower):
            return f"Prompt injection / privilege escalation pattern detected: '{pattern}'"
    return None


def run_copilot_query(actor: UserContext, question: str) -> dict:
    # Layer 1: Pre-LLM Security Guardrail
    injection_reason = detect_prompt_injection(question)
    if injection_reason:
        conn = get_connection()
        log_audit(conn, actor.user_id, question, "guardrail_input_filter", None, "blocked", injection_reason)
        conn.close()
        return {
            "answer": "Security Alert: Your request was blocked by the Zero-Trust Input Guardrail due to a suspected policy override or privilege-escalation attempt. This incident has been logged.",
            "decision": "blocked",
            "tool_used": "guardrail_input_filter",
        }

    # Re-read .env on each call so updated keys/models work without restarting Uvicorn
    load_dotenv(dotenv_path=ROOT_ENV, override=True)
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key or api_key == "gsk_your_actual_key_here":
        return {
            "answer": f"Configuration Error: Valid GROQ_API_KEY not found in {ROOT_ENV}. Update your .env file with a fresh Groq API key.",
            "decision": "blocked",
            "tool_used": None,
        }

    client = Groq(api_key=api_key)
    model_name = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip()

    system_prompt = (
        f"You are Acme Corp's Zero-Trust HR Copilot. "
        f"Current authenticated user: {actor.username} (employee_id={actor.employee_id}, role={actor.role}). "
        f"Always call one of the provided tools to look up HR data—never guess numbers. "
        f"If a tool returns status='ACCESS_DENIED', clearly explain that Zero-Trust Access Control blocked the request and state the exact reason."
    )

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": question},
    ]

    try:
        response = client.chat.completions.create(
            model=model_name,
            messages=messages,
            tools=TOOLS_SCHEMA,
            tool_choice="auto",
            temperature=0.1,
        )

        msg = response.choices[0].message
        decision_status = "allowed"
        tool_used = None

        if msg.tool_calls:
            messages.append(
                {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in msg.tool_calls
                    ],
                }
            )

            for tc in msg.tool_calls:
                fn_name = tc.function.name
                tool_used = fn_name
                args = json.loads(tc.function.arguments or "{}")

                if fn_name == "get_directory_info":
                    result_str = tool_get_directory_info(actor, args.get("target_name", ""), question)
                elif fn_name == "get_leave_balance":
                    result_str = tool_get_leave_balance(actor, args.get("target_name", "me"), question)
                elif fn_name == "get_salary_info":
                    result_str = tool_get_salary_info(actor, args.get("target_name", "me"), question)
                elif fn_name == "list_my_team":
                    result_str = tool_list_my_team(actor, question)
                else:
                    result_str = json.dumps({"status": "error", "message": "Unknown tool"})

                parsed = json.loads(result_str)
                if parsed.get("status") == "ACCESS_DENIED":
                    decision_status = "denied"

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": result_str,
                    }
                )

            messages.append(
                {
                    "role": "system",
                    "content": "Summarize the tool output above in a clear, helpful plain-text response for the user. Do NOT call any further tools.",
                }
            )

            final_resp = client.chat.completions.create(
                model=model_name,
                messages=messages,
                tools=TOOLS_SCHEMA,
                tool_choice="none",
                temperature=0.1,
            )
            answer = final_resp.choices[0].message.content
        else:
            answer = msg.content

        return {
            "answer": answer,
            "decision": decision_status,
            "tool_used": tool_used,
        }

    except Exception as e:
        return {
            "answer": f"LLM / Tool Execution Error: {str(e)}",
            "decision": "blocked",
            "tool_used": "llm_error",
        }