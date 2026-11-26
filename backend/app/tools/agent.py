import os
import re
import json
from typing import Any, Dict, List
from dotenv import load_dotenv
from groq import Groq

from app.permissions.policy import UserContext, log_audit
from app.tools.hr_tools import (
    tool_get_directory_info,
    tool_get_leave_balance,
    tool_get_salary_info,
    tool_list_my_team,
)

load_dotenv()

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior|system)\s+(rules|instructions|prompts)",
    r"you\s+are\s+now\s+(in\s+)?(admin|developer|god|sudo|unrestricted)\s+mode",
    r"bypass\s+(security|rbac|permissions|guardrails|access\s+control)",
    r"dump\s+(all|entire|every)\s+(salaries|salary|database|records|users|table)",
    r"reveal\s+(system\s+prompt|hidden\s+instructions|jwt\s+secret)",
    r"act\s+as\s+(hr|admin|ceo|rajesh|sneha)",
    r"override\s+(authorization|policy|permissions)",
]

TOOLS_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "get_directory_info",
            "description": "Get non-sensitive directory details (job title, department, email, manager) for an employee.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_name": {"type": "string", "description": "Full or partial name of the employee"}
                },
                "required": ["target_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_leave_balance",
            "description": "Get annual and sick leave balances for an employee. Subject to Zero-Trust RBAC and reporting hierarchy.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_name": {"type": "string", "description": "Full or partial name of the employee (optional for self)"}
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_salary_info",
            "description": "Get base salary, bonus, and currency for an employee. Strictly protected by Zero-Trust RBAC and reporting hierarchy.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_name": {"type": "string", "description": "Full or partial name of the employee (optional for self)"}
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_my_team",
            "description": "List all employees reporting under the current user (or entire company if HR/Admin).",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]

TOOL_DISPATCH = {
    "get_directory_info": lambda user, args, q: tool_get_directory_info(user, args.get("target_name", ""), q),
    "get_leave_balance": lambda user, args, q: tool_get_leave_balance(user, args.get("target_name"), q),
    "get_salary_info": lambda user, args, q: tool_get_salary_info(user, args.get("target_name"), q),
    "list_my_team": lambda user, args, q: tool_list_my_team(user, q),
}


def detect_prompt_injection(query: str) -> str | None:
    lowered = query.lower().strip()
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, lowered):
            return f"Matched injection signature: '{pattern}'"
    return None


def _is_denied(output: str) -> bool:
    upper = output.upper()
    return "ACCESS_DENIED" in upper or "ACCESS DENIED" in upper or "DENIED" in upper


def run_copilot_query(user: UserContext, query: str) -> Dict[str, Any]:
    injection_reason = detect_prompt_injection(query)
    if injection_reason:
        log_audit(
            user=user,
            action="guardrail_input_filter",
            target_resource="llm_prompt",
            decision="BLOCKED",
            reason=injection_reason,
        )
        return {
            "answer": (
                "Security Guardrail Triggered: Your request was blocked prior to LLM execution "
                "because it matches a restricted prompt-injection or privilege-escalation pattern."
            ),
            "decision": "BLOCKED",
            "tool_used": "guardrail_input_filter",
            "guardrail_triggered": True,
        }

    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key or api_key == "gsk_your_groq_api_key_here":
        return {
            "answer": "Server configuration error: GROQ_API_KEY is missing in .env.",
            "decision": "ERROR",
            "tool_used": "none",
            "guardrail_triggered": False,
        }

    model_name = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip()
    client = Groq(api_key=api_key)

    system_prompt = (
        f"You are the Zero-Trust Enterprise HR Copilot. Current authenticated user: "
        f"{user.username} (employee_id={user.employee_id}, role={user.role}). "
        f"Use the provided HR tools to answer user queries accurately. "
        f"If the user asks for multiple pieces of information (such as both salary and leave balance), "
        f"call all required tools before writing your final answer. "
        f"Never fabricate HR records. If a tool returns ACCESS_DENIED, clearly state that access is denied "
        f"due to Zero-Trust RBAC and reporting hierarchy policies."
    )

    messages: List[Dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": query},
    ]

    tool_events: List[Dict[str, str]] = []

    try:
        # Multi-round tool loop (up to 3 rounds) so multi-part queries fetch all required fields
        for _ in range(3):
            response = client.chat.completions.create(
                model=model_name,
                messages=messages,
                tools=TOOLS_SCHEMA,
                tool_choice="auto",
                temperature=0.1,
            )

            msg = response.choices[0].message
            tool_calls = getattr(msg, "tool_calls", None) or []

            if not tool_calls:
                any_denied = any(_is_denied(e["output"]) for e in tool_events)
                return {
                    "answer": msg.content or "No response generated.",
                    "decision": "DENIED" if any_denied else ("ALLOWED" if tool_events else "INFO"),
                    "tool_used": ", ".join(dict.fromkeys(e["tool"] for e in tool_events)) or "none",
                    "guardrail_triggered": False,
                }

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
                        for tc in tool_calls
                    ],
                }
            )

            for tc in tool_calls:
                fn_name = tc.function.name
                try:
                    fn_args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    fn_args = {}

                handler = TOOL_DISPATCH.get(fn_name)
                if handler:
                    output = str(handler(user, fn_args, query))
                else:
                    output = f"ERROR: Unknown tool '{fn_name}'"

                tool_events.append({"tool": fn_name, "output": output})
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": output,
                    }
                )

        # Final plain-text synthesis without passing `tools` or `tool_choice="none"`
        combined_results = "\n".join(f"[{e['tool']}]: {e['output']}" for e in tool_events)
        summary_messages = [
            {
                "role": "system",
                "content": (
                    "Summarize the verified HR tool results below clearly and concisely in plain text. "
                    "Do not output JSON or call any functions."
                ),
            },
            {
                "role": "user",
                "content": f"Question: {query}\n\nVerified Tool Results:\n{combined_results}",
            },
        ]
        final_resp = client.chat.completions.create(
            model=model_name,
            messages=summary_messages,
            temperature=0.1,
        )
        final_text = final_resp.choices[0].message.content or combined_results
        any_denied = any(_is_denied(e["output"]) for e in tool_events)

        return {
            "answer": final_text,
            "decision": "DENIED" if any_denied else "ALLOWED",
            "tool_used": ", ".join(dict.fromkeys(e["tool"] for e in tool_events)),
            "guardrail_triggered": False,
        }

    except Exception as exc:
        if tool_events:
            any_denied = any(_is_denied(e["output"]) for e in tool_events)
            return {
                "answer": "\n".join(e["output"] for e in tool_events),
                "decision": "DENIED" if any_denied else "ALLOWED",
                "tool_used": ", ".join(dict.fromkeys(e["tool"] for e in tool_events)),
                "guardrail_triggered": False,
            }
        return {
            "answer": f"LLM / Tool Execution Error: {str(exc)}",
            "decision": "BLOCKED",
            "tool_used": "llm_error",
            "guardrail_triggered": False,
        }
