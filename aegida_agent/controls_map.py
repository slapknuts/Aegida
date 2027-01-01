"""Which AI Risk Repository controls (rules/airisk/catalog.json) each Aegida check covers.

The agent only attaches control IDs; the console looks up names, framework refs and tools in the catalog.
Hand-written on purpose: a mapping here is a claim that the check gives evidence about that control.
Only checks that really bear on a control are listed; general host checks (persistence, keyloggers...)
have no AI control and stay unmapped.
"""
from __future__ import annotations

# built-in posture checks (agent_inventory.BUILTIN_RULES / score()) -> controls
CHECK_CONTROLS: dict[str, list[str]] = {
    "exposure": ["ACC-06", "ACC-01"],
    "untrusted_input": ["INP-01", "INP-02"],
    "auth": ["ACC-01"],
    "privilege": ["AGT-01", "AGT-04"],
    "agency_shell": ["AGT-01", "AGT-03", "AGT-02"],
    "agency_fs": ["AGT-01"],
    "agency_web": ["INP-02"],
    "trifecta": ["AGT-01", "AGT-02", "OUT-02"],
    "supply_chain": ["SUP-05", "SUP-02"],
    "supply_chain_image": ["SUP-02", "SUP-01"],
    "secrets": ["AGT-10"],
    "credentials": ["AGT-04", "AGT-10"],
    "transport": ["AGT-06"],
    "memory_poisoning": ["AGT-05", "INP-02"],
    "tool_poisoning": ["SUP-05", "INP-02"],
    "memory_integrity": ["AGT-05"],
    "memory_privacy": ["DAT-04"],
    "memory_retention": ["DAT-04"],
    "egress": ["AGT-01"],
    "role_tool_gating": ["AGT-02"],
    "role_trifecta": ["AGT-01", "AGT-02"],
    "role_models": ["SUP-04"],
    "role_tool_rounds": ["AGT-07"],
    "role_imported_tools": ["SUP-05"],
    "role_guardrails": ["INP-01", "OUT-01"],
}

# collector findings: (category, key prefix) -> controls. First match wins; a prefix ending in ":" matches keys
# that start with it, anything else must match the whole key.
FINDING_CONTROLS: list[tuple[str, str, list[str]]] = [
    ("agent", "memory_poison:", ["AGT-05", "INP-02"]),
    ("ai_guard", "injection:", ["INP-01", "INP-02", "AGT-05"]),
    ("ai_guard", "mcp:", ["SUP-05", "AGT-10"]),
    ("ai_guard", "exposed_model:", ["ACC-06", "ACC-01"]),
    ("ai_guard", "ollama_host_env", ["ACC-01"]),
    ("exposure", "public:", ["ACC-06"]),
    ("exposure", "tailnet:", ["ACC-06"]),
    ("exposure", "dup_public:", ["ACC-06"]),
    ("exposure", "dead_public:", ["ACC-06"]),
    ("auth", "web_agent:", ["INP-01", "MON-02"]),
    ("vuln", "werkzeug_debugger:", ["RUN-05", "ACC-01"]),
    ("vuln", "werkzeug_devserver:", ["RUN-05"]),
    ("vuln", "fix:linux_ollama_bind", ["ACC-01", "ACC-06"]),
    ("vuln", "fix:agent_files_private", ["AGT-10", "AGT-05"]),
    ("vuln", "fix:mcp_pin_packages", ["SUP-05", "SUP-02"]),
    ("vuln", "fix:linux_security_updates", ["RUN-05"]),
    ("vuln", "fix:mac_install_updates", ["RUN-05"]),
    ("model", "unsafe_pickle:", ["SUP-03", "SUP-02"]),
    ("model", "writable_model:", ["SUP-02", "ACC-02"]),
    ("model", "keras_lambda:", ["SUP-03"]),
    ("ai_net", "open_model_api:", ["ACC-06", "ACC-01", "RUN-01"]),
    ("ai_net", "ai_service:", ["ACC-06"]),
]


def for_check(check_id: str) -> list[str]:
    return list(CHECK_CONTROLS.get(check_id, []))


def for_finding(category: str, key: str) -> list[str]:
    for cat, pre, ctrls in FINDING_CONTROLS:
        if cat == category and (key.startswith(pre) if pre.endswith(":") else key == pre):
            return list(ctrls)
    return []


def all_ids() -> set[str]:
    """Every control some Aegida check gives evidence about (the GUI's coverage view)."""
    return {c for v in CHECK_CONTROLS.values() for c in v} | {c for _, _, v in FINDING_CONTROLS for c in v}
