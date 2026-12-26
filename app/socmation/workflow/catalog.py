"""Action catalog: every action a playbook may name, with its risk class (Requirement 15.2).

* A (internal): writes only SOCmation records (case notes, evidence snapshots). Runs automatically.
* B (notify): creates in-app notifications. Runs automatically.
* D (restricted): disruptive operations on other systems. SOCmation never performs them:
  invoking one only creates an Approval Request; approval creates a manual-execution task.

Risk class C exists in the schema for completeness but no action uses it.
"""

AUTOMATIC_ACTIONS = {
    "add_case_note": "A",
    "snapshot_enrichment": "A",
    "notify_leads": "B",
}

# Restricted actions and the case entities each one would target (recorded for the human operator).
RESTRICTED_ACTIONS = {
    "request_ip_block": "source_addresses",
    "isolate_host": "hosts",
    "disable_account": "users",
    "modify_firewall": "addresses",
    "run_command": None,
}

ACTION_RISK_CLASSES = {**AUTOMATIC_ACTIONS, **{name: "D" for name in RESTRICTED_ACTIONS}}
