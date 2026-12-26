"""Screen registry for the Analyst Workbench navigation (importable without running the app)."""

from __future__ import annotations

from socmation.web.views import about, alerts, automation, cases, command_center, correlation, integrations, reports, users

SCREENS = (
    ("command_center", "Command Center", ":material/hub:", command_center.render, "Operate"),
    ("alerts", "Alert Queue", ":material/notification_important:", alerts.render, "Operate"),
    ("correlation", "Correlation Explorer", ":material/account_tree:", correlation.render, "Operate"),
    ("cases", "Case Management", ":material/folder_open:", cases.render, "Operate"),
    ("automation", "Automation Center", ":material/rule_settings:", automation.render, "Automate"),
    ("integrations", "Integrations & Health", ":material/lan:", integrations.render, "Platform"),
    ("reports", "Reports & Analytics", ":material/monitoring:", reports.render, "Platform"),
)

# Decision Room module -> screen (the fifth module opens the Reports decision-time section).
MODULE_TARGETS = {"cases": "cases", "soar": "automation", "queue": "alerts", "reports": "reports", "speed": "reports#decision"}


def screens_for(role: str) -> list[tuple]:
    """Navigation entries for a role. User management is listed for Admin only (and checks the role itself)."""
    entries = list(SCREENS)
    if role == "admin":
        entries.append(("users", "Users", ":material/group:", users.render, "Platform"))
    entries.append(ABOUT)  # attribution and contact, last in Platform for every role
    return entries


ABOUT = ("about", "About", ":material/info:", about.render, "Platform")
