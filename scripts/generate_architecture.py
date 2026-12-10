"""Generate docs/architecture.png with matplotlib (no dashboard screenshots)."""

from __future__ import annotations

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

FIG_W, FIG_H = 14, 8

fig, ax = plt.subplots(figsize=(FIG_W, FIG_H), dpi=120)
ax.set_xlim(0, 14)
ax.set_ylim(0, 8)
ax.axis("off")
ax.set_title("Finance Linux Hardening & PCI DSS Compliance Auditor — Architecture",
             fontsize=15, fontweight="bold", pad=18)

BLUE = "#1f4e79"
LIGHT = "#dbeafe"
GREEN = "#14532d"
LGREEN = "#dcfce7"
AMBER = "#78350f"
LAMBER = "#fef3c7"
GREY = "#334155"
LGREY = "#e2e8f0"


def box(x, y, w, h, title, lines, fc, ec):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08",
                                facecolor=fc, edgecolor=ec, linewidth=1.5))
    ax.text(x + w / 2, y + h - 0.32, title, ha="center", va="top",
            fontsize=11, fontweight="bold", color=ec)
    ax.text(x + w / 2, y + h - 0.75, "\n".join(lines), ha="center", va="top",
            fontsize=9, color="#1e293b")


def arrow(x1, y1, x2, y2, label=""):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>",
                                 mutation_scale=14, color=GREY, linewidth=1.4))
    if label:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.12, label, ha="center",
                fontsize=8, color=GREY)


# Inputs (left column)
box(0.3, 5.1, 3.3, 2.1, "Synthetic fixtures",
    ["fixtures/hardened/", "fixtures/misconfigured/", "sshd_config, PAM, sysctl,", "sudoers, auth.log, scan tree"],
    LIGHT, BLUE)
box(0.3, 2.6, 3.3, 2.1, "Live local system (read-only)",
    ["/etc/ssh/sshd_config", "/etc/pam.d/*, /etc/sysctl.conf", "/etc/sudoers, ss -tln,", "ufw / iptables status"],
    LIGHT, BLUE)

# Core engine (centre)
box(5.0, 4.3, 4.0, 2.9, "Check engine  (src/auditor/checks.py)",
    ["15 checks: SSH, PAM, firewall,", "file perms, sysctl, sudoers,", "auth-log analysis, listening", "services — all read-only"],
    LGREEN, GREEN)

# Supporting modules under engine
box(5.0, 2.6, 4.0, 1.4, "Parsers & mappings",
    ["parsers.py — config/log parsing", "mappings.py — PCI DSS v4.0 / CIS"],
    LGREY, GREY)

# Storage (right)
box(10.4, 4.3, 3.3, 2.9, "SQLite store  (data/results.db)",
    ["runs table", "findings table", "run history for", "trend comparison"],
    LAMBER, AMBER)

# Outputs (bottom right)
box(10.4, 1.2, 3.3, 2.4, "Reports",
    ["JSON report", "Markdown report", "CLI exit codes 0 / 1 / 2"],
    LAMBER, AMBER)
box(5.0, 0.6, 4.0, 1.6, "Streamlit dashboard  (app.py)",
    ["per-host posture, severity &", "PCI DSS breakdowns, findings table"],
    LGREEN, GREEN)

# Arrows
arrow(3.6, 6.1, 5.0, 6.1)
arrow(3.6, 3.6, 5.0, 5.2)
arrow(9.0, 5.8, 10.4, 5.8, "findings")
arrow(12.05, 4.3, 12.05, 3.6, "")
ax.text(12.25, 3.95, "reports", fontsize=8, color=GREY, ha="left", va="center")
arrow(10.5, 4.3, 9.0, 2.2, "")
ax.text(9.35, 3.35, "reads runs", fontsize=8, color=GREY, ha="center")
arrow(5.0, 4.3, 5.0, 4.0, "")

ax.text(7.0, 0.15,
        "Read-only by design: no configuration is changed, no credentials are stored, all data is synthetic or local.",
        ha="center", fontsize=9, style="italic", color=GREY)

plt.tight_layout()
plt.savefig("docs/architecture.png", bbox_inches="tight")
print("saved docs/architecture.png")
