"""Human-readable Markdown and HTML audit report generator for evidence bundles."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from soc2_evidence.models import CheckItem, CheckStatus, EvidenceBundle

# Default fallback metadata for SOC 2 Trust Services Criteria
CONTROL_METADATA: Dict[str, Dict[str, str]] = {
    "CC6.1": {
        "title": "Logical Access Controls & Perimeter Authentication",
        "description": "The entity implements logical access security software, infrastructure, and architectures over protected information assets.",
    },
    "CC6.2": {
        "title": "Access Credentials Lifecycle & Deprovisioning",
        "description": "Prior to issuing credentials, the entity registers users; credentials are periodically rotated and inactive credentials removed.",
    },
    "CC6.3": {
        "title": "Least Privilege & Segregation of Duties",
        "description": "Access to data, software, and systems is granted based on authorization and role-based segregation of duties.",
    },
    "CC6.6": {
        "title": "Boundary Protection & Transport Security",
        "description": "The entity protects systems and network boundaries from unauthorized access, including enforcing encrypted transmission.",
    },
    "CC6.7": {
        "title": "Data Protection at Rest & Cryptographic Key Management",
        "description": "The entity protects data in storage using encryption and approved key management systems.",
    },
    "CC7.1": {
        "title": "Continuous Configuration Monitoring",
        "description": "The entity monitors infrastructure configuration changes and detects unauthorized deviations.",
    },
    "CC7.2": {
        "title": "Security Event Logging & Audit Log Integrity",
        "description": "The entity generates security audit logs, monitors events, and ensures log integrity across multi-region infrastructure.",
    },
    "CC8.1": {
        "title": "Change Management & CI/CD Deployment Gates",
        "description": "The entity authorizes, tests, and validates software and infrastructure changes prior to implementation.",
    },
}


def load_controls_metadata() -> Dict[str, Dict[str, str]]:
    """Attempt to load control definitions from controls.yaml, falling back to defaults."""
    candidates = [
        Path("controls.yaml"),
        Path(__file__).parent.parent.parent / "controls.yaml",
    ]
    for p in candidates:
        if p.exists():
            try:
                data = yaml.safe_load(p.read_text())
                controls = data.get("controls", {})
                return {
                    k: {
                        "title": v.get("title", k),
                        "description": v.get("description", ""),
                    }
                    for k, v in controls.items()
                }
            except Exception:
                pass
    return CONTROL_METADATA


class ReportGenerator:
    """Generates structured Markdown and HTML compliance reports."""

    def __init__(
        self, bundle: EvidenceBundle, controls_meta: Optional[Dict[str, Dict[str, str]]] = None
    ) -> None:
        self.bundle = bundle
        self.controls_meta = controls_meta or load_controls_metadata()

    def _group_items_by_control(self) -> Dict[str, List[CheckItem]]:
        groups: Dict[str, List[CheckItem]] = {}
        for item in self.bundle.items:
            groups.setdefault(item.framework_control, []).append(item)
        return dict(sorted(groups.items()))

    def generate_markdown(self) -> str:
        """Render bundle into clean, standard Markdown report."""
        b = self.bundle
        s = b.summary

        evaluable = s.passed + s.failed
        score_pct = f"{(s.passed / evaluable * 100):.1f}%" if evaluable > 0 else "N/A"

        sig_status = "Unsigned"
        sig_info = "N/A"
        if b.signature:
            sig_status = f"Signed ({b.signature.algorithm})"
            sig_info = (
                f"`{b.signature.public_key_fingerprint[:16]}...` "
                f"(signed at {b.signature.signed_at})"
            )

        lines: List[str] = [
            "# SOC 2 Continuous Compliance Evidence Report",
            "",
            "> **Notice:** Reference implementation report. Controls mapped by the author for continuous validation; does not constitute a formal certified auditor's opinion.",
            "",
            "## Executive Summary",
            "",
            f"- **Bundle ID:** `{b.bundle_id}`",
            f"- **Collected At:** {b.collected_at}",
            f"- **Collector Version:** `{b.collector_version}`",
            f"- **Digital Signature:** {sig_status} - {sig_info}",
            f"- **Bundle Digest:** `{b.bundle_digest or 'N/A'}`",
            "",
            "| Metric | Count | Percentage |",
            "| :--- | :--- | :--- |",
            f"| **Total Evaluated Checks** | {s.total} | 100% |",
            f"| **Passed Checks** | {s.passed} | {score_pct} |",
            f"| **Failed Checks** | {s.failed} | {(s.failed / evaluable * 100 if evaluable else 0):.1f}% |",
            f"| **Not Collectable / Skipped** | {s.not_collectable} | - |",
            f"| **Execution Errors** | {s.error} | - |",
            "",
            "## Control Findings by Trust Services Criteria",
            "",
        ]

        grouped = self._group_items_by_control()
        for control_id, items in grouped.items():
            meta = self.controls_meta.get(control_id, {})
            title = meta.get("title", control_id)
            desc = meta.get("description", "")

            lines.append(f"### {control_id}: {title}")
            if desc:
                lines.append(f"*{desc}*")
            lines.append("")

            lines.append("| Status | Check ID | Title | Summary / Reason |")
            lines.append("| :--- | :--- | :--- | :--- |")

            for it in items:
                badge = {
                    CheckStatus.PASS: "**PASS**",
                    CheckStatus.FAIL: "**FAIL**",
                    CheckStatus.NOT_COLLECTABLE: "*SKIP*",
                    CheckStatus.ERROR: "!!ERROR!!",
                }.get(it.status, it.status.value)

                reason_text = (it.reason or "Compliant").replace("|", "\\|")
                lines.append(f"| {badge} | `{it.id}` | {it.title} | {reason_text} |")

            lines.append("")

            # List remediation for non-passing items
            non_passing = [it for it in items if it.status == CheckStatus.FAIL]
            if non_passing:
                lines.append("**Remediation Guidance:**")
                for it in non_passing:
                    lines.append(f"- **`{it.id}`**: {it.remediation}")
                lines.append("")

        lines.extend(
            [
                "---",
                "## Verification Guide",
                "",
                "To verify the authenticity and detect tampering in this evidence bundle:",
                "```bash",
                "soc2-evidence verify bundle.json --pubkey public_key.pem",
                "```",
            ]
        )

        return "\n".join(lines) + "\n"

    def generate_html(self) -> str:
        """Render bundle into standalone, offline-capable HTML report."""
        b = self.bundle
        s = b.summary
        evaluable = s.passed + s.failed
        score_pct = f"{(s.passed / evaluable * 100):.1f}%" if evaluable > 0 else "N/A"

        grouped = self._group_items_by_control()

        rows_html: List[str] = []
        for control_id, items in grouped.items():
            meta = self.controls_meta.get(control_id, {})
            title = meta.get("title", control_id)
            desc = meta.get("description", "")

            rows_html.append(f"""
            <div class="control-section">
                <h3>{html.escape(control_id)}: {html.escape(title)}</h3>
                <p class="control-desc">{html.escape(desc)}</p>
                <table>
                    <thead>
                        <tr>
                            <th style="width: 100px;">Status</th>
                            <th style="width: 220px;">Check ID</th>
                            <th>Title</th>
                            <th>Details & Remediation</th>
                        </tr>
                    </thead>
                    <tbody>
            """)

            for it in items:
                status_class = f"status-{it.status.value}"
                badge = it.status.value.upper()
                rem_block = (
                    f'<div class="remediation"><strong>Remediation:</strong> {html.escape(it.remediation)}</div>'
                    if it.status == CheckStatus.FAIL
                    else ""
                )
                reason_block = f'<div class="reason">{html.escape(it.reason or "")}</div>'

                rows_html.append(f"""
                    <tr>
                        <td><span class="badge {status_class}">{badge}</span></td>
                        <td><code>{html.escape(it.id)}</code></td>
                        <td><strong>{html.escape(it.title)}</strong></td>
                        <td>
                            {reason_block}
                            {rem_block}
                        </td>
                    </tr>
                """)

            rows_html.append("""
                    </tbody>
                </table>
            </div>
            """)

        body_content = "\n".join(rows_html)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SOC 2 Continuous Compliance Report - {html.escape(b.bundle_id)}</title>
<style>
  :root {{
    --bg: #0f172a;
    --card: #1e293b;
    --text: #f8fafc;
    --text-muted: #94a3b8;
    --border: #334155;
    --pass: #10b981;
    --fail: #ef4444;
    --skip: #64748b;
    --error: #f59e0b;
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0;
    padding: 2rem 1rem;
    line-height: 1.5;
  }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  header {{ margin-bottom: 2rem; border-bottom: 1px solid var(--border); padding-bottom: 1rem; }}
  h1 {{ margin: 0 0 0.5rem 0; font-size: 1.8rem; }}
  .notice {{ background: #1e1b4b; border-left: 4px solid #6366f1; padding: 0.75rem 1rem; margin-bottom: 1.5rem; font-size: 0.9rem; color: #c7d2fe; }}
  .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .stat-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; text-align: center; }}
  .stat-val {{ font-size: 2rem; font-weight: bold; margin-bottom: 0.25rem; }}
  .stat-label {{ font-size: 0.85rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .stat-pass {{ color: var(--pass); }}
  .stat-fail {{ color: var(--fail); }}
  .control-section {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1.25rem; margin-bottom: 1.5rem; }}
  .control-desc {{ color: var(--text-muted); font-size: 0.9rem; margin-top: -0.25rem; margin-bottom: 1rem; font-style: italic; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ padding: 0.65rem; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ color: var(--text-muted); font-weight: 600; text-transform: uppercase; font-size: 0.75rem; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: bold; font-size: 0.75rem; text-align: center; }}
  .status-pass {{ background: rgba(16, 185, 129, 0.2); color: var(--pass); }}
  .status-fail {{ background: rgba(239, 68, 68, 0.2); color: var(--fail); }}
  .status-not_collectable {{ background: rgba(100, 116, 139, 0.2); color: var(--skip); }}
  .status-error {{ background: rgba(245, 158, 11, 0.2); color: var(--error); }}
  .remediation {{ margin-top: 0.35rem; color: #fca5a5; font-size: 0.85rem; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; background: rgba(255,255,255,0.06); padding: 0.15rem 0.3rem; border-radius: 4px; font-size: 0.85rem; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>SOC 2 Continuous Compliance Report</h1>
    <div style="color: var(--text-muted); font-size: 0.9rem;">
      Bundle: <code>{html.escape(b.bundle_id)}</code> | Generated: {html.escape(b.collected_at)}
    </div>
  </header>

  <div class="notice">
    <strong>Reference implementation:</strong> Continuous compliance evidence assessment for AWS and GitLab environments.
  </div>

  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-val">{s.total}</div>
      <div class="stat-label">Total Checks</div>
    </div>
    <div class="stat-card">
      <div class="stat-val stat-pass">{s.passed}</div>
      <div class="stat-label">Passed</div>
    </div>
    <div class="stat-card">
      <div class="stat-val stat-fail">{s.failed}</div>
      <div class="stat-label">Failed</div>
    </div>
    <div class="stat-card">
      <div class="stat-val">{score_pct}</div>
      <div class="stat-label">Compliance Ratio</div>
    </div>
  </div>

  <h2>Detailed Control Evaluation</h2>
  {body_content}
</div>
</body>
</html>
"""
