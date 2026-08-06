import json
from fastapi import APIRouter, HTTPException, Depends, Response
from fastapi.responses import HTMLResponse
from backend.routers.scans import SCANS_DB
from backend.routers.auth import get_current_user

router = APIRouter(prefix="/reports", tags=["Report Generator"])

@router.get("/{scan_id}/json")
def export_json_report(scan_id: str):
    scan = SCANS_DB.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report not found")
    
    report_data = {
        "platform": "SecureScan AI v1.0",
        "generated_at": scan.get("end_time") or scan.get("start_time"),
        "auditor": "Security Analyst",
        "scan_summary": scan
    }
    return report_data

@router.get("/{scan_id}/html", response_class=HTMLResponse)
def export_html_report(scan_id: str):
    scan = SCANS_DB.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report not found")
    
    # Convert Pydantic object if needed
    if hasattr(scan, "dict"):
        scan_dict = scan.dict()
    elif isinstance(scan, dict):
        scan_dict = scan
    else:
        scan_dict = dict(scan)

    vulns_html = ""
    vulnerabilities = scan_dict.get("vulnerabilities", [])
    for v in vulnerabilities:
        v_title = v.get("title") if isinstance(v, dict) else getattr(v, "title", "")
        v_sev = v.get("severity") if isinstance(v, dict) else getattr(v, "severity", "")
        v_cve = (v.get("cve_id") if isinstance(v, dict) else getattr(v, "cve_id", "N/A")) or "N/A"
        v_owasp = (v.get("owasp_category") if isinstance(v, dict) else getattr(v, "owasp_category", "N/A")) or "N/A"
        v_cvss = v.get("cvss_score") if isinstance(v, dict) else getattr(v, "cvss_score", "N/A")
        v_desc = v.get("description") if isinstance(v, dict) else getattr(v, "description", "")
        v_evid = v.get("evidence") if isinstance(v, dict) else getattr(v, "evidence", "")
        v_remed = v.get("remediation") if isinstance(v, dict) else getattr(v, "remediation", "")

        vulns_html += f"""
        <div style="background: #1e293b; border-left: 4px solid #ef4444; padding: 15px; margin-bottom: 15px; border-radius: 6px;">
            <h3 style="color: #f8fafc; margin-top: 0;">{v_title} <span style="background:#ef4444; color:white; font-size:12px; padding:2px 8px; border-radius:10px;">{v_sev}</span></h3>
            <p style="color: #94a3b8; font-size: 14px;"><strong>CVE ID:</strong> {v_cve} | <strong>OWASP:</strong> {v_owasp} | <strong>CVSS:</strong> {v_cvss}</p>
            <p style="color: #cbd5e1;"><strong>Description:</strong> {v_desc}</p>
            <pre style="background: #0f172a; color: #38bdf8; padding: 10px; border-radius: 4px; overflow-x: auto;">{v_evid}</pre>
            <p style="color: #4ade80;"><strong>Remediation:</strong> {v_remed}</p>
        </div>
        """

    ai_data = scan_dict.get("ai_analysis") or {}
    risk_score = ai_data.get("overall_risk_score") if isinstance(ai_data, dict) else getattr(ai_data, "overall_risk_score", "N/A")

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>SecureScan AI Executive Report - {scan_dict.get('target')}</title>
        <style>
            body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #0f172a; color: #f8fafc; padding: 40px; }}
            .header {{ border-bottom: 2px solid #3b82f6; padding-bottom: 20px; margin-bottom: 30px; }}
            .title {{ font-size: 28px; color: #38bdf8; font-weight: bold; }}
            .meta {{ color: #94a3b8; font-size: 14px; margin-top: 5px; }}
            .stat-grid {{ display: flex; gap: 20px; margin-bottom: 30px; }}
            .stat-card {{ background: #1e293b; padding: 15px; border-radius: 8px; flex: 1; text-align: center; border: 1px solid #334155; }}
            .stat-val {{ font-size: 24px; font-weight: bold; color: #f43f5e; }}
        </style>
    </head>
    <body>
        <div class="header">
            <div class="title">🛡️ SecureScan AI Security Audit Report</div>
            <div class="meta">Target: <strong>{scan_dict.get('target')}</strong> | Scan ID: {scan_dict.get('id')} | Date: {scan_dict.get('end_time', 'N/A')}</div>
        </div>
        
        <h2>Executive Summary</h2>
        <div class="stat-grid">
            <div class="stat-card"><div>Total Vulnerabilities</div><div class="stat-val" style="color:#38bdf8;">{scan_dict.get('total_vulnerabilities', 0)}</div></div>
            <div class="stat-card"><div>Critical Severity</div><div class="stat-val" style="color:#ef4444;">{scan_dict.get('critical_count', 0)}</div></div>
            <div class="stat-card"><div>High Severity</div><div class="stat-val" style="color:#f97316;">{scan_dict.get('high_count', 0)}</div></div>
            <div class="stat-card"><div>Risk Score</div><div class="stat-val" style="color:#a855f7;">{risk_score}/10</div></div>
        </div>

        <h2>Detailed Vulnerability Analysis</h2>
        {vulns_html if vulns_html else '<p style="color:#94a3b8;">No vulnerabilities detected during this scan execution.</p>'}
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)

