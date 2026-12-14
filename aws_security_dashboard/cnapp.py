
import boto3
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI(
    title="CNAPP Dashboard",
    version="1.0"
)

session = boto3.Session(profile_name="fastapi-lab")


def get_cspm_findings():
    """Cloud Security Posture Management — S3 public access, IAM MFA, SGs."""
    findings = []

    # S3: check for public buckets
    s3 = session.client("s3")
    try:
        buckets = s3.list_buckets().get("Buckets", [])
        for bucket in buckets:
            name = bucket["Name"]
            try:
                acl = s3.get_bucket_acl(Bucket=name)
                for grant in acl.get("Grants", []):
                    grantee = grant.get("Grantee", {})
                    if grantee.get("URI", "").endswith("AllUsers"):
                        findings.append({
                            "pillar": "CSPM",
                            "severity": "CRITICAL",
                            "resource": f"s3://{name}",
                            "issue": "Bucket is publicly readable via ACL"
                        })
            except Exception:
                pass
    except Exception:
        pass

    # IAM: users without MFA
    iam = session.client("iam")
    try:
        users = iam.list_users().get("Users", [])
        for user in users:
            username = user["UserName"]
            mfa = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
            if not mfa:
                findings.append({
                    "pillar": "CSPM",
                    "severity": "HIGH",
                    "resource": f"iam::user/{username}",
                    "issue": "IAM user has no MFA device configured"
                })
    except Exception:
        pass

    # EC2: security groups with 0.0.0.0/0 ingress
    ec2 = session.client("ec2")
    try:
        sgs = ec2.describe_security_groups().get("SecurityGroups", [])
        for sg in sgs:
            for rule in sg.get("IpPermissions", []):
                for cidr in rule.get("IpRanges", []):
                    if cidr.get("CidrIp") == "0.0.0.0/0":
                        findings.append({
                            "pillar": "CSPM",
                            "severity": "HIGH",
                            "resource": f"ec2::sg/{sg['GroupId']} ({sg['GroupName']})",
                            "issue": f"Security group allows unrestricted ingress on port {rule.get('FromPort', 'ALL')}"
                        })
    except Exception:
        pass

    return findings


def get_cwpp_findings():
    """Cloud Workload Protection — EC2 instances running without IMDSv2."""
    findings = []
    ec2 = session.client("ec2")
    try:
        reservations = ec2.describe_instances().get("Reservations", [])
        for r in reservations:
            for instance in r.get("Instances", []):
                iid = instance["InstanceId"]
                state = instance["State"]["Name"]
                metadata_opts = instance.get("MetadataOptions", {})
                if metadata_opts.get("HttpTokens") != "required":
                    findings.append({
                        "pillar": "CWPP",
                        "severity": "MEDIUM",
                        "resource": f"ec2::instance/{iid} (state: {state})",
                        "issue": "IMDSv2 not enforced — instance metadata service allows unauthenticated requests"
                    })
    except Exception:
        pass
    return findings


def get_ciem_findings():
    """Cloud Infrastructure Entitlement Management — overly permissive IAM policies."""
    findings = []
    iam = session.client("iam")
    try:
        users = iam.list_users().get("Users", [])
        for user in users:
            username = user["UserName"]
            # Inline policies
            inline = iam.list_user_policies(UserName=username).get("PolicyNames", [])
            for policy_name in inline:
                doc = iam.get_user_policy(UserName=username, PolicyName=policy_name)
                statements = doc["PolicyDocument"].get("Statement", [])
                for stmt in statements:
                    if stmt.get("Effect") == "Allow" and stmt.get("Action") == "*":
                        findings.append({
                            "pillar": "CIEM",
                            "severity": "CRITICAL",
                            "resource": f"iam::user/{username}/inline-policy/{policy_name}",
                            "issue": "Inline policy grants Action:* (full admin)"
                        })
            # Attached managed policies
            attached = iam.list_attached_user_policies(UserName=username).get("AttachedPolicies", [])
            for policy in attached:
                if policy["PolicyName"] == "AdministratorAccess":
                    findings.append({
                        "pillar": "CIEM",
                        "severity": "HIGH",
                        "resource": f"iam::user/{username}",
                        "issue": "User has AdministratorAccess managed policy attached"
                    })
    except Exception:
        pass
    return findings


def get_dspm_findings():
    """Data Security Posture Management — S3 buckets without encryption or versioning."""
    findings = []
    s3 = session.client("s3")
    try:
        buckets = s3.list_buckets().get("Buckets", [])
        for bucket in buckets:
            name = bucket["Name"]
            # Encryption
            try:
                s3.get_bucket_encryption(Bucket=name)
            except s3.exceptions.ClientError:
                findings.append({
                    "pillar": "DSPM",
                    "severity": "HIGH",
                    "resource": f"s3://{name}",
                    "issue": "Bucket has no server-side encryption configured"
                })
            except Exception:
                pass
            # Versioning
            try:
                versioning = s3.get_bucket_versioning(Bucket=name)
                if versioning.get("Status") != "Enabled":
                    findings.append({
                        "pillar": "DSPM",
                        "severity": "LOW",
                        "resource": f"s3://{name}",
                        "issue": "Bucket versioning is not enabled"
                    })
            except Exception:
                pass
    except Exception:
        pass
    return findings


SEVERITY_META = {
    "CRITICAL": {"color": "#dc2626", "bg": "#fef2f2", "border": "#fecaca", "icon": "🔴"},
    "HIGH":     {"color": "#ea580c", "bg": "#fff7ed", "border": "#fed7aa", "icon": "🟠"},
    "MEDIUM":   {"color": "#d97706", "bg": "#fffbeb", "border": "#fde68a", "icon": "🟡"},
    "LOW":      {"color": "#2563eb", "bg": "#eff6ff", "border": "#bfdbfe", "icon": "🔵"},
}

PILLAR_META = {
    "CSPM": {"icon": "🛡️", "label": "Cloud Security Posture Management",    "desc": "S3 public access · IAM MFA gaps · Security group open ingress"},
    "CWPP": {"icon": "⚙️", "label": "Cloud Workload Protection",             "desc": "EC2 instances without IMDSv2 enforcement"},
    "CIEM": {"icon": "🔑", "label": "Cloud Infrastructure Entitlement Mgmt", "desc": "Overly permissive IAM policies · AdministratorAccess assignments"},
    "DSPM": {"icon": "🗄️", "label": "Data Security Posture Management",      "desc": "S3 buckets without encryption or versioning"},
}


def build_findings_table(findings: list) -> str:
    if not findings:
        return """
        <div style='display:flex;align-items:center;gap:8px;padding:14px 16px;
                    background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;color:#15803d;font-weight:600'>
            ✅ No findings — all checks passed
        </div>"""

    rows = ""
    for f in findings:
        m = SEVERITY_META.get(f["severity"], {"color": "#6b7280", "bg": "#f9fafb", "border": "#e5e7eb", "icon": "⚪"})
        rows += f"""
        <tr class="finding-row" style="background:white" onmouseover="this.style.background='#f8fafc'" onmouseout="this.style.background='white'">
            <td style="padding:12px 14px;width:110px">
                <span style="display:inline-flex;align-items:center;gap:5px;background:{m['bg']};
                             color:{m['color']};border:1px solid {m['border']};
                             padding:3px 10px;border-radius:20px;font-size:11px;font-weight:700;white-space:nowrap">
                    {m['icon']} {f['severity']}
                </span>
            </td>
            <td style="padding:12px 14px;font-family:monospace;font-size:12px;color:#374151;max-width:320px;word-break:break-all">
                {f['resource']}
            </td>
            <td style="padding:12px 14px;color:#4b5563;font-size:14px">{f['issue']}</td>
        </tr>"""

    return f"""
    <div style="border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;margin-top:12px">
        <table style="width:100%;border-collapse:collapse">
            <thead>
                <tr style="background:#f8fafc;border-bottom:1px solid #e2e8f0">
                    <th style="padding:10px 14px;text-align:left;font-size:12px;color:#64748b;font-weight:600;text-transform:uppercase;letter-spacing:.05em">Severity</th>
                    <th style="padding:10px 14px;text-align:left;font-size:12px;color:#64748b;font-weight:600;text-transform:uppercase;letter-spacing:.05em">Resource</th>
                    <th style="padding:10px 14px;text-align:left;font-size:12px;color:#64748b;font-weight:600;text-transform:uppercase;letter-spacing:.05em">Finding</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>"""


def build_donut_svg(critical: int, high: int, medium: int, low: int) -> str:
    total = critical + high + medium + low
    if total == 0:
        return "<svg width='140' height='140'><circle cx='70' cy='70' r='52' fill='none' stroke='#e2e8f0' stroke-width='18'/><text x='70' y='76' text-anchor='middle' font-size='22' font-weight='bold' fill='#94a3b8'>0</text></svg>"

    segments = [
        (critical, "#dc2626"),
        (high,     "#ea580c"),
        (medium,   "#d97706"),
        (low,      "#2563eb"),
    ]
    r, cx, cy, sw = 52, 70, 70, 18
    circumference = 2 * 3.14159 * r
    offset = 0
    paths = ""
    for count, color in segments:
        if count == 0:
            continue
        dash = (count / total) * circumference
        paths += f"""<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="{sw}"
                        stroke-dasharray="{dash:.1f} {circumference:.1f}"
                        stroke-dashoffset="-{offset:.1f}"
                        transform="rotate(-90 {cx} {cy})"/>"""
        offset += dash

    return f"""
    <svg width="140" height="140" style="display:block">
        <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#f1f5f9" stroke-width="{sw}"/>
        {paths}
        <text x="{cx}" y="{cy - 6}" text-anchor="middle" font-size="26" font-weight="bold" fill="#1e293b">{total}</text>
        <text x="{cx}" y="{cy + 14}" text-anchor="middle" font-size="11" fill="#94a3b8">findings</text>
    </svg>"""


@app.get("/", response_class=HTMLResponse)
def home():
    cspm = get_cspm_findings()
    cwpp = get_cwpp_findings()
    ciem = get_ciem_findings()
    dspm = get_dspm_findings()

    all_findings = cspm + cwpp + ciem + dspm
    critical = sum(1 for f in all_findings if f["severity"] == "CRITICAL")
    high     = sum(1 for f in all_findings if f["severity"] == "HIGH")
    medium   = sum(1 for f in all_findings if f["severity"] == "MEDIUM")
    low      = sum(1 for f in all_findings if f["severity"] == "LOW")

    donut = build_donut_svg(critical, high, medium, low)

    pillar_sections = ""
    for key, findings in [("CSPM", cspm), ("CWPP", cwpp), ("CIEM", ciem), ("DSPM", dspm)]:
        m = PILLAR_META[key]
        worst = next((f["severity"] for f in sorted(
            findings,
            key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW"].index(x["severity"])
        ) if f), None)
        status_color = SEVERITY_META[worst]["color"] if worst else "#16a34a"
        status_label = worst if worst else "PASSED"
        pillar_sections += f"""
        <div style="background:white;border-radius:14px;box-shadow:0 1px 4px #e2e8f0,0 4px 16px #f1f5f9;
                    margin-bottom:24px;overflow:hidden;border:1px solid #e2e8f0">
            <div style="display:flex;justify-content:space-between;align-items:center;
                        padding:20px 24px;border-bottom:1px solid #f1f5f9">
                <div style="display:flex;align-items:center;gap:12px">
                    <span style="font-size:28px">{m['icon']}</span>
                    <div>
                        <div style="font-size:17px;font-weight:700;color:#1e293b">{key}</div>
                        <div style="font-size:13px;color:#64748b;margin-top:1px">{m['label']}</div>
                    </div>
                </div>
                <div style="display:flex;align-items:center;gap:14px">
                    <span style="font-size:12px;color:#64748b">{len(findings)} finding{'s' if len(findings)!=1 else ''}</span>
                    <span style="background:{status_color};color:white;font-size:11px;font-weight:700;
                                 padding:4px 12px;border-radius:20px">{status_label}</span>
                </div>
            </div>
            <div style="padding:4px 24px 20px">
                <p style="color:#94a3b8;font-size:13px;margin:12px 0 4px">{m['desc']}</p>
                {build_findings_table(findings)}
            </div>
        </div>"""

    return f"""<!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>CNAPP Dashboard</title>
        <style>
            *, *::before, *::after {{ box-sizing: border-box; }}
            body {{
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
                background: #f1f5f9;
                margin: 0;
                min-height: 100vh;
            }}
            .topbar {{
                background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%);
                padding: 0 36px;
                display: flex;
                align-items: center;
                height: 60px;
                gap: 10px;
                box-shadow: 0 2px 8px rgba(0,0,0,.3);
            }}
            .topbar-title {{
                color: white;
                font-size: 18px;
                font-weight: 700;
                letter-spacing: -.3px;
            }}
            .topbar-sub {{
                color: #94a3b8;
                font-size: 13px;
                margin-left: 4px;
            }}
            .main {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px; }}
            .overview {{
                background: white;
                border-radius: 14px;
                box-shadow: 0 1px 4px #e2e8f0, 0 4px 16px #f1f5f9;
                border: 1px solid #e2e8f0;
                padding: 28px 32px;
                margin-bottom: 28px;
                display: flex;
                align-items: center;
                gap: 40px;
                flex-wrap: wrap;
            }}
            .stat-col {{
                display: flex;
                flex-direction: column;
                align-items: center;
                gap: 2px;
                min-width: 72px;
            }}
            .stat-num {{
                font-size: 36px;
                font-weight: 800;
                line-height: 1;
            }}
            .stat-label {{
                font-size: 12px;
                color: #94a3b8;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: .04em;
            }}
            .divider {{
                width: 1px;
                height: 56px;
                background: #e2e8f0;
            }}
            .legend {{ display: flex; flex-direction: column; gap: 8px; }}
            .legend-item {{
                display: flex;
                align-items: center;
                gap: 10px;
                font-size: 13px;
                color: #475569;
            }}
            .legend-dot {{
                width: 12px;
                height: 12px;
                border-radius: 50%;
                flex-shrink: 0;
            }}
            .legend-bar-wrap {{
                flex: 1;
                background: #f1f5f9;
                border-radius: 4px;
                height: 7px;
                min-width: 120px;
            }}
            .legend-bar {{ height: 7px; border-radius: 4px; }}
            .section-label {{
                font-size: 13px;
                font-weight: 700;
                color: #94a3b8;
                text-transform: uppercase;
                letter-spacing: .07em;
                margin-bottom: 14px;
            }}
        </style>
    </head>
    <body>
        <div class="topbar">
            <span style="font-size:22px">🛡️</span>
            <span class="topbar-title">CNAPP Dashboard</span>
            <span class="topbar-sub">/ Cloud-Native Application Protection Platform</span>
        </div>

        <div class="main">

            <div class="overview">
                <div>{donut}</div>
                <div class="divider"></div>
                <div style="display:flex;gap:28px;flex-wrap:wrap">
                    <div class="stat-col">
                        <span class="stat-num" style="color:#dc2626">{critical}</span>
                        <span class="stat-label">Critical</span>
                    </div>
                    <div class="stat-col">
                        <span class="stat-num" style="color:#ea580c">{high}</span>
                        <span class="stat-label">High</span>
                    </div>
                    <div class="stat-col">
                        <span class="stat-num" style="color:#d97706">{medium}</span>
                        <span class="stat-label">Medium</span>
                    </div>
                    <div class="stat-col">
                        <span class="stat-num" style="color:#2563eb">{low}</span>
                        <span class="stat-label">Low</span>
                    </div>
                </div>
                <div class="divider"></div>
                <div class="legend" style="flex:1;min-width:200px">
                    {''.join(f"""
                    <div class="legend-item">
                        <div class="legend-dot" style="background:{SEVERITY_META[s]['color']}"></div>
                        <span style="width:60px;font-weight:600;color:{SEVERITY_META[s]['color']}">{s}</span>
                        <div class="legend-bar-wrap">
                            <div class="legend-bar" style="width:{int(cnt/max(len(all_findings),1)*100)}%;background:{SEVERITY_META[s]['color']}"></div>
                        </div>
                        <span style="font-weight:700;color:#1e293b;width:24px;text-align:right">{cnt}</span>
                    </div>""" for s, cnt in [("CRITICAL",critical),("HIGH",high),("MEDIUM",medium),("LOW",low)])}
                </div>
                <div style="margin-left:auto;text-align:right;min-width:120px">
                    <div style="font-size:40px;font-weight:800;color:#1e293b;line-height:1">{len(all_findings)}</div>
                    <div style="font-size:12px;color:#94a3b8;font-weight:600;text-transform:uppercase;letter-spacing:.04em">Total Findings</div>
                    <div style="font-size:12px;color:#94a3b8;margin-top:6px">4 pillars scanned</div>
                </div>
            </div>

            <div class="section-label">Security Pillars</div>
            {pillar_sections}

        </div>
    </body>
    </html>"""
