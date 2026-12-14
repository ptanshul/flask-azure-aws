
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


def severity_color(severity: str) -> str:
    return {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#d97706",
        "LOW": "#2563eb",
    }.get(severity, "#6b7280")


def build_findings_table(findings: list) -> str:
    if not findings:
        return "<p style='color:#16a34a;font-weight:bold;'>✓ No findings</p>"
    rows = ""
    for f in findings:
        color = severity_color(f["severity"])
        rows += f"""
        <tr>
            <td><span style='background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:12px'>{f['severity']}</span></td>
            <td style='font-family:monospace;font-size:13px'>{f['resource']}</td>
            <td>{f['issue']}</td>
        </tr>"""
    return f"""
    <table style='width:100%;border-collapse:collapse;margin-top:8px'>
        <thead>
            <tr style='background:#f1f5f9;text-align:left'>
                <th style='padding:8px;width:100px'>Severity</th>
                <th style='padding:8px'>Resource</th>
                <th style='padding:8px'>Finding</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>"""


@app.get("/", response_class=HTMLResponse)
def home():
    cspm = get_cspm_findings()
    cwpp = get_cwpp_findings()
    ciem = get_ciem_findings()
    dspm = get_dspm_findings()

    all_findings = cspm + cwpp + ciem + dspm
    critical = sum(1 for f in all_findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in all_findings if f["severity"] == "HIGH")
    medium = sum(1 for f in all_findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in all_findings if f["severity"] == "LOW")

    return f"""
    <html>
    <head>
        <title>CNAPP Dashboard</title>
        <style>
            body {{ font-family: Arial; background: #f1f5f9; padding: 40px; margin: 0; }}
            h1 {{ color: #1e293b; }}
            h2 {{ color: #334155; margin-top: 0; }}
            .summary {{ display: flex; gap: 16px; margin-bottom: 32px; flex-wrap: wrap; }}
            .stat-card {{
                background: white;
                padding: 20px 28px;
                border-radius: 10px;
                box-shadow: 0 2px 6px #cbd5e1;
                text-align: center;
                min-width: 100px;
            }}
            .stat-card .number {{ font-size: 32px; font-weight: bold; }}
            .pillar-card {{
                background: white;
                padding: 24px;
                border-radius: 12px;
                box-shadow: 0 2px 8px #cbd5e1;
                margin-bottom: 24px;
            }}
            .pillar-header {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 12px;
            }}
            .badge {{
                background: #e2e8f0;
                padding: 2px 10px;
                border-radius: 12px;
                font-size: 13px;
                color: #475569;
            }}
            table td {{ padding: 8px 10px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
        </style>
    </head>
    <body>
        <h1>CNAPP Dashboard</h1>
        <p style="color:#64748b">Cloud-Native Application Protection Platform — unified security posture across AWS</p>

        <div class="summary">
            <div class="stat-card">
                <div class="number" style="color:#dc2626">{critical}</div>
                <div>Critical</div>
            </div>
            <div class="stat-card">
                <div class="number" style="color:#ea580c">{high}</div>
                <div>High</div>
            </div>
            <div class="stat-card">
                <div class="number" style="color:#d97706">{medium}</div>
                <div>Medium</div>
            </div>
            <div class="stat-card">
                <div class="number" style="color:#2563eb">{low}</div>
                <div>Low</div>
            </div>
            <div class="stat-card">
                <div class="number" style="color:#1e293b">{len(all_findings)}</div>
                <div>Total</div>
            </div>
        </div>

        <div class="pillar-card">
            <div class="pillar-header">
                <h2>CSPM — Cloud Security Posture Management</h2>
                <span class="badge">{len(cspm)} findings</span>
            </div>
            <p style="color:#64748b;margin-top:0">S3 public access · IAM MFA gaps · Security group open ingress</p>
            {build_findings_table(cspm)}
        </div>

        <div class="pillar-card">
            <div class="pillar-header">
                <h2>CWPP — Cloud Workload Protection</h2>
                <span class="badge">{len(cwpp)} findings</span>
            </div>
            <p style="color:#64748b;margin-top:0">EC2 instances without IMDSv2 enforcement</p>
            {build_findings_table(cwpp)}
        </div>

        <div class="pillar-card">
            <div class="pillar-header">
                <h2>CIEM — Cloud Infrastructure Entitlement Management</h2>
                <span class="badge">{len(ciem)} findings</span>
            </div>
            <p style="color:#64748b;margin-top:0">Overly permissive IAM policies · AdministratorAccess assignments</p>
            {build_findings_table(ciem)}
        </div>

        <div class="pillar-card">
            <div class="pillar-header">
                <h2>DSPM — Data Security Posture Management</h2>
                <span class="badge">{len(dspm)} findings</span>
            </div>
            <p style="color:#64748b;margin-top:0">S3 buckets without encryption or versioning</p>
            {build_findings_table(dspm)}
        </div>
    </body>
    </html>
    """
