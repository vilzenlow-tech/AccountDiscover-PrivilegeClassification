#!/usr/bin/env python3
"""Generate the SAST Security Assessment Report as a PDF."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether,
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER

OUTPUT = "output/pdf/SAST_Security_Assessment_Report_2026-07-07.pdf"

# --- Palette ---
DARK = colors.HexColor("#1a1a2e")
ACCENT = colors.HexColor("#e94560")
CRITICAL = colors.HexColor("#dc3545")
HIGH = colors.HexColor("#fd7e14")
MEDIUM = colors.HexColor("#ffc107")
LOW = colors.HexColor("#6c757d")
LIGHT_BG = colors.HexColor("#f8f9fa")
TABLE_HEADER = colors.HexColor("#16213e")
ZEBRA = colors.HexColor("#f1f3f5")
WHITE = colors.white
BLACK = colors.HexColor("#212529")

# --- Styles ---
styles = getSampleStyleSheet()

title_style = ParagraphStyle(
    "TitleStyle",
    parent=styles["Title"],
    fontSize=26,
    textColor=DARK,
    alignment=TA_CENTER,
    spaceAfter=6,
    fontName="Helvetica-Bold",
)
subtitle_style = ParagraphStyle(
    "SubtitleStyle",
    parent=styles["Normal"],
    fontSize=14,
    textColor=ACCENT,
    alignment=TA_CENTER,
    spaceAfter=4,
    fontName="Helvetica",
)
meta_style = ParagraphStyle(
    "MetaStyle",
    parent=styles["Normal"],
    fontSize=10,
    textColor=LOW,
    alignment=TA_CENTER,
    spaceAfter=2,
    fontName="Helvetica",
)
h1 = ParagraphStyle(
    "H1",
    parent=styles["Heading1"],
    fontSize=18,
    textColor=DARK,
    spaceBefore=18,
    spaceAfter=8,
    fontName="Helvetica-Bold",
)
h2 = ParagraphStyle(
    "H2",
    parent=styles["Heading2"],
    fontSize=14,
    textColor=ACCENT,
    spaceBefore=14,
    spaceAfter=6,
    fontName="Helvetica-Bold",
)
h3 = ParagraphStyle(
    "H3",
    parent=styles["Heading3"],
    fontSize=12,
    textColor=DARK,
    spaceBefore=10,
    spaceAfter=4,
    fontName="Helvetica-Bold",
)
body = ParagraphStyle(
    "Body",
    parent=styles["Normal"],
    fontSize=9.5,
    textColor=BLACK,
    leading=14,
    spaceAfter=6,
    fontName="Helvetica",
)
body_small = ParagraphStyle(
    "BodySmall",
    parent=styles["Normal"],
    fontSize=8.5,
    textColor=BLACK,
    leading=12,
    spaceAfter=4,
    fontName="Helvetica",
)
body_bold = ParagraphStyle(
    "BodyBold",
    parent=styles["Normal"],
    fontSize=9.5,
    textColor=BLACK,
    leading=14,
    spaceAfter=4,
    fontName="Helvetica-Bold",
)
code_style = ParagraphStyle(
    "Code",
    parent=styles["Code"],
    fontSize=8,
    textColor=colors.HexColor("#d63384"),
    leading=11,
    fontName="Courier",
    backColor=colors.HexColor("#f8f9fa"),
    spaceAfter=6,
    leftIndent=8,
)
cell_style = ParagraphStyle(
    "Cell",
    parent=styles["Normal"],
    fontSize=8,
    leading=11,
    fontName="Helvetica",
)
cell_bold = ParagraphStyle(
    "CellBold",
    parent=styles["Normal"],
    fontSize=8,
    leading=11,
    fontName="Helvetica-Bold",
)
cell_header = ParagraphStyle(
    "CellHeader",
    parent=styles["Normal"],
    fontSize=8.5,
    leading=11,
    textColor=WHITE,
    fontName="Helvetica-Bold",
)
cell_sev_crit = ParagraphStyle(
    "CellSevCrit", parent=cell_bold, fontSize=8.5, textColor=CRITICAL
)
cell_sev_high = ParagraphStyle(
    "CellSevHigh", parent=cell_bold, fontSize=8.5, textColor=HIGH
)
cell_sev_med = ParagraphStyle(
    "CellSevMed", parent=cell_bold, fontSize=8.5, textColor=MEDIUM
)
cell_sev_low = ParagraphStyle(
    "CellSevLow", parent=cell_bold, fontSize=8.5, textColor=LOW
)


def sev_style(severity: str) -> ParagraphStyle:
    s = severity.lower()
    if "critical" in s:
        return cell_sev_crit
    if "high" in s:
        return cell_sev_high
    if "medium" in s:
        return cell_sev_med
    return cell_sev_low


def sev_color(severity: str) -> colors.Color:
    s = severity.lower()
    if "critical" in s:
        return CRITICAL
    if "high" in s:
        return HIGH
    if "medium" in s:
        return MEDIUM
    return LOW


def p(text: str, style=body) -> Paragraph:
    """Shorthand for creating a Paragraph with inline-escaped text."""
    return Paragraph(text, style)


def build_cover(story):
    story.append(Spacer(1, 40 * mm))
    story.append(p("SAST Security Assessment Report", title_style))
    story.append(Spacer(1, 4 * mm))
    story.append(p("Account Discovery &amp; Privilege Classification Tool (ADPCT)", subtitle_style))
    story.append(Spacer(1, 20 * mm))

    cover_data = [
        ["Application", "ADPCT (Account Discovery & Privilege Classification Tool)"],
        ["Assessment Type", "Static Application Security Testing (SAST)"],
        ["Review Date", "2026-07-07"],
        ["Reviewer", "Senior Application Security Engineer (Automated)"],
        ["Codebase Version", "0.1.0"],
        ["Environment", "Full Repository (Backend, Frontend, Connector Agent, Infra)"],
        ["Overall Risk Rating", "HIGH"],
        ["Production Readiness", "NOT READY - Critical remediation required"],
    ]
    t = Table(cover_data, colWidths=[55 * mm, 110 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), DARK),
        ("TEXTCOLOR", (0, 0), (0, -1), WHITE),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("BACKGROUND", (1, 0), (1, -1), LIGHT_BG),
        ("TEXTCOLOR", (1, 0), (1, -1), BLACK),
        ("ROWBACKGROUNDS", (1, 0), (1, -1), [LIGHT_BG, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(t)
    story.append(Spacer(1, 30 * mm))
    story.append(p("CONFIDENTIAL - For internal security review only.", meta_style))
    story.append(p("This report contains evidence-based findings from source code analysis.", meta_style))
    story.append(PageBreak())


def build_executive_summary(story):
    story.append(p("1. Executive Summary", h1))
    story.append(p(
        "The ADPCT platform is a FastAPI (Python) backend with a React/TypeScript frontend, "
        "a NestJS/TypeScript secondary backend (MongoDB), a Python connector-agent, Docker "
        "Compose deployment, and nginx TLS termination. The application manages privileged "
        "account discovery, classification, credential vaulting, and audit logging.",
        body,
    ))
    story.append(p(
        "The codebase demonstrates several strong security practices: bcrypt password "
        "hashing, HS256 JWT with expiry, RBAC enforced server-side via require_permissions / "
        "require_roles dependencies, timing-safe token verification for connector agents, "
        "Fernet-encrypted credential vault, production startup validation guards, security "
        "headers in both FastAPI middleware and nginx, CORS restriction, and append-only "
        "audit logging.",
        body,
    ))
    story.append(p(
        "However, <b>critical and high-severity findings</b> were identified that represent "
        "production blockers. The most severe are: a live Anthropic API key committed in "
        ".env, a Fernet vault key committed in the repository, default admin credentials "
        "in the NestJS backend, SQL injection in the MySQL collector, no token revocation / "
        "logout mechanism, missing rate limiting on login, and Dockerfiles running as root.",
        body,
    ))

    story.append(Spacer(1, 6))
    story.append(p("2. Overall SAST Risk Rating", h1))
    rating_data = [
        [p("Dimension", cell_header), p("Rating", cell_header), p("Notes", cell_header)],
        [p("Authentication", cell_style), p("HIGH", cell_sev_high), p("No rate limiting, no token revocation, default creds in NestJS", cell_style)],
        [p("Authorization / RBAC", cell_style), p("LOW", cell_sev_low), p("Server-side enforcement is well implemented", cell_style)],
        [p("Injection", cell_style), p("CRITICAL", cell_sev_crit), p("SQL injection in MySQL collector", cell_style)],
        [p("Secrets Management", cell_style), p("CRITICAL", cell_sev_crit), p("API key and vault key committed to repo", cell_style)],
        [p("Cryptography", cell_style), p("MEDIUM", cell_sev_med), p("Custom JWT in NestJS, otherwise sound", cell_style)],
        [p("API Security", cell_style), p("MEDIUM", cell_sev_med), p("Good middleware, missing rate limiting", cell_style)],
        [p("Configuration / Docker", cell_style), p("HIGH", cell_sev_high), p("Root containers, committed certs", cell_style)],
        [p("Data Protection", cell_style), p("LOW", cell_sev_low), p("Secrets not returned in API responses", cell_style)],
    ]
    t = Table(rating_data, colWidths=[45 * mm, 25 * mm, 95 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)

    story.append(Spacer(1, 10))
    story.append(p("3. Production Readiness Conclusion", h1))
    story.append(p(
        "<b>NOT READY</b> - The platform cannot be deployed to production until the four "
        "critical findings (SAST-001 through SAST-004) and the four high-severity findings "
        "(SAST-005 through SAST-008) are remediated.",
        body,
    ))

    story.append(Spacer(1, 6))
    story.append(p("4. Critical Production Blockers", h1))
    blockers = [
        ["ID", "Finding", "Severity", "Priority"],
        ["SAST-001", "Anthropic API key committed in .env", "Critical", "P0"],
        ["SAST-002", "Vault Fernet key committed to repository", "Critical", "P0"],
        ["SAST-003", "Default admin credentials in NestJS backend", "Critical", "P0"],
        ["SAST-004", "SQL injection in MySQL collector SHOW GRANTS", "Critical", "P0"],
        ["SAST-005", "No JWT token revocation / logout", "High", "P1"],
        ["SAST-006", "No rate limiting on login endpoint", "High", "P1"],
        ["SAST-007", "JWT error message leaks validation details", "High", "P1"],
        ["SAST-008", "Docker containers run as root", "High", "P1"],
    ]
    blocker_rows = []
    for i, row in enumerate(blockers):
        if i == 0:
            blocker_rows.append([p(c, cell_header) for c in row])
        else:
            blocker_rows.append([
                p(row[0], cell_bold),
                p(row[1], cell_style),
                p(row[2], sev_style(row[2])),
                p(row[3], cell_bold),
            ])
    t = Table(blocker_rows, colWidths=[20 * mm, 100 * mm, 25 * mm, 20 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(PageBreak())


def build_finding(story, finding):
    """Build a single detailed finding block."""
    fid = finding["id"]
    sev = finding["severity"]
    sc = sev_color(sev)

    # Header bar
    header_data = [[
        p(f"{fid} - {finding['title']}", ParagraphStyle("FH", parent=cell_bold, fontSize=9.5, textColor=WHITE)),
        p(sev, ParagraphStyle("FS", parent=cell_bold, fontSize=9, textColor=WHITE, alignment=TA_CENTER)),
    ]]
    ht = Table(header_data, colWidths=[150 * mm, 25 * mm])
    ht.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), DARK),
        ("BACKGROUND", (1, 0), (1, 0), sc),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
    ]))
    story.append(ht)

    # Details table
    rows = [
        ["Severity", sev],
        ["Status", finding["status"]],
        ["CWE / OWASP", finding["cwe"]],
        ["Affected File", finding["file"]],
        ["Reference", finding["ref"]],
        ["Code Evidence", finding["evidence"]],
        ["Description", finding["description"]],
        ["Security Impact", finding["impact"]],
        ["Exploit Scenario", finding["exploit"]],
        ["Remediation", finding["remediation"]],
    ]
    if finding.get("example"):
        rows.append(["Secure Example", finding["example"]])
    rows.append(["Priority", finding["priority"]])

    table_rows = []
    for label, value in rows:
        val_style = code_style if label == "Code Evidence" else body_small
        if label == "Secure Example":
            val_style = code_style
        table_rows.append([
            p(label, cell_bold),
            p(value, val_style),
        ])

    dt = Table(table_rows, colWidths=[35 * mm, 140 * mm])
    dt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
        ("ROWBACKGROUNDS", (1, 0), (1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(dt)
    story.append(Spacer(1, 12))


def build_findings(story):
    story.append(p("5. Detailed Findings", h1))
    story.append(p(
        "Each finding below includes code evidence, security impact, exploit scenario, "
        "and recommended remediation. Findings are ordered by severity (Critical first).",
        body,
    ))
    story.append(Spacer(1, 8))

    findings = [
        {
            "id": "SAST-001",
            "title": "Anthropic API Key Committed in .env",
            "severity": "Critical",
            "status": "Confirmed",
            "cwe": "CWE-798 / OWASP A05:2021",
            "file": ".env:38",
            "ref": "ANTHROPIC_API_KEY environment variable",
            "evidence": "ANTHROPIC_API_KEY=[REDACTED]",
            "description": "A live Anthropic API key is committed in the .env file in the repository root. This key is loaded by app/config.py via anthropic_api_key and used in app/api/v1/assistant.py to call the Anthropic API.",
            "impact": "Anyone with repository access can use this key to make API calls at the organization's expense, exfiltrate conversation data, or abuse the Anthropic account.",
            "exploit": "Attacker reads .env from the repo, extracts the key, and uses it directly against the Anthropic API.",
            "remediation": "Immediately revoke the key in the Anthropic console. Rotate to a new key stored exclusively in environment variables or Docker secrets. Add .env to .gitignore. Purge from git history using git filter-repo or BFG.",
            "priority": "P0 - Immediate",
        },
        {
            "id": "SAST-002",
            "title": "Vault Fernet Key Committed to Repository",
            "severity": "Critical",
            "status": "Confirmed",
            "cwe": "CWE-798 / OWASP A05:2021",
            "file": "secrets/vault_fernet_key, .env:33",
            "ref": "VAULT_LOCAL_FERNET_KEY / LocalVaultProvider._load_key",
            "evidence": ".env: VAULT_LOCAL_FERNET_KEY=OlpAqmHulqYhEnOana3_9QrDuDzfsG5bRWVSH5YmIts=  (same key stored in secrets/vault_fernet_key)",
            "description": "The Fernet encryption key used to encrypt/decrypt all credential secrets in backend/vault_data/local_vault.json is committed to the repository. The vault file itself is also in the repo, containing encrypted credentials (e.g., local/ssh, local/prod-mongoDB-root, local/prod-mssql-sa). With the key, all stored secrets can be decrypted.",
            "impact": "Full compromise of all vaulted credentials. Attacker can decrypt stored SSH passwords, database root passwords, and other secrets.",
            "exploit": "Attacker obtains the Fernet key from the repo, downloads local_vault.json, and decrypts all stored secrets locally using the Fernet key.",
            "remediation": "Rotate ALL credentials stored in the vault. Generate a new Fernet key. Store it exclusively via Docker secrets (/run/secrets/vault_fernet_key) or a real vault provider (CyberArk/HashiCorp). Add secrets/ and backend/vault_data/ to .gitignore. Purge from git history.",
            "priority": "P0 - Immediate",
        },
        {
            "id": "SAST-003",
            "title": "Default Admin Credentials in NestJS Backend",
            "severity": "Critical",
            "status": "Confirmed",
            "cwe": "CWE-798 / OWASP A07:2021",
            "file": "backend/src/domain/auth/auth.service.ts:24-31",
            "ref": "AuthService.onModuleInit()",
            "evidence": "const email = this.config.get<string>('ADMIN_EMAIL', 'admin@local')  /  passwordHash: this.hashPassword(this.config.get<string>('ADMIN_PASSWORD', 'ChangeMe!123'))",
            "description": "The NestJS backend auto-creates an admin user on startup with a hardcoded default password ChangeMe!123 and email admin@local if ADMIN_EMAIL / ADMIN_PASSWORD environment variables are not set. There is no validation that prevents this from running in production.",
            "impact": "Attacker can log in as admin@local with ChangeMe!123 if env vars are unset. The mustChangePassword flag is set to true, but login still succeeds and issues tokens.",
            "exploit": "If the NestJS backend is deployed without ADMIN_PASSWORD, attacker authenticates as admin with the default password.",
            "remediation": "Fail startup if ADMIN_PASSWORD is not set in production. Remove default values entirely. Require explicit admin provisioning via a secure bootstrap script.",
            "priority": "P0 - Immediate",
        },
        {
            "id": "SAST-004",
            "title": "SQL Injection in MySQL Collector",
            "severity": "Critical",
            "status": "Confirmed",
            "cwe": "CWE-89 / OWASP A03:2021",
            "file": "backend/app/collectors/mysql.py:247",
            "ref": "MySQLCollector.collect_live()",
            "evidence": "cur.execute(f\"SHOW GRANTS FOR '{u['User']}'@'{u['Host']}'\")",
            "description": "The SHOW GRANTS query interpolates u['User'] and u['Host'] directly from MySQL's mysql.user table results into the SQL string via f-string. If a MySQL user account contains a single quote in its name or host, the query will break or be injectable. While the values come from the database itself rather than direct user input, a malicious or compromised MySQL user with CREATE USER privileges could create an account with a crafted name to exploit this.",
            "impact": "SQL injection against the scanned MySQL instance. Could lead to data exfiltration, privilege escalation, or command execution via INTO OUTFILE or UDFs.",
            "exploit": "Attacker creates a MySQL user with name containing a quote and SQL payload. The collector's SHOW GRANTS query executes arbitrary SQL against the target database.",
            "remediation": "Use parameterized queries where possible. MySQL SHOW GRANTS does not support placeholders, so escape the identifiers using pymysql.converters or validate against a whitelist pattern (alphanumeric + . + - + _ + %) before interpolation.",
            "example": "# Validate before use\nimport re\n_safe = re.compile(r'^[A-Za-z0-9._%-]+$')\nif not _safe.match(u['User']) or not _safe.match(u['Host']):\n    continue\ncur.execute(f\"SHOW GRANTS FOR '{u['User']}'@'{u['Host']}'\")",
            "priority": "P0 - Immediate",
        },
        {
            "id": "SAST-005",
            "title": "No JWT Token Revocation / Logout Invalidation",
            "severity": "High",
            "status": "Confirmed",
            "cwe": "CWE-613 / OWASP A07:2021",
            "file": "backend/app/security.py:53-65, backend/app/api/v1/auth.py",
            "ref": "create_access_token, create_refresh_token, decode_token, get_current_principal",
            "evidence": "Access tokens have no jti (JWT ID), no token blacklist, and no server-side revocation list. The frontend logout action only clears sessionStorage - the token remains valid server-side until expiry.",
            "description": "JWTs are stateless with no revocation mechanism. When a user is disabled, password is reset, or user logs out, existing access tokens remain valid until expiry (default 60 minutes). There is no /auth/logout endpoint and no token blacklist. User deactivation is checked in get_current_principal, but a disabled user's existing token is only invalidated on the next API call.",
            "impact": "A stolen or compromised token remains valid until expiry even after the user is disabled or password is changed.",
            "exploit": "Attacker steals a token, admin disables the user, attacker continues using the token for up to 60 minutes.",
            "remediation": "Add a jti claim to tokens and maintain a revocation set in Redis. Add a /auth/logout endpoint that adds the jti to the revocation list. Check the revocation list in get_current_principal. Alternatively, use short-lived access tokens (e.g., 5 minutes) with refresh token rotation.",
            "priority": "P1 - High",
        },
        {
            "id": "SAST-006",
            "title": "No Rate Limiting on Login Endpoint",
            "severity": "High",
            "status": "Confirmed",
            "cwe": "CWE-307 / OWASP A07:2021",
            "file": "backend/app/api/v1/auth.py:43-76",
            "ref": "login()",
            "evidence": "APP_RATE_LIMIT_LOGIN_PER_MIN=5 is defined in config but never used. The login endpoint has no slowapi, no middleware, and no per-IP rate limiting. Account lockout occurs after 10 failed attempts, but there is no rate limiting before that threshold.",
            "description": "The login endpoint has no rate limiting. The config field rate_limit_login_per_min exists but is never enforced. Account lockout at 10 attempts provides some protection, but an attacker can make 9 attempts per target account before lockout, and there is no IP-based throttling.",
            "impact": "Brute-force attacks against user accounts. Credential stuffing with large password lists.",
            "exploit": "Attacker sends rapid login attempts, trying 9 passwords per account before triggering lockout, then rotates to another account.",
            "remediation": "Implement rate limiting using slowapi or a custom middleware. Apply per-IP and per-email limits. The config value already exists - wire it to a rate limiter.",
            "example": "# Using slowapi\nfrom slowapi import Limiter\nfrom slowapi.util import get_remote_address\nlimiter = Limiter(key_func=get_remote_address)\n\n@router.post('/login')\n@limiter.limit(f'{settings.rate_limit_login_per_min}/minute')\ndef login(request: Request, body: LoginRequest, ...):\n    ...",
            "priority": "P1 - High",
        },
        {
            "id": "SAST-007",
            "title": "JWT Error Message Leaks Validation Details",
            "severity": "High",
            "status": "Confirmed",
            "cwe": "CWE-209 / OWASP A04:2021",
            "file": "backend/app/security.py:59",
            "ref": "decode_token()",
            "evidence": "detail=f\"Invalid token: {e}\"  where e is a JWTError from python-jose",
            "description": "The token decode error response includes the raw JWT exception message, which may reveal information about why the token failed validation (expired vs. malformed vs. wrong signature).",
            "impact": "Information leakage that helps attackers understand token validation internals and craft better attacks.",
            "exploit": "Attacker sends various malformed tokens and reads error responses to determine which validation checks are applied and how the JWT library processes them.",
            "remediation": "Return a generic error: detail='Invalid or expired token'. Log the detailed error server-side only.",
            "example": "# Generic error\ndef decode_token(token: str) -> dict:\n    try:\n        return jwt.decode(token, _settings.secret_key, algorithms=[_settings.jwt_alg])\n    except JWTError:\n        raise HTTPException(\n            status_code=401,\n            detail='Invalid or expired token',\n            headers={'WWW-Authenticate': 'Bearer'},\n        )",
            "priority": "P1 - High",
        },
        {
            "id": "SAST-008",
            "title": "Docker Containers Run as Root",
            "severity": "High",
            "status": "Confirmed",
            "cwe": "CWE-250 / OWASP A05:2021",
            "file": "backend/Dockerfile, frontend/Dockerfile",
            "ref": "Dockerfile (no USER directive)",
            "evidence": "Neither Dockerfile contains a USER directive. The backend runs uvicorn as root; the frontend runs npm run dev as root.",
            "description": "All containers run as root by default. If an attacker achieves code execution in the backend container (e.g., via a dependency vulnerability), they have root access to the container.",
            "impact": "Container escape risk, privilege escalation, broader blast radius of any compromise.",
            "exploit": "Attacker exploits a vulnerability in a Python dependency, gains root in the container, attempts container escape or lateral movement to other services.",
            "remediation": "Add a non-root user to both Dockerfiles: RUN useradd -m appuser && chown -R appuser /app then USER appuser.",
            "example": "# backend/Dockerfile\nRUN useradd -m -s /bin/bash appuser && chown -R appuser:appuser /app\nUSER appuser\nCMD [\"uvicorn\", \"app.main:app\", \"--host\", \"0.0.0.0\", \"--port\", \"8000\"]",
            "priority": "P1 - High",
        },
        {
            "id": "SAST-009",
            "title": "WinRM Certificate Validation Disabled by Default",
            "severity": "Medium",
            "status": "Confirmed",
            "cwe": "CWE-295 / OWASP A02:2021",
            "file": "backend/app/collectors/windows.py:43,838,844",
            "ref": "collect_live() WinRM session creation",
            "evidence": "winrm_cert_validation    ignore (default) | validate  /  cert_validation = target.options.get('winrm_cert_validation', 'ignore')  /  server_cert_validation=cert_validation",
            "description": "WinRM connections default to server_cert_validation='ignore', meaning TLS certificates on remote Windows hosts are not verified. This allows man-in-the-middle attacks on WinRM connections. Additionally, the default scheme is http (unencrypted).",
            "impact": "MITM attacks can intercept credentials and scan data during WinRM sessions.",
            "exploit": "Attacker positions between the collector and a Windows target, intercepts WinRM traffic including credentials.",
            "remediation": "Default to https with server_cert_validation='validate' in production. Document that 'ignore' is dev-only. Add startup validation for production environments.",
            "priority": "P2 - Medium",
        },
        {
            "id": "SAST-010",
            "title": "SSH Host Key TOFU Allows First-Connection Spoofing",
            "severity": "Medium",
            "status": "Confirmed",
            "cwe": "CWE-295 / OWASP A02:2021",
            "file": "backend/app/collectors/_ssh.py:57,84-93",
            "ref": "SSHRunner.__init__()",
            "evidence": "self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  - on first connection, any host key is accepted. TOFU verification only applies on subsequent connections.",
            "description": "The SSH runner uses Trust On First use (TOFU). On the first connection to a new asset, the host key is accepted without verification. An attacker who can intercept the first connection can present their own key.",
            "impact": "MITM on first SSH connection to a new asset, allowing credential interception.",
            "exploit": "Attacker DNS-poisons or ARP-spoofs the collector before the first SSH connection, presents their key, and intercepts credentials.",
            "remediation": "Require explicit host key provisioning before first connection in production. Add a configuration option to enforce pre-known host keys.",
            "priority": "P2 - Medium",
        },
        {
            "id": "SAST-011",
            "title": "Refresh Token Has No Revocation / Rotation Tracking",
            "severity": "Medium",
            "status": "Confirmed",
            "cwe": "CWE-613 / OWASP A07:2021",
            "file": "backend/app/api/v1/auth.py:78-91",
            "ref": "refresh_token()",
            "evidence": "The refresh endpoint accepts any valid refresh token and issues new tokens without tracking which refresh tokens have been used or revoked. Old refresh tokens remain valid until expiry (720 minutes / 12 hours).",
            "description": "Refresh tokens are stateless JWTs with no server-side tracking. A used refresh token is not invalidated. Token theft allows continued access until the refresh token expires.",
            "impact": "Stolen refresh tokens provide long-lived access (up to 12 hours) with no server-side invalidation.",
            "exploit": "Attacker steals a refresh token and uses it to obtain new access tokens for up to 12 hours, even after the user logs out.",
            "remediation": "Implement refresh token rotation with a server-side list of valid tokens (or Redis-based deny-list). Invalidate old refresh tokens upon use.",
            "priority": "P2 - Medium",
        },
        {
            "id": "SAST-012",
            "title": "Account Lockout Threshold Too High, No Progressive Delay",
            "severity": "Medium",
            "status": "Confirmed",
            "cwe": "CWE-307 / OWASP A07:2021",
            "file": "backend/app/api/v1/auth.py:15",
            "ref": "_MAX_FAILED_ATTEMPTS = 10",
            "evidence": "_MAX_FAILED_ATTEMPTS = 10  - Account locks after 10 consecutive failures. No progressive backoff or CAPTCHA between attempts.",
            "description": "The lockout threshold of 10 allows 9 password guesses per account. Combined with no rate limiting (SAST-006), an attacker can try 9 passwords per account rapidly.",
            "impact": "Higher success rate for brute-force and credential stuffing attacks.",
            "exploit": "Attacker attempts 9 passwords per account before lockout triggers, then rotates to another account.",
            "remediation": "Lower threshold to 5. Add progressive delays. Implement per-IP rate limiting.",
            "priority": "P2 - Medium",
        },
        {
            "id": "SAST-013",
            "title": "NestJS Backend Uses Custom JWT Implementation",
            "severity": "Medium",
            "status": "Confirmed",
            "cwe": "CWE-327 / OWASP A02:2021",
            "file": "backend/src/domain/auth/auth.service.ts:96-101",
            "ref": "signToken(), verifyToken()",
            "evidence": "const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')  /  const signature = createHmac('sha256', this.secret()).update(body).digest('base64url')",
            "description": "The NestJS backend implements JWT signing/verification manually using HMAC-SHA256 instead of using a vetted library like jsonwebtoken. Custom crypto implementations are error-prone and may miss edge cases (e.g., algorithm confusion, header injection).",
            "impact": "Potential for implementation bugs in token verification that could lead to authentication bypass.",
            "exploit": "If the custom implementation has a verification flaw (e.g., not checking algorithm header), attacker could forge tokens.",
            "remediation": "Use the jsonwebtoken library or jose library for JWT handling. These libraries handle edge cases and are battle-tested.",
            "priority": "P2 - Medium",
        },
        {
            "id": "SAST-014",
            "title": "must_change_password Path-Based Bypass Check",
            "severity": "Low",
            "status": "Potential",
            "cwe": "CWE-285 / OWASP A01:2021",
            "file": "backend/app/security.py:115-119",
            "ref": "get_current_principal()",
            "evidence": "if user.must_change_password and request.url.path not in {'/api/v1/auth/change-password', '/api/v1/auth/me'}:",
            "description": "The must_change_password enforcement is URL-path-based. While the allowed paths are limited, this pattern could be bypassed if nginx path normalization differs from FastAPI's request.url.path.",
            "impact": "Low risk - limited to specific paths and requires nginx misconfiguration to exploit.",
            "exploit": "If nginx normalizes paths differently than FastAPI (e.g., double-encoding), an attacker might craft a URL that bypasses the path check.",
            "remediation": "Use route-level dependencies instead of path matching. Apply the must_change_password check as a separate dependency on each route.",
            "priority": "P3 - Low",
        },
        {
            "id": "SAST-015",
            "title": "Self-Signed TLS Certificate and Private Key Committed",
            "severity": "Low",
            "status": "Confirmed",
            "cwe": "CWE-295 / OWASP A02:2021",
            "file": "nginx/certs/server.crt, nginx/certs/server.key",
            "ref": "nginx TLS configuration",
            "evidence": "nginx/certs/server.key (private key) and nginx/certs/server.crt (self-signed cert) are in the repository.",
            "description": "Self-signed TLS certificates with their private key are committed to the repo. While self-signed certs are acceptable for development, committing the private key is a bad practice.",
            "impact": "Low for production (self-signed certs would be replaced), but the committed key could be used to impersonate the service in dev environments.",
            "exploit": "Attacker uses the committed private key to impersonate the ADPCT service in a development environment.",
            "remediation": "Add nginx/certs/ to .gitignore. Generate certs at deploy time. Use Let's Encrypt or internal PKI for production.",
            "priority": "P3 - Low",
        },
        {
            "id": "SAST-016",
            "title": "PostgreSQL Connection Default SSL Mode Disabled",
            "severity": "Low",
            "status": "Confirmed",
            "cwe": "CWE-319 / OWASP A02:2021",
            "file": "backend/app/collectors/postgresql.py:171",
            "ref": "PostgreSQLCollector.collect_live()",
            "evidence": "sslmode = target.options.get('sslmode', 'disable')  - defaults to 'disable'",
            "description": "PostgreSQL connections default to sslmode=disable, meaning traffic between the collector and PostgreSQL is unencrypted.",
            "impact": "Credentials and data in transit can be intercepted during PostgreSQL scans.",
            "exploit": "Attacker intercepts network traffic between the collector and a PostgreSQL target, capturing credentials.",
            "remediation": "Default to sslmode=require or sslmode=verify-full in production.",
            "priority": "P3 - Low",
        },
        {
            "id": "SAST-017",
            "title": "Frontend Stores Tokens in sessionStorage",
            "severity": "Low",
            "status": "Observation",
            "cwe": "CWE-922 / OWASP A04:2021",
            "file": "frontend/src/store/authSlice.ts:147-149",
            "ref": "persist()",
            "evidence": "sessionStorage.setItem(tokenKey, JSON.stringify({ accessToken, refreshToken, user }))",
            "description": "Access and refresh tokens are stored in sessionStorage, which is accessible to JavaScript. Any XSS vulnerability would allow token theft. While sessionStorage is better than localStorage (cleared on tab close), it is still vulnerable to XSS.",
            "impact": "XSS could steal tokens, leading to session hijacking.",
            "exploit": "If an XSS vulnerability exists (aided by CSP unsafe-inline), attacker injects script that reads tokens from sessionStorage.",
            "remediation": "Consider HttpOnly secure cookies for token storage. The CSP includes unsafe-inline for scripts, which weakens XSS protection.",
            "priority": "P3 - Low",
        },
        {
            "id": "SAST-018",
            "title": "CSP Allows 'unsafe-inline' for Scripts",
            "severity": "Low",
            "status": "Confirmed",
            "cwe": "CWE-79 / OWASP A03:2021",
            "file": "backend/app/main.py:53, nginx/nginx.conf:56",
            "ref": "_SECURITY_HEADERS Content-Security-Policy",
            "evidence": "script-src 'self' 'unsafe-inline'  in CSP",
            "description": "The Content-Security-Policy allows 'unsafe-inline' for scripts, which weakens XSS protection.",
            "impact": "Inline scripts can execute, making XSS exploitation easier.",
            "exploit": "Attacker injects an inline script tag that executes in the context of the application.",
            "remediation": "Use nonces or hashes for inline scripts. Remove 'unsafe-inline' from script-src.",
            "priority": "P3 - Low",
        },
    ]

    for f in findings:
        build_finding(story, f)

    story.append(PageBreak())


def build_summaries(story):
    story.append(p("6. Critical and High Findings Summary", h1))
    story.append(p(
        "Four critical findings represent immediate production blockers requiring "
        "remediation before any deployment. Four high-severity findings represent "
        "significant risks that should be resolved before production release.",
        body,
    ))
    story.append(Spacer(1, 6))

    summary_items = [
        ("SAST-001 (Critical)", "Anthropic API key committed in .env - immediate revocation and rotation required."),
        ("SAST-002 (Critical)", "Vault Fernet key committed to repo - all vaulted credentials must be rotated."),
        ("SAST-003 (Critical)", "Default admin credentials (ChangeMe!123) in NestJS backend - auto-creates admin on startup."),
        ("SAST-004 (Critical)", "SQL injection in MySQL collector via f-string interpolation in SHOW GRANTS query."),
        ("SAST-005 (High)", "No JWT token revocation - stolen tokens valid until expiry."),
        ("SAST-006 (High)", "No rate limiting on login - brute-force vulnerability."),
        ("SAST-007 (High)", "JWT error message leaks validation details - information disclosure."),
        ("SAST-008 (High)", "Docker containers run as root - privilege escalation risk."),
    ]
    rows = [[p("Finding", cell_header), p("Summary", cell_header)]]
    for fid, desc in summary_items:
        sev = "Critical" if "Critical" in fid else "High"
        rows.append([p(fid, sev_style(sev)), p(desc, cell_style)])
    t = Table(rows, colWidths=[40 * mm, 135 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)

    story.append(Spacer(1, 12))
    story.append(p("7. Medium and Low Findings Summary", h1))
    med_low = [
        ("SAST-009 (Medium)", "WinRM certificate validation disabled by default - MITM risk."),
        ("SAST-010 (Medium)", "SSH TOFU allows first-connection spoofing."),
        ("SAST-011 (Medium)", "Refresh tokens not tracked/rotated server-side."),
        ("SAST-012 (Medium)", "Lockout threshold too high (10), no progressive delay."),
        ("SAST-013 (Medium)", "NestJS uses custom JWT implementation instead of vetted library."),
        ("SAST-014 (Low)", "must_change_password path-based bypass check (potential)."),
        ("SAST-015 (Low)", "Self-signed TLS cert + private key committed to repo."),
        ("SAST-016 (Low)", "PostgreSQL SSL disabled by default."),
        ("SAST-017 (Low)", "Tokens in sessionStorage - XSS-accessible."),
        ("SAST-018 (Low)", "CSP allows unsafe-inline for scripts."),
    ]
    rows2 = [[p("Finding", cell_header), p("Summary", cell_header)]]
    for fid, desc in med_low:
        sev = "Medium" if "Medium" in fid else "Low"
        rows2.append([p(fid, sev_style(sev)), p(desc, cell_style)])
    t2 = Table(rows2, colWidths=[40 * mm, 135 * mm])
    t2.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t2)
    story.append(PageBreak())


def build_missing_controls(story):
    story.append(p("8. Missing Security Controls", h1))
    controls = [
        ("Token revocation / logout", "No server-side token invalidation mechanism. Stolen tokens remain valid until expiry."),
        ("Rate limiting", "APP_RATE_LIMIT_LOGIN_PER_MIN is defined but never enforced. No slowapi or equivalent middleware."),
        ("Password history / reuse prevention", "No check that new password differs from previous passwords beyond the current one."),
        ("Account lockout notification", "No alerting when accounts are locked due to failed attempts."),
        ("Security event monitoring", "No SIEM integration or real-time alerting for authentication events."),
        ("Dependency vulnerability scanning", "No pip-audit, safety, or npm audit in CI/CD pipeline."),
        ("Secret scanning", "No pre-commit hooks or CI secrets scanning (evidenced by committed secrets)."),
        ("Container image scanning", "No Trivy or Grype scanning of Docker images."),
        ("Audit log tamper protection", "Audit logs are in the same database as operational data - a DB compromise allows log tampering."),
    ]
    rows = [[p("Missing Control", cell_header), p("Description", cell_header)]]
    for name, desc in controls:
        rows.append([p(name, cell_bold), p(desc, cell_style)])
    t = Table(rows, colWidths=[55 * mm, 120 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)

    story.append(Spacer(1, 12))
    story.append(p("9. Files Requiring Remediation", h1))
    files = [
        (".env", "Remove committed API key"),
        ("secrets/vault_fernet_key", "Rotate, remove from repo, add to .gitignore"),
        ("backend/vault_data/local_vault.json", "Remove from repo, rotate all stored secrets"),
        ("backend/src/domain/auth/auth.service.ts", "Remove default credentials, use proper JWT library"),
        ("backend/app/collectors/mysql.py", "Fix SQL injection in SHOW GRANTS query"),
        ("backend/app/security.py", "Generic error message, add token revocation"),
        ("backend/app/api/v1/auth.py", "Add rate limiting, logout endpoint, lower lockout threshold"),
        ("backend/Dockerfile", "Add non-root USER directive"),
        ("frontend/Dockerfile", "Add non-root USER directive"),
        ("nginx/certs/server.key", "Remove from repo, add to .gitignore"),
        ("backend/app/collectors/postgresql.py", "Default to SSL mode require"),
        ("backend/app/collectors/windows.py", "Default to cert validation in production"),
        ("backend/app/main.py", "Tighten CSP - remove unsafe-inline"),
    ]
    rows = [[p("File", cell_header), p("Required Action", cell_header)]]
    for f, a in files:
        rows.append([p(f, cell_bold), p(a, cell_style)])
    t = Table(rows, colWidths=[70 * mm, 105 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(PageBreak())


def build_tests_and_deps(story):
    story.append(p("10. Security Test Cases to Add", h1))
    tests = [
        "SQL injection test: Create a MySQL user with a quote in the name, verify the collector handles it safely.",
        "Rate limiting test: Send more than 5 login attempts per minute, verify 429 response.",
        "Token revocation test: Disable user, verify existing token is rejected on next call.",
        "Logout test: Call logout endpoint, verify token is invalidated server-side.",
        "Default credential test: Start NestJS without ADMIN_PASSWORD, verify startup fails.",
        "CSP test: Verify CSP header does not include unsafe-inline for scripts.",
        "Docker user test: Verify containers run as non-root user.",
        "WinRM cert validation test: Verify production mode rejects ignore cert validation.",
        "Lockout test: Verify account locks after configured threshold.",
        "Secret scanning test: Add pre-commit hook to detect secrets in staged files.",
    ]
    for i, t in enumerate(tests, 1):
        story.append(p(f"{i}. {t}", body_small))
        story.append(Spacer(1, 2))

    story.append(Spacer(1, 10))
    story.append(p("11. Dependency and Configuration Risks", h1))
    deps = [
        ("python-jose", "Used for JWT - consider migrating to pyjwt which is more actively maintained."),
        ("paramiko", "Used for SSH - ensure patched to latest version to avoid known vulnerabilities."),
        ("pymssql", "Used for MSSQL - package is less maintained; consider pyodbc as alternative."),
        ("FastAPI auto-docs", "/docs and /redoc are not explicitly disabled in production. Verify they are disabled via docs_url=None."),
        ("Docker Compose", "Backend volume mounts ./backend:/app - code is bind-mounted in all environments including worker/beat, meaning container compromise allows code modification."),
        ("Redis / PostgreSQL", "Default credentials (adpct:adpct) in docker-compose.yml - acceptable for dev but must be overridden in production."),
    ]
    rows = [[p("Component", cell_header), p("Risk / Note", cell_header)]]
    for name, risk in deps:
        rows.append([p(name, cell_bold), p(risk, cell_style)])
    t = Table(rows, colWidths=[45 * mm, 130 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ZEBRA]),
        ("BOX", (0, 0), (-1, -1), 0.5, DARK),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)

    story.append(Spacer(1, 12))
    story.append(p("12. False Positive Considerations", h1))
    fps = [
        ("SAST-004 (SQL injection in MySQL collector)", "The interpolated values come from MySQL's own mysql.user table, not direct user input. However, this is still a confirmed finding because a compromised MySQL user with CREATE USER privileges can create accounts with crafted names. In a security tool that scans untrusted infrastructure, this is a real risk."),
        ("ilike patterns in API endpoints", "SQLAlchemy's ilike with f-string interpolation is used in accounts.py, users.py, audit.py, tags.py. SQLAlchemy parameterizes the values internally, so these are NOT SQL injection vulnerabilities."),
        ("PostgreSQL connection string f-string", "The conninfo f-string in postgresql.py interpolates values into a connection string, not a SQL query. While credential values come from the vault (trusted), host and dbname come from asset records (potentially user-controlled). This is a low-risk finding not separately listed."),
    ]
    for title, desc in fps:
        story.append(p(f"<b>{title}:</b> {desc}", body_small))
        story.append(Spacer(1, 4))

    story.append(PageBreak())


def build_conclusion(story):
    story.append(p("13. Final SAST Readiness Conclusion", h1))
    story.append(p(
        "<b>The ADPCT platform is NOT ready for production deployment.</b>",
        body_bold,
    ))
    story.append(Spacer(1, 6))
    story.append(p(
        "Four critical findings (SAST-001 through SAST-004) represent immediate security "
        "risks that must be resolved before any production release:",
        body,
    ))
    items = [
        "<b>Committed API key and vault key</b> mean that all secrets in the system are compromised and must be rotated immediately.",
        "<b>Default admin credentials</b> in the NestJS backend provide a trivial authentication bypass.",
        "<b>SQL injection</b> in the MySQL collector can be exploited against scanned infrastructure.",
    ]
    for item in items:
        story.append(p(f"- {item}", body_small))
        story.append(Spacer(1, 2))

    story.append(Spacer(1, 6))
    story.append(p(
        "Four high-severity findings (SAST-005 through SAST-008) represent significant "
        "production risks that should be remediated before release:",
        body,
    ))
    items2 = [
        "<b>No token revocation</b> means stolen tokens cannot be invalidated.",
        "<b>No rate limiting</b> enables brute-force attacks.",
        "<b>Error message leakage</b> aids token-based attacks.",
        "<b>Root containers</b> expand the blast radius of any container compromise.",
    ]
    for item in items2:
        story.append(p(f"- {item}", body_small))
        story.append(Spacer(1, 2))

    story.append(Spacer(1, 8))
    story.append(p(
        "The application demonstrates good security architecture in its RBAC model, "
        "audit logging, credential vault design, and production startup validation. "
        "However, the committed secrets, default credentials, SQL injection, and "
        "missing operational security controls (rate limiting, token revocation) are "
        "production blockers.",
        body,
    ))

    story.append(Spacer(1, 10))
    story.append(p("Recommended Remediation Order", h2))
    story.append(p(
        "SAST-001 -> SAST-002 -> SAST-003 -> SAST-004 -> SAST-005 -> SAST-006 -> "
        "SAST-007 -> SAST-008 -> Medium / Low findings",
        body_bold,
    ))

    story.append(Spacer(1, 30 * mm))
    story.append(p("--- END OF REPORT ---", meta_style))


def build_pdf():
    doc = SimpleDocTemplate(
        OUTPUT,
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        title="SAST Security Assessment Report - ADPCT",
        author="Senior Application Security Engineer",
    )

    story: list = []
    build_cover(story)
    build_executive_summary(story)
    build_findings(story)
    build_summaries(story)
    build_missing_controls(story)
    build_tests_and_deps(story)
    build_conclusion(story)

    doc.build(story)
    print(f"PDF generated: {OUTPUT}")


if __name__ == "__main__":
    build_pdf()
