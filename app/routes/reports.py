import io
from datetime import datetime
from flask import Blueprint, render_template, redirect, url_for, flash, send_file
from flask_login import login_required, current_user
from app.models import db, Scan, ScanResult

# ReportLab Imports
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import cm

reports = Blueprint('reports', __name__)

@reports.route('/reports')
@login_required
def reports_home():
    # Show list of scans with links to download reports
    scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.started_at.desc()).all()
    return render_template('reports.html', scans=scans)

@reports.route('/reports/download/<int:scan_id>')
@login_required
def download_pdf_report(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    
    # Auth validation check
    if scan.user_id != current_user.id:
        flash("Unauthorized access to audit reports.", "danger")
        return redirect(url_for('dashboard.home'))

    if scan.status != 'Completed':
        flash("Cannot generate report for an incomplete scan.", "warning")
        return redirect(url_for('scanner.scan_results', scan_id=scan.id))

    # Generate PDF in memory
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=1.5*cm,
        leftMargin=1.5*cm,
        topMargin=1.5*cm,
        bottomMargin=1.5*cm
    )
    
    styles = getSampleStyleSheet()
    
    # Custom Palette Styling
    c_primary = colors.HexColor("#0f172a")    # Slate Dark
    c_accent = colors.HexColor("#0284c7")     # Light blue Accent
    c_critical = colors.HexColor("#ef4444")   # Critical/High Red
    c_medium = colors.HexColor("#f97316")     # Orange
    c_safe = colors.HexColor("#22c55e")       # Green
    c_muted = colors.HexColor("#64748b")      # Text Muted
    
    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=c_primary,
        spaceAfter=15,
        fontName="Helvetica-Bold"
    )
    
    h1_style = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontSize=15,
        textColor=c_accent,
        spaceBefore=18,
        spaceAfter=8,
        fontName="Helvetica-Bold"
    )
    
    h2_style = ParagraphStyle(
        'SubSectionHeading',
        parent=styles['Heading3'],
        fontSize=12,
        textColor=c_primary,
        spaceBefore=10,
        spaceAfter=6,
        fontName="Helvetica-Bold"
    )

    body_style = ParagraphStyle(
        'ReportBody',
        parent=styles['Normal'],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#334155")
    )
    
    code_style = ParagraphStyle(
        'CodeSnippet',
        parent=styles['Code'],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
        borderColor=colors.HexColor("#e2e8f0"),
        borderWidth=1,
        borderPadding=6,
        spaceBefore=6,
        spaceAfter=6
    )

    story = []

    # Title Banner
    story.append(Paragraph("SECURESCAN AI - SECURITY AUDIT REPORT", title_style))
    story.append(Paragraph(f"Generated on {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", ParagraphStyle('Meta', parent=body_style, textColor=c_muted)))
    story.append(Spacer(1, 0.5*cm))

    # Executive Metadata Summary Table
    meta_data = [
        [Paragraph("<b>Audit Module:</b>", body_style), Paragraph(scan.scan_type, body_style),
         Paragraph("<b>Scan Status:</b>", body_style), Paragraph(scan.status, body_style)],
        [Paragraph("<b>Target URL:</b>", body_style), Paragraph(scan.results[0].payload if scan.results else "N/A", body_style) if scan.scan_type != 'CSRF' else Paragraph("DVWA CSRF Form", body_style),
         Paragraph("<b>Execution Mode:</b>", body_style), Paragraph("Simulated Fallback" if scan.is_simulation else "Live Chrome Agent", body_style)],
        [Paragraph("<b>Date Started:</b>", body_style), Paragraph(scan.started_at.strftime('%Y-%m-%d %H:%M:%S'), body_style),
         Paragraph("<b>Risk Posture:</b>", body_style), Paragraph(f"<b>{scan.max_severity}</b>", ParagraphStyle('Risk', parent=body_style, textColor=c_critical if scan.vulnerabilities_found > 0 else c_safe))]
    ]
    
    t_meta = Table(meta_data, colWidths=[3*cm, 6*cm, 3*cm, 6*cm])
    t_meta.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f8fafc")),
        ('PADDING', (0,0), (-1,-1), 8),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 0.8*cm))

    # Executive Summary Paragraph
    story.append(Paragraph("1. Executive Summary", h1_style))
    summary_text = (
        f"SecureScan AI performed an automated vulnerability analysis using the <b>{scan.scan_type}</b> engine. "
        f"A total of <b>{scan.total_payloads}</b> exploit payloads were submitted to the target. The audit completed "
        f"with status <b>{scan.status}</b>. During the test, <b>{scan.vulnerabilities_found}</b> payloads successfully "
        f"bypassed input filters or configuration checks, resulting in a risk assessment of <b>{scan.max_severity}</b>."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 0.6*cm))

    # Detailed Findings Table
    story.append(Paragraph("2. Detailed Findings List", h1_style))
    
    # Header row
    table_data = [[
        Paragraph("<b>Payload Tested</b>", ParagraphStyle('TH', parent=body_style, textColor=colors.white, fontName="Helvetica-Bold")),
        Paragraph("<b>Status</b>", ParagraphStyle('TH', parent=body_style, textColor=colors.white, fontName="Helvetica-Bold")),
        Paragraph("<b>Severity</b>", ParagraphStyle('TH', parent=body_style, textColor=colors.white, fontName="Helvetica-Bold")),
        Paragraph("<b>Time</b>", ParagraphStyle('TH', parent=body_style, textColor=colors.white, fontName="Helvetica-Bold"))
    ]]
    
    # Populate findings rows
    for r in scan.results:
        # Wrap payload text to fit in table cell
        p_text = Paragraph(f"<font face='Courier' size='8'>{r.payload}</font>", ParagraphStyle('PayloadCell', parent=body_style))
        
        status_text = Paragraph(f"<font color='{c_critical.hexval() if r.status == 'Vulnerable' else c_safe.hexval()}'><b>{r.status}</b></font>", body_style)
        
        sev_color = c_critical if r.severity in ['Critical', 'High'] else (c_medium if r.severity == 'Medium' else c_muted)
        sev_text = Paragraph(f"<font color='{sev_color.hexval()}'><b>{r.severity}</b></font>", body_style)
        
        time_text = Paragraph(f"{r.execution_time}s", body_style)
        
        table_data.append([p_text, status_text, sev_text, time_text])

    t_findings = Table(table_data, colWidths=[9*cm, 3*cm, 3*cm, 3*cm])
    t_findings.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), c_primary),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 6),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#f8fafc")])
    ]))
    story.append(t_findings)
    story.append(Spacer(1, 0.8*cm))

    # Remediation Details Page
    story.append(PageBreak())
    story.append(Paragraph("3. Vulnerability Remediation Guide", title_style))
    story.append(Spacer(1, 0.4*cm))

    # Render specific guide based on scan type
    if scan.scan_type == 'Command Injection':
        story.append(Paragraph("A. Command Injection Overview", h1_style))
        story.append(Paragraph(
            "Command injection occurs when user-supplied input is directly concatenated or executed inside a system-level "
            "shell command context. This allows attackers to run arbitrary system actions under the context of the running web application process.",
            body_style
        ))
        
        story.append(Paragraph("B. Mitigation Recommendations", h2_style))
        story.append(Paragraph(
            "1. <b>Avoid Direct shell=True Execution:</b> Refrain from running shell system-level commands directly.<br/>"
            "2. <b>Input Validation:</b> Filter input parameters strictly using whitelist regular expressions.<br/>"
            "3. <b>Use Safe System APIs:</b> In Python, use <code>subprocess.run</code> with <code>shell=False</code> and pass arguments as lists.",
            body_style
        ))
        
        story.append(Paragraph("C. Secure Python Code Implementation Example", h2_style))
        code_example = (
            "import subprocess\n\n"
            "def safe_execute(target_ip):\n"
            "    # shell=False prevents command injection chaining (e.g. '&& whoami')\n"
            "    result = subprocess.run(['ping', '-c', '4', target_ip], shell=False, capture_output=True)\n"
            "    return result.stdout"
        )
        story.append(Paragraph(code_example.replace("\n", "<br/>").replace(" ", "&nbsp;"), code_style))

    elif scan.scan_type == 'SQL Injection':
        story.append(Paragraph("A. SQL Injection Overview", h1_style))
        story.append(Paragraph(
            "SQL Injection vulnerabilities exist when dynamic SQL queries concatenate user input instead of separating data "
            "from query layout logic. Attackers can bypass authentication controls and leak or modify database storage structure.",
            body_style
        ))
        
        story.append(Paragraph("B. Mitigation Recommendations", h2_style))
        story.append(Paragraph(
            "1. <b>Parameterized Queries:</b> Utilize prepared statements/parameterized input structures.<br/>"
            "2. <b>Use an ORM:</b> Standardize backend database interaction using abstractions (e.g., SQLAlchemy or Hibernate).<br/>"
            "3. <b>Least Privilege:</b> Run database connections under accounts with minimal required read/write scopes.",
            body_style
        ))
        
        story.append(Paragraph("C. Secure Python Code Implementation Example", h2_style))
        code_example = (
            "import sqlite3\n\n"
            "def secure_user_lookup(user_id):\n"
            "    conn = sqlite3.connect('users.db')\n"
            "    cursor = conn.cursor()\n"
            "    # Parameters (?) ensure input is treated as literal data rather than dynamic SQL code\n"
            "    cursor.execute('SELECT username FROM users WHERE id = ?', (user_id,))\n"
            "    return cursor.fetchone()"
        )
        story.append(Paragraph(code_example.replace("\n", "<br/>").replace(" ", "&nbsp;"), code_style))

    elif scan.scan_type == 'XSS':
        story.append(Paragraph("A. Cross-Site Scripting (XSS) Overview", h1_style))
        story.append(Paragraph(
            "Reflected XSS occurs when an application receives input in an HTTP request and mirrors it back in an immediate response "
            "without adequate sanitization or HTML escaping. Attackers inject executable scripts inside the browser context.",
            body_style
        ))
        
        story.append(Paragraph("B. Mitigation Recommendations", h2_style))
        story.append(Paragraph(
            "1. <b>Output Escaping:</b> Escape all dynamic response values rendered in HTML (convert &lt;, &gt;, &quot; etc).<br/>"
            "2. <b>Secure Frameworks:</b> Rely on modern templating engines (e.g., Jinja2 or React) which automatically HTML-escape elements.<br/>"
            "3. <b>Content Security Policy (CSP):</b> Enforce strict HTTP headers restricting resource loading scripts.",
            body_style
        ))
        
        story.append(Paragraph("C. Secure Python Code Implementation Example", h2_style))
        code_example = (
            "from html import escape\n\n"
            "def sanitize_xss_input(user_input):\n"
            "    # Escaping converts dynamic tags to non-executable string literals\n"
            "    return escape(user_input)\n\n"
            "# Input: <script>alert(1)</script>\n"
            "# Output: &lt;script&gt;alert(1)&lt;/script&gt;"
        )
        story.append(Paragraph(code_example.replace("\n", "<br/>").replace(" ", "&nbsp;"), code_style))

    elif scan.scan_type == 'CSRF':
        story.append(Paragraph("A. Cross-Site Request Forgery (CSRF) Overview", h1_style))
        story.append(Paragraph(
            "CSRF allows malicious sites to transmit unauthorized requests/actions on behalf of a victim user who has "
            "an active session cookie on the vulnerable application.",
            body_style
        ))
        
        story.append(Paragraph("B. Mitigation Recommendations", h2_style))
        story.append(Paragraph(
            "1. <b>Anti-CSRF Tokens:</b> Embed unique, cryptographically secure verification tokens in forms.<br/>"
            "2. <b>SameSite Cookies:</b> Apply SameSite=Lax or SameSite=Strict cookies to restrict cross-origin request transmission.<br/>"
            "3. <b>Use Secure Methods:</b> Restrict state changes strictly to POST/PUT actions rather than GET requests.",
            body_style
        ))
        
        story.append(Paragraph("C. Secure Python Code Implementation Example", h2_style))
        code_example = (
            "from flask import Flask, request, session, abort\n"
            "import secrets\n\n"
            "def validate_csrf_token(form_token):\n"
            "    # Verify token matching inside protected session space\n"
            "    if not form_token or form_token != session.get('csrf_token'):\n"
            "        abort(400, 'Invalid CSRF Token')\n"
            "    return True"
        )
        story.append(Paragraph(code_example.replace("\n", "<br/>").replace(" ", "&nbsp;"), code_style))

    # Build PDF
    doc.build(story)
    
    # Return buffer file as download
    buffer.seek(0)
    filename = f"SecureScan_AI_Audit_{scan.scan_type.replace(' ', '_')}_Report_{scan.id}.pdf"
    
    return send_file(
        buffer,
        as_attachment=True,
        download_name=filename,
        mimetype='application/pdf'
    )

# Legacy compatibility redirection routes for reports
@reports.route('/sqlinjectionreport')
@login_required
def sqlinjectionreport():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='SQL Injection').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('reports.download_pdf_report', scan_id=last_scan.id))
    flash("No recent SQL Injection scan found. Please run a scan first.", "info")
    return redirect(url_for('scanner.run_scan_page'))

@reports.route('/csrfreport')
@login_required
def csrfreport():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='CSRF').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('reports.download_pdf_report', scan_id=last_scan.id))
    flash("No recent CSRF scan found. Please run a scan first.", "info")
    return redirect(url_for('scanner.run_scan_page'))

@reports.route('/xssreport')
@login_required
def xssreport():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='XSS').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('reports.download_pdf_report', scan_id=last_scan.id))
    flash("No recent XSS scan found. Please run a scan first.", "info")
    return redirect(url_for('scanner.run_scan_page'))

@reports.route('/commandinjectionreport')
@login_required
def commandinjectionreport():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='Command Injection').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('reports.download_pdf_report', scan_id=last_scan.id))
    flash("No recent Command Injection scan found. Please run a scan first.", "info")
    return redirect(url_for('scanner.run_scan_page'))

@reports.route('/reports/download/<int:scan_id>/json')
@login_required
def download_json_report(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    if scan.user_id != current_user.id:
        flash("Unauthorized access to audit reports.", "danger")
        return redirect(url_for('dashboard.home'))
    
    import json
    from flask import Response
    
    scan_data = {
        "scan_id": scan.id,
        "scan_type": scan.scan_type,
        "status": scan.status,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "total_payloads": scan.total_payloads,
        "vulnerabilities_found": scan.vulnerabilities_found,
        "max_severity": scan.max_severity,
        "is_simulation": scan.is_simulation,
        "results": [
            {
                "id": r.id,
                "payload": r.payload,
                "status": r.status,
                "severity": r.severity,
                "evidence": r.evidence,
                "execution_time": r.execution_time
            } for r in scan.results
        ]
    }
    
    json_string = json.dumps(scan_data, indent=4)
    filename = f"SecureScan_AI_Audit_{scan.scan_type.replace(' ', '_')}_Report_{scan.id}.json"
    
    return Response(
        json_string,
        mimetype="application/json",
        headers={"Content-disposition": f"attachment; filename={filename}"}
    )

@reports.route('/reports/download/<int:scan_id>/csv')
@login_required
def download_csv_report(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    if scan.user_id != current_user.id:
        flash("Unauthorized access to audit reports.", "danger")
        return redirect(url_for('dashboard.home'))
    
    import csv
    from flask import Response
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Write metadata headers and metadata
    writer.writerow(["Scan ID", scan.id])
    writer.writerow(["Scan Type", scan.scan_type])
    writer.writerow(["Status", scan.status])
    writer.writerow(["Started At", scan.started_at.isoformat() if scan.started_at else ""])
    writer.writerow(["Completed At", scan.completed_at.isoformat() if scan.completed_at else ""])
    writer.writerow(["Total Payloads", scan.total_payloads])
    writer.writerow(["Vulnerabilities Found", scan.vulnerabilities_found])
    writer.writerow(["Max Severity", scan.max_severity])
    writer.writerow(["Is Simulation", "True" if scan.is_simulation else "False"])
    writer.writerow([]) # Empty separator
    
    # Write results header
    writer.writerow(["Result ID", "Payload", "Status", "Severity", "Execution Time (s)", "Evidence"])
    
    # Write results rows
    for r in scan.results:
        writer.writerow([r.id, r.payload, r.status, r.severity, r.execution_time, r.evidence])
        
    filename = f"SecureScan_AI_Audit_{scan.scan_type.replace(' ', '_')}_Report_{scan.id}.csv"
    
    response = Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-disposition": f"attachment; filename={filename}"}
    )
    return response

