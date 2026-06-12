from datetime import datetime
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from app.models import db, Scan, ScanResult

# Import scanners
from app.scanners import command_injection as cmd_inj_scanner
from app.scanners import xss as xss_scanner
from app.scanners import sql_injection as sqli_scanner
from app.scanners import csrf as csrf_scanner

scanner = Blueprint('scanner', __name__)

def determine_max_severity(findings):
    severity_order = {'Critical': 5, 'High': 4, 'Medium': 3, 'Low': 2, 'Info': 1, 'Safe': 0}
    max_level = 0
    max_name = 'Safe'
    
    for f in findings:
        if f['status'] == 'Vulnerable':
            sev = f.get('severity', 'Info')
            level = severity_order.get(sev, 1)
            if level > max_level:
                max_level = level
                max_name = sev
                
    return max_name

@scanner.route('/scanner/run', methods=['GET', 'POST'])
@login_required
def run_scan_page():
    if request.method == 'POST':
        scan_type = request.form.get('scan_type')
        target_url = request.form.get('target_url', 'http://localhost/dvwa')
        username = request.form.get('username', 'admin')
        password = request.form.get('password', '1')
        security_level = request.form.get('security_level', 'low')
        is_simulation = request.form.get('is_simulation') == 'on'

        # Initialize Scan in DB
        scan = Scan(
            user_id=current_user.id,
            scan_type=scan_type,
            status='Running',
            is_simulation=is_simulation
        )
        db.session.add(scan)
        db.session.commit()

        # Execute selected scanner
        findings = []
        simulation_used = is_simulation

        try:
            if scan_type == 'Command Injection':
                findings, simulation_used = cmd_inj_scanner.run_scan(
                    target_url, username, password, security_level, is_simulation
                )
            elif scan_type == 'XSS':
                findings, simulation_used = xss_scanner.run_scan(
                    target_url, username, password, security_level, is_simulation
                )
            elif scan_type == 'SQL Injection':
                findings, simulation_used = sqli_scanner.run_scan(
                    target_url, username, password, security_level, is_simulation
                )
            elif scan_type == 'CSRF':
                findings, simulation_used = csrf_scanner.run_scan(
                    target_url, username, password, security_level, is_simulation
                )
            else:
                flash("Unknown scan type selected.", "danger")
                return redirect(url_for('scanner.run_scan_page'))

            # Save Scan Results
            vulns_count = 0
            for f in findings:
                result = ScanResult(
                    scan_id=scan.id,
                    payload=f['payload'],
                    status=f['status'],
                    severity=f['severity'] if f['status'] == 'Vulnerable' else 'Safe',
                    evidence=f['evidence'],
                    execution_time=f['execution_time']
                )
                if f['status'] == 'Vulnerable':
                    vulns_count += 1
                db.session.add(result)

            # Update Scan summary details
            scan.status = 'Completed'
            scan.completed_at = datetime.utcnow()
            scan.total_payloads = len(findings)
            scan.vulnerabilities_found = vulns_count
            scan.max_severity = determine_max_severity(findings)
            scan.is_simulation = simulation_used
            db.session.commit()

            flash(f"Scan completed successfully! Found {vulns_count} vulnerabilities.", "success")
            return redirect(url_for('scanner.scan_results', scan_id=scan.id))

        except Exception as e:
            db.session.rollback()
            scan.status = 'Failed'
            scan.completed_at = datetime.utcnow()
            db.session.commit()
            flash(f"Scan failed: {e}", "danger")
            return redirect(url_for('scanner.run_scan_page'))

    return render_template('scanner/run_scan.html')

# Historical scans list
@scanner.route('/scanner/history')
@login_required
def history():
    scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.started_at.desc()).all()
    return render_template('scanner/history.html', scans=scans)

# Detailed results of a specific scan
@scanner.route('/scanner/results/<int:scan_id>')
@login_required
def scan_results(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    # Security check: users can only see their own scans
    if scan.user_id != current_user.id:
        flash("Unauthorized access to scan reports.", "danger")
        return redirect(url_for('dashboard.home'))
    return render_template('scanner/results.html', scan=scan)

# Backward compatible legacy routes redirected to database-backed operations
@scanner.route('/commandinjection')
@login_required
def commandinjection():
    # Trigger a simulated scan by default for quick backward compatibility
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/commandinjectionresults')
@login_required
def commandinjectionresults():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='Command Injection').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('scanner.scan_results', scan_id=last_scan.id))
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/xssreflected')
@login_required
def xss():
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/xssresults')
@login_required
def xssresults():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='XSS').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('scanner.scan_results', scan_id=last_scan.id))
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/sqlinjection')
@login_required
def sqlinjection():
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/sqlinjectionresults')
@login_required
def sqlinjectionresults():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='SQL Injection').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('scanner.scan_results', scan_id=last_scan.id))
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/csrf')
@login_required
def csrf():
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/csrfresults')
@login_required
def csrfresults():
    last_scan = Scan.query.filter_by(user_id=current_user.id, scan_type='CSRF').order_by(Scan.started_at.desc()).first()
    if last_scan:
        return redirect(url_for('scanner.scan_results', scan_id=last_scan.id))
    return redirect(url_for('scanner.run_scan_page'))

@scanner.route('/security')
@login_required
def security():
    return render_template('security.html')

# OWASP & Educational Routes
@scanner.route('/bubounty')
@login_required
def bubounty():
    return render_template('owasp/bugbounty.html')

@scanner.route('/bubounty_authentication')
@login_required
def authentication():
    return render_template('owasp/authentication.html')

@scanner.route('/bubounty_brokenaccesscontrol')
@login_required
def broken_access_control():
    return render_template('owasp/brokenaccesscontrol.html')

@scanner.route('/bubounty_commandinjection')
@login_required
def command_injection():
    return render_template('owasp/commandinjection.html')

@scanner.route('/bubounty_idor')
@login_required
def idor():
    return render_template('owasp/idor.html')

@scanner.route('/bubounty_insecuredeserialization')
@login_required
def insecure_deserialization():
    return render_template('owasp/insecuredeserialization.html')

@scanner.route('/bubounty_insecurelogging')
@login_required
def insecure_logging():
    return render_template('owasp/insecurelogging.html')

@scanner.route('/bubounty_localfileinclusion')
@login_required
def local_file_inclusion():
    return render_template('owasp/localfileinclusion.html')

@scanner.route('/bubounty_securitymisconfiguration')
@login_required
def security_misconfiguration():
    return render_template('owasp/securitymisconfiguration.html')

@scanner.route('/bubounty_sqlinjection')
@login_required
def sql_injection():
    return render_template('owasp/sqlinjection.html')

@scanner.route('/bubounty_ssrf')
@login_required
def ssrf():
    return render_template('owasp/ssrf.html')
