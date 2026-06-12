from flask import Blueprint, render_template
from flask_login import login_required, current_user
from app.models import db, Scan, ScanResult

dashboard = Blueprint('dashboard', __name__)

@dashboard.route('/home')
@login_required
def home():
    # Fetch all scans for current user
    scans = Scan.query.filter_by(user_id=current_user.id).all()
    
    total_scans = len(scans)
    total_vulnerabilities = sum(s.vulnerabilities_found for s in scans)
    
    # Calculate severity counts
    severity_counts = {
        'Critical': 0,
        'High': 0,
        'Medium': 0,
        'Low': 0,
        'Info': 0
    }
    
    # Gather counts from scan results
    scan_ids = [s.id for s in scans]
    if scan_ids:
        results = ScanResult.query.filter(ScanResult.scan_id.in_(scan_ids)).all()
        for r in results:
            if r.status == 'Vulnerable':
                severity = r.severity
                if severity in severity_counts:
                    severity_counts[severity] += 1
                else:
                    severity_counts['Info'] += 1

    # Fetch 5 most recent scans
    recent_scans = Scan.query.filter_by(user_id=current_user.id).order_by(Scan.started_at.desc()).limit(5).all()

    return render_template(
        'dashboard.html',
        total_scans=total_scans,
        total_vulnerabilities=total_vulnerabilities,
        severity_counts=severity_counts,
        recent_scans=recent_scans
    )
