from datetime import datetime
from flask_login import UserMixin
from . import db

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    scans = db.relationship('Scan', backref='user', lazy=True, cascade="all, delete-orphan")

    def __repr__(self):
        return f"<User {self.username}>"

class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    scan_type = db.Column(db.String(50), nullable=False)  # 'Command Injection', 'XSS', 'SQL Injection', 'CSRF'
    status = db.Column(db.String(20), default='Running')  # 'Running', 'Completed', 'Failed'
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime, nullable=True)
    total_payloads = db.Column(db.Integer, default=0)
    vulnerabilities_found = db.Column(db.Integer, default=0)
    max_severity = db.Column(db.String(20), default='Low')  # 'Critical', 'High', 'Medium', 'Low', 'Info'
    is_simulation = db.Column(db.Boolean, default=False)
    results = db.relationship('ScanResult', backref='scan', lazy=True, cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Scan {self.scan_type} - {self.status}>"

class ScanResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scan.id'), nullable=False)
    payload = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), nullable=False)      # 'Vulnerable' (Success), 'Safe' (Failure/Not Vulnerable), 'Error'
    severity = db.Column(db.String(20), nullable=False)    # 'Critical', 'High', 'Medium', 'Low', 'Info'
    evidence = db.Column(db.Text, nullable=True)           # Captured HTML output, exception message, alert confirmation, etc.
    execution_time = db.Column(db.Float, default=0.0)      # Time taken in seconds

    def __repr__(self):
        return f"<ScanResult Payload: {self.payload[:20]} - {self.status}>"
