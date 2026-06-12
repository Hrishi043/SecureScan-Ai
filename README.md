# SecureScan AI 🛡️

**SecureScan AI** is a professional, portfolio-grade Web Vulnerability Scanner and Security Audit Dashboard built with Flask, SQLAlchemy, Selenium, and ReportLab. It transforms a basic testing script into a fully-featured security assessment platform, showcasing dynamic scan tracking, dashboard analytics, and professional PDF reporting.

---

## Key Features

- **Sleek Cyberpunk Dashboard (Bootstrap 5)**: Interactive Dark Theme interface featuring dynamic glassmorphism panels, metric cards, and responsive sidebar navigation.
- **Real-Time Analytics (Chart.js)**: Doughnut charts summarizing vulnerability severity distribution (Critical, High, Medium, Low, Info) dynamically loaded from the database.
- **Secure Authentication**: Robust user management integrating `Flask-Login` session management and secure password encryption using `werkzeug.security` (Scrypt hashing).
- **Relational DB History Logging**: SQLite backend powered by SQLAlchemy ORM to track historical audits and specific payload execution details (payload strings, status, severity, execution times, and stdout logs).
- **Unified Exploit Scanners**: Refactored Selenium automation engines to test for:
  - Command Injection exploits
  - Cross-Site Scripting (Reflected XSS) vulnerabilities
  - SQL Injection attacks
  - CSRF form vulnerabilities
- **Automatic Simulation Fallback**: Intelligent ChromeDriver execution wrapper. If local DVWA instances or WebDriver binaries are missing, the scanner automatically falls back to an exception-safe **Simulation Mode**, ensuring seamless platform review.
- **Dynamic PDF Auditing (ReportLab)**: Unified PDF generator module to build dynamically populated audit reports directly from database records, compiling metadata, target risk factors, findings tables, and tailored code fixes.
- **OWASP Top 10 Learning Hub**: Embedded education zone styled cleanly with Bootstrap, enabling users to read up on vulnerability types and real-world bug bounty case studies.

---

## Reorganized Project Structure

The project has been refactored from a flat directory into a modular package architecture matching enterprise Flask layout conventions:

```
SecureScan_AI/
├── app/
│   ├── __init__.py           # Flask app factory, extension configs, and Blueprint registers
│   ├── models.py             # User (auth mixins), Scan, and ScanResult database entities
│   ├── routes/
│   │   ├── auth.py           # Secure login, registration, and logout sessions
│   │   ├── dashboard.py      # Compile metrics summaries for Chart.js rendering
│   │   ├── scanner.py        # Launch dynamic scans, retrieve log tables, and OWASP views
│   │   └── reports.py        # Dynamic ReportLab PDF builder and browser download stream
│   ├── scanners/
│   │   ├── base_scanner.py   # Base Chrome Webdriver config with simulation fallback
│   │   ├── payloads.py       # Centralized lists of security payloads
│   │   ├── command_injection.py
│   │   ├── xss.py
│   │   ├── sql_injection.py
│   │   └── csrf.py
│   ├── static/
│   │   ├── css/
│   │   │   └── style.css     # Global glassmorphism dark-theme styling
│   │   └── bg.jpg            # Auth page backdrop asset
│   └── templates/
│       ├── base.html         # Sidebar, navbar, alerts frame
│       ├── auth/             # Login & register templates
│       ├── dashboard.html    # Chart.js graphs and metric cards
│       ├── scanner/          # Audit forms, history logs, and execution details
│       └── owasp/            # Dynamic educational partial templates
├── instance/
│   └── securescan.db         # SQLite database storage
├── requirements.txt          # Package dependencies lock
└── run.py                    # Server startup script
```

---

## Installation & Setup

### 1. Clone & Set Up Environment
Navigate to the project root and ensure Python 3.8+ is installed:

```bash
# Check Python version
python --version
```

### 2. Install Package Dependencies
Install the required libraries lock:

```bash
pip install -r requirements.txt
```

### 3. Launch SecureScan AI Server
Start the Flask development server:

```bash
python run.py
```
Open your browser and navigate to `http://127.0.0.1:5000` to access the login page.

---

## Usage Guide

1. **Authentication**: Register a new security specialist account. The passwords are automatically encrypted on save.
2. **Dashboard Overview**: Check audit history and security posture summaries.
3. **Configure Audit**: Navigate to **Run Scan** and choose an exploit module.
4. **Scanning Modes**:
   - **Simulation Mode (Default)**: Keep the switch checked to instantly simulate the scan process. Ideal for demonstration without environment configurations.
   - **Live Scanner Agent**: Uncheck "Enable Simulation Mode" to launch the Selenium browser scraper. Ensure a local instance of Damn Vulnerable Web Application (DVWA) is running at `http://localhost/dvwa` and that `chromedriver.exe` is placed in the project root.
5. **View Findings & Export**: Drill down into the results to inspect target console logs or click **Download PDF Audit Report** to export a clean PDF with remediation instructions.
