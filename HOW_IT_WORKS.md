# SecureScan AI: How It Works & Explainability Reference 💡

This document explains the internal mechanisms of **SecureScan AI**, the logic behind its vulnerability detection engines, tool limitations, and guidelines for ethical security testing.

---

## 1. How Scanning Works

SecureScan AI operates on two distinct scanning architectures:

### A. Simulation Mode (Safe Sandbox / Demo Mode)
When Simulation Mode is enabled, the platform executes a safe, zero-side-effect test sequence.
1. The scanner fetches pre-configured attack vectors corresponding to the selected vulnerability module (e.g. testing for SQL keywords, alert tags, or command concatenation characters).
2. Instead of launching a browser or sending live web requests, it evaluates the payload structures in memory.
3. It maps specific payload structures to realistic, pre-formatted vulnerability alerts and saves them to the SQLite database (`securescan.db`).
4. This allows beginners to experience how a vulnerability scanner logs findings, aggregates statistics, and issues remediation plans without running network attacks or configuring system drivers.

### B. Live Scanner Mode (Active Browser Exploit)
When Simulation Mode is disabled, the platform initiates active web testing:
1. **Automation Engine**: Uses **Selenium Webdriver** to launch a headless Google Chrome browser.
2. **Session Authentication**: The scanner navigates to the login page of the target, inputs credentials (e.g. for DVWA), and logs in to capture active session parameters.
3. **Exploit Execution**: The browser navigates to the target vulnerability form, enters attack payloads from [payloads.py](file:///c:/Users/Hrishikesh%20P%20S/OneDrive/Desktop/MAI/Hrishi%20february%2012th/app/scanners/payloads.py) into input fields, and submits the form.
4. **Vulnerability Analysis**:
   - **XSS**: Listens for active javascript alert dialog boxes or checks if the raw script payload is reflected inside the webpage HTML without escaping.
   - **SQL Injection**: Checks if specific SQL query error indicators or bypass results are returned.
   - **Command Injection**: Appends system shell outputs (like executing `whoami`) and reads server response buffers for command results.
   - **CSRF**: Verifies if form POST requests are processed when session tokens are stripped.

---

## 2. Vulnerability Detection Logic

Each vulnerability scanner engine looks for distinct indicators of success:

| Vulnerability Type | Test Vector (Payload) | Detection Indicator (Evidence) |
| :--- | :--- | :--- |
| **Command Injection** | Shell chaining characters (e.g. `; whoami`, `& ipconfig`) | Server outputs shell-specific execution content (e.g. system usernames, adapter configurations). |
| **XSS (Reflected)** | Inline scripts (e.g. `<script>alert(1)</script>`) | Browser triggers an active script dialog event handler or renders unescaped tags. |
| **SQL Injection** | SQL delimiters and logic (e.g. `' OR '1'='1`) | Login screen bypasses or raw database tracebacks are returned in the HTML structure. |
| **CSRF** | Form submission without tokens | Actions (e.g. state modifications) complete successfully despite missing anti-CSRF headers. |

---

## 3. Platform Limitations

While SecureScan AI is an excellent tool for learning and auditing basic setups, it has the following limitations:
- **Heuristic-Based Checks**: The scanners look for common payloads and explicit HTML changes. They do not perform complex behavior-based analyses.
- **Form-Based Scope**: It targets static inputs and query parameters; it does not crawl complex single-page apps (SPAs) or dynamically mapped APIs automatically.
- **Headless Chrome Dependency**: Live scanner execution depends on matching local browser installations and ChromeDriver binaries.

---

## 4. Ethical Usage Guidelines

> [!CAUTION]
> **IMPORTANT SECURITY RULES FOR ETHICAL USE:**
> 1. **Authorization is Required**: Never target websites or APIs you do not own or lack written, explicit authorization to audit. Performing scanning operations on third-party public sites is illegal under the Computer Fraud and Abuse Act (CFAA) and equivalent local laws.
> 2. **Use Simulation Mode for Learning**: If you want to review this application or present it as a portfolio project, keep **Simulation Mode** checked. It performs identical database logging and report generation without creating any network footprint.
> 3. **Isolate Live Tests**: Only uncheck Simulation Mode when targeting local, sandboxed test containers (such as a local DVWA container running on your computer's virtual loopback address `127.0.0.1`).
