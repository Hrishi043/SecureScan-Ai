# SecureScan AI User Guide 🛡️

Welcome to the **SecureScan AI** User Guide. This guide will walk you through the platform's features, explaining how to perform web vulnerability assessments, review dashboard metrics, and download audit reports.

---

## Getting Started

### 1. Account Setup
When you first launch SecureScan AI:
1. Navigate to `http://127.0.0.1:5000` in your web browser.
2. If you don't have an account, click the **Sign Up** link.
3. Enter your desired credentials. Passwords are secured using state-of-the-art hashing algorithms.
4. Log in with your new account to access the security console.

### 2. Interactive Welcome Tour
Upon your first login, a welcome tour modal will pop up. This tour introduces the key features of the application. You can replay this tour at any time by clicking the **"Start Walkthrough Tour"** button in the onboarding banner at the top of the dashboard.

---

## Navigating the Dashboard

The dashboard provides a visual snapshot of your security audit history:
- **Total Audits Run**: The total number of scan procedures completed.
- **Vulnerabilities Identified**: Total security flaws discovered.
- **Overall Security Posture**: A safety rating based on your scan records ("Secure" if no threats exist, "Action Required" if security flaws remain unfixed).
- **Severity Distribution**: A visual breakdown of critical, high, medium, low, and info risk items.
- **Quick Launch Center**: Access buttons to jump directly into specific scanning configurations.
- **Vulnerability Knowledge Corner**: A beginner-friendly educational reference card explaining different vulnerabilities (Command Injection, XSS, SQLi, CSRF) with real-world analogies.

---

## Step-by-Step Scan Wizard

To run a scan, navigate to the **Run Scan** section on the sidebar. The Scan Wizard guides you through the process:

### Step 1: Target Definition
Enter the application web address you wish to check (defaults to `http://localhost/dvwa` for local testing environments).

### Step 2: Choose Exploit Engine
Select one of the following engines to run:
- **Command Injection**: Audits server shell input validation.
- **Reflected XSS**: Audits browser-based script injection reflection.
- **SQL Injection**: Audits database query parsing.
- **CSRF Exploit**: Audits state-changing form tokens.

### Step 3: Configurations
Select the execution mode:
- **Safe Simulation Mode (Demo Mode - Default)**: Highly recommended for beginners. It runs instantly and safely in a sandbox using mock datasets. No ChromeDriver configuration or active network requests are required.
- **Live Driver (Advanced Mode)**: Automates a real Google Chrome browser instance via Selenium to execute injection inputs. *Requires DVWA running locally and ChromeDriver binaries.*

### Step 4: Review & Launch
Double-check your parameters and select **Launch Scanner Agent**.

### Step 5: Active Scan Screen
Watch the scan execute in real-time. A progress bar animates from 0% to 100%, accompanied by detailed console logs showing initialization, parameter mapping, vector injection, and response parsing.

---

## Reviewing Findings & Reports

Once a scan completes, you will redirect to the **Audit Findings Report**:
- **Console Evidence Output**: Displays raw server logs and response data captured during execution.
- **Vulnerability Analysis Panel**: Highlighting a plain-English explanation, real-world impacts, code remediation guides, and official OWASP Top 10 references.
- **PDF Export**: Click the **Download PDF Audit Report** button in the top-right corner to save a clean, client-ready security audit report.
