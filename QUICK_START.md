# SecureScan AI Quick Start Guide 🚀

Follow these three simple steps to launch and test SecureScan AI in under 2 minutes.

---

### Step 1: Install Requirements
Open your PowerShell/Terminal, navigate to the project root, and install the libraries:
```powershell
pip install -r requirements.txt
```

### Step 2: Start the Web Server
Launch the Flask development server:
```powershell
python run.py
```

### Step 3: Launch a Simulated Audit Scan
1. Open your browser and navigate to **`http://127.0.0.1:5000`**.
2. Click **Sign Up**, register an account, and log in.
3. In the sidebar, click **"Run Scan"**.
4. Set any URL in Step 1 (e.g., `http://example.com`), select **SQL Injection** in Step 2, and ensure **"Enable Safe Simulation Mode"** is checked in Step 3.
5. Review parameters in Step 4 and click **"Launch Scanner Agent"**.
6. View the visual progress bar, inspect findings, and download a professional PDF audit report!
