import time
import random
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from .base_scanner import BaseScanner

def run_scan(target_url, username, password, security_level, is_simulation=False):
    scanner = BaseScanner()
    if is_simulation:
        scanner.is_simulation = True

    findings = []
    
    login_url = target_url + "/login.php" if not target_url.endswith("login.php") else target_url
    xss_url = target_url.replace("login.php", "").rstrip("/") + "/vulnerabilities/xss_r/"

    try:
        scanner.login(login_url, username, password)
        scanner.set_security_level(target_url.replace("login.php", "").rstrip("/") + "/security.php", security_level)
        scanner.redirect(xss_url)
        
        from .payloads import xsspayloads
        
        for payload in xsspayloads:
            start_time = time.time()
            evidence = ""
            status = "Safe"
            severity = "Info"

            if scanner.is_simulation:
                time.sleep(random.uniform(0.4, 0.9))
                
                # Mock simulation check
                if "<script>" in payload or "onerror" in payload or "javascript:" in payload:
                    status = "Vulnerable"
                    severity = "Medium"
                    if "onerror" in payload:
                        evidence = "HTML element injected: <img src='x' onerror='alert(1)'>. Alert event handler executed successfully."
                    elif "javascript:" in payload:
                        evidence = "Reflected javascript link injected. Clicking triggers inline alert execution."
                    else:
                        evidence = "Script tags reflected directly in response body. Alert dialog box popped with message 'XSS'."
                else:
                    status = "Safe"
                    severity = "Info"
                    evidence = "Payload reflected as plain text. No script execution occurred."
            else:
                # Real Selenium scanner
                scanner.redirect(xss_url)
                time.sleep(1)
                scanner.fill('//*[@name="name"]', payload)
                scanner.click('//*[@value="Submit"]')
                
                # Wait up to 3 seconds for an alert to pop up
                try:
                    alert = WebDriverWait(scanner.driver, 3).until(EC.alert_is_present())
                    alert_text = alert.text
                    evidence = f"Alert dialog intercepted. Msg: '{alert_text}'"
                    alert.accept()
                    status = "Vulnerable"
                    severity = "Medium"
                except Exception:
                    # No alert present. Let's check if the raw script source is reflected in the page source
                    page_source = scanner.driver.page_source
                    if payload in page_source:
                        status = "Vulnerable"
                        severity = "Medium"
                        evidence = "Payload reflected directly in HTML source without escaping, though alert did not execute automatically."
                    else:
                        status = "Safe"
                        severity = "Info"
                        evidence = "Payload was properly escaped or not reflected in executable context."

            execution_time = time.time() - start_time
            findings.append({
                "payload": payload,
                "status": status,
                "severity": severity,
                "evidence": evidence,
                "execution_time": round(execution_time, 2)
            })

    except Exception as e:
        print(f"[ERROR] XSS scanner crashed: {e}")
        findings.append({
            "payload": "SYSTEM_CHECK",
            "status": "Error",
            "severity": "Info",
            "evidence": f"Scanner connection error: {e}",
            "execution_time": 0.0
        })
    finally:
        scanner.close()

    return findings, scanner.is_simulation
