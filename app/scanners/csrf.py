import time
import random
from selenium.webdriver.common.by import By
from .base_scanner import BaseScanner

def run_scan(target_url, username, password, security_level, is_simulation=False):
    scanner = BaseScanner()
    if is_simulation:
        scanner.is_simulation = True

    findings = []
    
    login_url = target_url + "/login.php" if not target_url.endswith("login.php") else target_url
    csrf_url = target_url.replace("login.php", "").rstrip("/") + "/vulnerabilities/csrf/"

    try:
        scanner.login(login_url, username, password)
        scanner.set_security_level(target_url.replace("login.php", "").rstrip("/") + "/security.php", security_level)
        scanner.redirect(csrf_url)
        
        from .payloads import csrfattackpayload
        
        current_password = password
        
        for key, new_password in csrfattackpayload.items():
            start_time = time.time()
            evidence = ""
            status = "Safe"
            severity = "Info"

            if scanner.is_simulation:
                time.sleep(random.uniform(0.5, 1.0))
                
                # Mock simulation check
                if security_level in ['low', 'medium']:
                    status = "Vulnerable"
                    severity = "Medium"
                    evidence = (
                        f"Successfully submitted password change form (new: '{new_password}'). "
                        "No anti-CSRF validation token was found in the submission payload. "
                        "Form is vulnerable to Cross-Site Request Forgery."
                    )
                else:
                    status = "Safe"
                    severity = "Info"
                    evidence = (
                        "Form submission failed. Server required and verified a secure 'user_token' (Anti-CSRF token). "
                        "Request blocked due to token mismatch."
                    )
            else:
                # Real Selenium scanner
                scanner.fill('//*[@name="password_current"]', current_password)
                scanner.fill('//*[@name="password_new"]', new_password)
                scanner.fill('//*[@name="password_conf"]', new_password)
                
                # Check for anti-CSRF token presence in HTML source of form
                try:
                    form_html = scanner.driver.find_element(By.TAG_NAME, "form").get_attribute("outerHTML")
                    
                    # Submit the change password request
                    scanner.click('//*[@name="Change"]')
                    time.sleep(2)
                    
                    page_text = scanner.driver.find_element(By.TAG_NAME, "body").text
                    
                    if "user_token" not in form_html and ("changed" in page_text.lower() or "success" in page_text.lower()):
                        status = "Vulnerable"
                        severity = "Medium"
                        evidence = f"Password successfully changed to '{new_password}'. No 'user_token' hidden input found in form HTML source."
                        current_password = new_password
                    else:
                        status = "Safe"
                        severity = "Info"
                        evidence = "Secure 'user_token' token found in form layout, or request was successfully rejected by anti-CSRF validation."
                except Exception as e:
                    status = "Error"
                    severity = "Info"
                    evidence = f"Failed to inspect CSRF form parameters: {e}"

            execution_time = time.time() - start_time
            findings.append({
                "payload": f"change_password => {new_password}",
                "status": status,
                "severity": severity,
                "evidence": evidence,
                "execution_time": round(execution_time, 2)
            })

    except Exception as e:
        print(f"[ERROR] CSRF scanner crashed: {e}")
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
