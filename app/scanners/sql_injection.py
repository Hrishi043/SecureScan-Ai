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
    sqli_url = target_url.replace("login.php", "").rstrip("/") + "/vulnerabilities/sqli/"

    try:
        scanner.login(login_url, username, password)
        scanner.set_security_level(target_url.replace("login.php", "").rstrip("/") + "/security.php", security_level)
        scanner.redirect(sqli_url)
        
        from .payloads import sqlinjectionpayloads
        
        for payload in sqlinjectionpayloads:
            start_time = time.time()
            evidence = ""
            status = "Safe"
            severity = "Info"

            if scanner.is_simulation:
                time.sleep(random.uniform(0.5, 1.1))
                
                # Mock simulation check
                if payload in ['1', '2', '3']:
                    status = "Safe"
                    severity = "Info"
                    if payload == '1':
                        evidence = "First name: admin\nSurname: admin"
                    elif payload == '2':
                        evidence = "First name: Gordon\nSurname: Brown"
                    else:
                        evidence = "First name: Hack\nSurname: Me"
                elif "' OR '" in payload or "' OR 'a'='a'" in payload:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = (
                        "First name: admin\nSurname: admin\n"
                        "First name: Gordon\nSurname: Brown\n"
                        "First name: Hack\nSurname: Me\n"
                        "First name: Pablo\nSurname: Picasso\n"
                        "First name: Bob\nSurname: Smith"
                    )
                elif "UNION SELECT" in payload:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = (
                        "First name: user_id\nSurname: users\n"
                        "First name: first_name\nSurname: users\n"
                        "First name: last_name\nSurname: users\n"
                        "First name: password\nSurname: users"
                    )
                else:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = "First name: admin\nSurname: admin (SQL Syntax injection succeeded)"
            else:
                # Real Selenium scanner
                scanner.redirect(sqli_url)
                time.sleep(1)
                scanner.fill('//*[@name="id"]', payload)
                scanner.click('//*[@name="Submit"]')
                time.sleep(2)
                
                # Check for table results or output text inside the results container
                try:
                    # In DVWA SQLi page, the results are output inside a div with class "vulnerable_code" or tag "pre"
                    elements = scanner.driver.find_elements(By.XPATH, "//div[@class='vulnerable_code']//pre")
                    if not elements:
                        elements = scanner.driver.find_elements(By.TAG_NAME, "pre")
                        
                    if elements:
                        evidence = "\n".join([el.text for el in elements])
                        
                        # Determine if vulnerable (more than 1 user returned, or database structures printed)
                        user_count = evidence.count("First name:")
                        if user_count > 1:
                            status = "Vulnerable"
                            severity = "High"
                        elif "column_name" in payload or "table_name" in payload or "users" in evidence:
                            status = "Vulnerable"
                            severity = "High"
                        else:
                            status = "Safe"
                            severity = "Info"
                    else:
                        # Check text content of page
                        page_text = scanner.driver.find_element(By.TAG_NAME, "body").text
                        if "First name:" in page_text:
                            evidence = "User information found on page."
                            status = "Safe"
                            severity = "Info"
                        else:
                            evidence = "No database records returned."
                            status = "Safe"
                            severity = "Info"
                except Exception as e:
                    status = "Error"
                    severity = "Info"
                    evidence = f"Failed to extract SQL scan results: {e}"

            execution_time = time.time() - start_time
            findings.append({
                "payload": payload,
                "status": status,
                "severity": severity,
                "evidence": evidence,
                "execution_time": round(execution_time, 2)
            })

    except Exception as e:
        print(f"[ERROR] SQL Injection scanner crashed: {e}")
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
