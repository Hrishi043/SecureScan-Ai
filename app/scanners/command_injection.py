import time
import random
from selenium.webdriver.common.by import By
from .base_scanner import BaseScanner

def run_scan(target_url, username, password, security_level, is_simulation=False):
    # Initialize driver (which respects simulation fallback)
    scanner = BaseScanner()
    if is_simulation:
        scanner.is_simulation = True

    findings = []
    
    # Target URL defaults or configuration
    login_url = target_url + "/login.php" if not target_url.endswith("login.php") else target_url
    exec_url = target_url.replace("login.php", "").rstrip("/") + "/vulnerabilities/exec/"

    try:
        # Perform setup steps
        scanner.login(login_url, username, password)
        scanner.set_security_level(target_url.replace("login.php", "").rstrip("/") + "/security.php", security_level)
        scanner.redirect(exec_url)
        
        # Test payloads
        from .payloads import commandinjectionpayloads
        
        for payload in commandinjectionpayloads:
            start_time = time.time()
            evidence = ""
            status = "Safe"
            severity = "Info"

            if scanner.is_simulation:
                # Mock simulation response
                time.sleep(random.uniform(0.5, 1.2))
                
                if "&& whoami" in payload:
                    status = "Vulnerable"
                    severity = "Critical"
                    evidence = "desktop-aa7l9cp\\admin_user"
                elif "&& pwd" in payload:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = "/var/www/html/vulnerabilities/exec"
                elif "&& cat /etc/passwd" in payload:
                    status = "Vulnerable"
                    severity = "Critical"
                    evidence = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin"
                elif "&& ls" in payload:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = "index.php\nsource/\nhelp/\n"
                elif "&& hostname" in payload:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = "SECURESCAN-VULN-VM"
                elif "&& uname -a" in payload:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = "Linux SECURESCAN-VULN-VM 5.15.0-88-generic #98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
                elif "&& ps aux" in payload:
                    status = "Vulnerable"
                    severity = "High"
                    evidence = "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1 168200  9500 ?        Ss   Jun11   0:02 /sbin/init"
                elif "&& ping" in payload or "ping" in payload:
                    # Simulation safe check
                    status = "Safe"
                    severity = "Info"
                    evidence = "PING google.com (142.250.193.142) 56(84) bytes of data.\n64 bytes from 142.250.193.142: icmp_seq=1 ttl=118 time=14.2 ms"
                else:
                    status = "Safe"
                    severity = "Info"
                    evidence = "Ping request completed successfully. No injection executed."
            else:
                # Real Selenium scanner
                scanner.fill('//*[@name="ip"]', payload)
                scanner.click('//*[@name="Submit"]')
                time.sleep(2)
                
                # Check for output inside <pre> tag
                try:
                    pre_element = scanner.driver.find_element(By.TAG_NAME, "pre")
                    evidence = pre_element.text
                    
                    # Analyze stdout to determine if command injected successfully
                    # Normal ping response contains 'pinging' or 'packets' but not user identity/directories/etc
                    if "whoami" in payload and ("user" in evidence or "root" in evidence or "www-data" in evidence or "\\" in evidence):
                        status = "Vulnerable"
                        severity = "Critical"
                    elif "pwd" in payload and ("/" in evidence or "\\" in evidence) and "exec" in evidence:
                        status = "Vulnerable"
                        severity = "High"
                    elif "cat" in payload and "root:" in evidence:
                        status = "Vulnerable"
                        severity = "Critical"
                    elif "ls" in payload and "index.php" in evidence:
                        status = "Vulnerable"
                        severity = "High"
                    elif "hostname" in payload and len(evidence.strip().split('\n')) > 1: # check if output contains more than ping response
                        status = "Vulnerable"
                        severity = "High"
                    elif "uname" in payload and ("Linux" in evidence or "Windows" in evidence or "Darwin" in evidence):
                        status = "Vulnerable"
                        severity = "High"
                    elif "ps" in payload and "PID" in evidence:
                        status = "Vulnerable"
                        severity = "High"
                    else:
                        status = "Safe"
                        severity = "Info"
                except Exception as e:
                    status = "Error"
                    severity = "Info"
                    evidence = f"Failed to extract scan outputs: {e}"
            
            execution_time = time.time() - start_time
            findings.append({
                "payload": payload,
                "status": status,
                "severity": severity,
                "evidence": evidence,
                "execution_time": round(execution_time, 2)
            })

    except Exception as e:
        print(f"[ERROR] Command Injection scanner crashed: {e}")
        # Return what we have or a failure finding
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
