import time
import random
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import Select

class BaseScanner:
    def __init__(self, use_driver_only=False):
        self.is_simulation = False
        self.driver = None
        
        # If we explicitly request driver only (no simulation), we don't catch exceptions
        if use_driver_only:
            self._init_driver()
        else:
            try:
                self._init_driver()
            except Exception as e:
                print(f"[WARNING] Selenium driver initialization failed: {e}")
                print("[INFO] Fallback to Simulation Mode enabled.")
                self.is_simulation = True

    def _init_driver(self):
        options = webdriver.ChromeOptions()
        options.add_argument('--headless')  # Default headless mode for background tasks
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        self.driver = webdriver.Chrome(options=options)

    def redirect(self, url):
        if self.is_simulation:
            time.sleep(random.uniform(0.1, 0.4))
            return
        self.driver.get(url)

    def click(self, xpath):
        if self.is_simulation:
            time.sleep(random.uniform(0.1, 0.3))
            return
        element = WebDriverWait(self.driver, 10).until(
            EC.presence_of_element_located((By.XPATH, xpath))
        )
        element.click()

    def fill(self, xpath, value):
        if self.is_simulation:
            time.sleep(random.uniform(0.1, 0.3))
            return
        element = WebDriverWait(self.driver, 10).until(
            EC.presence_of_element_located((By.XPATH, xpath))
        )
        element.clear()
        element.send_keys(value)

    def select_dropdown_by_value(self, xpath, value):
        if self.is_simulation:
            time.sleep(random.uniform(0.2, 0.5))
            return
        element = WebDriverWait(self.driver, 10).until(
            EC.presence_of_element_located((By.XPATH, xpath))
        )
        dropdown = Select(element)
        dropdown.select_by_value(value)

    def login(self, url, username, password):
        if self.is_simulation:
            print(f"[SIMULATION] Logging in to {url} with {username}")
            time.sleep(0.5)
            return
        self.redirect(url)
        self.fill('//*[@name="username"]', username)
        self.fill('//*[@name="password"]', password)
        self.click('//*[@name="Login"]')

    def set_security_level(self, url, level):
        if self.is_simulation:
            print(f"[SIMULATION] Setting security level to {level} at {url}")
            time.sleep(0.5)
            return
        self.redirect(url)
        time.sleep(1)
        self.select_dropdown_by_value('//*[@name="security"]', level)
        self.click('//*[@name="seclev_submit"]')
        time.sleep(1)

    def close(self):
        if self.driver:
            try:
                self.driver.quit()
            except Exception as e:
                print(f"[WARNING] Error closing selenium driver: {e}")
            self.driver = None
