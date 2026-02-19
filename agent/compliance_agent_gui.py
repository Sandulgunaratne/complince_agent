import tkinter as tk
import requests
import hmac
import hashlib
import uuid
import platform
from datetime import datetime, timezone
import threading
import time

# ========================
# CONFIG
# ========================

API_URL = "http://127.0.0.1:5000/report"   # Change to your server IP
SECRET = "12345"                          # Must match server
CHECK_INTERVAL = 300                      # 5 minutes

# ========================
# COMPLIANCE LOGIC
# ========================

def get_device_id():
    return str(uuid.getnode())

def get_windows_build():
    return platform.version().split(".")[-1]

def generate_signature(device_id, username, build, ts):
    msg = f"{device_id}|{username}|{build}|{ts}"
    return hmac.new(
        SECRET.encode(),
        msg.encode(),
        hashlib.sha256
    ).hexdigest()

def check_compliance():
    try:
        device_id = get_device_id()
        username = platform.node()
        build = get_windows_build()
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        sig = generate_signature(device_id, username, build, ts)

        payload = {
            "device_id": device_id,
            "username": username,
            "build": build,
            "ts_utc": ts,
            "sig": sig
        }

        response = requests.post(API_URL, json=payload, timeout=5)
        data = response.json()

        return data.get("compliant", False), None

    except Exception as e:
        return False, str(e)

# ========================
# UI
# ========================

class ComplianceApp:

    def __init__(self, root):
        self.root = root
        self.root.title("Company Compliance Agent")
        self.root.geometry("400x200")
        self.root.resizable(False, False)

        self.label = tk.Label(root, text="Checking compliance...",
                              font=("Arial", 16))
        self.label.pack(pady=40)

        self.status_label = tk.Label(root, text="", font=("Arial", 12))
        self.status_label.pack()

        self.start_background_check()

    def update_ui(self, compliant, error=None):
        if error:
            self.label.config(text="⚠ Cannot reach server", fg="orange")
            self.status_label.config(text=error)
        elif compliant:
            self.label.config(text="🟢 Device Compliant", fg="green")
            self.status_label.config(text="")
        else:
            self.label.config(text="🔴 Device NOT Compliant", fg="red")
            self.status_label.config(text="Update Windows to continue VPN access.")

    def background_loop(self):
        while True:
            compliant, error = check_compliance()
            self.root.after(0, self.update_ui, compliant, error)
            time.sleep(CHECK_INTERVAL)

    def start_background_check(self):
        thread = threading.Thread(target=self.background_loop, daemon=True)
        thread.start()


if __name__ == "__main__":
    root = tk.Tk()
    app = ComplianceApp(root)
    root.mainloop()
