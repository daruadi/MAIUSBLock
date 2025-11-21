# usb_lock_app.py
# PyQt5 GUI admin + background auto-blocker for USB mass storage and MTP/WPD devices
# Password storage option A: SHA256(salt || password) in config.json
# First run requires Administrator to create the admin password.

import sys
import os
import json
import base64
import hashlib
import secrets
import threading
import time
import ctypes
from pathlib import Path

from PyQt5 import QtWidgets, QtGui, QtCore

import winreg

# win32com used to create startup shortcut
try:
    import win32com.client
except Exception:
    win32com = None

# Optional WMI watcher (works only if package 'wmi' is installed)
try:
    import wmi
except Exception:
    wmi = None

APP_NAME = "USBLock"
PROGRAMDATA = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
CONFIG_DIR = os.path.join(PROGRAMDATA, APP_NAME)
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
ENFORCE_INTERVAL = 6  # seconds

# Device class GUIDs to block (WPD/MTP/Composite)
DEVICE_CLASS_GUIDS = [
    "{EEC5AD98-8080-425F-922A-DABF3DE3F69A}",
    "{6AC27878-A6FA-4155-BA85-F98F491D4F33}",
    "{36FC9E60-C465-11CF-8056-444553540000}",
]

# ----------------
# Config & password helpers (Option A: SHA256 with salt)
# ----------------
def ensure_config():
    Path(CONFIG_DIR).mkdir(parents=True, exist_ok=True)
    if not os.path.exists(CONFIG_FILE):
        cfg = {"password_salt": None, "password_hash": None, "locked": True}
        with open(CONFIG_FILE, "w") as f:
            json.dump(cfg, f)

def load_config():
    ensure_config()
    with open(CONFIG_FILE, "r") as f:
        return json.load(f)

def save_config(cfg: dict):
    Path(CONFIG_DIR).mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def set_password_store_sha256(password: str):
    """Create random salt and store salt (base64) + sha256(salt||password) hex."""
    salt = secrets.token_bytes(16)
    h = sha256_hex(salt + password.encode("utf-8"))
    cfg = load_config()
    cfg["password_salt"] = base64.b64encode(salt).decode("ascii")
    cfg["password_hash"] = h
    save_config(cfg)

def verify_password_store_sha256(password: str) -> bool:
    cfg = load_config()
    s = cfg.get("password_salt")
    h = cfg.get("password_hash")
    if not s or not h:
        return False
    try:
        salt = base64.b64decode(s)
    except Exception:
        return False
    return secrets.compare_digest(h, sha256_hex(salt + password.encode("utf-8")))

# ----------------
# Registry operations for USBSTOR and DeviceInstall restrictions
# ----------------
def set_usbstor_start(value: int) -> bool:
    key_path = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
    try:
        with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as reg:
            with winreg.OpenKey(reg, key_path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "Start", 0, winreg.REG_DWORD, int(value))
        return True
    except Exception as e:
        print("set_usbstor_start error:", e)
        return False

def block_device_classes():
    base = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
    try:
        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, base) as key:
            winreg.SetValueEx(key, "DenyUnspecified", 0, winreg.REG_DWORD, 1)
        deny_path = base + r"\DenyDeviceClasses"
        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, deny_path) as dkey:
            for idx, guid in enumerate(DEVICE_CLASS_GUIDS, start=1):
                winreg.SetValueEx(dkey, str(idx), 0, winreg.REG_SZ, guid)
        return True
    except Exception as e:
        print("block_device_classes error:", e)
        return False

def unblock_device_classes():
    base = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
    deny_path = base + r"\DenyDeviceClasses"
    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, deny_path)
    except FileNotFoundError:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "DenyUnspecified", 0, winreg.REG_DWORD, 0)
    except FileNotFoundError:
        pass
    except Exception as e:
        print("unblock_device_classes error:", e)
    return True

# ----------------
# Enforcer thread (auto-block)
# ----------------
class Enforcer(threading.Thread):
    def __init__(self, stop_event: threading.Event):
        super().__init__(daemon=True)
        self.stop_event = stop_event
        self.wmi_thread = None

    def apply_lock(self):
        try:
            cfg = load_config()
            if cfg.get("locked", True):
                set_usbstor_start(4)       # disable USBSTOR
                block_device_classes()     # block WPD/MTP classes
            else:
                set_usbstor_start(3)       # manual (enable)
                unblock_device_classes()
        except Exception as e:
            print("apply_lock exception:", e)

    def watch_devices(self):
        # If wmi available, listen for device-change events and reapply lock quickly
        if wmi is None:
            return
        try:
            c = wmi.WMI()
            watcher = c.Win32_DeviceChangeEvent.watch_for(notification_type="Creation")
            while not self.stop_event.is_set():
                try:
                    _ = watcher(timeout_ms=5000)
                    self.apply_lock()
                except Exception:
                    # on timeout/other error, continue loop to keep watcher alive
                    time.sleep(1)
        except Exception as e:
            print("WMI watch_devices exception:", e)

    def run(self):
        # start watcher thread if possible
        if wmi is not None:
            self.wmi_thread = threading.Thread(target=self.watch_devices, daemon=True)
            self.wmi_thread.start()
        while not self.stop_event.is_set():
            try:
                self.apply_lock()
                for _ in range(int(ENFORCE_INTERVAL)):
                    if self.stop_event.is_set():
                        break
                    time.sleep(1)
            except Exception as e:
                print("Enforcer loop exception:", e)
                time.sleep(2)

# ----------------
# PyQt5 GUI admin (uses Option A password verify)
# ----------------
class AdminWindow(QtWidgets.QWidget):
    def __init__(self, stop_event: threading.Event):
        super().__init__()
        self.stop_event = stop_event
        self.setWindowTitle(f"{APP_NAME} Admin")
        self.resize(380, 260)
        layout = QtWidgets.QVBoxLayout()

        self.status_label = QtWidgets.QLabel("Status: checking...")
        layout.addWidget(self.status_label)

        btn_layout = QtWidgets.QHBoxLayout()
        self.lock_btn = QtWidgets.QPushButton("Lock Now")
        self.unlock_btn = QtWidgets.QPushButton("Unlock Now")
        btn_layout.addWidget(self.lock_btn)
        btn_layout.addWidget(self.unlock_btn)
        layout.addLayout(btn_layout)

        self.pw_btn = QtWidgets.QPushButton("Set / Change Password (Admin)")
        layout.addWidget(self.pw_btn)

        self.hide_btn = QtWidgets.QPushButton("Hide to Tray")
        layout.addWidget(self.hide_btn)

        self.log_view = QtWidgets.QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumHeight(100)
        layout.addWidget(self.log_view)

        self.setLayout(layout)

        self.lock_btn.clicked.connect(self.lock_now)
        self.unlock_btn.clicked.connect(self.unlock_now)
        self.pw_btn.clicked.connect(self.set_password_dialog)
        self.hide_btn.clicked.connect(self.hide)

        self.update_timer = QtCore.QTimer()
        self.update_timer.timeout.connect(self.update_status)
        self.update_timer.start(2000)

        self.update_status()

    def log(self, msg: str):
        t = time.strftime("%Y-%m-%d %H:%M:%S")
        self.log_view.append(f"[{t}] {msg}")

    def update_status(self):
        cfg = load_config()
        locked = cfg.get("locked", True)
        self.status_label.setText(f"Status: {'LOCKED' if locked else 'UNLOCKED'}")

    def require_password(self):
        pwd, ok = QtWidgets.QInputDialog.getText(self, "Admin Password", "Enter admin password:", QtWidgets.QLineEdit.Password)
        if not ok:
            return None
        if verify_password_store_sha256(pwd):
            return pwd
        QtWidgets.QMessageBox.warning(self, "Auth Failed", "Password incorrect")
        return None

    def lock_now(self):
        pwd = self.require_password()
        if not pwd:
            return
        cfg = load_config()
        cfg["locked"] = True
        save_config(cfg)
        set_usbstor_start(4)
        block_device_classes()
        self.log("Locked by admin")
        self.update_status()

    def unlock_now(self):
        pwd = self.require_password()
        if not pwd:
            return
        cfg = load_config()
        cfg["locked"] = False
        save_config(cfg)
        set_usbstor_start(3)
        unblock_device_classes()
        self.log("Unlocked by admin")
        self.update_status()

    def set_password_dialog(self):
        cfg = load_config()
        if cfg.get("password_hash"):
            cur_pwd, ok = QtWidgets.QInputDialog.getText(self, "Current Password", "Enter current admin password:", QtWidgets.QLineEdit.Password)
            if not ok:
                return
            if not verify_password_store_sha256(cur_pwd):
                QtWidgets.QMessageBox.warning(self, "Auth Failed", "Current password incorrect")
                return
        new_pw, ok = QtWidgets.QInputDialog.getText(self, "New Password", "Enter new admin password:", QtWidgets.QLineEdit.Password)
        if not ok:
            return
        new_pw2, ok2 = QtWidgets.QInputDialog.getText(self, "Confirm Password", "Confirm new admin password:", QtWidgets.QLineEdit.Password)
        if not ok2:
            return
        if new_pw != new_pw2:
            QtWidgets.QMessageBox.warning(self, "Mismatch", "Passwords do not match")
            return
        try:
            set_password_store_sha256(new_pw)
            QtWidgets.QMessageBox.information(self, "Saved", "Password saved successfully")
            self.log("Password changed")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Error", f"Failed to save password: {e}")

# System Tray
class TrayApp(QtWidgets.QSystemTrayIcon):
    def __init__(self, icon, window, parent=None):
        super().__init__(icon, parent)
        self.window = window
        menu = QtWidgets.QMenu()
        show_action = menu.addAction("Show Admin")
        lock_action = menu.addAction("Lock Now")
        unlock_action = menu.addAction("Unlock Now")
        quit_action = menu.addAction("Exit")
        menu.addSeparator()
        show_action.triggered.connect(self.show_admin)
        lock_action.triggered.connect(self.window.lock_now)
        unlock_action.triggered.connect(self.window.unlock_now)
        quit_action.triggered.connect(self.quit_app)
        self.setContextMenu(menu)
        self.activated.connect(self.on_activated)

    def show_admin(self):
        self.window.show()
        self.window.raise_()
        self.window.activateWindow()

    def quit_app(self):
        pwd, ok = QtWidgets.QInputDialog.getText(None, "Admin Password", "Enter admin password to exit app:", QtWidgets.QLineEdit.Password)
        if not ok:
            return
        if not verify_password_store_sha256(pwd):
            QtWidgets.QMessageBox.warning(None, "Auth Failed", "Password incorrect")
            return
        QtWidgets.QApplication.quit()

    def on_activated(self, reason):
        if reason == QtWidgets.QSystemTrayIcon.DoubleClick:
            self.show_admin()

# ----------------
# Main app
# ----------------
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def create_startup_shortcut(exe_path: str):
    if win32com is None:
        return False
    try:
        startup = os.path.join(os.environ["APPDATA"], "Microsoft\\Windows\\Start Menu\\Programs\\Startup")
        path = os.path.join(startup, f"{APP_NAME}.lnk")
        shell = win32com.client.Dispatch("WScript.Shell")
        shortcut = shell.CreateShortCut(path)
        shortcut.Targetpath = exe_path
        shortcut.WorkingDirectory = os.path.dirname(exe_path)
        shortcut.WindowStyle = 7
        shortcut.save()
        return True
    except Exception as e:
        print("create_startup_shortcut error:", e)
        return False

def main_app():
    app = QtWidgets.QApplication(sys.argv)
    stop_event = threading.Event()
    enforcer = Enforcer(stop_event)
    enforcer.start()

    window = AdminWindow(stop_event)
    icon = QtGui.QIcon()
    pix = QtGui.QPixmap(64,64)
    pix.fill(QtGui.QColor('#6ef0ff'))
    icon.addPixmap(pix)

    tray = TrayApp(icon, window)
    tray.show()

    cfg = load_config()
    if not cfg.get("password_hash"):
        # first-time setup: require admin to create password
        if not is_admin():
            QtWidgets.QMessageBox.critical(None, "Admin required", "You must run this program as Administrator for first-time setup to set the admin password.")
            sys.exit(1)
        pw1, ok1 = QtWidgets.QInputDialog.getText(None, "Set Admin Password", "Enter new admin password:", QtWidgets.QLineEdit.Password)
        if not ok1:
            QtWidgets.QMessageBox.critical(None, "Cancelled", "Initial setup cancelled. Exiting.")
            sys.exit(1)
        pw2, ok2 = QtWidgets.QInputDialog.getText(None, "Confirm", "Confirm admin password:", QtWidgets.QLineEdit.Password)
        if not ok2 or pw1 != pw2:
            QtWidgets.QMessageBox.critical(None, "Mismatch", "Passwords do not match. Exiting.")
            sys.exit(1)
        try:
            set_password_store_sha256(pw1)
            QtWidgets.QMessageBox.information(None, "Saved", "Admin password saved.")
        except Exception as e:
            QtWidgets.QMessageBox.critical(None, "Error", f"Failed to store password: {e}")
            sys.exit(1)

    try:
        exe_path = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0])
        create_startup_shortcut(exe_path)
    except Exception:
        pass

    window.hide()

    try:
        sys.exit(app.exec_())
    finally:
        stop_event.set()

if __name__ == "__main__":
    main_app()
