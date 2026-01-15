import bcrypt
import os
import time
import json
import getpass
from cryptography.fernet import Fernet
from zxcvbn import zxcvbn

USER_FILE = "users.enc"
ADMIN_FILE = "admin.enc"
KEY_FILE = "secret.key"

LOCK_TIME = 900
MAX_ATTEMPTS = 3
BCRYPT_ROUNDS = 12

# -----------------------------
# Encryption Setup
# -----------------------------

def load_key():
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
    else:
        with open(KEY_FILE, "rb") as f:
            key = f.read()
    return key


fernet = Fernet(load_key())

# -----------------------------
# Storage Helpers
# -----------------------------

def load_encrypted(file):
    if not os.path.exists(file):
        return None
    with open(file, "rb") as f:
        return fernet.decrypt(f.read())


def save_encrypted(file, data):
    with open(file, "wb") as f:
        f.write(fernet.encrypt(data))

# -----------------------------
# User Storage
# -----------------------------

def load_users():
    data = load_encrypted(USER_FILE)
    return json.loads(data.decode()) if data else {}


def save_users(users):
    save_encrypted(USER_FILE, json.dumps(users).encode())

# -----------------------------
# Admin Setup / Auth
# -----------------------------

def setup_admin():
    if os.path.exists(ADMIN_FILE):
        return

    print("\n🔐 Admin setup (first run)")
    password = getpass.getpass("Create admin password: ")

    hashed = bcrypt.hashpw(
        password.encode(),
        bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    )

    save_encrypted(ADMIN_FILE, hashed)
    print("✅ Admin password set")


def admin_auth():
    data = load_encrypted(ADMIN_FILE)
    if not data:
        return False

    password = getpass.getpass("Admin password: ")
    return bcrypt.checkpw(password.encode(), data)

# -----------------------------
# Register
# -----------------------------

def register(users):
    username = input("Username: ").strip()

    if username in users:
        print("❌ Registration failed")
        return

    password = getpass.getpass("Password: ")

    if zxcvbn(password)["score"] < 3:
        print("❌ Password too weak")
        return

    hashed = bcrypt.hashpw(
        password.encode(),
        bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    ).decode()

    users[username] = {
        "password": hashed,
        "attempts": 0,
        "locked_until": 0
    }

    save_users(users)
    print("✅ Registration successful")

# -----------------------------
# Login
# -----------------------------

def login(users):
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")

    user = users.get(username)
    now = time.time()

    if not user:
        print("❌ Invalid username or password")
        return

    if user["locked_until"] > now:
        print("🔒 Account locked. Try later.")
        return

    if bcrypt.checkpw(password.encode(), user["password"].encode()):
        print("✅ Login successful")
        user["attempts"] = 0
        user["locked_until"] = 0
    else:
        user["attempts"] += 1
        print("❌ Invalid username or password")

        if user["attempts"] >= MAX_ATTEMPTS:
            user["locked_until"] = now + LOCK_TIME
            user["attempts"] = 0
            print("🔒 Account locked temporarily")

        time.sleep(2)

    save_users(users)

# -----------------------------
# Admin Unlock Menu
# -----------------------------

def admin_menu(users):
    if not admin_auth():
        print("❌ Admin authentication failed")
        return

    locked_users = [
        u for u, d in users.items()
        if d["locked_until"] > time.time()
    ]

    if not locked_users:
        print("ℹ️ No locked accounts")
        return

    print("\n🔒 Locked Accounts:")
    for u in locked_users:
        print("-", u)

    target = input("\nEnter username to unlock: ").strip()

    if target in users:
        users[target]["locked_until"] = 0
        users[target]["attempts"] = 0
        save_users(users)
        print(f"✅ {target} unlocked")
    else:
        print("❌ User not found")

# -----------------------------
# Main Menu
# -----------------------------

def main():
    setup_admin()
    users = load_users()

    while True:
        print("\n1. Register")
        print("2. Login")
        print("3. Admin Unlock")
        print("4. Exit")

        choice = input("Choose: ").strip()

        if choice == "1":
            register(users)
        elif choice == "2":
            login(users)
        elif choice == "3":
            admin_menu(users)
        elif choice == "4":
            print("Goodbye 👋")
            break
        else:
            print("❌ Invalid option")


if __name__ == "__main__":
    main()
