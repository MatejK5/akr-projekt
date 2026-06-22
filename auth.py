import json
import os


import hashlib
import hmac
  
from backup_utils import create_users_backup
from audit import log_security_alert
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

USERS_FILE = "data/users.json"
USERS_SIG_FILE = "data/users.sig"
USERS_HMAC_KEY_FILE = "data/users.key"

PASSWORD_HASHER = PasswordHasher()

class UsersIntegrityError(Exception):
  pass



def get_or_create_users_hmac_key():
  if not os.path.exists(USERS_HMAC_KEY_FILE):
    key = os.urandom(32)

    with open(USERS_HMAC_KEY_FILE, "wb") as file:
      file.write(key)

    return key

  with open(USERS_HMAC_KEY_FILE, "rb") as file:
    return file.read()

def calculate_users_hmac():
  if not os.path.exists(USERS_FILE):
    return None

  key = get_or_create_users_hmac_key()

  with open(USERS_FILE, "rb") as file:
    users_data = file.read()

  return hmac.new(key, users_data, hashlib.sha256).hexdigest()

def save_users_signature():
  users_hmac = calculate_users_hmac()

  if users_hmac is None:
    return

  with open(USERS_SIG_FILE, "w", encoding="utf-8") as file:
    file.write(users_hmac)

def verify_users_integrity():
  if not os.path.exists(USERS_FILE):
    return True

  if not os.path.exists(USERS_SIG_FILE):
    return False
  
  current_hmac = calculate_users_hmac()

  with open(USERS_SIG_FILE, "r", encoding="utf-8") as file:
    stored_hmac = file.read().strip()

  return hmac.compare_digest(current_hmac, stored_hmac)

def load_users():
    if not os.path.exists(USERS_FILE):
        return []

    with open(USERS_FILE, "r", encoding="utf-8") as file:
        users = json.load(file)

    migrated = False

    for user in users:
        if "password" in user and "password_hash" not in user:
            user["password_hash"] = PASSWORD_HASHER.hash(user["password"])
            user.pop("password", None)
            migrated = True

    if migrated:
        save_users(users)

    return users


def save_users(users):
    with open(USERS_FILE, "w", encoding="utf-8") as file:
        json.dump(users, file, ensure_ascii=False, indent=4)
    
    save_users_signature()  # ulozi podpis
    create_users_backup()

def login(username: str, password: str):
    if not verify_users_integrity():
      log_security_alert(
        "users_integrity_failed",
        "Pouzivatelsky subor bol zmeneny mimo aplikacie."
      )
      raise UsersIntegrityError(
        "Integrita pouzivatelskych dat bola narusena."
      )
    users = load_users()

    for user in users:
        if user["username"] != username:
            continue

        password_hash = user.get("password_hash")
        if not password_hash:
            return None

        try:
            PASSWORD_HASHER.verify(password_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return None

        if PASSWORD_HASHER.check_needs_rehash(password_hash):
            user["password_hash"] = PASSWORD_HASHER.hash(password)
            save_users(users)

        return user

    return None


def get_user_by_username(username: str):
    users = load_users()

    for user in users:
        if user["username"] == username:
            return user

    return None


def get_all_users():
    return load_users()


def add_user(username: str, password: str, role: str):
    users = load_users()

    new_user = {
        "username": username,
        "role": role,
        "password_hash": PASSWORD_HASHER.hash(password),
    }
    users.append(new_user)
    save_users(users)


