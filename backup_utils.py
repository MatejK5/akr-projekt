import os
import shutil
from datetime import datetime

MAX_BACKUPS = 5

USERS_FILE = "data/users.json"
USERS_SIG_FILE = "data/users.sig"
BACKUP_ROOT = "backups/users"

def create_users_backup():
    if not os.path.exists(USERS_FILE):
        return

    if not os.path.exists(USERS_SIG_FILE):
        return

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    backup_dir = os.path.join(BACKUP_ROOT, timestamp)

    os.makedirs(backup_dir, exist_ok=True)

    shutil.copy2(USERS_FILE, os.path.join(backup_dir, "users.json"))
    shutil.copy2(USERS_SIG_FILE, os.path.join(backup_dir, "users.sig"))

    backup_dirs = [
        os.path.join(BACKUP_ROOT, name)
        for name in os.listdir(BACKUP_ROOT)
        if os.path.isdir(os.path.join(BACKUP_ROOT,name))
    ]

    backup_dirs.sort()

    if len(backup_dirs) > MAX_BACKUPS:
        old_backups = backup_dirs[:-MAX_BACKUPS]

        for old_backup in old_backups:
            shutil.rmtree(old_backup)
