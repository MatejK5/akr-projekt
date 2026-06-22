import os
import shutil

USERS_FILE = "data/users.json"
USERS_SIG_FILE = "data/users.sig"
BACKUP_ROOT = "backups/users"


def restore_latest_users_backup():
      if not os.path.exists(BACKUP_ROOT):
          print("Priecinok so zalohami neexistuje.")
          return

      backup_dirs = [
          os.path.join(BACKUP_ROOT, name)
          for name in os.listdir(BACKUP_ROOT)
          if os.path.isdir(os.path.join(BACKUP_ROOT, name))
      ]

      if len(backup_dirs) == 0:
          print("Nie su dostupne ziadne zalohy.")
          return

      latest_backup = max(backup_dirs)

      backup_users_file = os.path.join(latest_backup, "users.json")
      backup_users_sig_file = os.path.join(latest_backup, "users.sig")

      if not os.path.exists(backup_users_file) or not os.path.exists(backup_users_sig_file):
          print("Posledna zaloha je neuplna.")
          return

      shutil.copy2(backup_users_file, USERS_FILE)
      shutil.copy2(backup_users_sig_file, USERS_SIG_FILE)

      print(f"Obnova bola uspesna z: {latest_backup}")


if __name__ == "__main__":
      print("1. Obnovit poslednu zalohu users")

      choice = input("Vyber moznost: ").strip()

      if choice == "1":
          restore_latest_users_backup()
      else:
          print("Neplatna moznost.")