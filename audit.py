from datetime import datetime
import hashlib
import hmac
import os
from base64 import urlsafe_b64encode

LOG_FILE = "logs.txt"
SECURITY_ALERTS_FILE = "security_alerts.txt"
LOG_HMAC_KEY_FILE = "data/logs.key"





def get_or_create_log_hmac_key():
    if not os.path.exists(LOG_HMAC_KEY_FILE):
        random_key = os.urandom(32)
        encoded_key = urlsafe_b64encode(random_key)

        with open(LOG_HMAC_KEY_FILE, "wb") as file:
            file.write(encoded_key)
        
        return encoded_key
    
    with open(LOG_HMAC_KEY_FILE, "rb") as file:
        return file.read()

def calculate_log_hmac(message, previous_hmac):
    key = get_or_create_log_hmac_key()

    hmac_input = f"{previous_hmac}|{message}".encode("utf-8")
    return hmac.new(key, hmac_input, hashlib.sha256).hexdigest()

def get_last_log_hmac():
    if not os.path.exists(LOG_FILE):
        return "START"

    with open(LOG_FILE,"r",encoding="utf-8") as file:
        lines = file.readlines()
    
    for line in reversed(lines):
        line = line.strip()

        if " | hmac=" in line:
            return line.split(" | hmac=")[-1]

    return "START"

def verify_log_integrity():
    if not os.path.exists(LOG_FILE):
        return True, "Log subor neexistuje."

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        lines = file.readlines()

    previous_hmac = "START"

    for line_number,line in enumerate(lines, start=1):
        line = line.strip()

        if " | prev_hmac=" not in line or " | hmac=" not in line:
            continue

        message_part, hmac_part = line.rsplit(" | hmac=", 1)
        base_message, stored_prev_hmac = message_part.rsplit(" | prev_hmac=", 1)
        stored_hmac = hmac_part.strip()

        if stored_prev_hmac != previous_hmac:
            return False , f"Porusena HMAC retaz na riadku {line_number}."

        expected_hmac = calculate_log_hmac(base_message , previous_hmac)

        if stored_hmac != expected_hmac:
            return False, f"Neplatny HMAC na riadku {line_number}."

        previous_hmac = stored_hmac

    return True, "Integrita audit logu je v poriadku."


def log_action(username,role,action,result):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    message = f"[{timestamp}] user={username} | role={role} | action={action} | result={result}"
    previous_hmac = get_last_log_hmac()
    current_hmac = calculate_log_hmac(message, previous_hmac)

    log_line = f"{message} | prev_hmac={previous_hmac} | hmac={current_hmac}\n"

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(log_line)

def log_security_alert(alert_type,detail):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    alert_line = f"[{timestamp}] ALERT | type={alert_type} | detail={detail}\n"

    with open(SECURITY_ALERTS_FILE, "a", encoding="utf-8") as file:
        file.write(alert_line)


