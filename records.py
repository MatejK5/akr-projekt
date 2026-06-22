import json
import os   # pouziva sa na kontrolu existencie suborov
from audit import log_security_alert
from cryptography.fernet import Fernet, InvalidToken

RECORDS_FILE = "data/records.json"
RECORDS_KEY_FILE = "data/records.key"


def get_or_create_records_key():
    if not os.path.exists(RECORDS_KEY_FILE):
        key = Fernet.generate_key()

        with open(RECORDS_KEY_FILE, "wb") as file:
            file.write(key)

        return key

    with open(RECORDS_KEY_FILE, "rb") as file:
        return file.read()


def get_records_cipher():
    return Fernet(get_or_create_records_key())


def encrypt_record_data(diagnosis, treatment):
    cipher = get_records_cipher()

    record_data = {
        "diagnosis": diagnosis,
        "treatment":treatment
    }

    json_data = json.dumps(record_data,ensure_ascii=False).encode("utf-8")
    return cipher.encrypt(json_data).decode("utf-8")

def decrypt_record_data(encrypted_data):
    cipher = get_records_cipher()
    decrypt_data = cipher.decrypt(encrypted_data.encode("utf-8"))
    return json.loads(decrypt_data.decode("utf-8"))

def load_records():
    if not os.path.exists(RECORDS_FILE):    # ak neexistuje subor program nespadne a vrati prazdny zoznam
        return []

    with open(RECORDS_FILE, "r", encoding = "utf-8") as file:
        data = json.load(file)  # nacita json data

    records = []
    needs_migration = False

    for record in data:
        encrypted_data = record.get("encrypted_data")

        if encrypted_data is not None:
            try:
                decrypted_data = decrypt_record_data(encrypted_data)
            except InvalidToken as error:
                log_security_alert(
                    "records_integrity_failed",
                    f"record_id={record.get('id')} patient={record.get('patient_username')}"
                )
                raise ValueError(
                    "Zdravotne zaznamy sa nepodarilo desifrovat alebo zlyhala kontrola integrity."
                ) from error

            decrypted_record = {
                "id": record["id"],
                "patient_username": record["patient_username"],
                "diagnosis": decrypted_data["diagnosis"],
                "treatment": decrypted_data["treatment"]
            }
            records.append(decrypted_record)
            continue

        if "diagnosis" in record and "treatment" in record:
            plaintext_record = {
                "id": record["id"],
                "patient_username": record["patient_username"],
                "diagnosis": record["diagnosis"],
                "treatment": record["treatment"]
            }
            records.append(plaintext_record)
            needs_migration = True
            continue

        log_security_alert(
            "records_invalid_format",
            f"record_id={record.get('id')} patient={record.get('patient_username')}"
        )
        raise ValueError("Subor so zdravotnymi zaznamami ma neplatny format.")

    if needs_migration:
        save_records(records)

    return records




def save_records(records):
    encrypted_records = []

    for record in records:
        encrypted_record = {
            "id":record["id"],
            "patient_username":record["patient_username"],
            "encrypted_data": encrypt_record_data(
                record["diagnosis"],
                record["treatment"]
            )
        }

        encrypted_records.append(encrypted_record)

    with open(RECORDS_FILE,"w", encoding="utf-8") as file:
        json.dump(encrypted_records, file, ensure_ascii=False, indent=4)


def generate_new_id(records):
    if len(records) == 0:       # ak nema ziadne id tak zacne od 1
        return 1

    last_id = 0

    for record in records:
        if record["id"] > last_id:
            last_id = record["id"]

    return last_id + 1


def add_records(patient_username, diagnosis, treatment):    # doktor prida zaznam(record)
    records = load_records()
    new_id = generate_new_id(records)

    new_record = {
        "id" : new_id,
        "patient_username" : patient_username,
        "diagnosis" : diagnosis,
        "treatment": treatment
    }

    records.append(new_record)
    save_records(records)

def get_all_records():  # admin chce vidiet vsetky zaznamy
    return load_records()

def get_records_for_patient(patient_username):  # pacient chce vidiet svoje zaznamy
    records = load_records()
    patient_records = []

    for record in records:
        if record["patient_username"] == patient_username: # ak zaznam patri pacientovi
            patient_records.append(record)  # ulozenie do zaznamu

    return patient_records 

def get_record_by_id(record_id):
    records = load_records()

    for record in records:
        if int(record["id"]) == int(record_id):
            return record
    
    return None 



def update_record(record_id, new_diagnosis, new_treatment):
    records = load_records()

    for record in records:
        if int(record["id"]) ==  int(record_id):
            record["diagnosis"] = new_diagnosis
            record["treatment"] = new_treatment
            save_records(records)
            return True

    return False
