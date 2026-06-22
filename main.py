import os
from audit import log_action, log_security_alert, verify_log_integrity
from auth import add_user, login, get_user_by_username, get_all_users, UsersIntegrityError
from roles import ADMIN, DOCTOR, PATIENT
from records import add_records, get_all_records, get_records_for_patient, update_record, get_record_by_id


def admin_menu(username,role):
    while True:
        print("\n--- ADMIN MENU ---")
        print("1. Zobraz logy")
        print("2. Zobraz bezpecnostne upozornenia")
        print("3. Over integritu audit logu")
        print("4. Odhlasit sa")

        choice = input("Vyber moznost: ")

        match choice:
            case "1":
                print("\n--- AUDIT LOGY ---")
                
                if not os.path.exists("logs.txt"):
                    print("Log subor neexistuje.")
                else:
                    with open("logs.txt", "r", encoding="utf-8") as file:
                        content = file.read()

                        if content.strip() == "":
                            print("Logy su prazdne.")
                        else:
                            print(content)
                
                log_action(username, role, "view_logs", "success")
            case "2":
                print("\n--- BEZPECNOSTNE UPOZORNENIA ---")
                
                if not os.path.exists("security_alerts.txt"):
                    print("Subor s bezpecnostnymi upozorneniami neexistuje.")
                else:
                    with open("security_alerts.txt", "r", encoding="utf-8") as file:
                        content = file.read()

                        if content.strip() == "":
                            print("Ziadne bezpecnostne upozornenia.")
                        else:
                            print(content)
                
                log_action(username, role, "view_security_alerts", "success")
            case "3":
                print("\n--- KONTROLA INTEGRITY AUDIT LOGU ---")

                is_valid, message = verify_log_integrity()
                print(message)

                if is_valid:
                    log_action(username, role, "verify_log_integrity", "success")
                else:
                    log_security_alert("logs_integrity_failed", message)
            case "4":
                print("Odhlasujem admina...")
                log_action(username,role, "logout", "success")
                break

            case _:
                print("Neplatna moznost.")
                log_action(username,role, "invalid_admin_choice", "failed")

def doktor_menu(username,role):
    while True:
        print("\n--- DOCTOR MENU ---")
        print("1. Zobraz pacientov")
        print("2. Pridaj pacienta")
        print("3. Pridaj zdravotny zaznam")
        print("4. Uprav zdravotny zaznam")
        print("5. Odhlasit sa")

        choice = input("Vyber moznost: ")

        match choice:
            case "1":
                print("\n--- ZOZNAM PACIENTOV SO ZAZNAMAMI ---")
                users = get_all_users()
                
                try:
                    records = get_all_records()
                except ValueError:
                    print("Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.")
                    log_action(username, role,"view_patients", "failed")
                    continue

                found_patient = False

                for user in users:
                    if user["role"] == PATIENT:
                        found_patient = True
                        print(f"\nPacient: {user['username']}")

                        patient_records = []

                        for record in records:
                            if record["patient_username"] == user["username"]:
                                patient_records.append(record)
                            
                        if len(patient_records) == 0:
                            print("Zatial nema ziadne zdravotne zaznamy.")
                        else:
                            for record in patient_records:
                                print(f"ID: {record['id']}")
                                print(f"Diagnoza: {record['diagnosis']}")
                                print(f"Liecba: {record['treatment']}")
                                print()
                if not found_patient:
                        print("V systeme nie su ziadni pacienti.")

                log_action(username, role, "view_patients", "success")
            case "2":
                new_username = input("Zadaj username noveho pacienta: ").strip()
                new_password = input("Zadaj heslo noveho pacienta: ").strip()

                if new_username == "" or new_password == "":
                    print("Username aj heslo musia byt vyplnene.")
                    log_action(username,role, "add_patient", "failed")
                elif get_user_by_username(new_username) is not None:
                    print("Pouzivatel s takym username uz existuje.")
                    log_action(username,role,"add_patient","failed")
                else:
                    add_user(new_username,new_password,PATIENT)
                    print("Pacient bol uspesne pridany.")
                    log_action(username,role, "add_patient","success")
            case "3":
                patient_username = input("Zadaj username pacienta: ")
                patient = get_user_by_username(patient_username)

                if patient is None:
                    print("Pouzivatel neexistuje.")
                    log_action(username,role, "add_record", "failed")
                elif patient["role"] != PATIENT:
                    print("Zaznam je mozne pridat iba pacientovi.")
                    log_action(username, role, "add_record", "failed")
                else:
                    diagnosis = input("Zadaj diagnozu: ").strip()
                    treatment = input("Zadaj liecbu: ").strip()

                    if diagnosis == "" or treatment == "":
                        print("Diagnoza aj liecba musia byt vyplnene.")
                        log_action(username,role,"add_record","failed")
                    else:
                        add_records(patient_username,diagnosis, treatment)
                        print("Zdravotny zaznam bol uspesne pridany.")
                        log_action(username,role,"add_record","success")
            case "4":
                print("\n--- UPRAVA ZDRAVOTNEHO ZAZNAMU ---")

                try:
                    records = get_all_records()
                except ValueError:
                    print("Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.")
                    log_action(username, role, "edit_record", "failed")
                    continue

                if len(records) == 0:
                    print("Ziadne zaznamy neexistuju.")
                    log_action(username,role, "edit_record", "failed")
                else:
                    for record in records:
                        print(f"\nID: {record['id']}")
                        print(f"Pacient: {record['patient_username']}")
                        print(f"Diagnoza: {record['diagnosis']}")
                        print(f"Liecba: {record['treatment']}")

                    try:
                        record_id = int(input("\nZadaj ID zaznamu, ktory chces upravit: "))
                    except ValueError:
                        print("ID musi byt cislo.")
                        log_action(username, role, "edit_record", "failed")
                        continue
                    try:
                        record = get_record_by_id(record_id)
                    except ValueError:
                        print("Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.")
                        log_action(username, role, "edit_record", "failed")
                        continue

                    if record is None:
                        print("Zaznam s takym ID neexistuje.")
                        log_action(username, role, "edit_record", "failed")
                    else:
                        patient = get_user_by_username(record["patient_username"])

                        if patient is None or patient["role"] != PATIENT:
                            print("Zaznam patri neplatnemu pacientovi.")
                            log_action(username,role,"edit_record","failed")
                        else:
                            new_diagnosis = input("Zadaj novu diagnozu: ").strip()
                            new_treatment = input("Zadaj novu liecbu: ").strip()

                            if new_diagnosis == "" or new_treatment == "":
                                print("Diagnoza aj liecba musia byt vyplnene.")
                                log_action(username,role,"edit_record","failed")
                            else:
                                try:
                                    updated = update_record(record_id,new_diagnosis, new_treatment)
                                except ValueError:
                                    print("Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.")
                                    log_action(username, role, "edit_record", "failed")
                                    continue

                                if updated:
                                    print("Zaznam bol uspesne upraveny.")
                                    log_action(username,role,"edit_record","success")
                                else:
                                    print("Zaznam s takym ID neexistuje.")
                                    log_action(username,role,"edit_record","failed")
                   
            case "5":
                print("Odhlasujem doktora...")
                log_action(username,role, "logout", "success")
                break
            case _:
                print("Neplatna moznost.")
                log_action(username,role, "invalid_doctor_choice", "failed")

def pacient_menu(username,role):
    while True:
        print("\n--- PATIENT MENU ---")
        print("1. Zobraz moje zaznamy")
        print("2. Odhlasit sa")

        choice = input("Vyber moznost: ")

        match choice:
            case "1":
                print("\n--- MOJE ZAZNAMY ---")
                try:
                    records = get_records_for_patient(username)
                except ValueError:
                    print("Zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.")
                    log_action(username, role, "view_own_records", "failed")
                    continue

                if len(records) == 0:
                    print("Nemate ziadne zdravotne zaznamy.")
                else:
                    for index,record in enumerate(records,start=1):
                        print(f"\nZaznam {index}")
                        print(f"ID: {record['id']}")
                        print(f"Diagnoza: {record['diagnosis']}")
                        print(f"Liecba: {record['treatment']}")

                log_action(username,role, "view_own_records", "success")
            case "2":
                print("Odhlasujem pacienta...")
                log_action(username,role, "logout", "success")
                break
            case _:
                print("Neplatna moznost.")
                log_action(username,role, "invalid_patient_choice", "failed")




def main():
    print("== System pre zdravotnicke data ===")

    username = input("Zadajte username: ")
    password = input("Zadaj password: ")

    try:
        user = login(username,password)
    except UsersIntegrityError:
        if username == "admin":
            print("Integrita pouzivatelskych dat bola narusena.")
            print("Bezne prihlasenie je docasne zablokovane.")
            print("Pouzite recovery postup a obnovte system zo zalohy.")
        else:
            print("System je docasne nedostupny z dovodu bezpecnostnej udalosti.")
            print("Skuste to prosim neskor alebo kontaktujte administratora.")
        return
    
    if user is None:
        print("Neplatne prihlasovacie udaje.")
        log_action(username, "unknown", "login", "failed")
        return


   

    print(f"\nPrihlasenie uspesne. \nPouzivatel: {user['username']}")
    print(f"Rola: {user['role']}")
    log_action(user["username"], user["role"], "login", "success")



    role = user["role"]

    match role:
        case "admin":
            admin_menu(user["username"],user["role"])
        case "doktor":
            doktor_menu(user["username"],user["role"])
        case "pacient":
            pacient_menu(user["username"],user["role"])
        case _:
            print("Neznama rola")
            log_action(user["username"], user["role"], "unknown_role", "failed")





def cli_main():
    main()


if __name__ == "__main__":
    from gui import run_app

    run_app()