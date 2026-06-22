import os

import customtkinter as ctk
from tkinter import messagebox

from audit import log_action, log_security_alert, verify_log_integrity
from auth import add_user, get_all_users, get_user_by_username, login, UsersIntegrityError
from records import (
    add_records,
    get_all_records,
    get_record_by_id,
    get_records_for_patient,
    update_record,
)
from roles import PATIENT

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def read_file_content(path, empty_message):
    if not os.path.exists(path):
        return "Subor neexistuje."

    with open(path, "r", encoding="utf-8") as file:
        content = file.read()

    if content.strip() == "":
        return empty_message

    return content


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("System pre zdravotnicke data")
        self.geometry("1000x700")
        self.minsize(800, 600)
        self.current_user = None
        self.show_login()

    def clear_window(self):
        for widget in self.winfo_children():
            widget.destroy()

    def show_login(self):
        self.clear_window()
        self.current_user = None

        frame = ctk.CTkFrame(self)
        frame.pack(expand=True, fill="both", padx=60, pady=60)

        ctk.CTkLabel(
            frame,
            text="System pre zdravotnicke data",
            font=ctk.CTkFont(size=28, weight="bold"),
        ).pack(pady=(20, 30))

        self.username_entry = ctk.CTkEntry(frame, placeholder_text="Username", width=320, height=40)
        self.username_entry.pack(pady=8)
        self.password_entry = ctk.CTkEntry(
            frame, placeholder_text="Heslo", show="*", width=320, height=40
        )
        self.password_entry.pack(pady=8)
        self.password_entry.bind("<Return>", lambda _: self.handle_login())

        ctk.CTkButton(frame, text="Prihlasit sa", width=320, height=40, command=self.handle_login).pack(
            pady=24
        )

    def handle_login(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()

        try:
            user = login(username, password)
        except UsersIntegrityError:
            if username == "admin":
                messagebox.showerror(
                    "Chyba",
                    "Integrita pouzivatelskych dat bola narusena.\n"
                    "Bezne prihlasenie je docasne zablokovane.\n"
                    "Pouzite recovery postup a obnovte system zo zalohy.",
                )
            else:
                messagebox.showerror(
                    "Chyba",
                    "System je docasne nedostupny z dovodu bezpecnostnej udalosti.\n"
                    "Skuste to prosim neskor alebo kontaktujte administratora.",
                )
            return

        if user is None:
            log_action(username, "unknown", "login", "failed")
            messagebox.showerror("Chyba", "Neplatne prihlasovacie udaje.")
            return

        log_action(user["username"], user["role"], "login", "success")
        self.current_user = user

        if user["role"] == "admin":
            self.show_admin()
        elif user["role"] == "doktor":
            self.show_doctor()
        elif user["role"] == "pacient":
            self.show_patient()
        else:
            log_action(user["username"], user["role"], "unknown_role", "failed")
            messagebox.showerror("Chyba", "Neznama rola.")
            self.show_login()

    def logout(self):
        if self.current_user:
            log_action(self.current_user["username"], self.current_user["role"], "logout", "success")
        self.show_login()

    def _build_header(self, title):
        header = ctk.CTkFrame(self)
        header.pack(fill="x", padx=20, pady=(20, 10))

        ctk.CTkLabel(header, text=title, font=ctk.CTkFont(size=22, weight="bold")).pack(
            side="left", padx=10
        )

        user_info = f"{self.current_user['username']} ({self.current_user['role']})"
        ctk.CTkLabel(header, text=user_info).pack(side="right", padx=10)
        ctk.CTkButton(header, text="Odhlasit sa", width=120, command=self.logout).pack(
            side="right", padx=10
        )

    def _build_text_view(self, content):
        textbox = ctk.CTkTextbox(self, wrap="word")
        textbox.pack(expand=True, fill="both", padx=20, pady=(0, 20))
        textbox.insert("1.0", content)
        textbox.configure(state="disabled")

    def show_admin(self):
        self.clear_window()
        self._build_header("Admin panel")

        buttons = ctk.CTkFrame(self)
        buttons.pack(fill="x", padx=20, pady=10)

        content_frame = ctk.CTkFrame(self)
        content_frame.pack(expand=True, fill="both", padx=20, pady=(0, 20))

        textbox = ctk.CTkTextbox(content_frame, wrap="word")
        textbox.pack(expand=True, fill="both", padx=10, pady=10)

        def set_content(text):
            textbox.configure(state="normal")
            textbox.delete("1.0", "end")
            textbox.insert("1.0", text)
            textbox.configure(state="disabled")

        def view_logs():
            content = read_file_content("logs.txt", "Logy su prazdne.")
            set_content(content)
            log_action(self.current_user["username"], self.current_user["role"], "view_logs", "success")

        def view_alerts():
            content = read_file_content(
                "security_alerts.txt", "Ziadne bezpecnostne upozornenia."
            )
            set_content(content)
            log_action(
                self.current_user["username"],
                self.current_user["role"],
                "view_security_alerts",
                "success",
            )

        def verify_integrity():
            is_valid, message = verify_log_integrity()
            set_content(message)
            if is_valid:
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "verify_log_integrity",
                    "success",
                )
            else:
                log_security_alert("logs_integrity_failed", message)

        ctk.CTkButton(buttons, text="Zobraz logy", command=view_logs).pack(side="left", padx=8)
        ctk.CTkButton(
            buttons, text="Bezpecnostne upozornenia", command=view_alerts
        ).pack(side="left", padx=8)
        ctk.CTkButton(
            buttons, text="Over integritu audit logu", command=verify_integrity
        ).pack(side="left", padx=8)

        set_content("Vyberte akciu z panela vyssie.")

    def show_doctor(self):
        self.clear_window()
        self._build_header("Doktor panel")

        notebook = ctk.CTkTabview(self)
        notebook.pack(expand=True, fill="both", padx=20, pady=(0, 20))

        tab_patients = notebook.add("Pacienti")
        tab_add_patient = notebook.add("Pridat pacienta")
        tab_add_record = notebook.add("Pridat zaznam")
        tab_edit_record = notebook.add("Upravit zaznam")

        patients_text = ctk.CTkTextbox(tab_patients, wrap="word")
        patients_text.pack(expand=True, fill="both", padx=10, pady=10)

        def load_patients():
            patients_text.configure(state="normal")
            patients_text.delete("1.0", "end")

            users = get_all_users()
            try:
                records = get_all_records()
            except ValueError:
                patients_text.insert(
                    "1.0",
                    "Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.",
                )
                patients_text.configure(state="disabled")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "view_patients",
                    "failed",
                )
                return

            found_patient = False
            lines = []

            for user in users:
                if user["role"] != PATIENT:
                    continue

                found_patient = True
                lines.append(f"Pacient: {user['username']}\n")

                patient_records = [
                    record
                    for record in records
                    if record["patient_username"] == user["username"]
                ]

                if not patient_records:
                    lines.append("  Zatial nema ziadne zdravotne zaznamy.\n")
                else:
                    for record in patient_records:
                        lines.append(f"  ID: {record['id']}\n")
                        lines.append(f"  Diagnoza: {record['diagnosis']}\n")
                        lines.append(f"  Liecba: {record['treatment']}\n")

                lines.append("\n")

            if not found_patient:
                lines.append("V systeme nie su ziadni pacienti.")

            patients_text.insert("1.0", "".join(lines))
            patients_text.configure(state="disabled")
            log_action(
                self.current_user["username"],
                self.current_user["role"],
                "view_patients",
                "success",
            )

        ctk.CTkButton(tab_patients, text="Obnovit zoznam", command=load_patients).pack(
            pady=(0, 10)
        )
        load_patients()

        add_patient_frame = ctk.CTkFrame(tab_add_patient)
        add_patient_frame.pack(expand=True, fill="both", padx=20, pady=20)

        new_username_entry = ctk.CTkEntry(
            add_patient_frame, placeholder_text="Username noveho pacienta", width=320
        )
        new_username_entry.pack(pady=8)
        new_password_entry = ctk.CTkEntry(
            add_patient_frame, placeholder_text="Heslo noveho pacienta", show="*", width=320
        )
        new_password_entry.pack(pady=8)

        def handle_add_patient():
            new_username = new_username_entry.get().strip()
            new_password = new_password_entry.get().strip()

            if new_username == "" or new_password == "":
                messagebox.showerror("Chyba", "Username aj heslo musia byt vyplnene.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "add_patient",
                    "failed",
                )
                return

            if get_user_by_username(new_username) is not None:
                messagebox.showerror("Chyba", "Pouzivatel s takym username uz existuje.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "add_patient",
                    "failed",
                )
                return

            add_user(new_username, new_password, PATIENT)
            messagebox.showinfo("Uspech", "Pacient bol uspesne pridany.")
            log_action(
                self.current_user["username"],
                self.current_user["role"],
                "add_patient",
                "success",
            )
            new_username_entry.delete(0, "end")
            new_password_entry.delete(0, "end")
            load_patients()

        ctk.CTkButton(
            add_patient_frame, text="Pridat pacienta", command=handle_add_patient
        ).pack(pady=16)

        add_record_frame = ctk.CTkFrame(tab_add_record)
        add_record_frame.pack(expand=True, fill="both", padx=20, pady=20)

        record_patient_entry = ctk.CTkEntry(
            add_record_frame, placeholder_text="Username pacienta", width=320
        )
        record_patient_entry.pack(pady=8)
        diagnosis_entry = ctk.CTkEntry(add_record_frame, placeholder_text="Diagnoza", width=320)
        diagnosis_entry.pack(pady=8)
        treatment_entry = ctk.CTkEntry(add_record_frame, placeholder_text="Liecba", width=320)
        treatment_entry.pack(pady=8)

        def handle_add_record():
            patient_username = record_patient_entry.get().strip()
            patient = get_user_by_username(patient_username)

            if patient is None:
                messagebox.showerror("Chyba", "Pouzivatel neexistuje.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "add_record",
                    "failed",
                )
                return

            if patient["role"] != PATIENT:
                messagebox.showerror("Chyba", "Zaznam je mozne pridat iba pacientovi.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "add_record",
                    "failed",
                )
                return

            diagnosis = diagnosis_entry.get().strip()
            treatment = treatment_entry.get().strip()

            if diagnosis == "" or treatment == "":
                messagebox.showerror("Chyba", "Diagnoza aj liecba musia byt vyplnene.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "add_record",
                    "failed",
                )
                return

            add_records(patient_username, diagnosis, treatment)
            messagebox.showinfo("Uspech", "Zdravotny zaznam bol uspesne pridany.")
            log_action(
                self.current_user["username"],
                self.current_user["role"],
                "add_record",
                "success",
            )
            record_patient_entry.delete(0, "end")
            diagnosis_entry.delete(0, "end")
            treatment_entry.delete(0, "end")
            load_patients()

        ctk.CTkButton(
            add_record_frame, text="Pridat zaznam", command=handle_add_record
        ).pack(pady=16)

        edit_record_frame = ctk.CTkFrame(tab_edit_record)
        edit_record_frame.pack(expand=True, fill="both", padx=20, pady=20)

        records_list_text = ctk.CTkTextbox(edit_record_frame, height=200, wrap="word")
        records_list_text.pack(fill="x", padx=10, pady=10)

        record_id_entry = ctk.CTkEntry(
            edit_record_frame, placeholder_text="ID zaznamu na upravu", width=320
        )
        record_id_entry.pack(pady=8)
        new_diagnosis_entry = ctk.CTkEntry(
            edit_record_frame, placeholder_text="Nova diagnoza", width=320
        )
        new_diagnosis_entry.pack(pady=8)
        new_treatment_entry = ctk.CTkEntry(
            edit_record_frame, placeholder_text="Nova liecba", width=320
        )
        new_treatment_entry.pack(pady=8)

        def load_records_for_edit():
            records_list_text.configure(state="normal")
            records_list_text.delete("1.0", "end")

            try:
                records = get_all_records()
            except ValueError:
                records_list_text.insert(
                    "1.0",
                    "Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.",
                )
                records_list_text.configure(state="disabled")
                return

            if not records:
                records_list_text.insert("1.0", "Ziadne zaznamy neexistuju.")
            else:
                lines = []
                for record in records:
                    lines.append(f"ID: {record['id']}\n")
                    lines.append(f"Pacient: {record['patient_username']}\n")
                    lines.append(f"Diagnoza: {record['diagnosis']}\n")
                    lines.append(f"Liecba: {record['treatment']}\n\n")
                records_list_text.insert("1.0", "".join(lines))

            records_list_text.configure(state="disabled")

        def handle_edit_record():
            try:
                record_id = int(record_id_entry.get().strip())
            except ValueError:
                messagebox.showerror("Chyba", "ID musi byt cislo.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "failed",
                )
                return

            try:
                record = get_record_by_id(record_id)
            except ValueError:
                messagebox.showerror(
                    "Chyba",
                    "Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.",
                )
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "failed",
                )
                return

            if record is None:
                messagebox.showerror("Chyba", "Zaznam s takym ID neexistuje.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "failed",
                )
                return

            patient = get_user_by_username(record["patient_username"])
            if patient is None or patient["role"] != PATIENT:
                messagebox.showerror("Chyba", "Zaznam patri neplatnemu pacientovi.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "failed",
                )
                return

            new_diagnosis = new_diagnosis_entry.get().strip()
            new_treatment = new_treatment_entry.get().strip()

            if new_diagnosis == "" or new_treatment == "":
                messagebox.showerror("Chyba", "Diagnoza aj liecba musia byt vyplnene.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "failed",
                )
                return

            try:
                updated = update_record(record_id, new_diagnosis, new_treatment)
            except ValueError:
                messagebox.showerror(
                    "Chyba",
                    "Zdravotne zaznamy sa nepodarilo nacitat. Incident bol zaznamenany.",
                )
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "failed",
                )
                return

            if updated:
                messagebox.showinfo("Uspech", "Zaznam bol uspesne upraveny.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "success",
                )
                record_id_entry.delete(0, "end")
                new_diagnosis_entry.delete(0, "end")
                new_treatment_entry.delete(0, "end")
                load_records_for_edit()
                load_patients()
            else:
                messagebox.showerror("Chyba", "Zaznam s takym ID neexistuje.")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "edit_record",
                    "failed",
                )

        ctk.CTkButton(
            edit_record_frame, text="Obnovit zoznam zaznamov", command=load_records_for_edit
        ).pack(pady=(0, 8))
        ctk.CTkButton(
            edit_record_frame, text="Ulozit upravy", command=handle_edit_record
        ).pack(pady=8)

        load_records_for_edit()

    def show_patient(self):
        self.clear_window()
        self._build_header("Pacient panel")

        content_frame = ctk.CTkFrame(self)
        content_frame.pack(expand=True, fill="both", padx=20, pady=(0, 20))

        records_text = ctk.CTkTextbox(content_frame, wrap="word")
        records_text.pack(expand=True, fill="both", padx=10, pady=10)

        def load_own_records():
            records_text.configure(state="normal")
            records_text.delete("1.0", "end")

            try:
                records = get_records_for_patient(self.current_user["username"])
            except ValueError:
                records_text.insert(
                    "1.0", "Zaznamy sa nepodarilo nacitat. Incident bol zaznamenany."
                )
                records_text.configure(state="disabled")
                log_action(
                    self.current_user["username"],
                    self.current_user["role"],
                    "view_own_records",
                    "failed",
                )
                return

            if not records:
                records_text.insert("1.0", "Nemate ziadne zdravotne zaznamy.")
            else:
                lines = []
                for index, record in enumerate(records, start=1):
                    lines.append(f"Zaznam {index}\n")
                    lines.append(f"ID: {record['id']}\n")
                    lines.append(f"Diagnoza: {record['diagnosis']}\n")
                    lines.append(f"Liecba: {record['treatment']}\n\n")
                records_text.insert("1.0", "".join(lines))

            records_text.configure(state="disabled")
            log_action(
                self.current_user["username"],
                self.current_user["role"],
                "view_own_records",
                "success",
            )

        ctk.CTkButton(content_frame, text="Obnovit zaznamy", command=load_own_records).pack(
            pady=(0, 10)
        )
        load_own_records()


def run_app():
    app = App()
    app.mainloop()
