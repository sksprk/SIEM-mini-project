# 🛡️ Mini-SIEM (Security Information & Event Management)

**Mini-SIEM** to lekki system monitorowania bezpieczeństwa infrastruktury IT, zaprojektowany do gromadzenia logów systemowych, wykrywania incydentów oraz zarządzania reputacją adresów IP w czasie rzeczywistym.

System działa w architekturze Klient-Serwer, wykorzystując **Python (Flask)** jako backend oraz **Vanilla JS/Bootstrap 5** jako frontend. Kluczowym wyróżnikiem projektu jest podejście "Forensics-First" – składowanie surowych logów w formacie **Parquet** przed ich analizą.

---

## 🚀 Główne Funkcjonalności

### 1. Monitoring Hostów (Asset Management)
* Obsługa systemów **Linux** (przez SSH) oraz **Windows** (przez PowerShell/WMI).
* Rejestr maszyn z podglądem ich statusu (Health Check).

### 2. Kolekcjonowanie Logów (ETL & Forensics)
* **Pobieranie przyrostowe (Incremental Fetch):** System pamięta, kiedy ostatnio pobierał logi, aby nie duplikować danych.
* **Linux:** Analiza `journalctl` i parsowanie nieudanych logowań SSH (Regex).
* **Windows:** Analiza `Event Viewer` (Event ID 4625 - Failed Logon) przy użyciu XML parsing.
* **Storage:** Surowe logi są archiwizowane w wydajnym formacie kolumnowym **Apache Parquet**, co umożliwia późniejszą analizę śledczą.

### 3. Silnik Analityczny (Threat Intelligence)
* **Analiza:** Przetwarzanie logów przy użyciu biblioteki **Pandas**.
* **Reputacja IP (IoC):** Automatyczna korelacja adresów IP atakujących z lokalną bazą wiedzy:
    * 🟢 `TRUSTED` – Ignorowanie alertów.
    * 🔴 `BANNED` – Generowanie alertów o poziomie **CRITICAL**.
    * ⚪ `UNKNOWN` – Rejestracja nowego IP do obserwacji.
* Wykrywanie ataków typu Brute-Force oraz prób logowania na nieistniejących użytkowników.

### 4. Bezpieczeństwo Systemu (Self-Protection)
* Panel administracyjny zabezpieczony logowaniem.
* Hasła przechowywane w formie zahashowanej.
* Zabezpieczenie API (wymagana autentykacja).

---

## 🛠️ Stack Technologiczny

### Backend
* **Język:** Python 3.10+
* **Framework:** Flask
* **Baza Danych (Metadane):** SQLite (SQLAlchemy)
* **Analiza Danych:** Pandas, PyArrow (Parquet)
* **Komunikacja zdalna:** Paramiko (SSH), Subprocess (PowerShell)

### Frontend
* **UI Framework:** Bootstrap 5
* **Logika:** Vanilla JavaScript (Fetch API, DOM Manipulation)
* **Szablony:** Jinja2

---

## ⚙️ Instalacja i Uruchomienie

### Wymagania wstępne
* Python 3.8 lub nowszy
* Dostęp do maszyn, które mają być monitorowane (SSH dla Linux, dostęp sieciowy dla Windows)

### 1. Klonowanie i środowisko
```bash
# Sklonuj repozytorium
git clone https://github.com/borysjb/script-projekt.git
cd script-projekt

# Utwórz środowisko wirtualne
python -m venv .venv

# Aktywuj środowisko
# Windows:
.venv\Scripts\activate
# Linux/MacOS:
source .venv/bin/activate
```
### 2. Instalacja zależności
```bash
# Zainstaluj wymagane moduły
pip install -r requirements.txt
```
### 3. Konfiguracja
Dostosuj względem swoich wymaganych ustawień zawartość pliku config.py.

### 4. Inicjalizacja Bazy Danych
Przed pierwszym uruchomieniem należy utworzyć strukturę bazy danych i użytkownika administracyjnego.

```bash
flask shell
```
Wewnątrz powłoki Flask wykonaj utwórz użytkownika (przykład poniżej):
```bash
>>> from app.extensions import db
>>> from app.models import User
>>> db.create_all()
>>> admin = User(username='admin')
>>> admin.set_password('admin123') # Zmień na silne hasło!
>>> db.session.add(admin)
>>> db.session.commit()
>>> exit()
```
### 5. Start aplikacji
```bash
flask run
```
Aplikacja będzie dostępna pod adresem: `http://127.0.0.1:5000`

---

## 📖 Instrukcja Użytkowania

1.  **Logowanie:** Zaloguj się danymi utworzonymi w kroku instalacji.
2.  **Konfiguracja Hostów:** Przejdź do zakładki "Konfiguracja" (`/config`).
    * Dodaj nowy host (podaj IP, typ systemu i nazwę).
    * *Uwaga:* Dla hostów Linux system domyślnie używa danych logowania zdefiniowanych w `config.py` lub kluczy SSH.
3.  **Pobieranie Logów i statusu urządzenia:**
    * Sprawdź osiągalność urządzenia poprzez użycie przycisku "Status"
    * Kliknij "Pobierz Logi" na Dashboardzie, aby uruchomić proces ETL (Pobranie -> Zapis Parquet -> Analiza -> Alert).
4.  **Analiza Incydentów:**
    * Na głównym Dashboardzie zobaczysz tabelę z alertami.
    * Adresy IP oznaczone jako `UNKNOWN` możesz ręcznie zmienić na `BANNED` w panelu konfiguracyjnym, aby przyszłe ataki z tych adresów były oznaczane jako krytyczne.

---

## 📂 Struktura Projektu

* `/app` - Główny kod aplikacji.
    * `/blueprints` - Endpointy (Auth, API, UI).
    * `/services` - Logika biznesowa (LogCollector, LogAnalyzer, DataManager).
    * `/models.py` - Modele bazy danych.
* `/storage` - Tutaj zapisywane są pliki `.parquet` z surowymi logami.
* `/instance` - Tutaj znajduje się baza danych SQLite (`lab7.db`).

---

## ⚖️ Licencja
MIT License

Copyright (c) 2026 Szymon Kasperek, Borys Jarnot-Bałuszek

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

---