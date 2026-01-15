import pandas as pd
from datetime import datetime, timezone
from app.extensions import db
from app.models import Alert, IPRegistry, Host
from app.services.data_manager import DataManager

class LogAnalyzer:
    """
    Serce systemu SIEM. Analizuje pliki logów przy użyciu Pandas
    i generuje alerty w bazie danych.
    """

    @staticmethod
    def analyze_parquet(filename, host_id):
        """
        Główna funkcja analityczna.
        """
        # # Clear the entire database at the beginning
        # db.session.query(Alert).delete()
        # db.session.commit()
        
        # 1. Wczytanie danych (To masz gotowe)
        df = DataManager.load_logs(filename)
        
        if df.empty:
            return 0 
            
        # Zabezpieczenie przed brakiem kolumn
        if 'alert_type' not in df.columns or 'source_ip' not in df.columns:
            return 0

        # 2. Filtrowanie: Interesują nas tylko ataki
        attack_pattern = ['FAILED_LOGIN', 'INVALID_USER', 'WIN_FAILED_LOGIN']
        threats = df[df['alert_type'].isin(attack_pattern)]
        
        if threats.empty:
            return 0

        alerts_created = 0
        
        # 3. Iteracja po zagrożeniach
        for index, row in threats.iterrows():
            ip = row['source_ip']
            user = row.get('user', 'unknown')
            log_ts = row['timestamp']
            print(f"{ip}, {user}")
            # Sprawdzanie formatu danych, strefa czasowa
            if log_ts.tzinfo is None:
                log_ts = log_ts.replace(tzinfo=timezone.utc)
            
            # Ignorujemy lokalne
            if ip in ['LOCAL', 'LOCAL_CONSOLE', '127.0.0.1', '::1']:
                continue

            # =======================================================
            # TODO: ZADANIE 3 - LOGIKA SIEM (THREAT INTELLIGENCE)
            # =======================================================
            
            # Twoim zadaniem jest ocena powagi incydentu w oparciu o bazę IPRegistry.
            
            # 1. Sprawdź, czy adres IP (zmienna 'ip') znajduje się w tabeli IPRegistry.
            # 2. Jeśli NIE MA go w bazie -> Dodaj go ze statusem 'UNKNOWN' i obecnym czasem (last_seen).
            # 3. Jeśli JEST w bazie -> Zaktualizuj mu last_seen.
            
            # 4. Ustal poziom alertu (severity) i treść wiadomości (message):
            #    - Domyślny poziom: 'WARNING'.
            #    - Jeśli IP ma status 'BANNED' -> Zmień poziom na 'CRITICAL' i dopisz to w treści.
            #    - Jeśli IP ma status 'TRUSTED' -> Możesz pominąć alert (continue) lub ustawić 'INFO'.
            
            # 5. Stwórz obiekt Alert:
            #    new_alert = Alert(
            #        host_id=host_id,
            #        alert_type=row['alert_type'],
            #        source_ip=ip,
            #        severity=severity,  <-- To musi być dynamiczne
            #        message=message,    <-- To też
            #        timestamp=datetime.now(timezone.utc)
            #    )
            
            # 6. Dodaj do sesji (db.session.add) i zwiększ licznik alerts_created.
            
            # 1. Sprawdź, czy IP istnieje w rejestrze
            ip_entry = IPRegistry.query.filter_by(ip_address=ip).first()
            

            if not ip_entry:
                # 2. Jeśli nie ma -> dodaj jako UNKNOWN
                ip_entry = IPRegistry(ip_address=ip, status='UNKNOWN', last_seen=row['timestamp'])
                db.session.add(ip_entry)
            else:
                # 3. Jeśli jest -> zaktualizuj last_seen
                # Aktualizacja last_seen + korekcja strefa czasowa
                db_ts = ip_entry.last_seen
                if db_ts and db_ts.tzinfo is None:
                    db_ts = db_ts.replace(tzinfo=timezone.utc)
                if db_ts is None:
                    ip_entry.last_seen = log_ts
                else:
                    ip_entry.last_seen = max(log_ts, db_ts)
                # ip_entry.last_seen = max(row['timestamp'], ip_entry.last_seen)
            # 4. Ustal poziom alertu i treść
            severity = 'WARNING'
            message = f"{row['alert_type']} detected from {ip} (user: {user})"

            # USTALENIE OCZEKIWANEGO POZIOMU ALERTU
            target_severity = 'WARNING'
            target_message = f"{row['alert_type']} detected from {ip} (user: {user})"

            if ip_entry.status == 'BANNED':
                target_severity = 'CRITICAL'
                target_message = f"{target_message} -- IP is BANNED"
            elif ip_entry.status == 'TRUSTED':
                continue

            existing_alert = Alert.query.filter_by(
                host_id=host_id,
                source_ip=ip,
                alert_type=row['alert_type'],
                timestamp=log_ts  # Porównanie dokładnego czasu zdarzenia
            ).first()

            if existing_alert:
                # ZAMIAST CONTINUE: Sprawdzamy, czy trzeba zaktualizować status!
                if existing_alert.severity != target_severity:
                    print(f"DEBUG: Aktualizacja alertu {existing_alert.id} -> {target_severity}")
                    existing_alert.severity = target_severity
                    existing_alert.message = target_message
                # Jeśli severity się zgadza, nic nie robimy
                continue

            # 5. Stwórz obiekt Alert i dodaj do sesji
            new_alert = Alert(
                host_id=host_id,
                alert_type=row['alert_type'],
                source_ip=ip,
                severity=target_severity,
                message=target_message,
                timestamp=row['timestamp']
            )
            db.session.add(new_alert)
            alerts_created += 1

        # Zatwierdzenie zmian w bazie
        db.session.commit()
        return alerts_created