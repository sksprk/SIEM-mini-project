import pandas as pd
from datetime import timezone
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
        
        # Wczytanie danych (To masz gotowe)
        df = DataManager.load_logs(filename)
        
        if df.empty:
            return 0 
            
        # Zabezpieczenie przed brakiem kolumn
        if 'alert_type' not in df.columns or 'source_ip' not in df.columns:
            return 0

        # Filtrowanie: Interesują nas tylko ataki
        attack_pattern = ['FAILED_LOGIN', 'INVALID_USER', 'WIN_FAILED_LOGIN']
        threats = df[df['alert_type'].isin(attack_pattern)]
        
        if threats.empty:
            return 0

        alerts_created = 0
        
        # Iteracja po zagrożeniach
        for index, row in threats.iterrows():
            ip = row['source_ip']
            user = row.get('user', 'unknown')
            log_ts = row['timestamp']
            print(f"{ip}, {user}")


            # Normalizacja strefy czasowej do UTC (dla spójności z bazą danych)
            if log_ts.tzinfo is None:
                log_ts = log_ts.replace(tzinfo=timezone.utc)
            
            # Ignorujemy lokalne
            if ip in ['LOCAL', 'LOCAL_CONSOLE', '127.0.0.1', '::1']:
                continue

            # --- LOGIKA SIEM (THREAT INTELLIGENCE) ---
            
            # Sprawdź, czy IP istnieje w rejestrze
            ip_entry = IPRegistry.query.filter_by(ip_address=ip).first()
            

            if not ip_entry:
                # Jeśli nie ma -> dodaj jako UNKNOWN
                ip_entry = IPRegistry(ip_address=ip, status='UNKNOWN', last_seen=row['timestamp'])
                db.session.add(ip_entry)
            else:
                # Jeśli jest -> zaktualizuj last_seen
                db_ts = ip_entry.last_seen

                # Upewniamy się, że oba czasy mają strefę czasową przed porównaniem
                if db_ts and db_ts.tzinfo is None:
                    db_ts = db_ts.replace(tzinfo=timezone.utc)
                if db_ts is None:
                    ip_entry.last_seen = log_ts
                else:
                    ip_entry.last_seen = max(log_ts, db_ts)

            # Ustalenie poziomu alertu i treści
            target_severity = 'WARNING'
            target_message = f"{row['alert_type']} detected from {ip} (user: {user})"

            if ip_entry.status == 'BANNED':
                target_severity = 'CRITICAL'
                target_message = f"{target_message} -- IP is BANNED"
            elif ip_entry.status == 'TRUSTED':
                continue

            # Deduplikacja alertów (czy ten konkretny incydent już istnieje)
            existing_alert = Alert.query.filter_by(
                host_id=host_id,
                source_ip=ip,
                alert_type=row['alert_type'],
                timestamp=log_ts  # Porównanie dokładnego czasu zdarzenia
            ).first()

            if existing_alert:
                continue

            # Utworzenie nowego alertu w bazie danych
            new_alert = Alert(
                host_id=host_id,
                alert_type=row['alert_type'],
                source_ip=ip,
                severity=target_severity,
                message=target_message,
                timestamp=log_ts
            )
            db.session.add(new_alert)
            alerts_created += 1

        # Zatwierdzenie zmian w bazie
        db.session.commit()
        return alerts_created