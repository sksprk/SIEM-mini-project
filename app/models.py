from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from .extensions import db

# === MODEL UŻYTKOWNIKA ===
class User(UserMixin, db.Model):
    """Reprezentuje użytkownika panelu"""
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, index=True, nullable=False)
    # Przechowujemy hash hasła, nigdy nie przechowujemy jawnego tekstu
    password_hash = db.Column(db.String(256))

    def set_password(self, password):
        """
        Tworzy hash hasła przy użyciu bezpiecznego algorytmu.
        """
        passhash = generate_password_hash(password)
        self.password_hash = passhash

    def check_password(self, password):
        """
        Weryfikuje, czy podane hasło zgadza się z hashem zapisanym w bazie.
        """
        return check_password_hash(self.password_hash, password)

# === MODELE SYSTEMOWE (GOTOWE) ===
class Host(db.Model):
    """Reprezentuje monitorowany komputer/serwer"""
    __tablename__ = 'hosts'
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(15), unique=True, nullable=False)
    os_type = db.Column(db.String(20))  # WINDOWS, LINUX

    # Relacje: usunięcie hosta usunie kaskadowo jego źródła logów i alerty
    logs_sources = db.relationship('LogSource', backref='host', lazy='dynamic', cascade="all, delete-orphan")
    alerts = db.relationship('Alert', backref='host', lazy='dynamic', cascade="all, delete-orphan")

    def to_dict(self):
        """
        Konwertuje obiekt hosta na słownik (dla API)
        """
        return {
            'id': self.id,
            'hostname': self.hostname,
            'ip_address': self.ip_address,
            'os_type': self.os_type
        }

class LogSource(db.Model):
    """Śledzi stan pobierania logów dla danego hosta (do pobierania przyrostowego)"""
    __tablename__ = 'log_sources'
    id = db.Column(db.Integer, primary_key=True)
    host_id = db.Column(db.Integer, db.ForeignKey('hosts.id'), nullable=False)
    log_type = db.Column(db.String(50), default='auth') 
    # Czas ostatniego pobierania logów - aby nie pobierać duplikatów
    last_fetch = db.Column(db.DateTime)

class LogArchive(db.Model):
    """Historia pobranych plików z logami (metadane plików Parquet)"""
    __tablename__ = 'log_archives'
    id = db.Column(db.Integer, primary_key=True)
    host_id = db.Column(db.Integer, db.ForeignKey('hosts.id'), nullable=False)
    # Czas utworzenia archiwum (UTC)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))   
    # Ścieżka/nazwa pliku zapisanego na dysku
    filename = db.Column(db.String(200), nullable=False)
    record_count = db.Column(db.Integer, default=0)

class IPRegistry(db.Model):
    """Baza reputacji adresów IP (Threat Intelligence)"""
    __tablename__ = 'ip_registry'
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), unique=True, nullable=False)
    # Status reputacji: UNKNOWN (nieznany), TRUSTED (zaufany), BANNED (blokowany/krytyczny)
    status = db.Column(db.String(20), default='UNKNOWN')
    last_seen = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class Alert(db.Model):
    """Reprezentuje wykryty incydent bezpieczeństwa"""
    __tablename__ = 'alerts'
    id = db.Column(db.Integer, primary_key=True)
    host_id = db.Column(db.Integer, db.ForeignKey('hosts.id'), nullable=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    alert_type = db.Column(db.String(50))
    message = db.Column(db.Text)
    severity = db.Column(db.String(20), default='WARNING')
    source_ip = db.Column(db.String(50))
    def to_dict(self):
        """
        Serializacja alertu do formatu JSON
        """
        return {
            'id': self.id,
            'host_id': self.host_id,
            'host_name': self.host.hostname if self.host else "Unknown Host",
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'alert_type': self.alert_type,
            'message': self.message,
            'severity': self.severity,
            'source_ip': self.source_ip
        }