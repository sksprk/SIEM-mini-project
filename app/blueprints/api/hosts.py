import time
from flask import Blueprint, jsonify, request, current_app
from datetime import timezone, datetime
import os

# import login_required w ramach dodania do enpointów API
from flask_login import login_required

from app.models import Host, LogSource, LogArchive, Alert, IPRegistry
from app.services.remote_client import RemoteClient
from app.services.win_client import WinClient
from app.services.log_collector import LogCollector
from app.services.data_manager import DataManager
from app.services.log_analyzer import LogAnalyzer
from app.extensions import db

api_bp = Blueprint("api_hosts", __name__)

# --- CRUD HOSTS (GOTOWE - ABY UI DZIAŁAŁO) ---

@api_bp.route("/hosts", methods=["GET"])
@login_required
def get_hosts():
    hosts = Host.query.all()
    return jsonify([h.to_dict() for h in hosts])

@api_bp.route("/hosts", methods=["POST"])
@login_required
def add_host():
    data = request.get_json()
    if not data: return jsonify({"error": "Brak danych"}), 400
    if Host.query.filter_by(ip_address=data.get("ip_address")).first():
        return jsonify({"error": "IP musi być unikalne"}), 409
    new_host = Host(hostname=data.get("hostname"), ip_address=data.get("ip_address"), os_type=data.get("os_type"))
    db.session.add(new_host)
    db.session.commit()
    return jsonify(new_host.to_dict()), 201

@api_bp.route("/hosts/<int:host_id>", methods=["DELETE"])
@login_required
def delete_host(host_id):
    host = Host.query.get_or_404(host_id)
    db.session.delete(host)
    db.session.commit()
    return jsonify({"message": "Usunięto hosta"}), 200

@api_bp.route("/hosts/<int:host_id>", methods=["PUT"])
@login_required
def update_host(host_id):
    host = Host.query.get_or_404(host_id)
    data = request.get_json()
    if 'hostname' in data: host.hostname = data['hostname']
    if 'ip_address' in data: host.ip_address = data['ip_address']
    if 'os_type' in data: host.os_type = data['os_type']
    db.session.commit()
    return jsonify(host.to_dict()), 200

# --- MONITORING LIVE (GOTOWE) ---

@api_bp.route("/hosts/<int:host_id>/ssh-info", methods=["GET"])
@login_required
def get_ssh_info(host_id):
    host = Host.query.get_or_404(host_id)
    ssh_user = current_app.config.get("SSH_DEFAULT_USER", "test")
    ssh_port = current_app.config.get("SSH_DEFAULT_PORT", 22)
    ssh_pass = current_app.config.get("SSH_PASS")
    try:
        with RemoteClient(host=host.ip_address, user=ssh_user, port=ssh_port, password=ssh_pass) as remote:
            ram_out, _ = remote.run("free -m | grep Mem | awk '{print $7}'")
            disk_percentage, _ = remote.run("df -h | grep '/$' | awk '{print $5}'")
            if not disk_percentage: disk_percentage, _ = remote.run("df -h | grep '/dev/sda1' | awk '{print $5}'")
            disk_total, _ = remote.run("df -h | grep '/dev/sda1' | awk '{print $2}'")
            cpu_load, _ = remote.run("uptime | awk -F'load average:' '{ print $2 }' | cut -d',' -f1")
            uptime_seconds_str, _ = remote.run("cat /proc/uptime | awk '{print $1}'")
            uptime_formatted = "N/A"
            try:
                total_seconds = float(uptime_seconds_str)
                hours = int(total_seconds // 3600)
                minutes = int((total_seconds % 3600) // 60)
                uptime_formatted = f"{hours}h {minutes}m"
            except: pass

            return jsonify({
                "free_ram_mb": ram_out.strip(), "disk_info": disk_percentage.strip(),
                "disk_total": disk_total.strip(), "cpu_load": f'{float(cpu_load.strip())*100}%', "uptime_hours": uptime_formatted
            }), 200
    except Exception as e:
        return jsonify({"error": f"Błąd połączenia: {str(e)}"}), 500

@api_bp.route("/hosts/<int:host_id>/windows-info", methods=["GET"])
@login_required
def get_windows_info(host_id):
    import psutil
    host = Host.query.get_or_404(host_id)
    if host.os_type != "WINDOWS": return jsonify({"error": "Wrong OS"}), 400
    try:
        mem = psutil.virtual_memory()
        free_ram_mb = str(round(mem.available / (1024 * 1024)))
        cpu_load = f"{psutil.cpu_percent(interval=0.1)}%"
        try:
            usage = psutil.disk_usage("C:\\")
            disk_percentage = f"{usage.percent}%"
            disk_total = f"{round(usage.total / (1024**3), 1)}GB"
        except:
            disk_percentage, disk_total = "N/A", "?"
        boot_time = datetime.fromtimestamp(psutil.boot_time())
        uptime_seconds = (datetime.now() - boot_time).total_seconds()
        hours = int(uptime_seconds // 3600)
        minutes = int((uptime_seconds % 3600) // 60)
        return jsonify({
            "free_ram_mb": free_ram_mb, "disk_info": disk_percentage,
            "disk_total": disk_total, "cpu_load": cpu_load, "uptime_hours": f"{hours}h {minutes}m"
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ===================================================================
# MIEJSCE NA TWOJĄ IMPLEMENTACJĘ (ZADANIE 2 i 3)
# ===================================================================

@api_bp.route("/hosts/<int:host_id>/logs", methods=["POST"])
@login_required
def fetch_logs(host_id):
    host = Host.query.get_or_404(host_id)
    
    # Pobieramy lub tworzymy źródło logów
    log_source = LogSource.query.filter_by(host_id=host.id).first()
    if not log_source:
        log_source = LogSource(host_id=host.id, log_type='security', last_fetch=None)
        db.session.add(log_source)
        db.session.commit()
    
    # TODO: ZADANIE 2 - INTEGRACJA POBIERANIA LOGÓW
    # Ten endpoint obecnie nic nie robi. Twoim zadaniem jest jego uzupełnienie.
    # Wzoruj się na plikach 'test_real_ssh_logs.py' oraz 'test_windows_logs.py'.
    
    # KROKI DO WYKONANIA:
    # 1. Sprawdź host.os_type (LINUX vs WINDOWS).
    # 2. Użyj odpowiedniego klienta (RemoteClient lub WinClient).
    # 3. Wywołaj LogCollector.get_linux_logs (lub windows) aby pobrać listę zdarzeń.
    # 4. WAŻNE: Zapisz pobrane logi do pliku Parquet używając DataManager.save_logs_to_parquet().
    #    Metoda ta zwróci nazwę pliku (filename).
    # 5. Zaktualizuj log_source.last_fetch na bieżący czas.
    # 6. Dodaj wpis do LogArchive (historia pobrań).
    # 7. Wywołaj LogAnalyzer.analyze_parquet(filename, host.id) aby wykryć zagrożenia.
    
    host_os = host.os_type
    if host_os == "LINUX":
        ssh_user = current_app.config.get("SSH_DEFAULT_USER", "test")
        ssh_port = current_app.config.get("SSH_DEFAULT_PORT", 22)
        ssh_pass = current_app.config.get("SSH_PASS")
        try:
            with RemoteClient(host=host.ip_address, user=ssh_user, port=ssh_port, password=ssh_pass) as remote:
                logs = LogCollector.get_linux_logs(remote, last_fetch_time=log_source.last_fetch)
        except Exception as e:
            return jsonify({"error": f"SSH error: {str(e)}"}), 500
    elif host_os == "WINDOWS":
        try:
            with WinClient() as win:
                logs = LogCollector.get_windows_logs(win, last_fetch_time=log_source.last_fetch)
        except Exception as e:
            return jsonify({"error": f"WinClient error: {str(e)}"}), 500
    else:
        return jsonify({"error": "Nieznany typ OS"}), 400
    # Zapis logów do Parquet
    filename, record_count = DataManager.save_logs_to_parquet(logs, host.id)
    if not filename:
        return jsonify({"message": "Brak nowych logów", "alerts": 0}), 200

    # Aktualizacja źródła i archiwum
    log_source.last_fetch = datetime.now(timezone.utc)
    archive = LogArchive(host_id=host.id, filename=filename, record_count=record_count)
    db.session.add(archive)
    db.session.commit()

    # Analiza i zwrot liczby alertów
    alerts = LogAnalyzer.analyze_parquet(filename, host.id)
    return jsonify({"message": "Logs processed", "alerts": alerts, "records": record_count}), 200


# TODO: ZADANIE 3 - API DLA REJESTRU IP I ALERTÓW
# Poniższe endpointy są zakomentowane. Musisz je odblokować i ewentualnie uzupełnić,
# aby Panel Admina mógł zarządzać adresami IP, a Dashboard wyświetlać alerty.

@api_bp.route("/ips", methods=["GET"])
@login_required
def get_ips():
    ips = IPRegistry.query.order_by(IPRegistry.last_seen.desc()).all()
    result = []
    for ip in ips:
        result.append({
            'id': ip.id,
            'ip_address': ip.ip_address,
            'status': ip.status,
            'last_seen': ip.last_seen.strftime('%Y-%m-%d %H:%M:%S') if ip.last_seen else None
        })
    return jsonify(result), 200

@api_bp.route("/ips", methods=["POST"])
@login_required
def add_ip():
    data = request.get_json()
    if not data or 'ip_address' not in data:
        return jsonify({"error": "Brak ip_address"}), 400
    if IPRegistry.query.filter_by(ip_address=data['ip_address']).first():
        return jsonify({"error": "IP już istnieje"}), 409
    status = data.get('status', 'UNKNOWN')
    new_ip = IPRegistry(ip_address=data['ip_address'], status=status)
    db.session.add(new_ip)
    db.session.commit()
    return jsonify({'id': new_ip.id, 'ip_address': new_ip.ip_address, 'status': new_ip.status}), 201

@api_bp.route("/ips/<int:ip_id>", methods=["PUT"])
@login_required
def update_ip(ip_id):
    ip = IPRegistry.query.get_or_404(ip_id)
    data = request.get_json()
    if not data:
        return jsonify({"error": "Brak danych"}), 400
    if 'status' in data:
        ip.status = data['status']
    db.session.commit()
    return jsonify({'id': ip.id, 'ip_address': ip.ip_address, 'status': ip.status}), 200

@api_bp.route("/ips/<int:ip_id>", methods=["DELETE"])
@login_required
def delete_ip(ip_id):
    ip = IPRegistry.query.get_or_404(ip_id)
    db.session.delete(ip)
    db.session.commit()
    return jsonify({"message": "Usunięto IP"}), 200

@api_bp.route("/alerts", methods=["GET"])
@login_required
def get_recent_alerts():
    alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(20).all()
    return jsonify([a.to_dict() for a in alerts]), 200