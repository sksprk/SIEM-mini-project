# app/blueprints/ui.py
from flask import Blueprint, render_template
from flask_login import login_required

# Definicja Blueprintu 'ui', który grupuje wszystkie trasy zwracające widoki HTML
ui_bp = Blueprint('ui', __name__)

@ui_bp.route('/')
@login_required
def index():
    """
    Główny widok aplikacji (dashboard)
    Statystyki i alerty
    """
    return render_template('index.html')

@ui_bp.route('/config')
@login_required
def config():
    """
    Widok panelu administracyjnego
    Dodawanie hostów, zarządzanie rejestrem IP
    """
    return render_template('config.html')