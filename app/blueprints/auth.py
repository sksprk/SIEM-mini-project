from flask import Blueprint, render_template, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
from app.models import User
from app.forms import LoginForm

# Definicja Blueprintu grupującego widoki związane z uwierzytelnianiem
auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """
    Obsługuje proces logowania użytkownika
    """
    if current_user.is_authenticated:
        # Przekierowanie, jeśli użytkownik ma już aktywną sesję
        return redirect(url_for('ui.config'))

    form = LoginForm()

    # Walidacja formularza przy żądaniu POST
    if form.validate_on_submit():
        # Pobieranie użytkownika z bazy danych
        user = User.query.filter_by(username=form.username.data).first()
        # Sprawdzenie czy użytkownik istnieje i czy hasło jest poprawne
        if user and user.check_password(form.password.data):
            # TAK -> Zaloguj
            login_user(user)
            flash('Zalogowano pomyślnie!', 'success')
            return redirect(url_for('ui.config'))
        else:
            # Obsługa błędnych danych logowania
            flash('Błąd logowania', 'danger')
            return redirect(url_for('auth.login'))

    # Renderowanie widoku formularza
    return render_template('login.html', form=form)

@auth_bp.route('/logout')
@login_required
def logout():
    """
    Obsługuje proces wylogowania
    """
    logout_user()
    flash('Zostałeś wylogowany.', 'info')
    return redirect(url_for('ui.index'))