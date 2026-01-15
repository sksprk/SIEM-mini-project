from flask import Blueprint, render_template, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
from app.models import User
from app.forms import LoginForm

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('ui.config'))

    form = LoginForm()

    if form.validate_on_submit():
        username = form.username.data
        # Pobieranie użytkownika z bazy danych
        user = User.query.filter_by(username=form.username.data).first()
        # Sprawdzenie czy użytkownik istnieje i czy hasło jest poprawne
        if user and user.check_password(form.password.data):
            # TAK -> Zaloguj
            login_user(user)
            flash('Zalogowano pomyślnie!', 'success')
            return redirect(url_for('ui.config'))
        else:
            flash('Błąd logowania', 'danger')
            return redirect(url_for('auth.login'))

    return render_template('login.html', form=form)

@auth_bp.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Zostałeś wylogowany.', 'info')
    return redirect(url_for('ui.index'))