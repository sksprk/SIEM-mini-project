from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired

class LoginForm(FlaskForm):
    """
    Formularz logowania oparty na bibliotece Flask-WTF
    """

    # Pole tekstowe dla nazwy użytkownika z walidacją (musi być wypełnione)
    username = StringField('Użytkownik', validators=[DataRequired(message="Podaj login")])
    # Pole dla hasła - maskuje wpisywane znaki, z walidacją (musi być wypełnione)
    password = PasswordField('Hasło', validators=[DataRequired(message="Podaj hasło")])
    # Przycisk do wysłania formularza
    submit = SubmitField('Zaloguj się')