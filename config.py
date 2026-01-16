import os
from pathlib import Path
from dotenv import load_dotenv

# Wczytanie zmiennych środowiskowych z pliku .env
load_dotenv()

class Config:
    # Używany do kryptograficznego podpisywania sesji i ochrony przed CSRF
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-key-bardzo-tajny')
    
    # Baza danych
    SQLALCHEMY_DATABASE_URI = os.getenv('SQLALCHEMY_DATABASE_URI', 'sqlite:///../instance/lab7.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Konfiguracja SSH 
    SSH_DEFAULT_USER = "test"
    SSH_DEFAULT_PORT = 22
    SSH_PASS = "test"

    # Folder na logi (Parquet)
    STORAGE_FOLDER = Path.cwd() / 'storage' # Domyślny folder na logi