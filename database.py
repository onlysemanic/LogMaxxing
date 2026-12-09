# Denne sektion importerer det nødvendige til SQLite og filstier.
import sqlite3
from pathlib import Path

# Denne sektion placerer "logmaxxing.db" ved siden af "database.py".
DATABASE_FILE = Path(__file__).resolve().with_name("logmaxxing.db")

# Denne funktion åbner databasen og gør tabellen klar til brug.
def open_database():

    # Denne sektion forbinder til SQLite og opretter databasefilen efter behov.
    database = sqlite3.connect(DATABASE_FILE)

    # Denne sektion opretter tabellen "incident_logs", hvis den mangler. Filnavn og linjenummer udgør tilsammen primærnøglen for hver række.
    database.execute("""
        CREATE TABLE IF NOT EXISTS incident_logs (
            incident_time TEXT,
            source_file TEXT NOT NULL,
            line_number INTEGER NOT NULL,
            username TEXT,
            log_code TEXT NOT NULL,
            incident_trigger TEXT,
            PRIMARY KEY (source_file, line_number)
        )
    """)

    # Denne sektion returnerer den åbne forbindelse til den kode, som kaldte funktionen.
    return database