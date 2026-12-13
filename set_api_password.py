# Denne sektion importerer det nødvendige til skjult indtastning, hashing, filstier og filrettigheder.
from getpass import getpass
from hashing import hash_password
from pathlib import Path
import os

# Denne sektion angiver, hvor API-adgangskodens hash skal gemmes.
hash_file = Path(__file__).resolve().parent / ".config" / "api_password.hash"

# Denne sektion beder om adgangskoden uden at vise den i terminalen. Scriptet stopper, hvis adgangskoden ikke består af 1 - 50 ASCII-tegn.
password = getpass("Choose a password for the API: ")
if not password.isascii() or not 1 <= len(password) <= 50:
    raise SystemExit("Choose up to 50 letters, numbers or symbols.")

# Denne sektion laver en bcrypt-hash af adgangskoden.
password_hash = hash_password(password)

# Denne sektion fjerner adgang for gruppe og andre på filer og mapper, som scriptet opretter, og opretter ".config", hvis mappen mangler.
os.umask(0o077) # Dette er en Linux-kommando.
hash_file.parent.mkdir(parents=True, exist_ok=True)

# Denne sektion gemmer hashen i en ny fil. Tilstanden "x" forhindrer overskrivning, hvis filen allerede findes.
with hash_file.open("x", encoding="UTF-8") as file:
    file.write(password_hash)