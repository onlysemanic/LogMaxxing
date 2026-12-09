# Denne sektion importerer bcrypt til hashing og adgangskontrol.
import bcrypt

# Denne funktion laver en bcrypt-hash af API-adgangskoden.
def hash_password(password: str) -> str:

    # Denne sektion genererer et tilfældigt salt med en arbejdsfaktor på 12.
    salt = bcrypt.gensalt(rounds=12)
    
    # Denne sektion koder adgangskoden som bytes og hasher den med saltet.
    password_hash = bcrypt.hashpw(password.encode("UTF-8"), salt)

    # Denne sektion returnerer hashen som tekst, så den kan gemmes i en fil.
    return password_hash.decode("UTF-8")

# Denne funktion kontrollerer, om adgangskoden matcher den gemte hash.
def verify_password(password: str, stored_hash: str) -> bool:
    
    # Denne funktion koder begge værdier som bytes og returnerer True ved et match.
    return bcrypt.checkpw(
        password.encode("UTF-8"),
        stored_hash.encode("UTF-8"),
    )