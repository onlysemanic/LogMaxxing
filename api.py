# Denne sektion importerer det nødvendige til FastAPI, filstier og SQLite.
from contextlib import closing
from pathlib import Path
import sqlite3

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import APIKeyHeader

# Denne sektion henter databasens filsti og funktionen til adgangskodekontrol.
from database import DATABASE_FILE
from hashing import verify_password

# Denne sektion opretter LogMaxxing API.
app = FastAPI(title="LogMaxxing API")

# Denne sektion definerer den HTTP-header, som Swagger UI sender adgangskoden i.
security = APIKeyHeader(
    name="LogMaxxing-Password",
    scheme_name="Password",
    auto_error=False,
)

# Denne sektion finder filen med adgangskodens hash i projektets ".config"-mappe.
hash_file = Path(__file__).resolve().parent / ".config" / "api_password.hash"

# Denne funktion kontrollerer API-adgangskoden mod den gemte bcrypt-hash.
def require_login(password: str | None = Depends(security)):

    # Denne sektion går videre med adgangskoder på 1 - 50 ASCII-tegn.
    if password and password.isascii() and len(password) <= 50:
        try:

            # Denne sektion læser hashen og giver adgang, hvis adgangskoden matcher.
            stored_hash = hash_file.read_text(encoding="UTF-8").strip()
            if verify_password(password, stored_hash):
                return
        except (OSError, ValueError):
            raise HTTPException(
                status_code=503,
                detail="API authentication is not configured correctly.",
            ) from None

    # Denne sektion svarer med 401, hvis adgangskoden mangler eller er ugyldig.
    raise HTTPException(
        status_code=401,
        detail="The password is incorrect.",
        headers={"WWW-Authenticate": "APIKey"},
    )

# Denne funktion henter loghændelserne, efter at adgangskoden er godkendt.
@app.get("/incidents", dependencies=[Depends(require_login)])
def list_incidents():

    # Denne sektion vælger felterne og sorterer hændelserne efter filnavn og linjenummer.
    query = """
        SELECT incident_time, source_file, line_number,
               username, log_code, incident_trigger
        FROM incident_logs
        ORDER BY source_file, line_number
    """

    # Denne sektion åbner logparserens database i læsetilstand og lukker den efter opslaget.
    try:
        database_uri = f"{DATABASE_FILE.as_uri()}?mode=ro"
        with closing(sqlite3.connect(database_uri, uri=True)) as database:
            database.row_factory = sqlite3.Row
            incidents = database.execute(query).fetchall()
    except sqlite3.Error as error:
        
        # Denne sektion svarer med 503, hvis opslaget i databasen fejler.
        raise HTTPException(
            status_code=503,
            detail="Database couldn't be read.",
        ) from error

    # Denne sektion omdanner hændelserne til ordbøger, som FastAPI sender som JSON.
    return [dict(incident) for incident in incidents]