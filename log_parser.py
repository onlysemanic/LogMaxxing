# Denne sektion importerer det nødvendige til SQLite, tidsstempler og filstier.
from database import open_database
from datetime import datetime
from pathlib import Path

# Denne sektion finder "logs" ved siden af "log_parser.py".
logs_folder = Path(__file__).resolve().with_name("logs")

# Denne sektion springer kørslen over, hvis "logs" er låst.
if not logs_folder.is_mount():
    print("The folder 'logs' is locked. Skipping this run.")
    raise SystemExit(0)

# Denne sektion finder og sorterer .txt-filerne i "logs".
log_files = sorted(file for file in logs_folder.glob("*.txt") if file.is_file())

# Denne sektion angiver, hvad der udløser et flag for hver logtype.
rules = {
    "apache_access_log": [
        {
            "status_code": "403",
            "trigger": "APACHE_ACCESS_DENIED",
        },
        {
            "status_code": "404",
            "trigger": "APACHE_NOT_FOUND",
        },
    ],
    "apache_error_log": [
        {
            "contains": [":error]"],
            "trigger": "APACHE_ERROR",
        },
        {
            "contains": [":warn]"],
            "trigger": "APACHE_WARNING",
        },
    ],
    "debian_auth_log": [
        {
            "contains": [" sshd[", "]: Failed password for "],
            "log_code": "SSH_LOGIN_FAILED",
            "trigger": "AUTHENTICATION_FAILED",
        },
    ],
}

# Denne sektion angiver det forventede tidsstempelformat for hver logtype.
timestamp_formats = {
    "apache_access_log": "%d/%b/%Y:%H:%M:%S %z",
    "apache_error_log": "%b %d %H:%M:%S.%f %Y",
    "debian_auth_log": "%Y %b %d %H:%M:%S",
}

# Denne funktion læser tidsstemplet og giver det formatet DD.MM.ÅÅÅÅ HH:MM:SS.
def read_timestamp(line, log_type):

    # Denne sektion bruger 2026 som årstal for Debian Auth.
    if log_type == "debian_auth_log":
        text = "2026 " + " ".join(line.split()[:3])
    else:
        
        # Denne sektion læser Apache-tidsstemplet fra de første kantede parenteser.
        _, _, rest = line.partition("[")
        text, _, _ = rest.partition("]")

        # Denne sektion fjerner ugedagen fra Apache Error-tidsstemplet.
        if log_type == "apache_error_log":
            _, _, text = text.partition(" ")

    # Denne sektion returnerer None ved et ugyldigt tidsstempel.
    try:
        timestamp = datetime.strptime(text, timestamp_formats[log_type])
    except ValueError:
        return None

    return timestamp.strftime("%d.%m.%Y %H:%M:%S")

# Denne funktion genkender logtypen ud fra linjens format.
def detect_log_type(line):
    header, bracket, _ = line.partition("[")
    if bracket and len(header.split()) == 3:
        return "apache_access_log"

    if line.startswith("[") and "] [" in line:
        return "apache_error_log"

    fields = line.split()
    if len(fields) >= 4:
        month, day, time = fields[:3]
        if len(month) == 3 and month.isalpha() and day.isdigit() and ":" in time:
            return "debian_auth_log"

    return None

# Denne liste samler hændelserne, før de gemmes i SQLite.
parsed_logs = []

# Denne sektion starter tællerne og henter reglerne for Apache Access.
apache_access_flag_count = 0
apache_access_count = 0
apache_access_log_rules = rules["apache_access_log"]

# Denne sektion starter tællerne og henter reglerne for Apache Error.
apache_error_flag_count = 0
apache_error_count = 0
apache_error_log_rules = rules["apache_error_log"]

# Denne sektion starter tællerne og henter reglen for Debian Auth.
debian_auth_count = 0
failed_ssh_flag_count = 0
debian_auth_log_rule = rules["debian_auth_log"][0]

# Denne sektion åbner hver .txt-fil med UTF-8.
for log_file in log_files:
    with log_file.open(encoding="UTF-8") as logfile:

        # Denne sektion bevarer linjenumrene og springer tomme linjer over.
        for line_number, line in enumerate(logfile, start=1):
            line = line.strip()
            if not line:
                continue

            # Denne sektion finder logtypen. Ukendte formater springes over.
            log_type = detect_log_type(line)

            # Denne sektion behandler linjer i Apache Access-format.
            if log_type == "apache_access_log":
                apache_access_log = log_file

                # Denne sektion finder brugerfelterne og afgrænser HTTP-forespørgslen.
                header, _, rest = line.partition("[")
                _, closing_bracket, details = rest.partition("]")
                user_fields = header.split()
                request_parts = details.split('"', 2)

                # Denne sektion melder en fejl og springer linjen over ved ugyldigt format.
                if not closing_bracket or len(user_fields) != 3 or len(request_parts) != 3:
                    print(f"{apache_access_log.name}, line {line_number}: Invalid log format.")
                    continue

                # Denne sektion læser statuskoden lige efter HTTP-forespørgslen.
                fields = request_parts[2].split()
                status_code = fields[0] if fields else ""

                # Denne sektion kræver, at statuskoden består af tre cifre. - Ikke nødvendig, men er forklarbar.
                if len(status_code) != 3 or not status_code.isdecimal():
                    print(f"{apache_access_log.name}, line {line_number}: Invalid HTTP status code.")
                    continue

                # Denne sektion henter et eventuelt brugernavn og danner logkoden.
                username = user_fields[2] if user_fields[2] != "-" else None
                log_code = f"HTTP_{status_code}"
                trigger = None

                # Denne sektion sætter og tæller flaget ved første match på statuskoden.
                for rule in apache_access_log_rules:
                    if status_code == rule["status_code"]:
                        trigger = rule["trigger"]
                        apache_access_flag_count += 1
                        break

                # Denne sektion tilføjer hændelsen til listen og tæller den med.
                parsed_logs.append({
                    "source_file": apache_access_log.name,
                    "line_number": line_number,
                    "timestamp": read_timestamp(line, "apache_access_log"),
                    "username": username,
                    "log_code": log_code,
                    "trigger": trigger,
                })
                apache_access_count += 1

            # Denne sektion behandler linjer i Apache Error-format.
            elif log_type == "apache_error_log":
                apache_error_log = log_file

                # Denne sektion melder en fejl og springer linjen over ved ugyldigt format.
                parts = line.split("] ", 2)
                if len(parts) != 3 or not parts[1].startswith("["):
                    print(f"{apache_error_log.name}, line {line_number}: Invalid log format.")
                    continue

                # Denne sektion henter logkoden og gør feltet klar til regelkontrollen.
                log_code = parts[1][1:]
                log_code_field = parts[1] + "]"
                username = None
                trigger = None

                # Denne sektion sætter og tæller flaget ved første match i logkodefeltet.
                for rule in apache_error_log_rules:
                    if all(text in log_code_field for text in rule["contains"]):
                        trigger = rule["trigger"]
                        apache_error_flag_count += 1
                        break

                # Denne sektion føjer hændelsen til listen og tæller den med.
                parsed_logs.append({
                    "source_file": apache_error_log.name,
                    "line_number": line_number,
                    "timestamp": read_timestamp(line, "apache_error_log"),
                    "username": username,
                    "log_code": log_code,
                    "trigger": trigger,
                })
                apache_error_count += 1

            # Denne sektion behandler linjer i Debian Auth-format.
            elif log_type == "debian_auth_log":
                debian_auth_log = log_file

                # Denne sektion giver hændelsen standardkoden UNCLASSIFIED.
                username = None
                log_code = "UNCLASSIFIED"
                trigger = None

                # Denne sektion henter brugernavnet, når begge tekster i SSH-reglen matcher.
                if all(text in line for text in debian_auth_log_rule["contains"]):
                    details = line.split("Failed password for ", 1)[1]
                    details = details.removeprefix("invalid user ")
                    username = details.split(" from ", 1)[0]

                    # Denne sektion sætter logkode og flag og tæller loginfejlen.
                    log_code = debian_auth_log_rule["log_code"]
                    trigger = debian_auth_log_rule["trigger"]
                    failed_ssh_flag_count += 1

                # Denne sektion føjer hændelsen til listen og tæller den med.
                parsed_logs.append({
                    "source_file": debian_auth_log.name,
                    "line_number": line_number,
                    "timestamp": read_timestamp(line, "debian_auth_log"),
                    "username": username,
                    "log_code": log_code,
                    "trigger": trigger,
                })
                debian_auth_count += 1

# Denne sektion viser antal hændelser og flag for Apache Access.
print("\nApache Access - Summary:")
print(f"  Log incidents added to parsed_logs: {apache_access_count}.")
print(f"  Flagged log incidents: {apache_access_flag_count}.")

# Denne sektion viser antal hændelser og flag for Apache Error.
print("\nApache Error - Summary:")
print(f"  Log incidents added to parsed_logs: {apache_error_count}.")
print(f"  Flagged log incidents: {apache_error_flag_count}.")

# Denne sektion viser antal hændelser og mislykkede SSH-login for Debian Auth.
print("\nDebian Authentication - Summary:")
print(f"  Log incidents added to parsed_logs: {debian_auth_count}.")
print(f"  Failed SSH-login attempts detected: {failed_ssh_flag_count}.")

# Denne sektion åbner databasen og opretter tabellen efter behov.
database = open_database()

# Denne sektion gemmer hændelserne i SQLite.
# En række erstattes, når filnavn og linjenummer matcher.
with database:
    database.executemany("""
        INSERT OR REPLACE INTO incident_logs
            (incident_time, source_file, line_number, username, log_code, incident_trigger)
        VALUES (:timestamp, :source_file, :line_number, :username, :log_code, :trigger)
    """, parsed_logs)

# Denne sektion lukker databaseforbindelsen.
database.close()