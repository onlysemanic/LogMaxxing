# LogMaxxing v1.0 - Armin Semanic & Mustafa Thamer Kamil

Det her er vores vejledning til, hvordan du får LogMaxxing til at køre på din PC.

Udpak LogMaxxing på Ubuntu-filsystemet i WSL med systemd aktivt. Gå til LogMaxxing, hvor `api.py` ligger, og kør alle kommandoer derfra i Ubuntu-terminalen.

### 1. Installér LogMaxxing

```bash
sudo apt update
sudo apt install python3 python3-venv gocryptfs fuse3
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python set_api_password.py
```

Vælg en adgangskode til API'et, når scriptet beder om det. Den skal du bruge i Swagger UI.

### 2. Registrér timeren

```bash
systemctl --user link "$PWD/log_parser.service" "$PWD/log_parser.timer"
systemctl --user daemon-reload
```

### 3. Opret og lås loglageret op

**Første gang – Opret loglageret**

```bash
mkdir -m 700 -- logs-encrypted &&
gocryptfs -q -init ./logs-encrypted
```

Vælg din egen adgangskode til loglageret, når terminalen viser `Password:`. Indtast den igen ved `Repeat:`.

**Hver gang – Lås loglageret op**

```bash
source .venv/bin/activate
mkdir -p logs
gocryptfs ./logs-encrypted ./logs # Denne kommando åbner "logs".
```

Indtast den adgangskode, du valgte til loglageret. Når lageret er åbent, kan du lægge de `.txt`-logfiler, du vil behandle, i `logs`.

### 4. Start timeren og API'et

```bash
systemctl --user start log_parser.timer
python -m uvicorn api:app --host 127.0.0.1 --port 8000
```

Lad terminalen stå åben, mens API'et kører.

### 5. Se loghændelserne i Swagger UI

1. Åben (http://127.0.0.1:8000/docs) i din foretrukne browser.
2. Tryk på **Authorize**, indtast din API-adgangskode, og bekræft.
3. Vent ca. 15 sekunder, så timeren kan nå at starte logparseren.
4. Vælg **GET `/incidents`**, tryk på **Try it out**, og vælg **Execute**.

Når du får statuskode `200`, viser Swagger UI en JSON-liste med de behandlede hændelser. Nye `.txt`-logfiler i `logs` bliver behandlet ved næste planlagte kørsel. Tryk på **Execute** igen for at se de nye hændelser.

### EKSTRA – Stop LogMaxxing og lås loglageret

Tryk `CTRL+C` i terminalen. Stop derefter timeren og lås loglageret.

```bash
systemctl --user stop log_parser.timer
fusermount3 -u logs # Denne kommando låser "logs".
```

Mens loglageret er åbent, kan programmer med adgang til `logs` læse de rå logfiler i klartekst. Ved at låse lageret, når du er færdig, begrænser du den tid, hvor oplysningerne er læsbare.

**Første gang følger du trin 1–5 i rækkefølge. Ved senere opstart går du til LogMaxxing-mappen og starter ved „Hver gang – Lås loglageret op“ under trin 3.**