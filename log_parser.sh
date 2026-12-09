#!/usr/bin/env bash

# Denne sektion går til den mappe, hvor scriptet ligger. Scriptet afsluttes med statuskode 1, hvis mappen ikke kan åbnes.
cd -- "$(dirname -- "$0")" || exit 1

# Denne sektion kører logparseren med Python fra det virtuelle miljø. "exec" erstatter Bash-processen med Python, så systemd får logparserens statuskode direkte.
exec ./.venv/bin/python log_parser.py