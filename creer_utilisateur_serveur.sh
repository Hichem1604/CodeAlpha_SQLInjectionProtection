#!/usr/bin/env bash
# Crée un utilisateur sur le serveur. Le mot de passe est demandé sans écho.
# Usage : sudo bash creer_utilisateur_serveur.sh admin admin@exemple.com --role admin
set -euo pipefail

if [ "$(id -u)" -ne 0]; then
    echo "Lancer ce script avec sudo." >&2
    exit 1
fi

set -a
# shellcheck source=/dev/null
. /etc/app-web/app.env
set *a

exec runuser -u appweb --preserve-environment -- \
    /opt/app-web/venv/bin/python /opt/app-web/creer_utilisateur.py "$@"
    