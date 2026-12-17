#!/usr/bin/env bash
# Installe l'application sur un serveur Ubuntu : gunicorn + nginx + HTTPS (Let's Encrypt).
#
# Usage, depuis le dossier du projet SUR LE SERVEUR :
#   sudo DOMAINE=mon-site.exemple.com EMAIL=moi@exemple.com bash installer_serveur.sh
#
# Le script peut être relancé sans danger (mise à jour) : il ne régénère JAMAIS les clés existantes.
set -euo pipefail

: "${DOMAINE:?Définir DOMAINE, par exemple DOMAINE=mon-site.exemple.com}"
: "${EMAIL:?Définir EMAIL (adresse pour les alertes du certificat HTTPS)}"

if [ "$(id -u)" -ne 0 ]; then
    echo "Lancer ce script avec sudo." >&2
    exit 1
fi
if ! [[ "$DOMAINE" =~ ^[A-Za-z0-9.-]+$ ]]; then
    echo "DOMAINE invalide : lettres, chiffres, points et tirets uniquement." >&2
    exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR=/opt/app-web
DATA_DIR=/var/lib/app-web
ENV_DIR=/etc/app-web
ENV_FILE="$ENV_DIR/app.env"
APP_USER=appweb

echo "==> 1/7 Paquets système"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3-venv python3-pip nginx certbot python3-certbot-nginx rsync openssl curl

echo "==> 2/7 Utilisateur système sans connexion possible"
id -u "$APP_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$APP_USER"

echo "==> 3/7 Copie du code dans $APP_DIR"
mkdir -p "$APP_DIR" "$DATA_DIR" "$ENV_DIR"
rsync -a --delete \
    --exclude '.git' --exclude 'venv' --exclude '__pycache__' --exclude '*.db' --exclude '.env' \
    "$SRC_DIR"/ "$APP_DIR"/
chown -R root:root "$APP_DIR"
chown "$APP_USER":"$APP_USER" "$DATA_DIR"
chmod 750 "$DATA_DIR"

echo "==> 4/7 Environnement Python"
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

echo "==> 5/7 Clés secrètes"
if [ -f "$ENV_FILE" ]; then
    echo "    $ENV_FILE existe déjà : les clés sont conservées."
else
    (
        umask 077
        {
            echo "APP_ENCRYPTION_KEY=$(openssl rand -base64 32)"
            echo "APP_CAPABILITY_KEY=$(openssl rand -base64 32)"
            echo "APP_SECRET_KEY=$(openssl rand -hex 32)"
            echo "APP_DB_PATH=$DATA_DIR/application.db"
            echo "APP_HTTPS=1"
            echo "APP_PROXY_HOPS=1"
        } > "$ENV_FILE"
    )
    chmod 600 "$ENV_FILE"
    echo "    Clés générées dans $ENV_FILE (lisible par root uniquement)."
    echo "    SAUVEGARDEZ ce fichier, surtout APP_ENCRYPTION_KEY : sans elle, les e-mails chiffrés sont perdus."
fi

echo "==> 6/7 Service gunicorn (systemd)"
install -m 644 "$APP_DIR/app-web.service" /etc/systemd/system/app-web.service
systemctl daemon-reload
systemctl enable app-web
systemctl restart app-web
sleep 3
if curl -fsS http://127.0.0.1:8000/sante >/dev/null; then
    echo "    L'application répond."
else
    echo "    L'application ne répond pas. Voir : sudo journalctl -u app-web -n 50" >&2
    exit 1
fi

echo "==> 7/7 nginx et HTTPS"
NGINX_SITE=/etc/nginx/sites-available/app-web
if [ ! -f "$NGINX_SITE" ]; then
    sed "s/__DOMAINE__/$DOMAINE/g" "$APP_DIR/nginx_app.conf" > "$NGINX_SITE"
else
    echo "    Configuration nginx existante conservée (HTTPS, HSTS). Supprimez $NGINX_SITE pour la régénérer."
fi
ln -sf "$NGINX_SITE" /etc/nginx/sites-enabled/app-web
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx

if [ -d "/etc/letsencrypt/live/$DOMAINE" ]; then
    echo "    Certificat HTTPS déjà présent : conservé (renouvellement automatique par certbot)."
elif certbot --nginx -d "$DOMAINE" -m "$EMAIL" --agree-tos --no-eff-email --non-interactive --redirect; then
    echo "    HTTPS activé : https://$DOMAINE"
else
    echo "    Certbot a échoué : le nom de domaine pointe-t-il bien vers ce serveur ? Le port 80 est-il ouvert ?" >&2
    echo "    Corrigez, puis relancez ce script (ou : sudo certbot --nginx -d $DOMAINE -m $EMAIL --agree-tos --redirect)" >&2
fi

echo
echo "Terminé. Étape suivante : créer l'administrateur avec"
echo "    sudo bash $APP_DIR/creer_utilisateur_serveur.sh admin admin@exemple.com --role admin"
