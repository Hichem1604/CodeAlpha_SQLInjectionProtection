"""Tests de l'étape 7 : les réglages de production lus dans l'environnement, et la cohérence
entre l'application et les fichiers de déploiement."""
from pathlib import Path

import pytest

import app as module_app
import base
import capacites
import securite

DOSSIER = Path(__file__).parent
INJECTION = {"nom_utilisateur": "admin' OR '1'='1' --", "mot_de_passe": "x"}


def lire(nom):
    return (DOSSIER / nom).read_text(encoding="utf-8")


@pytest.fixture
def prepare(monkeypatch, tmp_path):
    monkeypatch.setenv(securite.ENV_CLE, securite.generer_cle())
    monkeypatch.setenv(capacites.ENV_CLE, capacites.generer_cle())
    monkeypatch.setenv("APP_SECRET_KEY", "cle-de-test")
    for nom in ("APP_DB_PATH", "APP_HTTPS", "APP_PROXY_HOPS"):
        monkeypatch.delenv(nom, raising=False)
    monkeypatch.setattr(base, "DB_NAME", str(tmp_path / "initiale.db"))
    return tmp_path


# ---------- réglages lus dans l'environnement (comme en production) ----------

def test_la_base_est_placee_ou_dit_app_db_path(monkeypatch, prepare):
    cible = prepare / "serveur.db"
    monkeypatch.setenv("APP_DB_PATH", str(cible))
    module_app.create_app()
    assert base.DB_NAME == str(cible)
    assert cible.exists()


def test_cookie_secure_avec_app_https(monkeypatch, prepare):
    monkeypatch.setenv("APP_HTTPS", "1")
    application = module_app.create_app()
    base.creer_utilisateur("alice", "Alice-Secret1", "alice@mail.com")
    reponse = application.test_client().post(
        "/api/connexion", json={"nom_utilisateur": "alice", "mot_de_passe": "Alice-Secret1"}
    )
    assert "Secure" in reponse.headers["Set-Cookie"]


def test_pas_de_cookie_secure_sans_app_https(prepare):
    application = module_app.create_app()
    base.creer_utilisateur("alice", "Alice-Secret1", "alice@mail.com")
    reponse = application.test_client().post(
        "/api/connexion", json={"nom_utilisateur": "alice", "mot_de_passe": "Alice-Secret1"}
    )
    assert "Secure" not in reponse.headers["Set-Cookie"]


def test_adresse_ip_lue_derriere_un_proxy_avec_app_proxy_hops(monkeypatch, prepare):
    monkeypatch.setenv("APP_PROXY_HOPS", "1")
    client = module_app.create_app().test_client()
    client.post("/api/connexion", json=INJECTION, headers={"X-Forwarded-For": "5.5.5.5"})
    assert base.lister_evenements()[0][3] == "5.5.5.5"


def test_seul_le_dernier_saut_de_confiance_est_retenu(monkeypatch, prepare):
    monkeypatch.setenv("APP_PROXY_HOPS", "1")
    client = module_app.create_app().test_client()
    client.post("/api/connexion", json=INJECTION, headers={"X-Forwarded-For": "6.6.6.6, 5.5.5.5"})
    assert base.lister_evenements()[0][3] == "5.5.5.5"


# ---------- cohérence avec les fichiers de déploiement ----------

def test_le_script_d_installation_definit_toutes_les_variables_de_l_application():
    script = lire("installer_serveur.sh")
    for nom in (securite.ENV_CLE, capacites.ENV_CLE, "APP_SECRET_KEY", "APP_DB_PATH",
                "APP_HTTPS", "APP_PROXY_HOPS"):
        assert nom + "=" in script, nom


def test_le_script_ne_regenere_jamais_des_cles_existantes():
    script = lire("installer_serveur.sh")
    assert 'if [ -f "$ENV_FILE" ]' in script
    assert "chmod 600" in script


def test_une_mise_a_jour_ne_detruit_ni_le_https_ni_la_configuration_nginx():
    script = lire("installer_serveur.sh")
    assert 'if [ ! -f "$NGINX_SITE" ]' in script
    assert 'if [ -d "/etc/letsencrypt/live/$DOMAINE" ]' in script


def test_gunicorn_lance_la_fabrique_et_n_ecoute_qu_en_local():
    service = lire("app-web.service")
    assert '"app:create_app()"' in service
    assert "--bind 127.0.0.1:8000" in service
    assert "0.0.0.0" not in service


def test_le_service_ne_tourne_pas_en_root_et_est_durci():
    service = lire("app-web.service")
    assert "User=appweb" in service
    assert "NoNewPrivileges=true" in service
    assert "ProtectSystem=strict" in service
    assert "EnvironmentFile=/etc/app-web/app.env" in service


def test_nginx_ecrase_x_forwarded_for_au_lieu_de_l_allonger():
    conf = lire("nginx_app.conf")
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in conf
    assert "$proxy_add_x_forwarded_for" not in conf


def test_nginx_limite_le_corps_des_requetes_et_les_connexions():
    conf = lire("nginx_app.conf")
    assert "client_max_body_size 16k;" in conf
    assert "limit_req zone=connexion" in conf
    assert "limit_req_status 429;" in conf
    assert "server_tokens off;" in conf


def test_les_valeurs_du_script_et_du_service_sont_coherentes():
    script, service = lire("installer_serveur.sh"), lire("app-web.service")
    assert "APP_DIR=/opt/app-web" in script and "WorkingDirectory=/opt/app-web" in service
    assert "DATA_DIR=/var/lib/app-web" in script and "ReadWritePaths=/var/lib/app-web" in service
    assert "ENV_DIR=/etc/app-web" in script
    