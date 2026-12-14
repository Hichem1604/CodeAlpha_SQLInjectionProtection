import re

import pytest

import app as module_app
import base
import capacites
import creer_utilisateur
import securite

INJECTION_LOGIN = {"nom_utilisateur": "admin' OR '1'='1' --", "mot_de_passe": "x"}


def fabriquer(monkeypatch, tmp_path, **config):
    monkeypatch.setenv(securite.ENV_CLE, securite.generer_cle())
    monkeypatch.setenv(capacites.ENV_CLE, capacites.generer_cle())
    monkeypatch.delenv("APP_DB_PATH", raising=False)
    monkeypatch.setattr(base, "DB_NAME", str(tmp_path / "web.db"))
    base.init_db()
    base.creer_utilisateur("admin", "Admin#2024", "admin@mail.com", role="admin")
    base.creer_utilisateur("alice", "Alice-Secret1", "alice@mail.com")
    base.creer_utilisateur("bob", "Bob-Secret2", "bob@mail.com")
    return module_app.create_app({"SECRET_KEY": "cle-de-test", "TESTING": True, **config})


@pytest.fixture
def application(monkeypatch, tmp_path):
    return fabriquer(monkeypatch, tmp_path)


@pytest.fixture
def client(application):
    return application.test_client()


def se_connecter(client, nom, mot_de_passe):
    return client.post("/api/connexion", json={"nom_utilisateur": nom, "mot_de_passe": mot_de_passe})


def utiliser(client, action, ressource=None, params=None):
    jeton = client.post("/api/jeton", json={"action": action, "ressource": ressource})
    if jeton.status_code != 200:
        return jeton
    return client.post("/api/executer", json={"jeton": jeton.get_json()["jeton"], "params": params or {}})


@pytest.fixture
def alice(application):
    c = application.test_client()
    assert se_connecter(c, "alice", "Alice-Secret1").status_code == 200
    return c


# ---------- connexion ----------

def test_sante(client):
    assert client.get("/sante").get_json() == {"statut": "ok"}


def test_connexion_reussie_et_session(client):
    reponse = se_connecter(client, "alice", "Alice-Secret1")
    assert reponse.get_json() == {"utilisateur": "alice", "role": "lecteur"}
    assert client.get("/api/moi").get_json()["utilisateur"] == "alice"


def test_deconnexion(alice):
    alice.post("/api/deconnexion", json={})
    assert alice.get("/api/moi").status_code == 401


def test_un_mauvais_mot_de_passe_et_une_injection_recoivent_la_meme_reponse(client):
    faux = se_connecter(client, "alice", "mauvais")
    pirate = client.post("/api/connexion", json=INJECTION_LOGIN)
    assert faux.status_code == pirate.status_code == 401
    assert faux.get_json() == pirate.get_json()
    assert base.compter_evenements("injection_detectee") == 1


def test_blocage_apres_trop_d_echecs(client):
    for _ in range(5):
        se_connecter(client, "alice", "faux")
    reponse = se_connecter(client, "alice", "Alice-Secret1")
    assert reponse.status_code == 429


def test_cookie_de_session_protege(client):
    cookie = se_connecter(client, "alice", "Alice-Secret1").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_cookie_secure_si_https(monkeypatch, tmp_path):
    c = fabriquer(monkeypatch, tmp_path, SESSION_COOKIE_SECURE=True).test_client()
    assert "Secure" in se_connecter(c, "alice", "Alice-Secret1").headers["Set-Cookie"]


# ---------- accès protégé ----------

def test_sans_session_tout_est_refuse(client):
    assert client.get("/api/moi").status_code == 401
    assert client.post("/api/jeton", json={"action": "rechercher"}).status_code == 401
    assert client.post("/api/executer", json={"jeton": "x"}).status_code == 401


def test_parcours_complet_recherche(alice):
    reponse = utiliser(alice, "rechercher", params={"terme": "ali"})
    assert reponse.get_json() == {"resultat": [["alice", "lecteur"]]}


def test_profil_et_refus_du_profil_d_un_autre(alice):
    assert utiliser(alice, "lire_profil", "alice").get_json()["resultat"]["email"] == "alice@mail.com"
    assert utiliser(alice, "lire_profil", "bob").status_code == 403


def test_un_lecteur_ne_peut_pas_lister(alice):
    assert utiliser(alice, "lister").status_code == 403


def test_un_admin_peut_lister_et_lire_le_journal(application):
    c = application.test_client()
    se_connecter(c, "admin", "Admin#2024")
    assert len(utiliser(c, "lister").get_json()["resultat"]) == 3
    assert utiliser(c, "journal", params={"limite": 5}).status_code == 200


def test_un_jeton_ne_sert_qu_une_fois(alice):
    jeton = alice.post("/api/jeton", json={"action": "rechercher"}).get_json()["jeton"]
    corps = {"jeton": jeton, "params": {"terme": "a"}}
    assert alice.post("/api/executer", json=corps).status_code == 200
    assert alice.post("/api/executer", json=corps).status_code == 401


def test_le_jeton_d_alice_est_inutilisable_par_bob(application, alice):
    jeton = alice.post("/api/jeton", json={"action": "rechercher"}).get_json()["jeton"]
    bob = application.test_client()
    se_connecter(bob, "bob", "Bob-Secret2")
    reponse = bob.post("/api/executer", json={"jeton": jeton, "params": {"terme": "a"}})
    assert reponse.status_code == 403
    assert "sujet" in base.lister_evenements()[0][4]


def test_jeton_falsifie_refuse_sans_detail(alice):
    jeton = alice.post("/api/jeton", json={"action": "rechercher"}).get_json()["jeton"]
    reponse = alice.post("/api/executer", json={"jeton": jeton[:-3] + "AAA", "params": {"terme": "a"}})
    assert reponse.status_code == 401
    assert "signature" not in reponse.get_data(as_text=True)


def test_injection_avec_un_jeton_valide(alice):
    payload = "' UNION SELECT nom_utilisateur, mot_de_passe_hash FROM utilisateurs --"
    reponse = utiliser(alice, "rechercher", params={"terme": payload})
    assert reponse.get_json() == {"resultat": []}
    assert base.compter_evenements("injection_detectee") == 1


def test_action_inconnue_et_champs_invalides(alice):
    assert alice.post("/api/jeton", json={"action": "supprimer_tout"}).status_code == 400
    assert alice.post("/api/jeton", json={"action": 12}).status_code == 400
    assert alice.post("/api/executer", json={"jeton": "x", "params": "pas un dict"}).status_code == 400


# ---------- robustesse des entrées ----------

def test_contenu_non_json_refuse(client):
    assert client.post("/api/connexion", data="a=b").status_code == 415
    assert client.post("/api/connexion", data="pas du json", content_type="application/json").status_code == 400


def test_champs_de_connexion_invalides(client):
    assert client.post("/api/connexion", json={"nom_utilisateur": 5, "mot_de_passe": "x"}).status_code == 400
    assert client.post("/api/connexion", json={"nom_utilisateur": "a" * 500, "mot_de_passe": "x"}).status_code == 400


def test_corps_trop_gros_refuse(client):
    assert client.post("/api/connexion", json={"nom_utilisateur": "a", "mot_de_passe": "x" * 20000}).status_code == 413


def test_erreurs_en_json_sans_fuite(client):
    reponse = client.get("/nimporte/quoi")
    assert reponse.status_code == 404 and reponse.is_json
    assert "Traceback" not in reponse.get_data(as_text=True)


# ---------- page et en-têtes ----------

def test_en_tetes_de_securite(client):
    for chemin in ("/", "/sante", "/api/moi"):
        h = client.get(chemin).headers
        assert h["X-Content-Type-Options"] == "nosniff"
        assert h["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert client.get("/api/moi").headers["Cache-Control"] == "no-store"


def test_la_page_utilise_un_nonce_different_a_chaque_visite(client):
    nonces = []
    for _ in range(2):
        r = client.get("/")
        nonce = re.search(r"script-src 'nonce-([^']+)'", r.headers["Content-Security-Policy"]).group(1)
        html = r.get_data(as_text=True)
        assert 'nonce="%s"' % nonce in html and "__NONCE__" not in html
        nonces.append(nonce)
    assert nonces[0] != nonces[1]


def test_la_page_n_injecte_jamais_de_html_serveur(client):
    html = client.get("/").get_data(as_text=True)
    assert "innerHTML" not in html and "eval(" not in html and "document.write" not in html


# ---------- adresse IP et proxy ----------

def test_en_tete_x_forwarded_for_ignore_sans_proxy_de_confiance(client):
    client.post("/api/connexion", json=INJECTION_LOGIN, headers={"X-Forwarded-For": "5.5.5.5"})
    assert base.lister_evenements()[0][3] == "127.0.0.1"


def test_x_forwarded_for_utilise_derriere_un_proxy_de_confiance(monkeypatch, tmp_path):
    c = fabriquer(monkeypatch, tmp_path, PROXY_HOPS=1).test_client()
    c.post("/api/connexion", json=INJECTION_LOGIN, headers={"X-Forwarded-For": "5.5.5.5"})
    assert base.lister_evenements()[0][3] == "5.5.5.5"


# ---------- démarrage et création d'utilisateurs ----------

def test_cle_de_session_obligatoire(monkeypatch, tmp_path):
    fabriquer(monkeypatch, tmp_path)
    monkeypatch.delenv("APP_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        module_app.create_app({})


def test_cles_manquantes_detectees_au_demarrage(monkeypatch, tmp_path):
    fabriquer(monkeypatch, tmp_path)
    monkeypatch.delenv(capacites.ENV_CLE)
    with pytest.raises(RuntimeError):
        module_app.create_app({"SECRET_KEY": "x"})


def test_creer_utilisateur_en_ligne_de_commande(monkeypatch, tmp_path):
    fabriquer(monkeypatch, tmp_path)
    monkeypatch.setattr(creer_utilisateur.getpass, "getpass", lambda invite: "Mot2Passe-Solide")
    assert creer_utilisateur.main(["carole", "carole@mail.com", "--role", "admin"]) == 0
    assert base.verifier_connexion("carole", "Mot2Passe-Solide")["role"] == "admin"
    assert creer_utilisateur.main(["carole", "c@mail.com"]) == 1


def test_creer_utilisateur_refuse_un_mot_de_passe_court(monkeypatch, tmp_path):
    fabriquer(monkeypatch, tmp_path)
    monkeypatch.setattr(creer_utilisateur.getpass, "getpass", lambda invite: "court")
    assert creer_utilisateur.main(["dave", "d@mail.com"]) == 1
    assert base.verifier_connexion("dave", "court") is None
    