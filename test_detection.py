import pytest

import base
import detection
import securite

ATTAQUES = [
    "' OR '1'='1",
    "admin'--",
    "admin' OR '1'='1' --",
    "'; DROP TABLE utilisateurs; --",
    "\" OR \"\"=\"",
    "' UNION SELECT nom_utilisateur, mot_de_passe_hash, role FROM utilisateurs --",
    "' UNION SELECT name, sql FROM sqlite_master --",
    "' UNION SELECT nom, mot_de_passe FROM utilisateurs_naif --",
    "1 OR 1=1",
    "%27%20OR%20%271%27%3D%271",
    "'/**/UNION/**/SELECT/**/1,2--",
    "' UNiOn   SeLeCt 1,2 --",
    "x' AND sleep(5) --",
]
NORMAUX = ["alice", "Jean-Pierre", "O'Brien", "marie.dupont@mail.com", "Mot2Passe-Solide",
           "Admin#2024", "rock and roll", "select your seat", "a_b", "100%"]


@pytest.fixture(autouse=True)
def environnement(tmp_path, monkeypatch):
    monkeypatch.setenv(securite.ENV_CLE, securite.generer_cle())
    monkeypatch.setattr(base, "DB_NAME", str(tmp_path / "t.db"))
    base.init_db()
    base.creer_utilisateur("alice", "Mot2Passe-Solide", "alice@mail.com")


@pytest.mark.parametrize("texte", ATTAQUES)
def test_les_attaques_sont_detectees(texte):
    assert detection.est_suspect(texte)


@pytest.mark.parametrize("texte", NORMAUX)
def test_les_saisies_normales_ne_sont_pas_suspectes(texte):
    assert not detection.est_suspect(texte)


def test_une_attaque_est_journalisee_avec_l_ip():
    detection.recherche_surveillee("' UNION SELECT 1,2 --", adresse_ip="9.9.9.9")
    assert base.compter_evenements("injection_detectee") == 1
    assert base.lister_evenements()[0][3] == "9.9.9.9"


def test_une_recherche_normale_ne_journalise_rien():
    assert detection.recherche_surveillee("ali") == [("alice", "lecteur")]
    assert base.compter_evenements() == 0


def test_connexion_surveillee_cas_normaux():
    assert detection.connexion_surveillee("alice", "Mot2Passe-Solide", "1.1.1.1")[0] == "ok"
    assert detection.connexion_surveillee("alice", "mauvais", "1.1.1.1")[0] == "refuse"
    assert base.compter_evenements("connexion_reussie") == 1
    assert base.compter_evenements("connexion_echouee") == 1


def test_connexion_surveillee_injection():
    statut, user = detection.connexion_surveillee("admin' OR '1'='1' --", "x", "2.2.2.2")
    assert statut == "injection" and user is None
    assert base.compter_evenements("injection_detectee") == 1


def test_blocage_apres_trop_d_incidents():
    for _ in range(detection.SEUIL_BLOCAGE):
        detection.connexion_surveillee("alice", "faux", "3.3.3.3")
    assert detection.connexion_surveillee("alice", "Mot2Passe-Solide", "3.3.3.3")[0] == "bloque"
    assert base.compter_evenements("acces_bloque") == 1
    assert detection.connexion_surveillee("alice", "Mot2Passe-Solide", "4.4.4.4")[0] == "ok"
    