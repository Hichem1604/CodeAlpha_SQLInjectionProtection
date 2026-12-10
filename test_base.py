import sqlite3

import pytest

import base
import securite
from base import (
    compter_evenements,
    creer_utilisateur,
    init_db,
    journaliser,
    lire_profil,
    lister_evenements,
    lister_utilisateurs,
    verifier_connexion,
)

PAYLOADS = [
    "' OR '1'='1",
    "admin'--",
    "admin' OR '1'='1' --",
    "'; DROP TABLE utilisateurs; --",
    "\" OR \"\"=\"",
    "' UNION SELECT nom_utilisateur, mot_de_passe_hash, role FROM utilisateurs --",
]


@pytest.fixture(autouse=True)
def environnement(tmp_path, monkeypatch):
    monkeypatch.setenv(securite.ENV_CLE, securite.generer_cle())
    monkeypatch.setattr(base, "DB_NAME", str(tmp_path / "test.db"))
    init_db()


def lire_ligne_brute(nom):
    conn = sqlite3.connect(base.DB_NAME)
    try:
        return conn.execute(
            "SELECT * FROM utilisateurs WHERE nom_utilisateur = ?", (nom,)
        ).fetchone()
    finally:
        conn.close()


def test_creation_puis_lecture_du_profil():
    assert creer_utilisateur("alice", "Mot2Passe-Solide", "alice@mail.com") is True
    profil = lire_profil("alice")
    assert profil["email"] == "alice@mail.com"
    assert profil["role"] == "lecteur"


def test_doublon_de_nom_refuse():
    assert creer_utilisateur("alice", "Mot2Passe-Solide", "a@mail.com") is True
    assert creer_utilisateur("alice", "Autre-Mot2Passe", "b@mail.com") is False
    assert len(lister_utilisateurs()) == 1


def test_role_inconnu_refuse():
    with pytest.raises(ValueError):
        creer_utilisateur("alice", "Mot2Passe-Solide", "a@mail.com", role="superadmin")


def test_la_base_refuse_un_role_invalide_meme_en_contournant_le_code():
    conn = sqlite3.connect(base.DB_NAME)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO utilisateurs "
                "(nom_utilisateur, mot_de_passe_hash, email_chiffre, role, cree_le) "
                "VALUES ('x', 'h', 'e', 'superadmin', 'maintenant')"
            )
    finally:
        conn.close()


def test_donnees_sensibles_stockees_chiffrees_ou_hachees():
    creer_utilisateur("alice", "Mot2Passe-Solide", "alice@mail.com")
    ligne = lire_ligne_brute("alice")
    texte = " ".join(str(valeur) for valeur in ligne)
    assert "alice@mail.com" not in texte
    assert "Mot2Passe-Solide" not in texte
    assert ligne[2].startswith("scrypt$")


def test_connexion_correcte_et_incorrecte():
    creer_utilisateur("alice", "Mot2Passe-Solide", "alice@mail.com", role="admin")
    assert verifier_connexion("alice", "Mot2Passe-Solide") == {
        "nom_utilisateur": "alice",
        "role": "admin",
    }
    assert verifier_connexion("alice", "mauvais") is None


def test_utilisateur_inconnu():
    assert verifier_connexion("fantome", "nimporte") is None


@pytest.mark.parametrize("payload", PAYLOADS)
def test_les_injections_sql_ne_permettent_pas_de_se_connecter(payload):
    creer_utilisateur("admin", "Mot2Passe-Solide", "admin@mail.com", role="admin")
    assert verifier_connexion(payload, "nimporte") is None
    assert verifier_connexion("admin", payload) is None
    assert verifier_connexion(payload, payload) is None
    assert len(lister_utilisateurs()) == 1


def test_une_injection_dans_le_nom_est_stockee_comme_simple_texte():
    nom = "robert'); DROP TABLE utilisateurs;--"
    assert creer_utilisateur(nom, "Mot2Passe-Solide", "r@mail.com") is True
    assert lister_utilisateurs() == [(nom, "lecteur")]
    assert lire_profil(nom)["email"] == "r@mail.com"


def test_une_connexion_en_lecture_seule_refuse_toute_ecriture():
    creer_utilisateur("alice", "Mot2Passe-Solide", "alice@mail.com")
    with base.connexion(lecture_seule=True) as conn:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM utilisateurs")
    assert len(lister_utilisateurs()) == 1


def test_donnee_chiffree_deplacee_vers_un_autre_utilisateur_est_detectee():
    creer_utilisateur("alice", "Mot2Passe-Solide", "alice@mail.com")
    creer_utilisateur("bob", "Autre-Mot2Passe", "bob@mail.com")
    email_de_bob = lire_ligne_brute("bob")[3]
    conn = sqlite3.connect(base.DB_NAME)
    try:
        conn.execute(
            "UPDATE utilisateurs SET email_chiffre = ? WHERE nom_utilisateur = ?",
            (email_de_bob, "alice"),
        )
        conn.commit()
    finally:
        conn.close()
    assert lire_profil("alice")["email"] is None
    assert compter_evenements("donnee_alteree") == 1


def test_journal_des_evenements():
    journaliser("connexion_echouee", nom_utilisateur="alice", adresse_ip="1.2.3.4", details="mauvais mot de passe")
    journaliser("injection_detectee", adresse_ip="5.6.7.8", details="' OR '1'='1")
    evenements = lister_evenements()
    assert evenements[0][1] == "injection_detectee"
    assert evenements[1][1] == "connexion_echouee"
    assert compter_evenements() == 2
    assert compter_evenements("injection_detectee") == 1


def test_les_details_trop_longs_sont_tronques():
    journaliser("injection_detectee", details="x" * 5000)
    assert len(lister_evenements()[0][4]) == 500