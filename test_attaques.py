import sqlite3

import pytest

import base
import securite
from demo_vulnerable import (
    connexion_vulnerable,
    creer_base_vulnerable,
    recherche_vulnerable,
    recherche_vulnerable_sur_base_protegee,
)

PAYLOADS_CONNEXION = [
    ("admin' OR '1'='1' --", "x"),
    ("admin'--", "x"),
    ("admin", "' OR '1'='1"),
]


@pytest.fixture
def bases(tmp_path, monkeypatch):
    monkeypatch.setenv(securite.ENV_CLE, securite.generer_cle())
    chemin_naif = str(tmp_path / "naif.db")
    creer_base_vulnerable(chemin_naif)
    monkeypatch.setattr(base, "DB_NAME", str(tmp_path / "protegee.db"))
    base.init_db()
    base.creer_utilisateur("admin", "Admin#2024", "admin@entreprise.test", role="admin")
    base.creer_utilisateur("alice", "Alice-Secret1", "alice@entreprise.test")
    return chemin_naif


@pytest.mark.parametrize("utilisateur,mot_de_passe", PAYLOADS_CONNEXION)
def test_la_version_vulnerable_est_bien_exploitable(bases, utilisateur, mot_de_passe):
    assert connexion_vulnerable(bases, utilisateur, mot_de_passe) is not None


@pytest.mark.parametrize("utilisateur,mot_de_passe", PAYLOADS_CONNEXION)
def test_la_version_securisee_bloque_les_memes_attaques(bases, utilisateur, mot_de_passe):
    assert base.verifier_connexion(utilisateur, mot_de_passe) is None


def test_la_fuite_de_mots_de_passe_fonctionne_sur_la_version_vulnerable(bases):
    resultat = recherche_vulnerable(
        bases, "' UNION SELECT nom, mot_de_passe FROM utilisateurs_naif --"
    )
    assert ("admin", "Admin#2024") in resultat


def test_la_recherche_securisee_ne_fuit_rien(bases):
    payload = "' UNION SELECT nom, mot_de_passe FROM utilisateurs_naif --"
    assert base.rechercher_utilisateurs(payload) == []


def test_la_recherche_securisee_fonctionne_normalement(bases):
    assert base.rechercher_utilisateurs("ali") == [("alice", "lecteur")]


def test_les_caracteres_jokers_sont_traites_comme_du_texte(bases):
    assert base.rechercher_utilisateurs("%") == []
    assert base.rechercher_utilisateurs("_") == []


def test_requetes_empilees_ne_suppriment_pas_la_table(bases):
    try:
        recherche_vulnerable(bases, "'; DROP TABLE utilisateurs_naif; --")
    except Exception:
        pass
    conn = sqlite3.connect(bases)
    try:
        assert conn.execute("SELECT COUNT(*) FROM utilisateurs_naif").fetchone()[0] == 3
    finally:
        conn.close()


def test_meme_avec_une_faille_les_donnees_protegees_restent_illisibles(bases):
    payload = "' UNION SELECT email_chiffre, mot_de_passe_hash FROM utilisateurs --"
    resultat = recherche_vulnerable_sur_base_protegee(payload)
    texte = " ".join(str(ligne) for ligne in resultat)
    assert "entreprise.test" not in texte
    assert "Admin#2024" not in texte
    assert "scrypt$" in texte