# ATTENTION : ce fichier est VOLONTAIREMENT vulnérable, pour la démonstration.
# Il ne doit jamais être utilisé dans l'application ni déployé sur internet.
import sqlite3

import base

DONNEES = [
    ("admin", "Admin#2024", "admin@entreprise.test", "admin"),
    ("alice", "Alice-Secret1", "alice@entreprise.test", "lecteur"),
    ("bob", "Bob-Secret2", "bob@entreprise.test", "lecteur"),
]


def creer_base_vulnerable(chemin):
    conn = sqlite3.connect(chemin)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS utilisateurs_naif "
        "(nom TEXT, mot_de_passe TEXT, email TEXT, role TEXT)"
    )
    conn.execute("DELETE FROM utilisateurs_naif")
    conn.executemany("INSERT INTO utilisateurs_naif VALUES (?, ?, ?, ?)", DONNEES)
    conn.commit()
    conn.close()


def connexion_vulnerable(chemin, nom, mot_de_passe):
    requete = (
        "SELECT nom, role FROM utilisateurs_naif WHERE nom = '"
        + nom
        + "' AND mot_de_passe = '"
        + mot_de_passe
        + "'"
    )
    conn = sqlite3.connect(chemin)
    try:
        return conn.execute(requete).fetchone()
    finally:
        conn.close()


def recherche_vulnerable(chemin, terme):
    requete = "SELECT nom, role FROM utilisateurs_naif WHERE nom LIKE '%" + terme + "%'"
    conn = sqlite3.connect(chemin)
    try:
        return conn.execute(requete).fetchall()
    finally:
        conn.close()


def recherche_vulnerable_sur_base_protegee(terme):
    requete = (
        "SELECT nom_utilisateur, role FROM utilisateurs WHERE nom_utilisateur LIKE '%"
        + terme
        + "%'"
    )
    with base.connexion(lecture_seule=True) as conn:
        return conn.execute(requete).fetchall()