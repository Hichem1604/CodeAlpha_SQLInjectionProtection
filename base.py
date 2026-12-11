import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag

from securite import (
    chiffrer,
    dechiffrer,
    hacher_mot_de_passe,
    verifier_mot_de_passe,
)

DB_NAME = "application.db"
ROLES = ("lecteur", "admin")

_hash_factice = None


def _maintenant():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connexion(lecture_seule=False):
    if lecture_seule:
        adresse = Path(DB_NAME).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(adresse, uri=True)
    else:
        conn = sqlite3.connect(DB_NAME)
    try:
        yield conn
        if not lecture_seule:
            conn.commit()
    except Exception:
        if not lecture_seule:
            conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with connexion() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS utilisateurs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nom_utilisateur TEXT NOT NULL UNIQUE,
                mot_de_passe_hash TEXT NOT NULL,
                email_chiffre TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'lecteur' CHECK (role IN ('lecteur', 'admin')),
                cree_le TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evenements_securite (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                horodatage TEXT NOT NULL,
                type_evenement TEXT NOT NULL,
                nom_utilisateur TEXT,
                adresse_ip TEXT,
                details TEXT
            )
            """
        )


def creer_utilisateur(nom_utilisateur, mot_de_passe, email, role="lecteur"):
    if role not in ROLES:
        raise ValueError("Rôle inconnu : " + role)
    empreinte = hacher_mot_de_passe(mot_de_passe)
    email_chiffre = chiffrer(email, contexte="email:" + nom_utilisateur)
    with connexion() as conn:
        curseur = conn.execute(
            "INSERT INTO utilisateurs "
            "(nom_utilisateur, mot_de_passe_hash, email_chiffre, role, cree_le) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT (nom_utilisateur) DO NOTHING",
            (nom_utilisateur, empreinte, email_chiffre, role, _maintenant()),
        )
        return curseur.rowcount == 1


def _empreinte_factice():
    global _hash_factice
    if _hash_factice is None:
        _hash_factice = hacher_mot_de_passe("mot-de-passe-factice")
    return _hash_factice


def verifier_connexion(nom_utilisateur, mot_de_passe):
    with connexion(lecture_seule=True) as conn:
        ligne = conn.execute(
            "SELECT nom_utilisateur, mot_de_passe_hash, role "
            "FROM utilisateurs WHERE nom_utilisateur = ?",
            (nom_utilisateur,),
        ).fetchone()
    if ligne is None:
        verifier_mot_de_passe(mot_de_passe, _empreinte_factice())
        return None
    if not verifier_mot_de_passe(mot_de_passe, ligne[1]):
        return None
    return {"nom_utilisateur": ligne[0], "role": ligne[2]}


def lire_profil(nom_utilisateur):
    with connexion(lecture_seule=True) as conn:
        ligne = conn.execute(
            "SELECT nom_utilisateur, email_chiffre, role, cree_le "
            "FROM utilisateurs WHERE nom_utilisateur = ?",
            (nom_utilisateur,),
        ).fetchone()
    if ligne is None:
        return None
    try:
        email = dechiffrer(ligne[1], contexte="email:" + ligne[0])
    except InvalidTag:
        journaliser(
            "donnee_alteree",
            nom_utilisateur=ligne[0],
            details="Échec du déchiffrement de l'e-mail",
        )
        email = None
    return {"nom_utilisateur": ligne[0], "email": email, "role": ligne[2], "cree_le": ligne[3]}


def lister_utilisateurs():
    with connexion(lecture_seule=True) as conn:
        return conn.execute(
            "SELECT nom_utilisateur, role FROM utilisateurs ORDER BY id"
        ).fetchall()


def rechercher_utilisateurs(terme):
    modele = "%" + terme.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    with connexion(lecture_seule=True) as conn:
        return conn.execute(
            "SELECT nom_utilisateur, role FROM utilisateurs "
            "WHERE nom_utilisateur LIKE ? ESCAPE '\\' ORDER BY id",
            (modele,),
        ).fetchall()
    

def journaliser(type_evenement, nom_utilisateur=None, adresse_ip=None, details=""):
    with connexion() as conn:
        conn.execute(
            "INSERT INTO evenements_securite "
            "(horodatage, type_evenement, nom_utilisateur, adresse_ip, details) "
            "VALUES (?, ?, ?, ?, ?)",
            (_maintenant(), type_evenement, nom_utilisateur, adresse_ip, details[:500]),
        )


def lister_evenements(limite=50):
    with connexion(lecture_seule=True) as conn:
        return conn.execute(
            "SELECT horodatage, type_evenement, nom_utilisateur, adresse_ip, details "
            "FROM evenements_securite ORDER BY id DESC LIMIT ?",
            (int(limite),),
        ).fetchall()


def compter_evenements(type_evenement=None):
    with connexion(lecture_seule=True) as conn:
        if type_evenement is None:
            return conn.execute("SELECT COUNT(*) FROM evenements_securite").fetchone()[0]
        return conn.execute(
            "SELECT COUNT(*) FROM evenements_securite WHERE type_evenement = ?",
            (type_evenement,),
        ).fetchone()[0]


if __name__ == "__main__":
    init_db()
    if creer_utilisateur("alice", "Mot2Passe-Solide", "alice@mail.com"):
        print("Utilisateur alice créé.")
    else:
        print("Utilisateur alice déjà présent.")
    print("Profil lu avec la clé :", lire_profil("alice"))
    with connexion(lecture_seule=True) as conn:
        brut = conn.execute(
            "SELECT email_chiffre, mot_de_passe_hash FROM utilisateurs WHERE nom_utilisateur = ?",
            ("alice",),
        ).fetchone()
    print("Ce que la base contient vraiment :")
    print("  email_chiffre     :", brut[0][:40] + "...")
    print("  mot_de_passe_hash :", brut[1][:40] + "...")