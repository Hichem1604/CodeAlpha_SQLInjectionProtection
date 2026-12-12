"""Étape 4 : détection des tentatives d'injection SQL.

ATTENTION : la détection n'est PAS la protection. La vraie protection, ce sont
les requêtes paramétrées de base.py. Ici on repère les tentatives pour les
journaliser, alerter, et bloquer les sources qui insistent.
"""
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

import base

FENETRE_MINUTES = 15
SEUIL_BLOCAGE = 5

REGLES = [
    ("tautologie", r"\b(or|and)\b\s+['\"]?\w+['\"]?\s*(=|like)\s*['\"]?\w+"),
    ("tautologie_guillemets", r"['\"]\s*(or|and)\s*['\"]{1,2}\s*=\s*['\"]"),
    ("commentaire_apres_guillemet", r"['\"]\s*\)*\s*(--|#|/\*)"),
    ("union_select", r"\bunion\b(\s+all)?\s+select\b"),
    ("requete_empilee", r";\s*(drop|delete|insert|update|alter|create|truncate|attach|pragma)\b"),
    ("lecture_du_schema", r"\b(sqlite_master|sqlite_schema|information_schema|pg_catalog)\b"),
    ("fonction_dangereuse", r"\b(sleep|benchmark|load_extension|pg_sleep|randomblob)\s*\("),
    ("select_from", r"\bselect\b.+\bfrom\b"),
]
_REGLES_COMPILEES = [(nom, re.compile(motif)) for nom, motif in REGLES]


def normaliser(texte):
    """Rend le texte comparable : décode %27, retire /**/, minuscules, espaces simples."""
    texte = unquote(unquote(str(texte)))
    texte = re.sub(r"/\*.*?\*/", " ", texte)
    return re.sub(r"\s+", " ", texte).strip().lower()


def analyser(texte):
    """Retourne la liste des règles déclenchées (vide si le texte semble normal)."""
    propre = normaliser(texte)
    brut = str(texte).lower()
    return [nom for nom, regle in _REGLES_COMPILEES if regle.search(propre) or regle.search(brut)]


def est_suspect(texte):
    return bool(analyser(texte))


def controler(champs, nom_utilisateur=None, adresse_ip=None):
    """Analyse chaque champ ; journalise un événement par champ suspect.
    Retourne le dictionnaire {champ: [règles]} des champs suspects."""
    suspects = {}
    for champ, valeur in champs.items():
        regles = analyser(valeur)
        if regles:
            suspects[champ] = regles
            base.journaliser(
                "injection_detectee",
                nom_utilisateur=nom_utilisateur,
                adresse_ip=adresse_ip,
                details="champ=%s règles=%s valeur=%s" % (champ, ",".join(regles), valeur),
            )
    return suspects


def incidents_recents(adresse_ip, minutes=FENETRE_MINUTES):
    """Nombre d'échecs de connexion + injections récents pour cette adresse IP."""
    limite = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")
    with base.connexion(lecture_seule=True) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM evenements_securite "
            "WHERE adresse_ip = ? AND horodatage >= ? "
            "AND type_evenement IN ('connexion_echouee', 'injection_detectee')",
            (adresse_ip, limite),
        ).fetchone()[0]


def est_bloquee(adresse_ip):
    return adresse_ip is not None and incidents_recents(adresse_ip) >= SEUIL_BLOCAGE


def connexion_surveillee(nom_utilisateur, mot_de_passe, adresse_ip=None):
    """Connexion complète : blocage, détection, vérification, journal.
    Retourne (statut, utilisateur) avec statut dans ok / refuse / injection / bloque."""
    if est_bloquee(adresse_ip):
        base.journaliser("acces_bloque", nom_utilisateur, adresse_ip, "trop d'incidents récents")
        return "bloque", None
    suspects = controler(
        {"nom_utilisateur": nom_utilisateur, "mot_de_passe": mot_de_passe},
        adresse_ip=adresse_ip,
    )
    utilisateur = base.verifier_connexion(nom_utilisateur, mot_de_passe)
    if utilisateur is not None and not suspects:
        base.journaliser("connexion_reussie", utilisateur["nom_utilisateur"], adresse_ip)
        return "ok", utilisateur
    if suspects:
        return "injection", None
    base.journaliser("connexion_echouee", None, adresse_ip, "identifiants invalides")
    return "refuse", None


def recherche_surveillee(terme, adresse_ip=None):
    """Recherche : détecte et journalise, mais répond toujours via la requête paramétrée."""
    controler({"recherche": terme}, adresse_ip=adresse_ip)
    return base.rechercher_utilisateurs(terme)
