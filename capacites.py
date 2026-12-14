"""Étape 5 : jetons de capacité (capability code mechanism).

Idée : le client n'envoie jamais de SQL ni de nom d'action libre. Il présente
un jeton signé par le serveur, qui l'autorise à UNE action précise du
catalogue ACTIONS, éventuellement sur UNE ressource précise, pendant un temps
limité. Le serveur n'exécute que des requêtes paramétrées prévues à l'avance.

Format : base64url(charge_json) + "." + base64url(HMAC-SHA256(clé, charge)).
La clé de signature (APP_CAPABILITY_KEY) est distincte de la clé AES.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

import base
import detection
import securite

ENV_CLE = "APP_CAPABILITY_KEY"
DUREE_PAR_DEFAUT = 300
DUREE_MAX = 3600
TAILLE_MAX_TERME = 100

# Catalogue des capacités : qui peut obtenir quoi.
ACTIONS = {
    "rechercher": {"roles": ("lecteur", "admin"), "ressource": False},
    "lire_profil": {"roles": ("lecteur", "admin"), "ressource": True},
    "lister": {"roles": ("admin",), "ressource": False},
    "journal": {"roles": ("admin",), "ressource": False},
}


class CapaciteRefusee(Exception):
    """Refus d'une capacité. 'raison' sert au journal, pas à être montrée au client."""

    def __init__(self, raison):
        super().__init__(raison)
        self.raison = raison


def generer_cle():
    return securite.generer_cle()


def _charger_cle():
    cle_b64 = os.environ.get(ENV_CLE)
    if not cle_b64:
        raise RuntimeError("Clé des jetons absente : définis la variable " + ENV_CLE)
    cle = base64.b64decode(cle_b64)
    if len(cle) != 32:
        raise ValueError("La clé des jetons doit faire exactement 32 octets")
    cle_aes = os.environ.get(securite.ENV_CLE)
    if cle_aes and base64.b64decode(cle_aes) == cle:
        raise ValueError("La clé des jetons doit être différente de la clé AES")
    return cle


def _horodatage_unix():
    return int(time.time())


def _encoder(octets):
    return base64.urlsafe_b64encode(octets).decode().rstrip("=")


def _decoder(texte):
    return base64.urlsafe_b64decode(texte + "=" * (-len(texte) % 4))


def _signer(charge_b64):
    return hmac.new(_charger_cle(), charge_b64.encode("utf-8"), hashlib.sha256).digest()


# ---------- table des jetons utilisés ou révoqués ----------

def _assurer_table(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS jetons_invalides ("
        "jti TEXT PRIMARY KEY, motif TEXT NOT NULL, "
        "expire_le INTEGER NOT NULL, enregistre_le INTEGER NOT NULL)"
    )


def _invalider(jti, motif, expire_le):
    """Marque le jeton comme invalide. Retourne False s'il l'était déjà (atomique)."""
    with base.connexion() as conn:
        _assurer_table(conn)
        curseur = conn.execute(
            "INSERT INTO jetons_invalides (jti, motif, expire_le, enregistre_le) "
            "VALUES (?, ?, ?, ?) ON CONFLICT (jti) DO NOTHING",
            (jti, motif, expire_le, _horodatage_unix()),
        )
        return curseur.rowcount == 1


def _motif_invalidation(jti):
    with base.connexion() as conn:
        _assurer_table(conn)
        ligne = conn.execute(
            "SELECT motif FROM jetons_invalides WHERE jti = ?", (jti,)
        ).fetchone()
    return ligne[0] if ligne else None


def purger():
    """Supprime les entrées dont le jeton est de toute façon expiré."""
    with base.connexion() as conn:
        _assurer_table(conn)
        return conn.execute(
            "DELETE FROM jetons_invalides WHERE expire_le < ?", (_horodatage_unix(),)
        ).rowcount


# ---------- émission ----------

def _role(nom_utilisateur):
    with base.connexion(lecture_seule=True) as conn:
        ligne = conn.execute(
            "SELECT role FROM utilisateurs WHERE nom_utilisateur = ?", (nom_utilisateur,)
        ).fetchone()
    return ligne[0] if ligne else None


def delivrer(nom_utilisateur, action, ressource=None, duree=DUREE_PAR_DEFAUT, usage_unique=True):
    """Émet un jeton après avoir vérifié que cet utilisateur a le droit à cette capacité."""
    if action not in ACTIONS:
        raise CapaciteRefusee("action")
    if not isinstance(duree, int) or not 0 < duree <= DUREE_MAX:
        raise CapaciteRefusee("duree")
    role = _role(nom_utilisateur)
    if role is None:
        raise CapaciteRefusee("utilisateur")
    regle = ACTIONS[action]
    if role not in regle["roles"]:
        raise CapaciteRefusee("droits")
    if regle["ressource"] and not ressource:
        raise CapaciteRefusee("ressource")
    if not regle["ressource"] and ressource:
        raise CapaciteRefusee("ressource")
    if action == "lire_profil" and role != "admin" and ressource != nom_utilisateur:
        raise CapaciteRefusee("droits")
    charge = {
        "v": 1,
        "act": action,
        "sub": nom_utilisateur,
        "res": ressource,
        "exp": _horodatage_unix() + duree,
        "jti": secrets.token_hex(16),
        "uu": bool(usage_unique),
    }
    charge_b64 = _encoder(json.dumps(charge, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return charge_b64 + "." + _encoder(_signer(charge_b64))


# ---------- vérification ----------

def verifier(jeton):
    """Contrôle signature, format, expiration, action connue, jeton non utilisé/révoqué.
    Retourne la charge du jeton, ou lève CapaciteRefusee."""
    if not isinstance(jeton, str):
        raise CapaciteRefusee("format")
    parties = jeton.split(".")
    if len(parties) != 2:
        raise CapaciteRefusee("format")
    charge_b64, signature_b64 = parties
    try:
        signature = _decoder(signature_b64)
    except ValueError:
        raise CapaciteRefusee("format") from None
    if not hmac.compare_digest(signature, _signer(charge_b64)):
        raise CapaciteRefusee("signature")
    try:
        charge = json.loads(_decoder(charge_b64))
        if charge["v"] != 1:
            raise ValueError
        if not (isinstance(charge["exp"], int) and isinstance(charge["jti"], str)
                and isinstance(charge["sub"], str) and isinstance(charge["act"], str)):
            raise TypeError
        charge["res"], charge["uu"]
    except (ValueError, KeyError, TypeError):
        raise CapaciteRefusee("format") from None
    if _horodatage_unix() >= charge["exp"]:
        raise CapaciteRefusee("expire")
    if charge["act"] not in ACTIONS:
        raise CapaciteRefusee("action")
    motif = _motif_invalidation(charge["jti"])
    if motif is not None:
        raise CapaciteRefusee("revoque" if motif == "revoque" else "deja_utilise")
    return charge


def revoquer(jeton):
    """Invalide un jeton encore valide. Retourne False s'il ne l'était plus."""
    try:
        charge = verifier(jeton)
    except CapaciteRefusee as erreur:
        if erreur.raison in ("deja_utilise", "revoque"):
            return False
        raise
    return _invalider(charge["jti"], "revoque", charge["exp"])


# ---------- exécution ----------

def _valider_parametres(charge, params):
    if charge["act"] == "rechercher":
        terme = params.get("terme")
        if not isinstance(terme, str) or len(terme) > TAILLE_MAX_TERME:
            raise CapaciteRefusee("parametre")
        return {"terme": terme}
    if charge["act"] == "journal":
        limite = params.get("limite", 50)
        if not isinstance(limite, int) or isinstance(limite, bool) or not 1 <= limite <= 200:
            raise CapaciteRefusee("parametre")
        return {"limite": limite}
    return {}


def _executer_action(charge, arguments, adresse_ip):
    action = charge["act"]
    if action == "rechercher":
        return detection.recherche_surveillee(arguments["terme"], adresse_ip)
    if action == "lire_profil":
        return base.lire_profil(charge["res"])
    if action == "lister":
        return base.lister_utilisateurs()
    return base.lister_evenements(arguments["limite"])


def executer(jeton, params=None, adresse_ip=None):
    """Seule porte d'entrée vers les données : un jeton valide, ou rien.
    Ordre : vérifier, valider les paramètres, revérifier les droits, consommer, exécuter."""
    params = params or {}
    try:
        charge = verifier(jeton)
        role = _role(charge["sub"])
        if role is None or role not in ACTIONS[charge["act"]]["roles"]:
            raise CapaciteRefusee("droits")
        arguments = _valider_parametres(charge, params)
        if charge["uu"] and not _invalider(charge["jti"], "utilise", charge["exp"]):
            raise CapaciteRefusee("deja_utilise")
    except CapaciteRefusee as erreur:
        # On journalise la raison, jamais le jeton lui-même (c'est un secret).
        base.journaliser("jeton_refuse", adresse_ip=adresse_ip, details="raison=" + erreur.raison)
        raise
    base.journaliser(
        "capacite_utilisee", nom_utilisateur=charge["sub"], adresse_ip=adresse_ip,
        details="action=" + charge["act"],
    )
    return _executer_action(charge, arguments, adresse_ip)


if __name__ == "__main__":
    print("Clé des jetons (à garder secrète, différente de la clé AES) :", generer_cle())