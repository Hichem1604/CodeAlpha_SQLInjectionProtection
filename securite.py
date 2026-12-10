import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENV_CLE = "APP_ENCRYPTION_KEY"
TAILLE_NONCE = 12
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1


def generer_cle():
    return base64.b64encode(os.urandom(32)).decode()


def _charger_cle(cle_b64=None):
    cle_b64 = cle_b64 or os.environ.get(ENV_CLE)
    if not cle_b64:
        raise RuntimeError("Clé de chiffrement absente : définis la variable " + ENV_CLE)
    cle = base64.b64decode(cle_b64)
    if len(cle) != 32:
        raise ValueError("La clé AES-256 doit faire exactement 32 octets")
    return cle


def chiffrer(texte, contexte="", cle_b64=None):
    cle = _charger_cle(cle_b64)
    nonce = os.urandom(TAILLE_NONCE)
    chiffre = AESGCM(cle).encrypt(nonce, texte.encode("utf-8"), contexte.encode("utf-8"))
    return base64.b64encode(nonce + chiffre).decode()


def dechiffrer(jeton, contexte="", cle_b64=None):
    cle = _charger_cle(cle_b64)
    brut = base64.b64decode(jeton)
    nonce, chiffre = brut[:TAILLE_NONCE], brut[TAILLE_NONCE:]
    return AESGCM(cle).decrypt(nonce, chiffre, contexte.encode("utf-8")).decode("utf-8")


def hacher_mot_de_passe(mot_de_passe):
    sel = os.urandom(16)
    empreinte = hashlib.scrypt(
        mot_de_passe.encode("utf-8"), salt=sel, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
    )
    return "$".join([
        "scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
        base64.b64encode(sel).decode(), base64.b64encode(empreinte).decode(),
    ])


def verifier_mot_de_passe(mot_de_passe, stocke):
    try:
        algo, n, r, p, sel_b64, empreinte_b64 = stocke.split("$")
        if algo != "scrypt":
            return False
        sel = base64.b64decode(sel_b64)
        attendu = base64.b64decode(empreinte_b64)
        calcule = hashlib.scrypt(
            mot_de_passe.encode("utf-8"), salt=sel, n=int(n), r=int(r), p=int(p), dklen=len(attendu)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(calcule, attendu)


if __name__ == "__main__":
    print("Clé AES-256 (à garder secrète) :", generer_cle())