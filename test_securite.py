import pytest
from cryptography.exceptions import InvalidTag

import securite
from securite import (
    chiffrer,
    dechiffrer,
    generer_cle,
    hacher_mot_de_passe,
    verifier_mot_de_passe,
)


@pytest.fixture(autouse=True)
def cle_de_test(monkeypatch):
    monkeypatch.setenv(securite.ENV_CLE, generer_cle())


def test_chiffrement_aller_retour():
    jeton = chiffrer("ahmed@mail.com")
    assert dechiffrer(jeton) == "ahmed@mail.com"


def test_le_texte_chiffre_ne_contient_pas_le_clair():
    assert "ahmed" not in chiffrer("ahmed@mail.com")


def test_deux_chiffrements_du_meme_texte_sont_differents():
    assert chiffrer("secret") != chiffrer("secret")


def test_donnee_modifiee_est_detectee():
    jeton = chiffrer("secret")
    brut = bytearray(securite.base64.b64decode(jeton))
    brut[-1] ^= 1
    falsifie = securite.base64.b64encode(bytes(brut)).decode()
    with pytest.raises(InvalidTag):
        dechiffrer(falsifie)


def test_mauvaise_cle_echoue():
    jeton = chiffrer("secret")
    with pytest.raises(InvalidTag):
        dechiffrer(jeton, cle_b64=generer_cle())


def test_contexte_different_echoue():
    jeton = chiffrer("secret", contexte="utilisateur:1")
    assert dechiffrer(jeton, contexte="utilisateur:1") == "secret"
    with pytest.raises(InvalidTag):
        dechiffrer(jeton, contexte="utilisateur:2")


def test_cle_de_mauvaise_taille_refusee():
    cle_courte = securite.base64.b64encode(b"trop-courte").decode()
    with pytest.raises(ValueError):
        chiffrer("secret", cle_b64=cle_courte)


def test_cle_absente(monkeypatch):
    monkeypatch.delenv(securite.ENV_CLE)
    with pytest.raises(RuntimeError):
        chiffrer("secret")


def test_mot_de_passe_correct_et_incorrect():
    stocke = hacher_mot_de_passe("Mot2Passe-Solide")
    assert verifier_mot_de_passe("Mot2Passe-Solide", stocke) is True
    assert verifier_mot_de_passe("mauvais", stocke) is False


def test_deux_hachages_du_meme_mot_de_passe_different():
    assert hacher_mot_de_passe("abc") != hacher_mot_de_passe("abc")


def test_le_hachage_ne_contient_pas_le_mot_de_passe():
    assert "Mot2Passe" not in hacher_mot_de_passe("Mot2Passe-Solide")


def test_format_de_hachage_invalide_ne_plante_pas():
    assert verifier_mot_de_passe("abc", "n'importe quoi") is False
    