import json

import pytest

import base
import capacites
import securite
from capacites import CapaciteRefusee, delivrer, executer, revoquer, verifier


@pytest.fixture(autouse=True)
def environnement(tmp_path, monkeypatch):
    monkeypatch.setenv(securite.ENV_CLE, securite.generer_cle())
    monkeypatch.setenv(capacites.ENV_CLE, capacites.generer_cle())
    monkeypatch.setattr(base, "DB_NAME", str(tmp_path / "t.db"))
    base.init_db()
    base.creer_utilisateur("admin", "Admin#2024", "admin@mail.com", role="admin")
    base.creer_utilisateur("alice", "Alice-Secret1", "alice@mail.com")
    base.creer_utilisateur("bob", "Bob-Secret2", "bob@mail.com")


def raison(fonction, *args, **kwargs):
    with pytest.raises(CapaciteRefusee) as erreur:
        fonction(*args, **kwargs)
    return erreur.value.raison


def avancer_horloge(monkeypatch, secondes):
    depart = capacites._horodatage_unix()
    monkeypatch.setattr(capacites, "_horodatage_unix", lambda: depart + secondes)


# ---------- usage normal ----------

def test_recherche_avec_un_jeton_valide():
    jeton = delivrer("alice", "rechercher")
    assert executer(jeton, {"terme": "ali"}) == [("alice", "lecteur")]


def test_lecture_de_son_propre_profil():
    jeton = delivrer("alice", "lire_profil", ressource="alice")
    assert executer(jeton)["email"] == "alice@mail.com"


def test_un_admin_peut_lister_et_lire_le_journal():
    assert len(executer(delivrer("admin", "lister"))) == 3
    assert isinstance(executer(delivrer("admin", "journal"), {"limite": 10}), list)


# ---------- droits ----------

def test_un_lecteur_ne_peut_pas_obtenir_une_capacite_admin():
    assert raison(delivrer, "alice", "lister") == "droits"
    assert raison(delivrer, "alice", "journal") == "droits"


def test_un_lecteur_ne_peut_pas_lire_le_profil_d_un_autre():
    assert raison(delivrer, "alice", "lire_profil", ressource="bob") == "droits"


def test_un_admin_peut_lire_le_profil_d_un_autre():
    assert executer(delivrer("admin", "lire_profil", ressource="bob"))["email"] == "bob@mail.com"


def test_le_jeton_est_lie_a_sa_ressource():
    jeton = delivrer("alice", "lire_profil", ressource="alice")
    assert executer(jeton, {"nom": "bob", "ressource": "bob"})["nom_utilisateur"] == "alice"


def test_ressource_obligatoire_ou_interdite():
    assert raison(delivrer, "alice", "lire_profil") == "ressource"
    assert raison(delivrer, "alice", "rechercher", ressource="x") == "ressource"


def test_utilisateur_inconnu_et_action_inconnue():
    assert raison(delivrer, "fantome", "rechercher") == "utilisateur"
    assert raison(delivrer, "alice", "supprimer_tout") == "action"


def test_les_droits_sont_reverifies_a_l_execution():
    jeton = delivrer("admin", "lister")
    conn = base.sqlite3.connect(base.DB_NAME)
    conn.execute("UPDATE utilisateurs SET role = 'lecteur' WHERE nom_utilisateur = 'admin'")
    conn.commit()
    conn.close()
    assert raison(executer, jeton) == "droits"


# ---------- falsification ----------

def test_signature_modifiee_refusee():
    jeton = delivrer("alice", "rechercher")
    falsifie = jeton[:-2] + ("AA" if not jeton.endswith("AA") else "BB")
    assert raison(verifier, falsifie) == "signature"


def test_charge_modifiee_refusee():
    jeton = delivrer("alice", "rechercher")
    charge_b64, signature = jeton.split(".")
    charge = json.loads(capacites._decoder(charge_b64))
    charge["act"] = "lister"
    charge["sub"] = "admin"
    nouvelle = capacites._encoder(json.dumps(charge).encode())
    assert raison(verifier, nouvelle + "." + signature) == "signature"


def test_jeton_signe_avec_une_autre_cle_refuse(monkeypatch):
    monkeypatch.setenv(capacites.ENV_CLE, capacites.generer_cle())
    jeton_pirate = delivrer("admin", "lister")
    monkeypatch.setenv(capacites.ENV_CLE, capacites.generer_cle())
    assert raison(verifier, jeton_pirate) == "signature"


@pytest.mark.parametrize("pourri", ["", "n'importe quoi", "a.b", "a.b.c", "é.é", "....", None, 42])
def test_jetons_mal_formes_ne_plantent_pas(pourri):
    assert raison(verifier, pourri) in ("format", "signature")


# ---------- durée, usage unique, révocation ----------

def test_jeton_expire(monkeypatch):
    jeton = delivrer("alice", "rechercher", duree=60)
    avancer_horloge(monkeypatch, 61)
    assert raison(executer, jeton, {"terme": "a"}) == "expire"


def test_duree_invalide_refusee():
    assert raison(delivrer, "alice", "rechercher", duree=0) == "duree"
    assert raison(delivrer, "alice", "rechercher", duree=capacites.DUREE_MAX + 1) == "duree"


def test_usage_unique():
    jeton = delivrer("alice", "rechercher")
    executer(jeton, {"terme": "a"})
    assert raison(executer, jeton, {"terme": "a"}) == "deja_utilise"


def test_usage_multiple_puis_revocation():
    jeton = delivrer("alice", "rechercher", usage_unique=False)
    executer(jeton, {"terme": "a"})
    executer(jeton, {"terme": "a"})
    assert revoquer(jeton) is True
    assert revoquer(jeton) is False
    assert raison(executer, jeton, {"terme": "a"}) == "revoque"


def test_un_parametre_invalide_ne_consomme_pas_le_jeton():
    jeton = delivrer("alice", "rechercher")
    assert raison(executer, jeton, {"terme": 123}) == "parametre"
    assert raison(executer, jeton, {"terme": "x" * 500}) == "parametre"
    assert executer(jeton, {"terme": "ali"}) == [("alice", "lecteur")]


def test_la_purge_supprime_les_entrees_expirees(monkeypatch):
    executer(delivrer("alice", "rechercher", duree=60), {"terme": "a"})
    assert capacites.purger() == 0
    avancer_horloge(monkeypatch, 120)
    assert capacites.purger() == 1


# ---------- double couche : jeton valide + injection ----------

def test_un_jeton_valide_ne_permet_pas_l_injection():
    jeton = delivrer("alice", "rechercher")
    payload = "' UNION SELECT nom_utilisateur, mot_de_passe_hash FROM utilisateurs --"
    assert executer(jeton, {"terme": payload}, adresse_ip="8.8.8.8") == []
    assert base.compter_evenements("injection_detectee") == 1


# ---------- journal ----------

def test_les_refus_sont_journalises_sans_le_jeton():
    jeton = delivrer("alice", "rechercher")
    executer(jeton, {"terme": "a"})
    with pytest.raises(CapaciteRefusee):
        executer(jeton, {"terme": "a"}, adresse_ip="7.7.7.7")
    evenement = base.lister_evenements()[0]
    assert evenement[1] == "jeton_refuse" and evenement[3] == "7.7.7.7"
    assert "deja_utilise" in evenement[4] and jeton not in evenement[4]
    assert base.compter_evenements("capacite_utilisee") == 1


# ---------- clés ----------

def test_cle_absente(monkeypatch):
    monkeypatch.delenv(capacites.ENV_CLE)
    with pytest.raises(RuntimeError):
        delivrer("alice", "rechercher")


def test_la_cle_des_jetons_ne_remplace_jamais_la_cle_aes(monkeypatch):
    monkeypatch.setenv(capacites.ENV_CLE, securite.os.environ[securite.ENV_CLE])
    with pytest.raises(ValueError):
        delivrer("alice", "rechercher")


def test_cle_de_mauvaise_taille(monkeypatch):
    monkeypatch.setenv(capacites.ENV_CLE, securite.base64.b64encode(b"courte").decode())
    with pytest.raises(ValueError):
        delivrer("alice", "rechercher")
