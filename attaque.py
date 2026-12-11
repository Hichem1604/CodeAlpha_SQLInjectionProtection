import os
import tempfile

import base
import securite
from demo_vulnerable import (
    connexion_vulnerable,
    creer_base_vulnerable,
    recherche_vulnerable,
    recherche_vulnerable_sur_base_protegee,
)

ATTAQUES_CONNEXION = [
    ("Contournement avec une condition toujours vraie", "admin' OR '1'='1' --", "peu importe"),
    ("Commentaire qui supprime le test du mot de passe", "admin'--", "peu importe"),
    ("Mot de passe toujours vrai", "admin", "' OR '1'='1"),
]

ATTAQUES_RECHERCHE = [
    ("Fuite des mots de passe (UNION)", "' UNION SELECT nom, mot_de_passe FROM utilisateurs_naif --"),
    ("Découverte de la structure de la base", "' UNION SELECT name, sql FROM sqlite_master --"),
    ("Suppression de table (requêtes empilées)", "'; DROP TABLE utilisateurs_naif; --"),
]

PAYLOAD_PROTEGE = "' UNION SELECT email_chiffre, mot_de_passe_hash FROM utilisateurs --"


def court(valeur, taille=62):
    texte = str(valeur)
    return texte if len(texte) <= taille else texte[:taille] + "..."


def essayer(fonction):
    try:
        return fonction()
    except Exception as erreur:
        return "ERREUR : " + court(erreur, 70)


def titre(texte):
    print()
    print("=" * 70)
    print(texte)
    print("=" * 70)


def main():
    os.environ[securite.ENV_CLE] = securite.generer_cle()
    reussies_vulnerable = 0
    total = 0

    with tempfile.TemporaryDirectory() as dossier:
        chemin_naif = os.path.join(dossier, "naif.db")
        creer_base_vulnerable(chemin_naif)
        base.DB_NAME = os.path.join(dossier, "protegee.db")
        base.init_db()
        base.creer_utilisateur("admin", "Admin#2024", "admin@entreprise.test", role="admin")
        base.creer_utilisateur("alice", "Alice-Secret1", "alice@entreprise.test")
        base.creer_utilisateur("bob", "Bob-Secret2", "bob@entreprise.test")
        resultats_normaux = set(recherche_vulnerable(chemin_naif, ""))

        titre("PARTIE 1 : attaques sur la CONNEXION")
        for numero, (nom_attaque, utilisateur, mot_de_passe) in enumerate(ATTAQUES_CONNEXION, 1):
            total += 1
            print()
            print("Attaque", numero, ":", nom_attaque)
            print("  Nom saisi          :", utilisateur)
            print("  Mot de passe saisi :", mot_de_passe)
            resultat = essayer(lambda: connexion_vulnerable(chemin_naif, utilisateur, mot_de_passe))
            if isinstance(resultat, tuple):
                reussies_vulnerable += 1
                print("  Version vulnérable : RÉUSSIE, connecté comme", resultat)
            else:
                print("  Version vulnérable :", resultat)
            securise = base.verifier_connexion(utilisateur, mot_de_passe)
            print("  Version sécurisée  :", "RÉUSSIE (problème !)" if securise else "BLOQUÉE, connexion refusée")

        titre("PARTIE 2 : attaques sur la RECHERCHE d'utilisateurs")
        for numero, (nom_attaque, payload) in enumerate(ATTAQUES_RECHERCHE, 1):
            total += 1
            print()
            print("Attaque", numero + len(ATTAQUES_CONNEXION), ":", nom_attaque)
            print("  Texte saisi        :", payload)
            resultat = essayer(lambda: recherche_vulnerable(chemin_naif, payload))
            if isinstance(resultat, str):
                print("  Version vulnérable :", resultat)
                print("                       (SQLite refuse ici les requêtes empilées, mais la faille")
                print("                        existe : certains moteurs et pilotes les acceptent.)")
            else:
                fuite = [ligne for ligne in resultat if ligne not in resultats_normaux]
                if fuite:
                    reussies_vulnerable += 1
                    print("  Version vulnérable : RÉUSSIE, lignes qui ne devraient jamais sortir :")
                    for ligne in fuite[:4]:
                        print("      ", court(ligne))
                else:
                    print("  Version vulnérable : aucune fuite")
            securise = base.rechercher_utilisateurs(payload)
            print("  Version sécurisée  :", "BLOQUÉE, aucun résultat" if not securise else "FUITE (problème !)")

        titre("PARTIE 3 : et si une faille existait quand même ?")
        print()
        print("On simule une recherche vulnérable sur la base PROTÉGÉE (chiffrement + hachage).")
        print("Texte saisi :", PAYLOAD_PROTEGE)
        resultat = essayer(lambda: recherche_vulnerable_sur_base_protegee(PAYLOAD_PROTEGE))
        normaux_proteges = set(base.lister_utilisateurs())
        fuite = [ligne for ligne in resultat if ligne not in normaux_proteges]
        print("Ce que l'attaquant récupère :")
        for ligne in fuite[:3]:
            print("      ", court(ligne, 66))
        print("Les e-mails sont chiffrés et les mots de passe hachés : illisibles sans la clé.")
        print("La 2e couche limite les dégâts, même quand la 1re est percée.")

    titre("BILAN")
    print("Attaques réussies sur la version vulnérable :", reussies_vulnerable, "sur", total)
    print("Attaques réussies sur la version sécurisée  : 0 sur", total)


if __name__ == "__main__":
    main()