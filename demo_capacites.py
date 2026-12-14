import os
import tempfile

import base
import capacites
import securite
from capacites import CapaciteRefusee


def titre(texte):
    print()
    print("=" * 70)
    print(texte)
    print("=" * 70)


def tenter(description, fonction):
    try:
        resultat = fonction()
        print("  AUTORISÉ :", description, "->", resultat)
    except CapaciteRefusee as erreur:
        print("  REFUSÉ   :", description, "(raison journalisée :", erreur.raison + ")")


def main():
    os.environ[securite.ENV_CLE] = securite.generer_cle()
    os.environ[capacites.ENV_CLE] = capacites.generer_cle()
    with tempfile.TemporaryDirectory() as dossier:
        base.DB_NAME = os.path.join(dossier, "demo.db")
        base.init_db()
        base.creer_utilisateur("admin", "Admin#2024", "admin@entreprise.test", role="admin")
        base.creer_utilisateur("alice", "Alice-Secret1", "alice@entreprise.test")
        base.creer_utilisateur("bob", "Bob-Secret2", "bob@entreprise.test")

        titre("1. Alice reçoit un jeton pour UNE action : rechercher")
        jeton = capacites.delivrer("alice", "rechercher")
        print("  Jeton :", jeton[:60] + "...")
        tenter("recherche 'ali' avec le jeton", lambda: capacites.executer(jeton, {"terme": "ali"}))
        tenter("même jeton réutilisé (usage unique)", lambda: capacites.executer(jeton, {"terme": "ali"}))

        titre("2. Alice essaie d'élargir ses droits")
        tenter("obtenir la capacité 'lister' (admin seulement)", lambda: capacites.delivrer("alice", "lister"))
        tenter("obtenir le profil de bob", lambda: capacites.delivrer("alice", "lire_profil", ressource="bob"))

        titre("3. Alice falsifie son jeton")
        charge, signature = capacites.delivrer("alice", "rechercher").split(".")
        faux = capacites._encoder(b'{"act":"lister","sub":"admin"}') + "." + signature
        tenter("jeton modifié pour se faire passer pour admin", lambda: capacites.executer(faux, {"terme": "a"}))

        titre("4. Jeton valide + injection SQL : la double couche")
        jeton = capacites.delivrer("alice", "rechercher")
        payload = "' UNION SELECT nom_utilisateur, mot_de_passe_hash FROM utilisateurs --"
        tenter("recherche piégée avec un jeton valide", lambda: capacites.executer(jeton, {"terme": payload}, adresse_ip="6.6.6.6"))

        titre("5. Ce que le journal a retenu")
        for ligne in reversed(base.lister_evenements()):
            print("  ", ligne[1].ljust(18), "ip=" + str(ligne[3]).ljust(8), (ligne[4] or "")[:45])


if __name__ == "__main__":
    main()
