"""Crée un utilisateur depuis le terminal. Le mot de passe est saisi sans écho,
donc il n'apparaît ni à l'écran ni dans l'historique des commandes.

Exemple : python creer_utilisateur.py admin admin@mail.com --role admin
"""
import argparse
import getpass
import os
import sys

import base

LONGUEUR_MIN = 10


def main(argv=None):
    parser = argparse.ArgumentParser(description="Créer un utilisateur")
    parser.add_argument("nom")
    parser.add_argument("email")
    parser.add_argument("--role", choices=base.ROLES, default="lecteur")
    args = parser.parse_args(argv)

    mot_de_passe = getpass.getpass("Mot de passe : ")
    if mot_de_passe != getpass.getpass("Confirmer : "):
        print("Les deux saisies sont différentes.")
        return 1
    if len(mot_de_passe) < LONGUEUR_MIN:
        print("Mot de passe trop court (minimum %d caractères)." % LONGUEUR_MIN)
        return 1

    if os.environ.get("APP_DB_PATH"):
        base.DB_NAME = os.environ["APP_DB_PATH"]
    base.init_db()
    if base.creer_utilisateur(args.nom, mot_de_passe, args.email, role=args.role):
        print("Utilisateur", args.nom, "créé avec le rôle", args.role)
        return 0
    print("Cet utilisateur existe déjà.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
    