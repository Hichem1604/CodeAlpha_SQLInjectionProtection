"""Étape 6 : application web Flask.

Chaque accès aux données suit le même chemin :
  connexion (detection.connexion_surveillee) -> session signée
  -> jeton de capacité (/api/jeton) -> exécution (/api/executer)
Le navigateur n'envoie jamais de SQL : seulement un jeton signé et des paramètres,
qui finissent dans des requêtes paramétrées (base.py).

Variables d'environnement requises :
  APP_ENCRYPTION_KEY  clé AES-256 (chiffrement des e-mails)
  APP_CAPABILITY_KEY  clé de signature des jetons (différente de la précédente)
  APP_SECRET_KEY      clé de signature de la session Flask
Optionnelles :
  APP_DB_PATH, APP_HOST, APP_PORT, APP_HTTPS=1 (cookie Secure), APP_PROXY_HOPS=n
"""
import os
import secrets
from datetime import timedelta
from functools import wraps

from flask import Flask, Response, jsonify, request, session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import base
import capacites
import detection
import securite

LONGUEUR_MAX = 200
LONGUEUR_MAX_JETON = 1000

# raison interne -> (code HTTP, message montré au client). Le client ne voit jamais la raison exacte.
REFUS = {
    "format": (401, "Jeton invalide ou expiré"),
    "signature": (401, "Jeton invalide ou expiré"),
    "expire": (401, "Jeton invalide ou expiré"),
    "revoque": (401, "Jeton invalide ou expiré"),
    "deja_utilise": (401, "Jeton invalide ou expiré"),
    "droits": (403, "Accès refusé"),
    "utilisateur": (403, "Accès refusé"),
    "sujet": (403, "Accès refusé"),
    "action": (400, "Requête invalide"),
    "ressource": (400, "Requête invalide"),
    "duree": (400, "Requête invalide"),
    "parametre": (400, "Paramètres invalides"),
}

PAGE = r"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Espace sécurisé</title>
<style nonce="__NONCE__">
  body { font-family: system-ui, sans-serif; background: #f4f6f8; margin: 0; color: #1d2733; }
  main { max-width: 640px; margin: 2rem auto; padding: 0 1rem; }
  section { background: #fff; border: 1px solid #d6dbe1; border-radius: 8px; padding: 1.2rem; margin-bottom: 1rem; }
  [hidden] { display: none !important; }
  label { display: block; margin: 0.6rem 0 0.2rem; font-weight: 600; }
  input { width: 100%; padding: 0.5rem; box-sizing: border-box; border: 1px solid #b6bec8; border-radius: 4px; }
  button { margin: 0.6rem 0.4rem 0 0; padding: 0.5rem 0.9rem; border: 0; border-radius: 4px; background: #1f3a5f; color: #fff; cursor: pointer; }
  button.secondaire { background: #5b6b7d; }
  pre { background: #101828; color: #e6edf5; padding: 0.8rem; border-radius: 6px; overflow-x: auto; min-height: 3rem; white-space: pre-wrap; }
  .erreur { color: #b42318; min-height: 1.2rem; }
</style>
</head>
<body>
<main>
  <h1>Espace sécurisé</h1>
  <section id="connexion">
    <form id="form-connexion">
      <label for="nom">Nom d'utilisateur</label>
      <input id="nom" autocomplete="username" maxlength="200" required>
      <label for="mdp">Mot de passe</label>
      <input id="mdp" type="password" autocomplete="current-password" maxlength="200" required>
      <button type="submit">Se connecter</button>
    </form>
    <p id="message-connexion" class="erreur" role="alert"></p>
  </section>
  <section id="espace" hidden>
    <p>Connecté : <strong id="qui"></strong>
      <button id="deconnexion" class="secondaire" type="button">Se déconnecter</button></p>
    <form id="form-recherche">
      <label for="terme">Rechercher un utilisateur</label>
      <input id="terme" maxlength="100">
      <button type="submit">Rechercher</button>
      <button id="btn-profil" type="button">Mon profil</button>
    </form>
    <div id="admin" hidden>
      <button id="btn-liste" type="button">Liste des utilisateurs</button>
      <button id="btn-journal" type="button">Journal de sécurité</button>
    </div>
    <pre id="sortie"></pre>
  </section>
</main>
<script nonce="__NONCE__">
"use strict";
const $ = (id) => document.getElementById(id);

async function appeler(url, corps) {
  const options = { method: corps === undefined ? "GET" : "POST", credentials: "same-origin" };
  if (corps !== undefined) {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(corps);
  }
  const reponse = await fetch(url, options);
  let donnees = {};
  try { donnees = await reponse.json(); } catch (e) { donnees = {}; }
  return { ok: reponse.ok, statut: reponse.status, donnees: donnees };
}

function montrer(utilisateur) {
  $("connexion").hidden = utilisateur !== null;
  $("espace").hidden = utilisateur === null;
  $("admin").hidden = !(utilisateur && utilisateur.role === "admin");
  $("qui").textContent = utilisateur ? utilisateur.utilisateur + " (" + utilisateur.role + ")" : "";
  $("sortie").textContent = "";
}

async function utiliser(action, ressource, params) {
  const jeton = await appeler("/api/jeton", { action: action, ressource: ressource });
  const resultat = jeton.ok
    ? await appeler("/api/executer", { jeton: jeton.donnees.jeton, params: params })
    : jeton;
  if (resultat.statut === 401 && resultat.donnees.erreur === "Non connecté") { montrer(null); return; }
  $("sortie").textContent = resultat.ok
    ? JSON.stringify(resultat.donnees.resultat, null, 2)
    : "Refusé (" + resultat.statut + ") : " + (resultat.donnees.erreur || "erreur");
}

$("form-connexion").addEventListener("submit", async (evenement) => {
  evenement.preventDefault();
  const r = await appeler("/api/connexion", { nom_utilisateur: $("nom").value, mot_de_passe: $("mdp").value });
  $("mdp").value = "";
  $("message-connexion").textContent = r.ok ? "" : (r.donnees.erreur || "Erreur");
  if (r.ok) { montrer(r.donnees); }
});

$("form-recherche").addEventListener("submit", (evenement) => {
  evenement.preventDefault();
  utiliser("rechercher", null, { terme: $("terme").value });
});
$("btn-profil").addEventListener("click", async () => {
  const moi = await appeler("/api/moi");
  if (moi.ok) { utiliser("lire_profil", moi.donnees.utilisateur, {}); } else { montrer(null); }
});
$("btn-liste").addEventListener("click", () => utiliser("lister", null, {}));
$("btn-journal").addEventListener("click", () => utiliser("journal", null, { limite: 20 }));
$("deconnexion").addEventListener("click", async () => { await appeler("/api/deconnexion", {}); montrer(null); });

appeler("/api/moi").then((r) => montrer(r.ok ? r.donnees : null));
</script>
</body>
</html>
"""


def _lire_json():
    """Corps JSON obligatoire. Combiné à SameSite=Lax, cela bloque les requêtes
    intersites (un formulaire pirate ne peut pas envoyer du JSON sans autorisation CORS)."""
    if not request.is_json:
        return None, (jsonify(erreur="Contenu JSON requis"), 415)
    donnees = request.get_json(silent=True)
    if not isinstance(donnees, dict):
        return None, (jsonify(erreur="JSON invalide"), 400)
    return donnees, None


def _texte(donnees, champ, obligatoire=True, maximum=LONGUEUR_MAX):
    valeur = donnees.get(champ)
    if valeur is None and not obligatoire:
        return None
    if not isinstance(valeur, str) or not valeur or len(valeur) > maximum:
        raise ValueError(champ)
    return valeur


def _refus(erreur):
    statut, message = REFUS.get(erreur.raison, (400, "Requête invalide"))
    return jsonify(erreur=message), statut


def connecte(fonction):
    @wraps(fonction)
    def enveloppe(*args, **kwargs):
        if "utilisateur" not in session:
            return jsonify(erreur="Non connecté"), 401
        return fonction(*args, **kwargs)
    return enveloppe


def create_app(config=None):
    config = config or {}
    app = Flask(__name__, static_folder=None)

    cle_session = config.get("SECRET_KEY") or os.environ.get("APP_SECRET_KEY")
    if not cle_session:
        raise RuntimeError("Clé de session absente : définis la variable APP_SECRET_KEY")
    securite._charger_cle()
    capacites._charger_cle()
    if os.environ.get("APP_DB_PATH"):
        base.DB_NAME = os.environ["APP_DB_PATH"]
    base.init_db()

    app.config.update(
        SECRET_KEY=cle_session,
        MAX_CONTENT_LENGTH=16 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=config.get("SESSION_COOKIE_SECURE", os.environ.get("APP_HTTPS") == "1"),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    sauts = int(config.get("PROXY_HOPS", os.environ.get("APP_PROXY_HOPS", "0")))
    if sauts > 0:
        # Ne faire confiance qu'au nombre exact de proxys connus devant l'application.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=sauts, x_proto=sauts)

    @app.after_request
    def en_tetes(reponse):
        reponse.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        reponse.headers["X-Frame-Options"] = "DENY"
        reponse.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            reponse.headers["Cache-Control"] = "no-store"
        return reponse

    @app.errorhandler(HTTPException)
    def erreur_http(erreur):
        return jsonify(erreur=erreur.name), erreur.code

    @app.errorhandler(Exception)
    def erreur_interne(erreur):
        app.logger.exception("Erreur interne")
        return jsonify(erreur="Erreur interne"), 500

    @app.get("/")
    def accueil():
        nonce = secrets.token_urlsafe(16)
        reponse = Response(PAGE.replace("__NONCE__", nonce), mimetype="text/html")
        reponse.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        ) % (nonce, nonce)
        return reponse

    @app.get("/sante")
    def sante():
        return jsonify(statut="ok")

    @app.post("/api/connexion")
    def api_connexion():
        donnees, erreur = _lire_json()
        if erreur:
            return erreur
        try:
            nom = _texte(donnees, "nom_utilisateur")
            mot_de_passe = _texte(donnees, "mot_de_passe")
        except ValueError:
            return jsonify(erreur="Champs invalides"), 400
        statut, utilisateur = detection.connexion_surveillee(nom, mot_de_passe, request.remote_addr)
        if statut == "ok":
            session.clear()
            session.permanent = True
            session["utilisateur"] = utilisateur["nom_utilisateur"]
            session["role"] = utilisateur["role"]
            return jsonify(utilisateur=utilisateur["nom_utilisateur"], role=utilisateur["role"])
        if statut == "bloque":
            return jsonify(erreur="Trop de tentatives, réessayez plus tard"), 429
        # Même réponse pour un mauvais mot de passe et pour une injection détectée.
        return jsonify(erreur="Identifiants invalides"), 401

    @app.post("/api/deconnexion")
    def api_deconnexion():
        session.clear()
        return jsonify(statut="deconnecte")

    @app.get("/api/moi")
    @connecte
    def api_moi():
        return jsonify(utilisateur=session["utilisateur"], role=session["role"])

    @app.post("/api/jeton")
    @connecte
    def api_jeton():
        donnees, erreur = _lire_json()
        if erreur:
            return erreur
        try:
            action = _texte(donnees, "action")
            ressource = _texte(donnees, "ressource", obligatoire=False)
        except ValueError:
            return jsonify(erreur="Champs invalides"), 400
        detection.controler(
            {"action": action, "ressource": ressource or ""},
            nom_utilisateur=session["utilisateur"], adresse_ip=request.remote_addr,
        )
        try:
            jeton = capacites.delivrer(session["utilisateur"], action, ressource)
        except capacites.CapaciteRefusee as refus:
            base.journaliser("jeton_refuse", session["utilisateur"], request.remote_addr,
                             "emission raison=" + refus.raison)
            return _refus(refus)
        return jsonify(jeton=jeton)

    @app.post("/api/executer")
    @connecte
    def api_executer():
        donnees, erreur = _lire_json()
        if erreur:
            return erreur
        params = donnees.get("params", {})
        try:
            jeton = _texte(donnees, "jeton", maximum=LONGUEUR_MAX_JETON)
        except ValueError:
            return jsonify(erreur="Champs invalides"), 400
        if not isinstance(params, dict):
            return jsonify(erreur="Paramètres invalides"), 400
        try:
            # Un jeton ne sert qu'à la personne connectée à qui il a été délivré.
            charge = capacites.verifier(jeton)
            if charge["sub"] != session["utilisateur"]:
                raise capacites.CapaciteRefusee("sujet")
        except capacites.CapaciteRefusee as refus:
            base.journaliser("jeton_refuse", session["utilisateur"], request.remote_addr,
                             "raison=" + refus.raison)
            return _refus(refus)
        try:
            resultat = capacites.executer(jeton, params, adresse_ip=request.remote_addr)
        except capacites.CapaciteRefusee as refus:
            return _refus(refus)
        return jsonify(resultat=resultat)

    return app


def main():
    app = create_app()
    app.run(host=os.environ.get("APP_HOST", "127.0.0.1"), port=int(os.environ.get("APP_PORT", "5000")))


if __name__ == "__main__":
    main()