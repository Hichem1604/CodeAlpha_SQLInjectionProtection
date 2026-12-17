# Déploiement sur AWS : guide pas à pas

Ce guide met l'application en ligne sur **une petite machine virtuelle AWS (EC2)**, avec HTTPS.
Durée estimée : 1 à 2 heures, la plupart du temps passée à attendre AWS ou le DNS.

> **Statut de vérification.** Les fichiers de déploiement ont été contrôlés avec les vrais outils
> (`nginx -t`, `shellcheck`, `systemd-analyze verify`, et l'application lancée sous `gunicorn`),
> et 13 tests automatiques surveillent leur cohérence. Ils n'ont **pas** été exécutés sur un vrai serveur AWS :
> si une étape échoue, copiez le message d'erreur (sans aucune clé) pour qu'on le corrige.

---

## 1. Ce que nous allons mettre en place

```
Internet ──HTTPS (443)──▶ nginx ──▶ gunicorn (127.0.0.1:8000) ──▶ Flask (app.py) ──▶ SQLite
                           │                  │
                  limite les connexions   n'écoute QUE en local
                  efface X-Forwarded-For  tourne sous un utilisateur sans droits
```

Pourquoi cette architecture :

- **Une seule petite machine suffit** (« sans exigences système lourdes », comme le demande la consigne).
- **SQLite est un simple fichier** : il a besoin d'un disque qui persiste. Les services à conteneurs éphémères
  perdraient la base à chaque redéploiement.
- **Chaque couche protège la suivante** : nginx filtre et limite, gunicorn n'est jamais exposé à internet,
  et l'application tourne avec le minimum de droits.
- AWS App Runner, souvent recommandé dans les anciens tutoriels, **n'accepte plus de nouveaux clients depuis le 30 avril 2026**.

---

## 2. Avant de commencer

| Il vous faut | Détail |
|---|---|
| Un compte AWS | AWS demande une **carte bancaire** à l'inscription, même pour le plan gratuit. |
| Un nom de domaine | Le sien (quelques euros par an) ou un **sous-domaine gratuit** d'un service tiers (par exemple DuckDNS). Il sert à obtenir le certificat HTTPS. |
| Le code sur GitHub | Dépôt **public** le plus simple. Vérifiez d'abord qu'il ne contient aucun secret (voir ci-dessous). |
| Un terminal PowerShell | Windows 10/11 contient déjà le client `ssh`. |

**Vérifier qu'aucun secret n'est dans le dépôt** (dans le dossier du projet) :

```
git status
git ls-files | Select-String -Pattern "\.db$|\.env|\.pem"
```

La deuxième commande ne doit rien afficher. Votre `.gitignore` exclut déjà `.env` et `*.db`.
Ajoutez-y `*.pem` (la clé d'accès au serveur, voir plus bas) si ce n'est pas fait.

**Fichiers à ajouter au dépôt** (ils sont fournis avec ce guide) :
`app-web.service`, `nginx_app.conf`, `installer_serveur.sh`, `creer_utilisateur_serveur.sh`,
`requirements.txt` (mis à jour), `test_deploiement.py`, `DEPLOIEMENT.md`.

**Un fichier à créer vous-même : `.gitattributes`** (à la racine du projet, dans VS Code). Il empêche Windows
de transformer les fins de ligne des scripts, ce qui les rendrait inutilisables sous Linux :

```
*.sh text eol=lf
*.service text eol=lf
nginx_app.conf text eol=lf
```

Puis `git add .gitattributes`, `git commit`, `git push` avec les autres fichiers.

---

## 3. Coûts et sécurité du compte

- Les nouveaux comptes reçoivent jusqu'à **200 $ de crédits** (100 $ à l'inscription, jusqu'à 100 $ de plus en explorant des services)
  et choisissent entre un **plan gratuit** et un plan payant.
- Le **plan gratuit** ne facture rien : il consomme les crédits, puis **ferme le compte** quand ils sont épuisés
  ou après 6 mois. Passer au plan payant évite cette fermeture.
- Une machine `t3.micro` coûte environ **0,0104 $ par heure** dans la région de Virginie (≈ 7,50 $ par mois si elle tourne en continu).
  Le prix varie selon la région : vérifiez-le dans la console au moment de la création.
- La durée de validité des crédits est indiquée différemment selon les pages de la FAQ AWS (6 ou 12 mois) :
  **regardez la vraie date d'expiration dans la console** (Billing, puis Credits).

À faire dès la création du compte :

1. **Activer l'authentification multifacteur (MFA)** sur le compte racine.
2. **Créer un budget d'alerte** (Billing, puis Budgets, modèle « Zero spend budget » ou un petit montant).
3. Ne **jamais** créer de clés d'accès (« access keys ») pour le compte racine, et ne jamais les mettre dans le code.

---

## 4. Créer le serveur (EC2)

Console AWS, service **EC2**, bouton **Launch instance** :

1. **Nom** : `app-web`.
2. **Image (AMI)** : *Ubuntu Server*, version **LTS** (24.04 ou plus récente).
3. **Type d'instance** : `t3.micro` (ou celui marqué « Free tier eligible » s'il est proposé).
4. **Paire de clés** : *Create new key pair*, type RSA, format **.pem**. Le fichier se télécharge **une seule fois** :
   gardez-le précieusement et ne le mettez jamais dans Git.
5. **Réseau, groupe de sécurité** (le pare-feu d'AWS), trois règles seulement :

   | Type | Port | Source |
   |---|---|---|
   | SSH | 22 | **My IP** (votre adresse seulement) |
   | HTTP | 80 | Anywhere (nécessaire pour Let's Encrypt) |
   | HTTPS | 443 | Anywhere |

   **Ne jamais ouvrir le port 8000** : c'est celui de gunicorn, qui doit rester privé.
6. **Stockage** : 8 Go (la valeur par défaut) suffisent.
7. **Launch instance**, puis attendez l'état « Running ».

> Si votre adresse IP change (changement de réseau ou de fournisseur), l'accès SSH sera bloqué :
> modifiez la règle SSH du groupe de sécurité pour y mettre votre nouvelle adresse.

---

## 5. Une adresse IP fixe et le nom de domaine

Sans adresse fixe, l'IP du serveur change à chaque arrêt/redémarrage et le nom de domaine ne pointe plus au bon endroit.

1. EC2, **Elastic IPs**, **Allocate Elastic IP address**, puis **Actions, Associate** avec votre instance.
   (AWS facture les adresses IPv4 publiques : vérifiez le tarif actuel sur la page de tarification EC2.)
2. Chez votre fournisseur de domaine, créez un **enregistrement A** : `mon-site.exemple.com` vers l'Elastic IP.
3. Attendez la propagation (quelques minutes, parfois davantage) et vérifiez depuis PowerShell :

   ```
   nslookup mon-site.exemple.com
   ```

   La réponse doit contenir votre Elastic IP. **Ne continuez pas tant que ce n'est pas le cas** : Let's Encrypt échouerait.

---

## 6. Se connecter au serveur depuis Windows

Dans PowerShell, dans le dossier où se trouve le fichier `.pem` :

```
icacls .\ma-cle.pem /inheritance:r
icacls .\ma-cle.pem /grant:r "$($env:USERNAME):(R)"
ssh -i .\ma-cle.pem ubuntu@VOTRE_ELASTIC_IP
```

Les deux premières lignes retirent les droits trop larges du fichier (sinon `ssh` refuse avec
`UNPROTECTED PRIVATE KEY FILE`). Le nom d'utilisateur des images Ubuntu est **`ubuntu`**.
Répondez `yes` à la première connexion. Vous êtes sur le serveur quand l'invite commence par `ubuntu@ip-...`.

---

## 7. Installer l'application

**Sur le serveur** (dans la session SSH) :

```
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/VOTRE-COMPTE/CodeAlpha_SQLInjectionProtection.git
cd CodeAlpha_SQLInjectionProtection
sudo DOMAINE=mon-site.exemple.com EMAIL=vous@exemple.com bash installer_serveur.sh
```

Le script s'exécute en 7 étapes numérotées et fait tout seul :

| Étape | Ce qu'il fait |
|---|---|
| 1 | Installe nginx, certbot, Python et les outils |
| 2 | Crée l'utilisateur système `appweb`, **sans connexion possible** |
| 3 | Copie le code dans `/opt/app-web` (sans `.git`, sans `.env`, sans base de données) |
| 4 | Crée l'environnement Python et installe `requirements.txt` |
| 5 | Génère **trois clés aléatoires** dans `/etc/app-web/app.env` (droits `600`, lisible par root seulement) |
| 6 | Installe et démarre le service `app-web`, et vérifie que `/sante` répond |
| 7 | Configure nginx, puis obtient le certificat HTTPS et active la redirection (à une relance, la configuration et le certificat existants sont conservés) |

**Le script est relançable sans danger** : si `/etc/app-web/app.env` existe déjà, les clés sont conservées ; la configuration nginx et le certificat existants le sont aussi.
C'est essentiel : changer la clé AES rendrait illisibles les e-mails déjà chiffrés.

> **Sauvegardez tout de suite la clé AES.** Affichez le fichier avec `sudo cat /etc/app-web/app.env`
> et copiez son contenu dans un gestionnaire de mots de passe. Jamais dans Git, jamais dans un message.

---

## 8. Créer l'administrateur

```
sudo bash /opt/app-web/creer_utilisateur_serveur.sh admin admin@exemple.com --role admin
```

Le mot de passe est demandé **sans s'afficher** (10 caractères minimum), puis confirmé.

---

## 9. Vérifier que tout fonctionne

Depuis votre PC (PowerShell) :

```
curl.exe https://mon-site.exemple.com/sante
curl.exe -I http://mon-site.exemple.com
curl.exe -sI https://mon-site.exemple.com | Select-String -Pattern "content-security|x-frame|x-content"
Test-NetConnection VOTRE_ELASTIC_IP -Port 8000
```

| Commande | Résultat attendu |
|---|---|
| `/sante` | `{"statut":"ok"}` |
| `http://...` | une redirection **301** vers `https://...` |
| en-têtes | `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` présents |
| port 8000 | `TcpTestSucceeded : False` (gunicorn est bien injoignable depuis internet) |

Puis dans le navigateur, sur `https://mon-site.exemple.com` :

1. Connectez-vous en admin.
2. Cherchez `adm` : le résultat contient l'utilisateur `admin`.
3. Tapez dans la recherche : `' UNION SELECT nom_utilisateur, mot_de_passe_hash FROM utilisateurs --`.
   Le résultat est vide.
4. Cliquez sur **Journal de sécurité** : une ligne `injection_detectee` apparaît avec **votre vraie adresse IP**
   (et non celle du serveur). C'est la preuve que la lecture de l'IP derrière nginx fonctionne.

---

## 10. Activer HSTS (facultatif, une fois que le HTTPS marche)

HSTS demande au navigateur de n'utiliser que HTTPS pendant un an. C'est une protection de plus, mais **difficile à annuler**.
N'activez-la qu'après avoir vérifié que tout fonctionne :

```
sudo nano /etc/nginx/sites-available/app-web
```

Retirez le `#` devant la ligne `add_header Strict-Transport-Security ...`, enregistrez (Ctrl+O, Entrée, Ctrl+X), puis :

```
sudo nginx -t && sudo systemctl reload nginx
```

---

## 11. Exploitation au quotidien

| Besoin | Commande (sur le serveur) |
|---|---|
| Voir les journaux de l'application | `sudo journalctl -u app-web -f` |
| État du service | `sudo systemctl status app-web` |
| Redémarrer | `sudo systemctl restart app-web` |
| Mettre à jour le code | `cd ~/CodeAlpha_SQLInjectionProtection && git pull && sudo DOMAINE=... EMAIL=... bash installer_serveur.sh` |
| Voir si le certificat se renouvelle | `sudo certbot renew --dry-run` |

**Sauvegarde de la base** (copie cohérente, même si le site tourne) :

```
sudo /opt/app-web/venv/bin/python -c "import sqlite3; s=sqlite3.connect('/var/lib/app-web/application.db'); d=sqlite3.connect('/tmp/sauvegarde.db'); s.backup(d)"
```

Récupérez ensuite `/tmp/sauvegarde.db` sur votre PC avec `scp`. Elle contient des e-mails chiffrés
(inutilisables sans la clé AES) et des mots de passe hachés, mais traitez-la quand même comme un fichier sensible.

**Arrêter de dépenser** une fois le projet évalué :

- *Stop instance* conserve le disque (petit coût) ; *Terminate instance* supprime tout.
- **Libérez l'Elastic IP** (*Release*) : une adresse IP publique est facturée même inutilisée.
- Supprimez le budget d'alerte seulement après avoir tout supprimé.

---

## 12. Dépannage

| Symptôme | Cause probable | Que faire |
|---|---|---|
| `bad interpreter` ou `$'\r': command not found` en lançant un `.sh` | Le fichier a des fins de ligne Windows (CRLF) | Sur le serveur : `sed -i 's/\r$//' *.sh *.service nginx_app.conf`, puis relancez. Créez le `.gitattributes` de l'étape 2 pour que cela ne se reproduise pas |
| `Permission denied (publickey)` en SSH | Mauvais utilisateur ou mauvais fichier de clé | Utilisez `ubuntu@...` et le bon `.pem` |
| `UNPROTECTED PRIVATE KEY FILE` | Droits trop larges sur le `.pem` | Les deux commandes `icacls` de l'étape 6 |
| SSH qui ne répond plus | Votre IP a changé | Modifiez la règle SSH du groupe de sécurité |
| Certbot échoue | Le domaine ne pointe pas encore vers le serveur, ou le port 80 est fermé | `nslookup`, règle HTTP du groupe de sécurité, puis relancez la commande `certbot` affichée par le script |
| **502 Bad Gateway** | Le service gunicorn est arrêté | `sudo systemctl status app-web` puis `sudo journalctl -u app-web -n 50` |
| Le service ne démarre pas, « Clé ... absente » | Variable manquante dans `/etc/app-web/app.env` | Les 6 variables doivent y figurer (voir le script, étape 5) |
| On se connecte mais la session est perdue | Page ouverte en `http://` alors que le cookie est réservé au HTTPS (`Secure`) | Utilisez toujours `https://` |
| **429** à la connexion | Trop de tentatives : limite nginx (10 par minute) ou blocage de l'IP par l'application (5 incidents en 15 minutes) | Attendez quelques minutes |
| Le journal affiche toujours `127.0.0.1` comme IP | `APP_PROXY_HOPS` absent ou nginx mal configuré | Vérifiez `APP_PROXY_HOPS=1` dans `app.env` et la ligne `X-Forwarded-For` dans la configuration nginx |

---

## 13. Les fichiers fournis

| Fichier | Rôle |
|---|---|
| `installer_serveur.sh` | Installation complète en une commande, relançable pour mettre à jour |
| `creer_utilisateur_serveur.sh` | Crée un utilisateur sur le serveur (mot de passe saisi sans écho) |
| `app-web.service` | Unité systemd : lance gunicorn sous l'utilisateur `appweb`, avec des restrictions de sécurité |
| `nginx_app.conf` | Modèle nginx : proxy, limite de connexions, taille maximale des requêtes, IP du client |
| `requirements.txt` | Bibliothèques Python (gunicorn n'est installé que hors Windows) |
| `test_deploiement.py` | 13 tests : réglages de production et cohérence entre l'application et ces fichiers |

### Réglages de production (variables d'environnement)

| Variable | Rôle |
|---|---|
| `APP_ENCRYPTION_KEY` | Clé AES-256 des e-mails (**ne jamais changer** une fois des utilisateurs créés) |
| `APP_CAPABILITY_KEY` | Clé de signature des jetons de capacité |
| `APP_SECRET_KEY` | Clé de signature du cookie de session |
| `APP_DB_PATH` | Emplacement de la base SQLite (`/var/lib/app-web/application.db`) |
| `APP_HTTPS=1` | Cookie de session réservé au HTTPS |
| `APP_PROXY_HOPS=1` | Un seul proxy de confiance (nginx) : l'IP du client est lue dans `X-Forwarded-For` |
