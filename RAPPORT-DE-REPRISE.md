# Rapport de reprise — OpenSupports 4.11.0

**Prestataire :** Kevin Villard, développeur web indépendant (Besançon).
**Date des relevés :** 8 août 2026.
**Projet d'origine :** [OpenSupports](https://github.com/opensupports/opensupports), système de tickets de support client (PHP + ReactJS), créé par Ivan Díaz et la société OpenSupports, sous licence **GPL-3.0**. Le présent dépôt en est un fork de travail ; le code appartient à ses auteurs et reste sous sa licence d'origine.

Ce document est le livrable central de la reprise. Il montre ce que j'ai trouvé, ce que cela risquait, ce que j'ai corrigé, dans quel ordre et pourquoi. La comparaison avant/après est chiffrée et datée.

---

## 1. Pourquoi ce projet

OpenSupports est un logiciel qu'une petite structure installe sur son propre serveur pour gérer les demandes de ses clients. Son dernier commit remonte au **10 juin 2022** ; l'éditeur d'origine ne répond plus (91 pull requests ouvertes sans réponse au moment de la reprise). Depuis cet abandon, des chercheurs ont continué à publier des failles : quatre CVE le concernent, **dont aucune n'est corrigée en amont**. C'est exactement la situation d'un client dont le prestataire a disparu et qui découvre que son outil est troué : le cas que cette reprise doit savoir traiter.

Le principe de travail est simple : **comprendre et mesurer avant de toucher à quoi que ce soit, puis corriger par ordre de risque, sans rien réécrire de ce qui fonctionne.**

---

## 2. État des lieux, avant toute modification

Tous les chiffres ci-dessous sont datés du 8 août 2026 et ont été relevés sur le dépôt tel quel, au commit `20720ca4` (HEAD de `master`).

### 2.1 Ce qui tourne, ce qui ne tourne plus

| Élément | État relevé |
|---|---|
| Dernier commit amont | **2022-06-10** (`20720ca4`) |
| Dernière version publiée | v4.11.0, 2022-01-11 |
| Runtime PHP de l'image serveur | **PHP 7.0.33** — fin de vie depuis janvier 2019 |
| Build du serveur (Docker `fauria/lamp`) | fonctionne |
| Suite PHPUnit (serveur) | **31 tests**, dont **1 erreur pré-existante** (voir 2.4) |
| Harnais d'intégration Ruby (`tests/`) | **ne se construit plus** (voir 2.3) |
| Build du front React (`client/`, Node 22) | **échoue** (voir 2.3) |

### 2.2 Dépendances périmées et vulnérables

**Back-end PHP** — `composer audit` sur le `composer.lock` verrouillé : **7 advisories sur 3 paquets**.

| Paquet | Rôle | Advisories | Sévérité |
|---|---|---|---|
| `phpmailer/phpmailer` 5.2.x | envoi d'e-mails (**production**) | CVE-2021-34551, CVE-2021-3603, CVE-2020-13625 | 3 × haute |
| `phpunit/phpunit` 5.7.x | tests (**dev uniquement**) | CVE-2026-24765 | 1 × haute |
| `symfony/yaml` | transitif | CVE-2026-45304, -45305, -45133 | 3 × basse |

**Front-end JavaScript** — `npm audit` sur le `package-lock.json` du client : **229 vulnérabilités** (9 basses, 45 moyennes, 111 hautes, 64 critiques). Le front est par ailleurs figé sur Node 11 (`"engines": { "node": "^11.15.x" }`).

### 2.3 Ce qui ne se construit plus (bit-rot d'outillage)

Deux chaînes de build ont pourri faute d'épinglage :

- **Harnais de tests Ruby** (`tests/Dockerfile`, base `ubuntu:18.04`, Ruby 2.5). `gem install bundler` tire désormais une version de Bundler qui exige Ruby ≥ 3.2 : la construction de l'image échoue dès cette étape. Une fois ce premier mur franchi (voir correctif §4.4), `bundle install` bute sur un second mur : le `Gemfile` n'est pas épinglé et résout vers des gems (`mechanize` récent → `unf`) dont les extensions natives ne compilent plus sur Ruby 2.5.
- **Front React** (`client/`). Sur Node 22, `npm ci` échoue à compiler `node-sass` (node-gyp réclame un interpréteur Python 2 absent). Le front ne se construit sur aucun Node moderne.

### 2.4 Le test qui échoue déjà

La suite PHPUnit contient **une erreur pré-existante**, présente sur `master` avant toute intervention de ma part :

```
SearchControllerTest::testQueryWithOrder
Undefined index: pageSize
/var/www/html/controllers/ticket/search.php:167
```

Elle n'a **aucun lien** avec les failles traitées ici. Je la consigne dans l'état des lieux et je la laisse en l'état : la corriger serait sortir du périmètre de sécurité de cette reprise.

### 2.5 Les quatre CVE, et les trois que je traite

| CVE | CVSS | Nature | Traitée ici |
|---|---|---|---|
| CVE-2023-48031 | **9.8** | Téléversement de fichier à extension dangereuse (RCE potentielle) | **oui** |
| CVE-2025-10692 | **7.1** | Injection SQL sur `departmentId` | **oui** |
| CVE-2025-10695 | 5.3 | SSRF non authentifiée (diagnostics SMTP/IMAP) | **oui** |
| CVE-2025-10696 | 5.4 | Contrôle d'accès sur la liste de supervision | non (voir §6) |

---

## 3. Le filet de sécurité

Avant de corriger, je me suis donné de quoi vérifier que je ne cassais rien et que chaque correction faisait bien ce qu'elle prétend.

- **La suite PHPUnit existante** (`server/run-tests.sh`) sert de filet de non-régression. Je l'ai fait tourner avant et après : elle reste identique (31 tests, la même unique erreur pré-existante — donc aucune régression introduite).
- **Un script de sondes** ([`tools/verify-fixes.sh`](tools/verify-fixes.sh)) que j'ai écrit pour rejouer les trois failles de bout en bout sur une instance jetable, et qui imprime pour chacune un verdict `VULNERABLE` / `CORRIGE`. C'est lui qui produit la comparaison avant/après du §5. Les relevés bruts sont archivés : [`tools/releve-avant.txt`](tools/releve-avant.txt), [`tools/releve-apres.txt`](tools/releve-apres.txt).

Chaque sonde inclut aussi son contre-exemple, pour distinguer « corrigé » de « cassé » :
- injection SQL : une requête saine (`departmentId=999999`) **et** une requête injectée (`999999 OR 1=1`) ;
- téléversement : un `.bat` malveillant **et** un `.txt` légitime, qui doit continuer à passer ;
- SSRF : un appel anonyme **et** un appel administrateur authentifié, qui doit continuer à fonctionner.

---

## 4. Les corrections, par ordre de risque décroissant

Un commit par correction, chacun expliquant ce qu'il répare. Le détail HTTP de chaque faille est volontairement gardé au niveau du symptôme (pas de charge offensive prête à l'emploi) ; les CVE citées sont déjà publiques.

### 4.1 CVE-2023-48031 — téléversement validé sur le seul type MIME *(CVSS 9.8)*

`FileUploader::upload()` ne validait les pièces jointes que sur le type MIME **déduit du contenu**, falsifiable avec des octets magiques. Un fichier `.bat` ou `.php` dont le contenu passe pour un type autorisé était accepté **et conservé avec son extension d'origine** ; un serveur qui sert le dossier `server/files` pouvait alors être amené à l'exécuter.

**Correctif :** ajout d'une liste blanche d'**extensions** (`\Upload\Validation\Extension`) calquée sur les types MIME déjà acceptés. Un fichier doit désormais satisfaire **les deux** contrôles. Les images, archives et documents légitimes ne sont pas affectés.
Fichier : `server/libs/FileUploader.php`.

### 4.2 CVE-2025-10692 — injection SQL sur `departmentId` *(CVSS 7.1)*

`/staff/get-new-tickets` concaténait `departmentId`, contrôlé par l'appelant, directement dans la clause `WHERE`. Une valeur comme `999999 OR 1=1` élargit le jeu de résultats au-delà des départements de l'appelant et expose le paramètre à une injection plus poussée.

**Correctif :** liaison de `departmentId` via l'argument `bindings` déjà présent sur `DataStore::count()` / `find()` — exactement le motif que les contrôleurs voisins de ce même fichier utilisent déjà. Aucune convention nouvelle n'est imposée.
Fichier : `server/controllers/staff/get-new-tickets.php`.

### 4.3 CVE-2025-10695 — SSRF non authentifiée sur les diagnostics *(CVSS 5.3)*

`/system/test-smtp` et `/system/test-imap` sont déclarés `permission => 'any'` pour que l'installateur puisse les appeler avant qu'un compte admin existe. Le problème : ils **restent** ouverts après l'installation. Un appelant anonyme peut les pointer vers un couple `hôte:port` arbitraire et lire le résultat, ce qui donne une primitive de balayage du réseau interne.

**Correctif :** on les laisse ouverts tant qu'aucun réglage ni compte staff n'existe (phase d'installation) ; une fois l'installation faite, on exige une session staff de niveau 3 — le seul contexte qui lance légitimement ces tests depuis l'écran de configuration.
Fichiers : `server/controllers/system/test-smtp.php`, `server/controllers/system/test-imap.php`.

### 4.4 Restauration de l'image de tests — épinglage de Bundler

`gem install bundler` tirait une version exigeant Ruby ≥ 3.2 sur une base qui embarque Ruby 2.5 : l'image de tests ne se construisait plus. Épinglage sur le dernier Bundler compatible (2.3.27). Cela débloque la construction de l'image ; le `Gemfile` lui-même reste non épinglé (voir §6).
Fichier : `tests/Dockerfile`.

---

## 5. Le même relevé, après

C'est la comparaison qui vaut, pas le récit.

### 5.1 Les trois failles (script de sondes)

| Sonde | Avant | Après |
|---|---|---|
| CVE-2025-10692 — injection SQL | `999999` → 0 ticket ; `999999 OR 1=1` → **2 tickets** → **VULNERABLE** | 0 et 0 → **CORRIGE** |
| CVE-2023-48031 — téléversement `.bat` | fichier `..._charge_utile.bat` **stocké** → **VULNERABLE** | réponse `INVALID_FILE` → **CORRIGE** |
| CVE-2025-10695 — SSRF anonyme | connexion sortante ouverte sur commande anonyme → **VULNERABLE** | `NO_PERMISSION` → **CORRIGE** |

### 5.2 Non-régression

| Vérification | Résultat |
|---|---|
| Téléversement d'un `.txt` légitime | continue de réussir (fichier stocké) |
| Diagnostic SMTP lancé par un admin authentifié | continue de réussir |
| Suite PHPUnit serveur | **inchangée** — 31 tests, la même unique erreur pré-existante |

### 5.3 Ce qui n'a **pas** bougé, volontairement

| Métrique | Avant | Après | Pourquoi (voir §6) |
|---|---|---|---|
| `composer audit` | 7 advisories / 3 paquets | 7 / 3 | dépendances non montées, à dessein |
| `npm audit` (client) | 229 vulnérabilités | 229 | front non rouvert, à dessein |
| Erreur PHPUnit pré-existante | présente | présente | hors périmètre |

---

## 6. Ce que je choisis de ne pas toucher, et pourquoi

Une reprise honnête dit aussi ce qu'elle laisse en l'état. La tentation du prestataire est de tout refaire ; c'est ce qui coûte cher au client et efface son historique.

- **Les dépendances vulnérables ne sont pas montées de version.** `phpmailer` 5.2 → 6.x est un changement majeur (API différente) qui imposerait de réécrire `MailSender.php`, sans aucun test sur le chemin d'envoi d'e-mails pour garantir la non-régression. Le risque de casser un comportement dont un client dépend dépasse le bénéfice, d'autant que ces failles sont de sévérité inférieure aux trois CVE traitées. `phpunit` n'est qu'une dépendance de développement (jamais livrée en production). `symfony/yaml` est transitif et de sévérité basse. **Décision : consigné, laissé en l'état ; à traiter dans un lot dédié « montée de dépendances », après avoir écrit les tests du chemin e-mail.**
- **Le front React n'est pas rouvert.** Le remettre sur un Node moderne suppose de remplacer `node-sass` et de refaire la chaîne webpack : c'est une réécriture, pas une reprise. Constaté, daté, laissé.
- **Le `Gemfile` du harnais Ruby n'est pas épinglé gem par gem.** L'épinglage de Bundler (§4.4) lève le premier mur ; épingler tout le graphe de gems pour Ruby 2.5 est un chantier séparé.
- **CVE-2025-10696** (contrôle d'accès sur la liste de supervision) n'est pas traitée dans ce lot : elle demande une revue du modèle d'autorisation `staff_1` plus large que les trois corrections ponctuelles ci-dessus. Signalée pour un lot ultérieur.
- **L'erreur PHPUnit pré-existante** (§2.4) est laissée : hors périmètre de sécurité.

---

## 7. Proposition à l'auteur d'origine

Les quatre corrections sont regroupées dans une pull request ouverte vers le dépôt d'origine, vérifiable par n'importe qui :

**→ https://github.com/opensupports/opensupports/pull/1327**

Le dépôt étant sans mainteneur actif depuis 2022, cette PR pourra rester sans réponse ; elle n'en est pas moins publique et reproductible. Les CVE concernées étant déjà publiées, la PR ne divulgue aucune faille nouvelle : elle fournit les correctifs manquants.

---

## Annexe — reproduire les relevés

Pile de test locale (depuis le fork) :

```bash
cd server && make build && make run && make install     # PHP 7 + MySQL 5.6, publié sur :8080
# installer l'instance (langue, admin), puis :
bash tools/verify-fixes.sh http://localhost:8080        # imprime VULNERABLE/CORRIGE par faille
docker exec opensupports-srv bash -c "cd /var/www/html && ./run-tests.sh"   # suite PHPUnit
```

Le script `tools/verify-fixes.sh` remet à zéro l'état transactionnel (tickets, utilisateurs, sessions) à chaque exécution pour rester déterministe ; il ne touche ni aux comptes staff ni à la configuration.
