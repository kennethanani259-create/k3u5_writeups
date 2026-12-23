---
title: "THM CyberHeroes — une authentification entièrement côté client"
date: 2026-12-10 14:20:00 +0100
categories: [CTF, TryHackMe]
tags: [thm, linux, web, authentication-bypass, client-side, security-by-obscurity]
author: k3u5
description: "Challenge web CyberHeroes : les identifiants sont comparés en JavaScript dans le navigateur, et le flag est un fichier statique dont le nom contient l'utilisateur et le mot de passe."
permalink: /posts/thm-cyberheroes/
---

## Présentation du challenge

| Information | Détail |
|---|---|
| Plateforme | TryHackMe |
| Challenge | CyberHeroes |
| Système | Linux (Ubuntu) |
| Catégorie | Web |
| Difficulté | Facile |
| Objectif | un seul flag |

CyberHeroes est un challenge très court mais pédagogiquement parfait : il illustre en quelques
lignes de JavaScript pourquoi **une vérification d'identifiants dans le navigateur ne protège
rien**.

## 1. Reconnaissance

```text
22/tcp open  ssh   OpenSSH 8.2p1 Ubuntu 4ubuntu0.4
80/tcp open  http  Apache httpd 2.4.48 (Ubuntu)
```

Le titre de la page est explicite : `CyberHeros : Index`. Le site est un template de portfolio
**BootstrapMade « iPortfolio »**, reconnaissable à ses dépendances (`aos`, `bootstrap`,
`glightbox`, `swiper`, `typed`, `purecounter`). Aucun travail d'énumération n'est nécessaire :
deux pages suffisent, `index.html` et `login.html`.

## 2. La vulnérabilité

La page de connexion contient toute la logique d'authentification dans le navigateur. Le code
est sans ambiguïté :

```js
const RevereString = str => [...str].reverse().join('');

if (a.value == "[UTILISATEUR MASQUÉ]"
    & b.value == RevereString("[MOT DE PASSE INVERSÉ MASQUÉ]")) {
  xhttp.open("GET", "RandomLo0o0o0o0o…gpath12345_Flag_"
                     + a.value + "_" + b.value + ".txt", true);
```

Trois défauts se cumulent :

1. **Le nom d'utilisateur est en clair** dans le source.
2. **Le mot de passe est « protégé » par une inversion de chaîne** — une transformation
   triviale, exécutée côté client, donc entièrement réversible.
3. **Le flag est un fichier statique** dont le nom est construit à partir du couple
   utilisateur/mot de passe, et qui se trouve dans le répertoire web.

Le troisième point est le plus grave : même sans connaître les identifiants, le nom du fichier
suffirait presque. C'est de la sécurité par obscurité sur un chemin prévisible.

## 3. Exploitation

Deux voies sont possibles : lire la chaîne inversée dans le JS, ou reconstituer le nom de fichier
et le demander directement.

La seconde est la plus directe — elle ne passe pas par la page de connexion :

```bash
curl 'http://<cible>/RandomLo0o0o0o0o0o0o0o0o0o0gpath12345_Flag_<utilisateur>_<motdepasse>.txt'
```

```http
HTTP/1.1 200 OK
Content-Length: 123
```

Le contenu est le flag. Les identifiants et le nom de fichier ne sont pas reproduits ici :
`[SECRET]`.

## 4. Élévation de privilèges

Sans objet. Aucun shell n'est requis, et SSH n'a pas été attaqué : le challenge se résout
entièrement en HTTP.

## 5. Difficultés et fausses pistes

Aucune difficulté réelle. Un point d'attention documentaire : le fichier de notes contenait un
artefact de rédaction sur la ligne du mot de passe — un défaut de forme, sans rapport avec la
cible, mais qui montre l'intérêt de relire ses propres traces avant de les publier.

## 6. Récupération de l'objectif

| Objectif | Emplacement | Statut |
|---|---|---|
| flag unique | fichier statique à la racine web | obtenu (HTTP 200, 123 octets) |

Valeur masquée : `[FLAG MASQUÉE]`.

## 7. Ce que j'ai appris

1. **Une authentification côté client est une décoration.** Si le navigateur peut décider, il peut
   être contourné — ici sans même exécuter le JavaScript.
2. **Une inversion de chaîne n'est pas un chiffrement.** Obscurcir un secret dans un fichier que
   l'attaquant peut télécharger ne fait que ralentir la lecture.
3. **Un nom de fichier prévisible est une divulgation.** Le flag ne dépendait pas de
   l'authentification, seulement d'une convention de nommage.

## 8. Références

- OWASP — Broken Access Control et authentification côté client
- Template BootstrapMade « iPortfolio »

---

*Rédigé par k3u5 — recherche en cybersécurité et write-ups CTF.*
