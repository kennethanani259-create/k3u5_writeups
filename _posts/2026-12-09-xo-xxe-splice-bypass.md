---
title: "XO XO Exploit — XXE et contournement de sanitizer par off-by-one"
date: 2026-12-09 01:30:00 +0100
categories: [CTF, Web]
tags: [web, xxe, off-by-one, express, javascript, nodejs]
author: k3u5
description: "Challenge web XO : une plateforme musicale Node/Express traite des cartes de chansons vulnérables au XXE, avec un contournement du sanitizer par un décalage d'index sur un splice()."
permalink: /posts/xo-xxe-splice-bypass/
---

## Présentation du challenge

| Information | Détail |
|---|---|
| Plateforme | challenge web (instance auto-hébergée) |
| Cible | application « XO - The Weeknd Music Platform » |
| Catégorie | Web, XXE |
| Objectif | un seul flag |

Ce challenge est intéressant parce qu'il ne s'agit pas d'un XXE « de manuel ». Le traitement XML
est bien protégé — par un sanitizer. Le contournement repose sur un **décalage d'index** dans ce
sanitizer, ce qui en fait un exercice de lecture de code autant que d'exploitation.

## 1. Une remarque préalable sur la cible

La cible fournie était une **adresse publique sur un port haut**, et non une IP de plateforme
CTF classique. Le service y servait à la fois le front statique et l'API. Aucun scan de ports n'a
donc été lancé : le périmètre se limitait à l'adresse et au port fournis par l'utilisateur.

Ce point mérite d'être noté méthodologiquement : **une adresse fournie n'autorise pas un scan de
l'hôte**, seulement l'usage du service indiqué.

## 2. Reconnaissance

Sans scan, l'empreinte est purement applicative :

```http
GET /  ->  200 OK
           X-Powered-By: Express
```

Le HTML révèle la structure du site : navigation vers `/`, `/login`, `/register`, `/dashboard`,
des images, un `script.js` et un `styles.css`.

L'énumération des répertoires confirme l'ossature :

```text
dashboard     302 -> /login
dashboard.html
images/       301
index.html
login
logout        302
register
script.js
```

L'application demande donc de créer un compte avant d'accéder au tableau de bord.

## 3. Énumération de l'API

Les pages récupérées et le JavaScript exposent les endpoints :

| Endpoint | Rôle |
|---|---|
| `POST /api/register` | création de compte |
| `POST /api/login` | authentification |
| `GET /api/user` | profil |
| `GET /api/songs` | liste des chansons |
| `POST /createSongCards` | génération des cartes de chansons |
| `/api/admin/songs` | section « Admin » (mentionnée dans le HTML) |

L'endpoint `createSongCards` est le point d'entrée : il reçoit un **tableau de cartes** et
construit, pour chaque carte, un fragment XML à partir du nom de chanson.

## 4. La vulnérabilité

Deux éléments se combinent :

1. **Le parseur XML accepte les entités externes** — un XXE classique.
2. **Un sanitizer filtre les entités**, mais il est contournable par un **off-by-one sur un
   `splice()`** : la fonction retire les entités détectées en parcourant le tableau avec un
   décalage d'indice, si bien qu'une entité placée à une position particulière n'est jamais
   examinée.

Le mécanisme retenu consiste à soumettre **trois cartes** et à placer la déclaration d'entité dans
la **deuxième**. Le décalage provoqué par les suppressions successives fait que cette entité
échappe au filtre tout en étant présente dans le XML final.

```python
# exploit/xo_xxe.py — principe
charge = {
  "songs": [
    {"songName": "premier"},
    {"songName": '&xxe;"> <!ENTITY xxe SYSTEM "file:///flag.txt'},
    {"songName": "troisieme"}
  ]
}
s.post(f"{base}/createSongCards", json=charge)
r = s.get(f"{base}/api/songs")     # le contenu du fichier est réfléchi
```

Le contenu du fichier demandé est ensuite **réfléchi dans la réponse** de `/api/songs`, ce qui
donne le flag directement.

## 5. Difficultés et fausses pistes

- **L'identification à HTB reste documentaire.** Les notes de session rattachent ce challenge à
  HTB « XO XO Exploit » (web, very easy) d'après un write-up public, mais ni l'adresse ni le port
  ne le prouvent : l'IP publique et le port haut indiquent une instance re-publiée. C'est donc
  une identification **documentée**, pas un fait établi localement.
- **Les sources du challenge n'ont jamais été trouvées.** Le port ne servait que le build
  statique et l'API : le payload a donc été reconstruit depuis la description publique du bug
  (« XXE via `splice()` off-by-one sanitizer bypass »), sans analyse du code Node. C'est une
  faiblesse de la démarche, que je préfère écrire plutôt que de laisser croire à une analyse de
  code.

## 6. Récupération de l'objectif

| Objectif | Emplacement | Statut |
|---|---|---|
| flag unique | `file:///flag.txt` via entité externe | obtenu (lu deux fois) |

Valeur masquée : `[FLAG MASQUÉE]`.

## 7. Ce que j'ai appris

1. **Un sanitizer qui retire des éléments peut introduire un bug.** Filtrer en modifiant une
   structure pendant qu'on l'itère est une source classique de décalage d'indice.
2. **Le XXE n'est pas mort** : la question n'est pas « le parseur résout-il les entités ? », mais
   « le filtre voit-il ce que le parseur voit ? ».
3. **Distinguer le périmètre autorisé du périmètre technique** : une adresse et un port fournis
   ne justifient pas un scan de l'hôte.
4. **Dire quand on n'a pas lu le code.** Un payload reconstruit depuis un write-up reste une
   réussite, mais ce n'est pas la même preuve qu'une analyse de source.

## 8. Références

- OWASP — XML External Entity (XXE) Prevention Cheat Sheet
- `Array.prototype.splice` et effets de bord lors d'itérations

---

*Rédigé par k3u5 — recherche en cybersécurité et write-ups CTF.*
