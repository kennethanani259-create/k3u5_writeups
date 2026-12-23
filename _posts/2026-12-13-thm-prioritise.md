---
title: "THM Prioritise — reconnaissance complète, exploitation inachevée"
date: 2026-12-13 00:40:00 +0100
categories: [CTF, TryHackMe]
tags: [thm, linux, web, sql-injection, work-in-progress]
author: k3u5
description: "Reconnaissance et analyse de la challenge web Prioritise : une application de gestion de tâches dont le paramètre de tri semble injectable. Exploitation non aboutie, démarche documentée honnêtement."
permalink: /posts/thm-prioritise/
---

## Présentation du challenge

| Information | Détail |
|---|---|
| Plateforme | TryHackMe (identification par recherche, non prouvée localement) |
| Système | Linux (Ubuntu) — confirmé par Nmap |
| Catégorie | Web |
| Objectif | non atteint |

> Ce write-up documente une **reconnaissance aboutie et une exploitation inachevée**.
> Aucun flag n'a été obtenu. Je conserve l'article parce que la démarche et les scans sont
> reproductibles et utiles, mais il ne doit pas être lu comme une résolution.
{: .prompt-warning }

## 1. Reconnaissance

Le scan complet est terminé en 55 secondes et ne laisse aucun doute :

```text
22/tcp open  ssh   OpenSSH 8.2p1 Ubuntu 4ubuntu0.5
80/tcp open  http  HTTP/1.0 200 OK, pas d'en-tête Server
```

Un point intéressant : le serveur web **ne renvoie aucun en-tête `Server`** et parle en
HTTP/1.0. C'est le comportement typique d'un petit serveur applicatif Python (Flask, Werkzeug,
Bottle) plutôt que d'un Apache ou nginx. Les pages d'erreur le confirmeront.

## 2. Énumération

La page d'accueil s'intitule **« Prioritise »** et se présente comme un gestionnaire de tâches :

- un bandeau `alert-danger` affichant « Nothing todo yet » (liste vide) ;
- une carte « Add a new item » avec un formulaire `<form action="/new" method="post">` ;
- deux champs : `title` (texte) et `date` (sélecteur de date Bootstrap).

```text
GET  /new   -> 405 Method Not Allowed
GET  /*     -> 404
```

Aucun vhost, aucun compte, aucune page d'administration. La surface est volontairement
réduite à une seule fonctionnalité : lister et ajouter des tâches.

## 3. Piste identifiée

L'hypothèse de travail — appuyée par une recherche sur des write-ups publics de cette salle —
est une **injection SQL sur le tri de la liste**, du type `ORDER BY`.

Le raisonnement : un gestionnaire de tâches trie par date. Si le nom de colonne de tri est
concatené dans la requête au lieu d'être validé contre une liste blanche, le paramètre devient
injectable. Le tri est l'un des rares endroits où l'on ne peut pas utiliser de requête
préparée, ce qui en fait un point d'injection classique.

Un automate d'extraction *blind* a été écrit pour ce scénario :

```python
HOST = "http://<cible>/?order="
q = ("(CASE WHEN(SELECT SUBSTRING(flag,1,%d) from flag)='%s' "
     "THEN title ELSE date END)") % (position, prefixe)
# comparaison de la ligne 95 de la réponse à la première valeur triée par titre
```

L'idée : comparer l'ordre obtenu selon que la condition est vraie ou fausse, caractère par
caractère. C'est du boolean-based classique, lent mais fiable.

## 4. Pourquoi cela n'a pas abouti

Trois raisons, qu'il vaut mieux écrire que masquer :

1. **Le script n'a pas conservé sa sortie.** Aucun log, aucun dump : impossible de dire, après
   coup, jusqu'à quel caractère l'extraction était parvenue. Or un automate de ce type
   s'arrête silencieusement dès qu'aucun caractère ne correspond — un arrêt peut donc signifier
   « extraction terminée » comme « alphabet faux ».
2. **La sentinelle était fragile.** Le script comparait une ligne fixe (`lines[95]`) à une valeur
   de référence. Toute variation de la liste (tâches ajoutées, tri différent) invalide la
   comparaison.
3. **La cible a changé d'instance.** La salle a été réinitialisée, et un `POST /new` avec une
   date redevenait nécessaire pour repeupler la liste avant de retester.

Le point d'injection lui-même n'a donc **jamais été validé formellement** sur la cible : il
reste une hypothèse issue d'un write-up public, pas une observation personnelle.

## 5. Récupération de l'objectif

| Objectif | Statut |
|---|---|
| flag unique | **non obtenu** |

## 6. Ce que j'ai appris

1. **Un automate d'extraction doit journaliser chaque caractère trouvé.** Sans trace, il n'y a
   pas de reprise possible, et l'échec devient indéchiffrable.
2. **Ne jamais coder une sentinelle en dur** quand la cible peut changer : mieux vaut dériver la
   référence à chaque requête.
3. **Valider l'hypothèse avant d'industrialiser.** J'ai écrit un automate complet avant même
   d'avoir confirmé, par une seule requête, que le paramètre était injectable. L'ordre inverse
   aurait coûté cinq minutes au lieu de plusieurs heures.

## 7. Reprise prévue

1. Confirmer l'injection par une requête manuelle unique (erreur SQL ou variation d'ordre).
2. Rejouer l'automate en journalisant systématiquement (`scans/extraction.log`).
3. Revalider la sentinelle à chaque exécution.

## 8. Références

- OWASP — SQL Injection, section `ORDER BY`
- Techniques d'extraction boolean-based

---

*Rédigé par k3u5 — recherche en cybersécurité et write-ups CTF.*
