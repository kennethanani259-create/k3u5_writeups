---
title: "HTB — TwoMillion | Write-up"
date: 2026-12-23 01:18:00 +0100
categories: [CTF, Cybersécurité]
tags: [hackthebox, linux, web, api, rce, privilege-escalation, cve]
author: k3u5
description: "Compromission de TwoMillion par abus d'une API, exécution de commandes à distance et exploitation de vulnérabilités Linux."
---

## Présentation du challenge

- **Plateforme :** Hack The Box
- **Nom :** TwoMillion
- **Système :** Linux
- **Difficulté :** Easy
- **Adresse :** `2million.htb`
- **Statut :** Terminé

L'objectif est de compromettre l'application web, obtenir un accès au système, puis atteindre les privilèges `root`.

## 1. Reconnaissance

Le premier scan SYN n'a retourné aucun port ouvert. Ce résultat était trompeur.

Un scan TCP connect a ensuite permis d'identifier deux services :

| Port | Service |
|---|---|
| 22 | OpenSSH |
| 80 | Nginx / application PHP |

L'application web était accessible via le nom d'hôte `2million.htb`.

## 2. Énumération de l'application

L'exploration de l'application a révélé une API accessible à travers :

```http
GET /api/v1
```

La liste des routes exposées comprenait notamment des fonctionnalités liées aux invitations, aux utilisateurs et à l'administration.

### Génération d'une invitation

Le mécanisme d'inscription nécessitait une invitation.

L'analyse des routes a permis de reconstituer le processus :

1. Récupération d'un indice de génération.
2. Décodage ROT13.
3. Appel de la route de génération.
4. Décodage Base64.
5. Vérification du code d'invitation.
6. Création d'un compte et connexion.

## 3. Élévation des privilèges dans l'application

L'analyse des fonctionnalités administratives a révélé une faiblesse dans la gestion des paramètres utilisateur.

Une requête `PUT` vers :

```http
/api/v1/admin/settings/update
```

permettait de modifier le statut administrateur du compte.

Après avoir obtenu les droits nécessaires, j'ai pu explorer les fonctionnalités réservées à l'administration.

## 4. Exécution de commandes à distance

L'analyse de la fonctionnalité de génération de configuration VPN a révélé une injection de commandes dans le paramètre `username`.

Deux routes ont été comparées :

- La route utilisateur filtrait certains caractères.
- La route administrative permettait de déclencher l'exécution de commandes.

Un test contrôlé a confirmé l'exécution sous l'identité :

```text
www-data
```

### Récupération des résultats

Une première tentative de reverse shell Python a fonctionné partiellement, mais l'entrée standard était fermée.

J'ai donc adapté la méthode :

- Exécution de commandes via l'injection.
- Encodage Base64 des résultats.
- Transmission HTTP vers un serveur contrôlé.

Cette approche a rendu les résultats exploitables de manière plus fiable.

## 5. Accès au compte admin

L'énumération du système sous `www-data` a permis d'identifier :

- Le fichier de configuration `.env`.
- Des informations relatives à la base de données.
- Des éléments concernant le compte système `admin`.
- Un indice dans `/var/mail/admin` concernant une vulnérabilité du noyau.

Les informations découvertes ont permis d'obtenir un accès au compte `admin`.

Le fichier utilisateur a alors pu être lu : il se trouve dans le répertoire personnel
du compte `admin` et n'était pas lisible depuis `www-data`.

## 6. Élévation vers root — CVE-2023-0386

Le message trouvé dans la boîte mail de l'utilisateur orientait vers une vulnérabilité impliquant OverlayFS et FUSE.

J'ai vérifié les prérequis nécessaires à l'exploitation :

- Présence de FUSE.
- Bibliothèques de développement nécessaires.
- Possibilité d'utiliser les espaces de noms utilisateur.

Le PoC de `xkaneiki/CVE-2023-0386` a ensuite été compilé sur la machine cible.

L'exploitation a permis d'obtenir un shell avec les privilèges :

```text
uid=0(root)
```

L'accès au fichier root a confirmé la réussite.

## 7. Méthode alternative — CVE-2023-4911

Une seconde piste d'élévation a également été testée : **Looney Tunables**.

La vulnérabilité CVE-2023-4911 concerne le traitement de la variable d'environnement `GLIBC_TUNABLES` par la bibliothèque GNU C.

Le PoC de Qualys / Green-Avocado a été adapté à l'environnement de la machine.

### Difficulté rencontrée : ASLR

Avec l'ASLR activé, les tentatives échouaient notamment à cause de la disposition mémoire attendue par le PoC.

Après avoir temporairement désactivé l'ASLR dans le cadre du laboratoire, puis compilé la variante adaptée, l'exploitation a réussi.

Le résultat a confirmé l'obtention d'un shell root.

L'ASLR a ensuite été réactivé.

Cette méthode constitue une seconde voie d'exploitation validée, indépendante de la première.

## 8. Difficultés et erreurs rencontrées

| Tentative | Résultat |
|---|---|
| Scan SYN | Faux négatif |
| Injection sur la route VPN utilisateur | Caractères filtrés |
| Reverse shell Bash direct | Aucun callback |
| Reverse shell Python | Shell obtenu, mais entrée standard fermée |
| Exfiltration HTTP Base64 | Fonctionnelle |
| CVE-2023-4911 avec ASLR actif | Échecs répétés |
| CVE-2023-0386 | Succès |
| CVE-2023-4911 avec PoC adapté | Succès |

## 9. Récupération des flags

- **User :** récupéré et vérifié — valeur masquée.
- **Root :** récupéré et vérifié — valeur masquée.

Aucune valeur de flag ni aucun identifiant sensible n'est publié dans ce write-up.

## 10. Ce que j'ai appris

Ce challenge m'a permis de travailler plusieurs aspects importants :

- L'énumération d'une API REST.
- L'analyse des mécanismes d'inscription et d'authentification.
- L'identification d'un contrôle d'accès défaillant.
- L'exploitation d'une injection de commandes.
- La récupération de résultats depuis une exécution aveugle.
- L'énumération Linux après compromission.
- L'exploitation de CVE-2023-0386.
- L'analyse des contraintes mémoire liées à CVE-2023-4911.
- L'importance de vérifier les résultats plutôt que de se fier à une seule technique.

## Conclusion

TwoMillion illustre parfaitement l'importance de suivre une chaîne d'exploitation cohérente.

Une faiblesse applicative a permis d'obtenir une première exécution de commandes. L'énumération du système a ensuite fourni les éléments nécessaires pour accéder au compte utilisateur, puis exploiter deux vulnérabilités différentes afin d'obtenir les privilèges root.

**Machine compromise, deux chemins vers root validés.**

---

*Write-up rédigé par k3u5.*