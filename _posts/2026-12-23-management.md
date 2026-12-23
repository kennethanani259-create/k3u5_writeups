---
title: "Management - Hack The Box Write-up"
date: 2026-12-23 01:00:00 +0100
categories: [CTF, Hack The Box]
tags: [htb, linux, openam, rce, cve-2026-33439, privilege-escalation]
author: k3u5
description: "Write-up de la machine Management : exploitation d'OpenAM, accès initial et élévation de privilèges avec rdiff-backup."
---

## Présentation du challenge

| Information | Détail |
|---|---|
| Plateforme | Hack The Box |
| Machine | Management |
| Système | Linux - Ubuntu |
| Difficulté | Easy |
| Type | Machine |
| Objectifs | User et Root |
| Statut | Résolu |

## 1. Reconnaissance

La première étape consiste à identifier les services exposés par la machine.

Un scan TCP complet permet de découvrir plusieurs services, notamment :

- SSH sur le port 22 ;
- HTTP sur le port 80 ;
- HTTPS sur le port 443 ;
- plusieurs services Java et LDAP sur des ports supplémentaires.

Les certificats TLS révèlent deux noms importants :

- `management.htb`
- `sso.management.htb`

Ces noms sont ajoutés à la résolution locale afin de pouvoir explorer les différents services web.

## 2. Analyse de l'application web

Le domaine principal héberge une application web dont les ressources JavaScript sont chiffrées.

L'analyse du bundle permet de retrouver le code JavaScript après déchiffrement AES-GCM.

Une exécution contrôlée du code dans un environnement Node.js isolé révèle un lien vers le sous-domaine SSO.

L'exploration de ce dernier mène à une instance OpenAM.

### Identification d'OpenAM

L'analyse des ressources et des réponses HTTP permet d'identifier :

- Produit : OpenAM
- Version : 16.0.5

Cette version est associée à CVE-2026-33439, une vulnérabilité permettant une exécution de code à distance avant authentification.

## 3. Exploitation — Accès initial

L'exploitation repose sur le traitement du paramètre `jato.clientSession` par OpenAM.

Le PoC utilisé construit un objet Java sérialisé contenant une chaîne de gadgets :

`PriorityQueue → Column → TemplatesImpl → EvilTranslet`

La classe `EvilTranslet` est conçue pour déclencher une commande lors du traitement de l'objet désérialisé.

Le payload est ensuite :

1. Compilé avec le JDK.
2. Sérialisé en Java.
3. Encodé en Base64 URL-safe.
4. Transmis aux endpoints JATO d'OpenAM.

Le PoC est une adaptation d'un travail public consacré à cette vulnérabilité, et non une découverte originale.

### Confirmation de l'exécution

Des callbacks HTTP sont reçus sur la machine d'analyse.

Ces callbacks confirment que le code a bien été exécuté côté cible.

Un shell distant est ensuite établi.

### Gestion du shell

Le script Python `sh.py` permet de piloter le shell à travers deux FIFO :

- `rin` : transmission des commandes ;
- `rout` : récupération des résultats.

Un marqueur unique permet de délimiter la sortie de chaque commande.

Cette méthode facilite l'interaction avec un shell qui ne fournit pas nécessairement un terminal interactif classique.

## 4. Passage à l'utilisateur owen

L'accès initial est obtenu sous le compte de service `openam`.

L'analyse locale révèle une installation GLPI et des informations de configuration permettant d'étudier les données de connexion LDAP.

La clé de chiffrement de GLPI est utilisée pour déchiffrer le mot de passe stocké dans la configuration LDAP.

La réutilisation de ce mot de passe permet d'obtenir un accès sous le compte système `owen`.

### Difficulté rencontrée

Une première tentative avec `script` et un pipe échoue à cause de la gestion du terminal.

La solution retenue consiste à utiliser un pseudo-terminal avec `pty.fork()`.

Cette méthode permet de réaliser correctement le changement d'utilisateur.

## 5. Élévation de privilèges — Root

L'énumération des permissions sudo de `owen` révèle une autorisation particulière sur :

`/usr/bin/rdiff-backup`

La commande est autorisée avec plusieurs options de restriction.

L'analyse du comportement des arguments permet d'identifier deux éléments importants :

- une seconde option `--restrict-path` remplace la première ;
- le traitement de `--remote-schema` permet une exécution de commande dans le contexte privilégié.

En combinant ces comportements, il devient possible de contourner la restriction initiale.

Un miroir des répertoires protégés est alors créé en lecture seule, permettant notamment de consulter les fichiers nécessaires à la validation de l'accès root.

## 6. Validation des objectifs

Les deux objectifs de la machine ont été atteints et vérifiés.

- **User :** validé.
- **Root :** validé.

Les valeurs des flags sont volontairement masquées dans cette publication.

## 7. Difficultés et impasses

Quelques approches n'ont pas fonctionné :

- Le changement d'utilisateur avec `script` et un pipe a échoué à cause du relais du terminal.
- `sshpass` et `paramiko` n'étaient pas disponibles sur la machine d'analyse.
- Le compte `openam` ne disposait pas directement de l'autorisation sudo nécessaire.

Ces difficultés ont permis d'orienter l'analyse vers le pseudo-terminal Python et le compte `owen`.

## 8. Ce que j'ai appris

Cette machine m'a permis d'approfondir plusieurs notions :

- L'analyse de bundles JavaScript chiffrés.
- L'identification de sous-domaines et de services internes.
- La désérialisation d'objets Java.
- Le fonctionnement des chaînes de gadgets.
- L'exploitation d'une vulnérabilité pré-authentification.
- L'analyse des configurations GLPI et LDAP.
- L'utilisation des pseudo-terminaux Linux.
- L'analyse des règles sudo et des arguments de programmes exécutés avec des privilèges élevés.

## Conclusion

Management illustre parfaitement l'importance de ne pas s'arrêter à la première surface d'attaque.

L'accès initial repose sur une vulnérabilité applicative, tandis que l'élévation de privilèges nécessite une analyse plus approfondie du fonctionnement d'un programme autorisé par sudo.

Une machine intéressante pour travailler sur la chaîne complète : reconnaissance, exploitation web, mouvement vers un compte local et élévation de privilèges.

---

*Write-up rédigé par k3u5 — Cybersecurity Research & CTF.*

