---
title: "Hand-Me-Down — dump mémoire Windows et fuite par handle (inachevé)"
date: 2026-12-10 01:00:00 +0100
categories: [CTF, Windows]
tags: [windows, rdp, memory-forensics, procdump, handle-duplication, work-in-progress]
author: k3u5
description: "Side quest Windows : accès RDP, dump du processus système pour extraire une clé de licence, puis tentative d'élévation par duplication de handle de processus. L'élévation n'a pas abouti."
permalink: /posts/hand-me-down/
---

## Présentation du challenge

| Information | Détail |
|---|---|
| Plateforme | TryHackMe (Advent of Code 2026, side quest 4) |
| Machine | `TBL-JUMP-01` |
| Système | Windows Server 2019 (build 10.0.17763) |
| Catégorie | Windows, forensique mémoire, élévation de privilèges |
| Objectifs | `user` et `root` |

> **Challenge partiellement résolu.** L'objectif `user` est obtenu et vérifié. L'élévation vers
> l'objectif final est **bloquée** : l'hypothèse technique est décrite, les outils écrits,
> mais aucun privilège supérieur n'a été obtenu. Cet article documente une démarche, pas une
> réussite complète.
{: .prompt-warning }

## 1. Reconnaissance

Le scan complet prend plus de neuf minutes pour un résultat minimal :

```text
3389/tcp open  ms-wbt-server    (syn-ack ttl 126)
65534 ports filtrés
```

Un seul port : RDP. Et le `ping` renvoie 0 sur 3 — l'ICMP est bloqué. Il a fallu le scan TCP pour
établir que l'hôte était vivant : premier piège classique.

L'identification de la machine est propre et vient du certificat RDP lui-même :

```text
commonName = TBL-JUMP-01
Target_Name / NetBIOS / DNS_Computer_Name = TBL-JUMP-01
Product_Version = 10.0.17763        -> Windows Server 2019
```

## 2. Accès initial

Un compte de test est fourni avec le challenge. L'accès se fait par RDP en NLA. Le mode `xfreerdp`
en `/sec:rdp` échoue : il faut laisser l'authentification réseau par défaut.

Le bureau révèle une machine d'administration bien équipée, avec les outils Sysinternals
(`procexp64`, `procdump64`, `handle64`, `accesschk64`, `PsExec64`) et le kit de débogage Windows.
C'est un indice d'intention : le challenge attend une analyse de processus.

L'application cible est identifiée dans `C:\ProgramData\Timberline Systems\Device Health\`, avec
ses sous-répertoires `config`, `crashdumps` et `logs`, et un dump existant
`crashdumps\svchost.exe.4392.dmp` de **26 375 833 octets**. Ce dump est le point de départ de
l'objectif `user`.

## 3. Le mécanisme attendu

L'analyse des notes du challenge et de l'ACL des répertoires fait apparaître le schéma suivant :

1. un service **SYSTEM** (`TimberlineDHS`, hébergé dans un `svchost`) détient une variable
   `TDHA_LICENCE_KEY` — c'est l'objectif `user` ;
2. le binaire de la barre d'état `TimberlineHealthTray.exe` accepte un mode `/debug` si
   l'utilisateur crée un fichier `logs\TDHADEBUG.log` — et le répertoire `logs` est **inscriptible
   par les utilisateurs simples** ;
3. en mode debug, le tray obtient ou copie un **handle de processus** avec `PROCESS_ALL_ACCESS`
   vers le `svchost` SYSTEM ;
4. la duplication de ce handle (`DuplicateHandle`), puis `CreateProcess` avec l'attribut
   `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`, permet de lancer un processus **fils du service**, donc
   en SYSTEM.

C'est une technique réelle et documentée (duplication de handle + usurpation de parent), pas une
invention : elle exploite le fait qu'un handle avec tous les droits soit accessible depuis un
processus non privilégié.

## 4. Ce qui a fonctionné — l'objectif user

Le dump mémoire a été exfiltré vers la machine d'attaque (requête POST depuis la cible vers un
service local, 26 Mo reçus) puis analysé localement.

La clé de licence se trouve dans le dump en **UTF-16LE**, ce qui explique la plupart des échecs
de `strings` en ASCII : il faut lire le fichier en UTF-16, ou filtrer les octets nuls.

```python
data = open("loot/svchost.dmp", "rb").read()
texte = data.decode("utf-16-le", errors="ignore")
for ligne in texte.splitlines():
    if "TDHA" in ligne:
        print(ligne)
```

L'objectif `user` est obtenu par cette seule lecture.

## 5. Ce qui a échoué — l'élévation

L'énumération des handles a été implémentée en C# inline (`Add-Type`), en trois variantes :

| Variante | Approche | Résultat |
|---|---|---|
| `escalate3.ps1` | `NtQuerySystemInformation(16)` avec un pas de 24 octets | **aucun handle** attribué au PID du tray |
| `spawn2.ps1` | duplication puis `CreateProcess` avec parent spoofé | aucun processus créé |
| `brutehandle.ps1` | balayage des valeurs de handle de 4 à 65536 | aucun candidat |

Le diagnostic retenu : la structure `SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX` était probablement mal
alignée (le pas de la structure n'était pas 24), et l'hypothèse « le tray détient un handle vers
le svchost » n'a jamais été confirmée. Aucun retour `SPAWNED` ou `OK pid=` n'a été obtenu.

Autres difficultés rencontrées :

- le serveur d'exfiltration local était indisponible au début (`Cannot assign requested address`),
  d'où plusieurs exfiltrations perdues en HTTP 404 ;
- les sessions RDP se faisaient éjecter après quelques dizaines de secondes à quelques minutes
  (« an administrative tool is running in another session »), ce qui cassait les tests longs ;
- trois adresses IP se sont succédé, la machine étant réinstanciée entre les essais.

## 6. Récupération des objectifs

| Objectif | Emplacement | Statut |
|---|---|---|
| user | variable `TDHA_LICENCE_KEY` du service SYSTEM | **obtenu** (vérifié dans le dump) |
| root | `/root/root.txt` (équivalent Windows) | **non obtenu** |

Valeur masquée : `[FLAG MASQUÉE]`.

## 7. Ce que j'ai appris

1. **UTF-16LE est le format par défaut de `strings` sur Windows** — et l'oubli le plus fréquent en
   forensique mémoire Windows. Un `strings` en ASCII rate la moitié des secrets.
2. **L'ICMP bloqué ne signifie pas « machine éteinte »**. Deux fois sur ce parc, seul le TCP a
   tranché.
3. **Vérifier une structure native avant de l'utiliser** : un pas de structure faux produit un
   résultat vide, indiscernable d'une absence réelle.
4. **L'exfiltration doit être disponible avant le test.** Trois vagues perdues à cause d'un
   service d'écoute qui n'était pas démarré.

## 8. Pistes pour reprendre

1. Confirmer par `procexp` (disponible sur la machine !) que le tray détient bien un handle vers
   le `svchost` SYSTEM, avant tout code ;
2. réimplémenter l'énumération avec la bonne taille de structure (`SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX`,
   champ `HandleValue` en offset 8) ;
3. utiliser `procdump` sur le `svchost` pour localiser la variable en mémoire directement, sans
   passer par la duplication de handle ;
4. sécuriser l'exfiltration avant chaque essai.

## 9. Références

- Duplication de handle et `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`
- `NtQuerySystemInformation` / `SystemHandleInformation`
- Analyse de dump mémoire Windows et encodage UTF-16LE

---

*Rédigé par k3u5 — recherche en cybersécurité et write-ups CTF.*
