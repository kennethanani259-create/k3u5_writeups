---
title: "Deux cibles muettes — anatomie d'une reconnaissance bloquée"
date: 2026-12-22 21:50:00 +0100
categories: [CTF, Méthodologie]
tags: [methodologie, nmap, diagnostic, vpn, blocage]
author: k3u5
description: "Deux machines de lab sont restées totalement injoignables malgré un tunnel VPN sain. Diagnostic, commandes exécutées et conclusion : le problème n'était pas méthodologique."
permalink: /posts/cibles-injoignables/
---

## Présentation

Toutes les sessions ne se terminent pas par un flag. Deux cibles de ce parc — `10.129.34.85` et
`10.129.222.133` — n'ont **jamais répondu**, malgré un tunnel VPN parfaitement fonctionnel.

Je documente ces deux cas parce qu'un blocage bien diagnostiqué est une compétence, et parce que la
conclusion « ce n'est pas mon problème » doit être prouvée, pas supposée.

> Aucune de ces deux machines n'a été compromise. Aucune information d'identification, aucun
> service, aucun objectif. Ces dossiers sont des **impasses de disponibilité**, pas des
> challenges difficiles.
{: .prompt-warning }

## 1. Cible 10.129.34.85

### Ce qui a été exécuté

```bash
ping -c 3 10.129.34.85
# -> Destination Host Unreachable, 100% packet loss (via la passerelle VPN)

nmap -Pn -n -p 22,80,443,445,3389 -T3 --open --reason 10.129.34.85
# -> aucun port ouvert (3,13 s)

nmap -Pn -n -p- -T3 --open --reason 10.129.34.85
# -> lancé, interrompu au bout de ~25 minutes, fichier de sortie vide

ip neigh show 10.129.34.85
# -> aucune entrée ARP
```

### Le contrôle qui compte

Un blocage ne se conclut pas sans vérifier son propre côté :

```bash
ping -c 3 <passerelle VPN>
# -> 3/3 réponses, ~250 ms
```

Le tunnel est donc sain, et la cible reste silencieuse. Trois vagues de tests (16:23, 16:35,
16:45) ont donné exactement les mêmes résultats.

### Diagnostic

**Aucune réponse ARP** et un ICMP « host unreachable » émis par la passerelle signifient que
l'adresse n'est pas routable depuis cette session. Ce n'est pas un filtrage : un filtrage produirait
un timeout silencieux, pas un « unreachable » avec absence d'ARP. Conclusion : adresse expirée ou
machine non attribuée à cette session.

## 2. Cible 10.129.222.133

### Ce qui a été exécuté

```bash
ping -c 3 10.129.222.133
# -> 100% packet loss

nmap -Pn -n -sT --top-ports 100 -T3 --open --reason 10.129.222.133
# -> 0 port ouvert (21 s)

nmap -Pn -n -sT --top-ports 1000 -T4 --reason 10.129.222.133
# -> 1000 filtered (no-response), 101 s

nmap -Pn -n -sT -p- -T3 --open 10.129.222.133
# -> bloqué > 600 s, abandonné

traceroute -n -m 4 10.129.222.133
# -> hop 1 = passerelle VPN (291 ms), hops 2-4 = * * *
```

### Diagnostic

Comportement **différent** du cas précédent : ici il n'y a ni ARP manquant ni « unreachable », mais
un **silence total** — ni RST, ni SYN-ACK, sur 1000 ports. La passerelle répond, la cible non.

Deux explications possibles, non distinguables depuis l'extérieur : machine éteinte/non démarrée,
ou pare-feu en `DROP` sur tout le trafic. Les deux se traduisent par le même symptôme.

Un second passage, à la demande, a confirmé les conditions identiques. Conformément à la règle
« ne pas relancer un scan sans nouvel indice », aucun troisième scan n'a été lancé.

## 3. Ce que ces deux cas ont changé dans ma méthode

### Le piège du `ping` et du scan SYN

Sur ce parc VPN, deux réflexes sont dangereux :

| Réflexe | Réalité constatée |
|---|---|
| `ping` muet → machine éteinte | l'ICMP est **filtré** sur plusieurs machines ; TCP répond |
| `nmap -sS` → « 0 port ouvert » | **faux négatifs** systématiques sur ce VPN ; `-sT` obligatoire |

La conclusion est nette : sur un lien VPN chargé, **seul un connect scan TCP en `-T3` est fiable**.
Un `-T4` sur 1000 ports sature le lien et produit lui aussi zéro résultat.

### Le scan `-p-` n'est pas toujours praticable

Sur une cible qui ne renvoie rien, un scan complet passe son temps à attendre des réponses qui
n'arriveront jamais. Deux fois, il a été interrompu après plus de dix minutes pour un fichier de
sortie vide. Le fichier vide est d'ailleurs conservé : c'est une **preuve d'absence de réponse**, pas
un échec de manipulation.

### Le diagnostic doit être écrit

Un blocage se documente avec des faits vérifiables : tunnel sain, cible muette, ARP absent, aucune
réponse TCP. Sans cela, il est impossible de savoir, plus tard, si l'on a abandonné une piste ou
mal travaillé.

## 4. Récupération des objectifs

| Cible | Objectif | Statut |
|---|---|---|
| 10.129.34.85 | inconnu (identité non établie) | **bloqué** |
| 10.129.222.133 | inconnu (identité non établie) | **bloqué** |

Aucune valeur de flag : ces machines n'ont jamais été atteintes.

## 5. Ce que j'ai appris

1. **Vérifier son propre côté avant d'accuser la cible** : passerelle VPN, route, ARP.
2. **L'absence de réponse est une information** : « filtered (no-response) » et « host unreachable »
   ne racontent pas la même chose.
3. **Respecter la règle des deux essais** : relancer un scan identique sans nouvel indice ne produit
   qu'une perte de temps et du bruit.
4. **Certaines impasses ne se résolvent pas côté technique** : il faut alors demander l'IP
   actuellement affichée sur la plateforme, plutôt que de continuer à scanner.

## 6. Références

- `nmap` : différences entre `-sS` et `-sT`, sémantique de `--reason`
- Diagnostic de tunnel (`ip route`, `ip neigh`, `traceroute`)

---

*Rédigé par k3u5 — recherche en cybersécurité et write-ups CTF.*
