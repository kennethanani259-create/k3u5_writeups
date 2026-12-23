---
title: "HTB Cohort — notebook marimo exposé et TOCTOU dans PackageKit"
date: 2026-12-09 01:10:00 +0100
categories: [CTF, Hack The Box]
tags: [htb, linux, ssrf, marimo, websocket, packagekit, cve, privilege-escalation]
author: k3u5
description: "Machine Cohort : un notebook marimo accessible derrière un vhost découvert par SSRF offre un terminal WebSocket non authentifié, puis PackageKit est exploité par TOCTOU pour devenir root."
permalink: /posts/htb-cohort/
---

## Présentation du challenge

| Information | Détail |
|---|---|
| Plateforme | Hack The Box |
| Machine | Cohort |
| Système | Linux (Ubuntu) |
| Difficulté | Facile |
| Catégorie | Web, SSRF, RCE, élévation de privilèges |
| Objectifs | `user` et `root` |

Cohort est une machine « moderne » : une application front sans intérêt apparent, un notebook
d'analyse de données oublié sur un vhost interne, et une bibliothèque système vulnérable. Elle
se résout en trois étapes courtes mais dont chacune apprend quelque chose de différent.

## 1. Reconnaissance

```text
22/tcp  open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.18
80/tcp  open  http    nginx 1.24.0 (Ubuntu)
443/tcp open  ssl/http nginx 1.24.0 (Ubuntu)
```

Le certificat TLS est bavard et identifie immédiatement la cible :

```text
Subject: commonName=cohort.htb / organizationName=Cohort Analytics
SAN: DNS:cohort.htb, DNS:*.cohort.htb
```

Un caractère générique `*.cohort.htb` dans le SAN est déjà une invitation : il suggère d'autres
hôtes virtuels que celui de la page principale. Les deux ports web redirigent en 301 vers
`https://cohort.htb/`.

## 2. Énumération

La page principale ne contient presque rien d'exploitable : une SPA avec `#app`, un
`/assets/app.js` de 122 962 octets et un attribut `data-page="home"`.

Le JavaScript est **obfusqué** (moteur `a0_0x41a8`, table de chaînes), et aucune route n'en
ressort directement. Analyser l'obfusqué aurait été long et peu rentable ; le chemin le plus
court est de faire parler l'application.

L'application effectue des requêtes côté serveur — un motif classique d'aperçu d'URL ou
d'import. C'est par là que le vhost caché a été découvert :

```text
nb-1be3782a8afd3ad5.cohort.htb
```

Une adresse aléatoire de notebook **marimo**. La SSRF a été obtenue en contournant le filtre
d'URL par une notation alternative de l'adresse (`http://0:80/`), que la liste noire ne
reconnaissait pas comme une adresse locale.

Deux précisions de traçabilité, pour être exact :

- la présence de marimo sur ce vhost est **confirmée** (bannière et comportement) ;
- la requête SSRF exacte n'a **pas** été archivée dans un fichier brut. Elle est donc
  documentée, pas prouvée par une capture.

## 3. Exploitation — le terminal du notebook

**marimo 0.20.4** expose un endpoint `/terminal/ws` : un WebSocket qui relaie vers un **PTY**
(pseudo-terminal) du serveur. Cet endpoint **ne vérifie pas l'authentification**.

L'intérêt technique est qu'il n'existe pas de client prêt à l'emploi dans cette situation. J'ai
donc écrit un client WebSocket minimal, en TLS brut : poignée de main HTTP `Upgrade`, puis
trames RFC 6455 masquées à la main.

```python
# exploit/ws_rce.py — extrait
import socket, ssl, base64, os, json

def ws_connect(host, path):
    raw = socket.create_connection((host, 443))
    s = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
               "Upgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    assert b"101" in s.recv(4096)
    return s

def send_text(s, texte):
    charge = texte.encode()
    masque = os.urandom(4)
    entete = bytes([0x81, 0x80 | len(charge)]) + masque
    s.sendall(entete + bytes(b ^ masque[i % 4] for i, b in enumerate(charge)))
```

Une subtilité importante : l'endpoint relaie vers un **terminal interactif**. La commande est
donc envoyée comme des frappes clavier, et il faut un retour à la ligne explicite pour qu'elle
soit exécutée. Un envoi « propre » de commande ne produit rien d'visible.

L'exécution est obtenue sous l'utilisateur `marimo`, et le premier objectif se trouve dans son
répertoire personnel.

Le RCE a ensuite servi de plateforme de livraison : les logs du serveur HTTP local montrent la
cible venant chercher l'exploit d'élévation (`GET /cve-...py 200`). C'est une preuve concrète que
l'exécution de commandes fonctionnait, au-delà du simple `id`.

## 4. Élévation de privilèges — Pack2TheRoot

La machine expose une version de **PackageKit** située dans la plage vulnérable annoncée par
l'avis (1.0.2 → 1.3.4 ; correctif en 1.3.5). La faille,
surnommée « Pack2TheRoot » (CVE-2026-41651), est une **TOCTOU** dans `InstallFiles` qui contourne
l'invite polkit.

Le mécanisme, en trois temps :

1. appeler `InstallFiles` en mode **SIMULATE** sur un paquet inoffensif : polkit ne demande
   aucune autorisation, mais la transaction met en cache l'objet `dummy.deb` ;
2. rappeler `InstallFiles` en mode **NONE** en écrasant ce même fichier de cache par un paquet
   piégé ;
3. laisser la boucle d'inactivité de GLib déclencher `pk_transaction_run` : elle exécute le
   paquet **NONE + payload** en root.

Le paquet piégé contient un `postinst` qui installe un bash SUID :

```text
-rwsr-xr-x  1 root root  /tmp/.suid_bash
```

```bash
/tmp/.suid_bash -p -c 'id'
# euid=0(root)
/tmp/.suid_bash -p -c 'cat /root/root.txt'
```

Le second objectif est lu deux fois de manière identique.

## 5. Difficultés et fausses pistes

- **Le JavaScript obfusqué a été écarté volontairement.** Désobfusquer 120 Ko pour deviner des
  routes aurait coûté plus cher que de tester le comportement de l'application.
- Un second serveur de collecte a échoué avec `OSError: [Errno 98] Address already in use` —
  incident matériel, pas une impasse sur la cible.
- La requête SSRF n'a pas été conservée en preuve brute : c'est une lacune de traçabilité que je
  signale plutôt que de la masquer.

## 6. Récupération des objectifs

| Objectif | Emplacement | Statut |
|---|---|---|
| user | `/home/marimo/user.txt` | obtenu |
| root | `/root/root.txt` | obtenu (`euid=0(root)` via SUID bash) |

Valeurs masquées : `[FLAG MASQUÉE]`.

## 7. Ce que j'ai appris

1. **Un SAN générique dans un certificat est un indice de reconnaissance** : il annonce d'autres
   vhosts avant même le premier fuzzing.
2. **Les notebooks sont des backdoors** : un marimo, un Jupyter ou un Streamlit exposé donne
   souvent un terminal, et l'authentification y est fréquemment oubliée.
3. **Écrire un client WebSocket à la main** est parfois plus rapide que chercher un outil, et
   c'est formateur : on comprend la poignée de main et le masquage des trames.
4. **Une TOCTOU se raisonne en cache** : quand un service met en cache un objet puis l'exécute,
   la fenêtre entre les deux étapes est la faille.
5. **Une preuve manquante se déclare**, elle ne s'invente pas.

## 8. Références

- Avis marimo — endpoint `/terminal/ws` (CVE-2026-39987)
- PackageKit `InstallFiles` et contournement polkit (CVE-2026-41651)
- RFC 6455 — protocole WebSocket

---

*Rédigé par k3u5 — recherche en cybersécurité et write-ups CTF.*
