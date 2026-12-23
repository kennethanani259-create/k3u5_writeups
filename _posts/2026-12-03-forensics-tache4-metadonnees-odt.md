---
title: "Forensique documentaire — ce qu'un fichier ODT raconte de son auteur"
date: 2026-12-03 12:00:00 +0100
categories: [CTF, Forensique]
tags: [forensics, odf, metadonnees, libreoffice, osint]
author: k3u5
description: "Analyse d'un paquet OpenDocument : métadonnées, champ personnalisé et contenu réel d'un mémo interne. Un exercice de forensique documentaire, sans cible réseau."
permalink: /posts/forensics-odt-metadonnees/
---

## Présentation du challenge

| Information | Détail |
|---|---|
| Type | Forensique documentaire (fichier local) |
| Support | paquet OpenDocument (`.odt` décompressé) |
| Catégorie | Forensique, OSINT |
| Objectif | retrouver une information d'identification interne |

Contrairement aux autres articles, il n'y a ici **ni machine ni service** : le « challenge » est un
fichier de bureautique. C'est un exercice que je trouve particulièrement utile, parce qu'il touche
à un angle mort : les documents que nous partageons racontent souvent plus que leur contenu
visible.

## 1. Identifier la nature réelle du fichier

Le dossier ne contient pas un fichier unique mais une **arborescence** de huit fichiers. Le
premier réflexe est de comprendre ce que l'on regarde, avant de chercher quoi que ce soit :

```text
mimetype                     application/vnd.oasis.opendocument.text
META-INF/manifest.xml
content.xml
styles.xml
meta.xml
settings.xml
manifest.rdf
Thumbnails/thumbnail.png
```

C'est un **paquet OpenDocument décompressé** — autrement dit, le contenu d'un `.odt` que l'on a
ouvert comme une archive. La clé de lecture est là : un ODT n'est pas un document binaire
opaque, c'est un **ZIP de fichiers XML**. Tout y est lisible sans outil spécialisé.

## 2. Le contenu apparent

`content.xml` contient un mémo interne court, adressé à une personne nommée Robin, sur le thème
des mises à jour techniques : optimisation de requêtes, journalisation d'authentification,
corrections mineures.

Un contrôle rapide écarte les pistes offensives classiques :

- `<office:scripts/>` est vide → **aucune macro** ;
- `object-count="0"` et `image-count="0"` → pas d'objet embarqué ni d'image dans le corps ;
- aucun `text:changed-region` → pas de modifications suivies dissimulées ;
- aucune annotation, aucun champ masqué.

Le document est donc « propre » au sens de la sécurité bureautique — mais ce n'est pas là que se
trouve l'information.

## 3. Les métadonnées

`meta.xml` est le fichier qui raconte l'histoire du document :

```xml
<meta:generator>LibreOffice/25.8.4.2$Linux_X86_64</meta:generator>
<meta:creation-date>2026-01-29T14:59:44</meta:creation-date>
<meta:editing-cycles>4</meta:editing-cycles>
<meta:editing-duration>PT29M54S</meta:editing-duration>
<dc:title>Internal Document</dc:title>
<dc:description>Just remember Robin, don't publish this externally!</dc:description>
```

Deux remarques : la description contient un avertissement de confidentialité — ce qui est
ironique pour un document destiné à ne pas sortir — et les statistiques d'édition (4 cycles,
29 minutes 54 secondes) permettent de reconstituer grossièrement le travail de rédaction.

Puis vient l'élément déterminant, un **champ personnalisé** :

```xml
<meta:user-defined meta:name="Internal username">[IDENTIFIANT MASQUÉ]</meta:user-defined>
```

C'est un champ défini par l'utilisateur dans les propriétés du document. Il ne s'affiche pas dans
le texte, mais il est stocké en clair dans le fichier. Sa valeur est un identifiant de compte
interne, de la forme `prénom.nom` suivi de quelques chiffres — exactement le genre d'information
qu'un attaquant veut obtenir pour construire une liste d'utilisateurs.

La valeur est masquée ici : `[IDENTIFIANT MASQUÉ]`.

## 4. Vérifications complémentaires

Par acquit de conscience, plusieurs pistes ont été testées et écartées :

| Piste | Vérification | Résultat |
|---|---|---|
| stéganographie dans la vignette | recherche d'octets après `IEND` dans `thumbnail.png` | rien |
| contenu caché dans les styles | `styles.xml`, `settings.xml` | seulement des réglages d'affichage |
| drapeau caché dans les XML | recherche de motifs de flag | aucun |
| pièce jointe dissimulée | `META-INF/manifest.xml` | aucune entrée non déclarée |

La vignette (396×512, 6 403 octets) est d'ailleurs intéressante en soi : elle contient une
**prévisualisation de la première page**, y compris d'un document ultérieurement modifié. Sur un
document sérieux, une vignette obsolète peut révéler un contenu effacé.

## 5. Ce que ce fichier révèle

En environnement réel, ce paquet fournirait :

1. **un identifiant interne** réutilisable pour de l'énumération d'utilisateurs ou du
   password spraying ;
2. **un logiciel et une version** (LibreOffice sous Linux), utile au ciblage ;
3. **une chronologie** de rédaction (création, cycles, durée) ;
4. **des noms de personnes** dans le corps du texte.

Autrement dit, un simple mémo de trois paragraphes documente une partie du SI.

## 6. Ce que je n'ai pas pu établir

- **La plateforme et l'énoncé d'origine sont inconnus** : aucun brief, aucun fichier de notes, aucun
  flag sur disque. Impossible de dire quel était le livrable exact attendu.
- Aucun indice local n'exploite la phrase « I will be releasing a video very soon » présente dans
  le mémo : c'est probablement une piste externe (OSINT), non vérifiable ici.

Je préfère l'écrire : cet article documente une **analyse technique aboutie**, pas une résolution
de challenge faute d'énoncé.

## 7. Ce que j'ai appris

1. **Un ODT (ou un DOCX) est une archive.** `unzip document.odt` est la première commande de toute
   analyse de document.
2. **Les champs personnalisés sont une fuite oubliée** : ils ne s'affichent jamais à l'écran mais
   sont stockés en clair, et survivent aux copier-coller.
3. **La vignette est une trace** : une prévisualisation peut conserver l'état antérieur d'un
   document.
4. **Publier un document, c'est publier ses métadonnées.** Avant tout partage externe, il faut
   nettoyer les propriétés (auteur, société, historique, champs personnalisés).

## 8. Références

- OASIS — OpenDocument Format (parties `meta.xml`, `content.xml`, `manifest.xml`)
- Bonnes pratiques de nettoyage de métadonnées (LibreOffice : Fichier → Propriétés)

---

*Rédigé par k3u5 — recherche en cybersécurité et write-ups CTF.*
