<p align="center"><img src="logo.png" alt="Logo Atom" width="120"></p>

# Atom : add-on Home Assistant

Add-on qui fait tourner [Atom](#à-propos-datom), un résolveur DNS filtrant compatible AdGuard avec zones DNS locales et cluster, sur Home Assistant OS ou Supervised.

![Interface d'Atom](docs/images/tableau-de-bord.png)

> Capture avec des données de démonstration.

Pour des capteurs, des interrupteurs, des services et des cartes dans tes tableaux de bord, ajoute aussi l'**intégration Atom** (dépôt séparé, installée par HACS). Elle fonctionne avec cet add-on comme avec un Atom installé ailleurs.

## Installation

1. Dans Home Assistant : **Paramètres**, **Modules complémentaires**, **Boutique**, menu à trois points, **Dépôts**.
2. Ajoute `https://github.com/zephyroff/atom-ha`, puis installe **Atom**.
3. Dans la configuration de l'add-on, renseigne un mot de passe, puis démarre-le.
4. Ouvre le panneau **Atom** dans la barre latérale.

L'add-on est compilé par Home Assistant à l'installation : compte quelques minutes sur un PC, nettement plus sur un Raspberry Pi. Architectures : `amd64` et `aarch64`.

Le port 53 doit être libre sur la machine.

## Configuration

| Option | Rôle |
| --- | --- |
| `password` | Mot de passe de l'accès direct sur le port 3000 |
| `node_name` | Nom du nœud dans le cluster |
| `advertise_url` | Adresse annoncée aux autres nœuds, par exemple `http://IP-de-Home-Assistant:3000` |
| `allowed_origins` | Origines web acceptées en plus de l'adresse d'accès |
| `log_retention` | Plafond de sécurité du journal, en entrées par nœud (1000000 par défaut). La durée de conservation se règle dans Paramètres DNS → Journal (7 jours par défaut) |

Par le panneau de la barre latérale (ingress), aucun mot de passe supplémentaire n'est demandé : Home Assistant a déjà authentifié l'utilisateur.

| Port | Usage |
| --- | --- |
| 53 UDP et TCP | DNS |
| 3000 TCP | Interface web et synchronisation du cluster |
| 3443 TCP | Interface web et cluster en HTTPS (si activé) |

N'expose aucun de ces ports vers Internet.

## Mettre à jour

Depuis la boutique, quand une nouvelle version est proposée. La configuration, le journal et les certificats sont conservés.

## Former un cluster

Atom peut tourner sur plusieurs machines (ce nœud et, par exemple, un Debian). Dans la page **Cluster** de chaque nœud, saisis l'adresse de l'autre, son code d'appairage et ta propre adresse. Pour un nœud en add-on, l'adresse à donner est `http://IP-de-Home-Assistant:3000`.

## À propos d'Atom

Le code d'Atom, sa documentation, l'API et l'installation hors Home Assistant (Debian, Arch, Docker) sont dans le dépôt de l'application.

## Pour le développement

| Chemin | Contenu |
| --- | --- |
| `repository.yaml` | Déclaration du dépôt pour Home Assistant |
| `atom/config.yaml`, `Dockerfile`, `run.sh` | Add-on |
| `atom/app/` | **Copie** des sources de l'application : ne pas la modifier ici |
| `scripts/` | Recopie des sources de l'application |

Publier une nouvelle version :

1. Place le dépôt de l'application dans un dossier `Atom`, à côté de celui-ci.
2. Lance `scripts/sync-app.ps1` (Windows) ou `scripts/sync-app.sh` (Linux).
3. Mets la même version dans `atom/config.yaml`, puis valide et pousse. Sans augmentation de version, Home Assistant ne propose pas la mise à jour.
