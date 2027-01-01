# Repair-WinSxSStore

Programme d'**audit** et de **réparation** du magasin de composants Windows (WinSxS / Component Based Servicing),
conçu pour **Windows Server**. Un seul exécutable, sans installation : interface graphique, menu console et audit planifié.

Contrairement à un simple `DISM /RestoreHealth`, il analyse d'abord l'ensemble du système (journaux, registre CBS, verrous,
sessions, packages), établit un **plan de remédiation ordonné**, puis exécute les corrections avec sauvegarde et contrôle final.

**[Télécharger la dernière version](https://github.com/mouataz/Repair-WinSxSStore/releases/latest)**

> [!IMPORTANT]
> **Validé en conditions réelles** : l'audit et la réparation par Windows Update, sur un poste Windows 11.
> **Pas encore validé** : Windows Server, la levée du verrou CBS, les sources ISO / WIM, la source patchée et la réparation
> sur place. Commencez par l'audit, qui n'effectue aucune réparation.

> [!WARNING]
> La levée du verrou `SessionsPending\Exclusive` et le déplacement de fichiers de session CBS sont des manipulations
> **non documentées par Microsoft**. Faites un **snapshot ou une sauvegarde système** avant toute correction en production,
> en particulier sur un contrôleur de domaine.

---

## Captures d'écran

**Audit** : constats classés par gravité, plan de remédiation et console intégrée.

![Onglet Audit & plan de la version 3.0.0](docs/images/gui-3-audit.png)

**Réparation profonde** : synthèse des étapes, terminée par un contrôle complet du magasin.

![Onglet Réparation de la version 3.0.0](docs/images/gui-3-reparation.png)

**Verrou CBS et sessions** : détection, mise en quarantaine, contrôle et annulation.

![Onglet Verrou CBS & sessions de la version 3.0.0](docs/images/gui-3-verrou.png)

*Interface de la version 3.0.0 sur une machine de démonstration : données et résultats de DISM simulés. L'aspect des
boutons et des polices peut différer légèrement sous Windows.*

---

## Sommaire

1. [Démarrage rapide](#démarrage-rapide)
2. [Fonctionnalités](#fonctionnalités)
3. [Prérequis](#prérequis)
4. [Ligne de commande](#ligne-de-commande)
5. [Interface graphique](#interface-graphique)
6. [Menu console](#menu-console)
7. [Scénarios types](#scénarios-types)
8. [Fichiers produits](#fichiers-produits)
9. [Sauvegardes et retour arrière](#sauvegardes-et-retour-arrière)
10. [Plan de remédiation et codes](#plan-de-remédiation-et-codes)
11. [Dépannage](#dépannage)
12. [Autres documents](#autres-documents)
13. [Références](#références)
14. [Licence](#licence)

---

## Démarrage rapide

Téléchargez `Repair-WinSxSStore.exe` et `Repair-WinSxSStore.exe.sha256` depuis les
[Releases](https://github.com/mouataz/Repair-WinSxSStore/releases/latest), puis, dans PowerShell **en administrateur** :

```powershell
# 1. Vérifier le fichier (résultat attendu : True)
(Get-FileHash .\Repair-WinSxSStore.exe).Hash -eq (Get-Content .\Repair-WinSxSStore.exe.sha256).Split(' ')[0]

# 2. Auditer, sans rien réparer
.\Repair-WinSxSStore.exe --audit; "Code de sortie : $LASTEXITCODE"

# 3. Ouvrir l'interface graphique
.\Repair-WinSxSStore.exe
```

L'exécutable de la version 3.0.0 n'est **pas signé** (Authenticode) : un antivirus ou SmartScreen peut le bloquer.

---

## Fonctionnalités

### Audit
- Lecture intégrale de `CBS.log`, des archives `CbsPersist_*.log` / `.cab` et de `dism.log`.
- Liste des éléments corrompus non réparés, avec composant, fichier et version. Le **dernier contrôle complet** de DISM
  fait foi : une corruption réparée depuis n'est plus signalée.
- Verrous et attentes : `pending.xml`, `RebootPending`, `PackagesPending`, `RebootRequired`,
  `PendingFileRenameOperations`, `SessionsPending\Exclusive`.
- Intégrité des fichiers XML de `C:\Windows\servicing\Sessions`.
- État des packages CBS et services de maintenance désactivés ou absents.
- `DISM /CheckHealth`, `/ScanHealth` en option, erreurs du journal *Setup* sur 30 jours.
- Rapport texte, CSV et JSON. Un contrôle qui échoue rend l'audit « incomplet » : il ne conclut jamais à un magasin sain.

### Réparation
- **Réparation profonde** : `RestoreHealth` avec une ou plusieurs sources, ou par Windows Update ; analyse de tous les
  éléments ; SFC ; nettoyage uniquement si le magasin est sain ; puis **`ScanHealth` final** comme preuve du résultat.
- **Sources** : ISO, `install.wim`, `install.esd` (index présélectionné), dossier Windows sain ou partage réseau.
- **Source patchée** : image complétée hors ligne avec le SSU et la LCU correspondant à l'UBR du serveur.
- **Verrou CBS** : remise à zéro d'`Exclusive`, quarantaine des sessions XML corrompues, contrôle après redémarrage, annulation.
- **Windows Update** : réinitialisation des caches ; les services retrouvent ensuite leur état d'origine.
- **Packages** : états non standard, suppression, installation du SSU puis de la LCU.
- **Réparation sur place** : contrôle du média, analyse de compatibilité, lancement.

---

## Prérequis

| Élément | Exigence |
|---|---|
| Systèmes visés | Windows Server 2012 R2, 2016, 2019, 2022, 2025 (64 bits) ; fonctionne aussi sous Windows 11 |
| Server Core | menu console (`--console`) ou audit (`--audit`) |
| Droits | administrateur (demandés au lancement) |
| Espace disque | 10 Go libres au minimum sur le volume système, 15 Go conseillés ; 25 Go pour une source patchée |
| Logiciels | aucun : Python est inclus. Sous Windows Server 2012 R2, le runtime C universel (KB2999226) doit être présent |

Une source locale doit avoir **la même build**, **la même édition** et **le même mode** (Core ou Desktop Experience) que le
serveur. Une révision au moins égale à l'UBR du serveur évite les fichiers manquants.

---

## Ligne de commande

| Commande | Effet |
|---|---|
| `Repair-WinSxSStore.exe` | interface graphique |
| `Repair-WinSxSStore.exe --console` | menu texte |
| `Repair-WinSxSStore.exe --audit` | audit seul, sans question, puis quitte |
| `Repair-WinSxSStore.exe --audit --deep` | idem, avec `DISM /ScanHealth` (10 à 30 min) |

| Option | Défaut | Rôle |
|---|---|---|
| `--quarantine DOSSIER` | `C:\Temp` | dossier des sauvegardes et de la quarantaine |
| `--persist-days 0-365` | `30` | ancienneté maximale des journaux `CbsPersist` analysés |
| `--known-sessions ID,ID` | 4 identifiants d'exemple | sessions CBS connues comme corrompues |
| `--version`, `--help` | - | version, aide |

Codes de sortie de `--audit` : `0` sain, `1` constats à traiter ou audit incomplet, `2` constat critique, `3` audit impossible.
Un exemple de tâche planifiée figure dans [docs/PROGRAMME-PYTHON.md](docs/PROGRAMME-PYTHON.md#utilisation).

---

## Interface graphique

L'en-tête affiche le système, les voyants (`Exclusive`, redémarrage en attente, `pending.xml`, sources) et le dossier des
journaux. La console intégrée montre la sortie de DISM et de SFC en direct.

| Onglet | Utilisation |
|---|---|
| **1. Audit & plan** | *Lancer l'audit*, lire les constats, puis double-cliquer sur une étape du plan pour l'exécuter. *Ouvrir le rapport* affiche le détail. |
| **2. Sources** | Ajouter une image ISO / WIM / ESD, un dossier Windows ou un chemin réseau ; créer une source patchée. L'ordre de la liste est celui transmis à DISM. |
| **3. Réparation** | *Lancer la réparation profonde*. SFC, le nettoyage et le `ScanHealth` final sont cochés par défaut. |
| **4. Verrou CBS & sessions** | *Détecter les sessions*, choisir celles à isoler, *Lever le verrou*. Puis, après redémarrage, *Contrôle post-redémarrage*. *Annuler le déblocage* revient en arrière. |
| **5. Packages & mises à jour** | Lister ou supprimer les packages non standard, installer le SSU puis la LCU, renommer `pending.xml` (dernier recours). |
| **6. Services & caches** | Réinitialiser Windows Update, réactiver les services désactivés. |
| **7. Réparation sur place** | Contrôler le média, lancer l'analyse de compatibilité, puis la réparation. |

---

## Menu console

| Option | Action |
|---|---|
| `[1]` | Audit global et plan de remédiation |
| `[2]` | Réparation guidée : exécute le plan étape par étape, avec confirmation |
| `[3]` | Sources de réparation |
| `[4]` | Réinitialiser les services et caches Windows Update |
| `[5]` | Réparation profonde DISM + SFC |
| `[6]` | Remédiation CBS : verrou, contrôle après redémarrage, `pending.xml`, packages, SSU / LCU, annulation |
| `[7]` | Réparation sur place |
| `[P]` / `[Q]` | Afficher le dernier plan / quitter |

---

## Scénarios types

### A. Le magasin est corrompu, mais réparable
1. Lancez l'audit : le plan contient `REPAIR`.
2. Si le serveur accède à Windows Update, une source locale est facultative. Sinon, ajoutez-en une (onglet 2 ou `[3]`).
3. Lancez la réparation profonde (onglet 3 ou `[5]`).
4. Le résultat attendu est « Contrôle final : éléments corrompus=0 » et « État final : Healthy ».

### B. `RestoreHealth` échoue avec `0x800F081F` (source introuvable)
1. Ajoutez une source de même build, même édition et même mode.
2. Si les composants corrompus sont plus récents que la source, créez une **source patchée** avec le SSU et la LCU de l'UBR
   du serveur, ou ajoutez `\\SERVEUR_SAIN\C$\Windows` d'un serveur de même version.
3. Relancez la réparation. Les éléments restants sont listés dans `Repair_Elements_Non_Repares.csv`.

### C. Mises à jour bloquées par `0x800F0840` / `0x800F082F`
1. Faites un snapshot, puis lancez l'audit : le plan doit contenir `UNLOCK`.
2. Levez le verrou (onglet 4 ou `[6] > [1]`), puis **redémarrez**.
3. Installez le SSU, puis la LCU (onglet 5 ou `[6] > [5]`).
4. Lancez le contrôle après redémarrage (onglet 4 ou `[6] > [2]`).

### D. Magasin non réparable
Si DISM déclare l'image `NonRepairable`, ou si les réparations échouent malgré une source correcte, utilisez la réparation
sur place (onglet 7 ou `[7]`) après une sauvegarde complète. Réappliquez ensuite le SSU et la dernière LCU.

---

## Fichiers produits

Chaque lancement crée `C:\WinSxS_Repair_Logs_<aaaaMMjj_HHmmss>\` :

| Fichier | Contenu |
|---|---|
| `Session_Repair.log` | journal de la session |
| `Audit_Global.txt`, `Audit_Global.json` | rapport complet ; résumé pour la supervision |
| `Audit_Constats.csv` | constats : sévérité, catégorie, message, action |
| `Audit_Composants_Corrompus.csv` | éléments corrompus non réparés |
| `Audit_Mum_Absents.csv` | packages sans fichier `.mum`, le cas échéant |
| `Dernier_Controle_DISM.json` | résultat du dernier contrôle complet du magasin |
| `Repair_Elements_Repares.csv`, `Repair_Elements_Non_Repares.csv` | éléments réparés ; éléments restants |
| `Repair_Extrait_CBS.txt` | lignes de `CBS.log` propres à la réparation |
| `Repair_*.log`, `Audit_ScanHealth.log`, `CheckHealth.log` | journaux DISM de chaque phase |
| `PatchSource_*.log`, `Add_*.log`, `Remove_Package.log` | journaux DISM des images et des packages |
| `Services_Config_Avant.json` | état des services avant réinitialisation |
| `CbsPersist_Extraits\` | archives CBS décompressées |

Ces fichiers contiennent le nom du serveur : relisez-les avant de les partager.

---

## Sauvegardes et retour arrière

Les sauvegardes sont écrites dans le dossier `--quarantine` (`C:\Temp` par défaut).

| Action | Sauvegarde | Annulation |
|---|---|---|
| Levée du verrou | `SessionsPending*.reg`, `SessionsPending_Etat_<horodatage>.json` (valeur et ACL) | *Annuler le déblocage* ou `[6] > [6]` |
| Quarantaine des sessions | `BadSessions\` et `BadSessions\Manifest_<horodatage>.csv` | *Annuler le déblocage* ou `[6] > [6]` |
| Caches Windows Update | dossiers renommés en `.bak_<horodatage>` | renommer à l'identique, services arrêtés |
| `pending.xml` | copie `pending.xml.bak_<horodatage>` | restaurer le fichier manuellement |

Le nettoyage (`StartComponentCleanup`) n'est jamais lancé sur un magasin encore corrompu, et `WinSxS\Temp\PendingRenames`
n'est jamais modifié.

---

## Plan de remédiation et codes

Les étapes sont toujours proposées dans cet ordre :

| Étape | Déclencheurs |
|---|---|
| `DISK` | moins de 10 Go libres |
| `UNLOCK` | `Exclusive` différent de 0, sessions XML corrompues, `0x800F0840` / `0x800F082F` depuis le dernier démarrage |
| `REBOOT` | `pending.xml`, redémarrage ou packages en attente |
| `SERVICES` | service de maintenance désactivé |
| `SOURCE` | corruption sans source locale (facultatif si Windows Update est accessible) |
| `PATCHSOURCE` | composants corrompus plus récents que les sources |
| `REPAIR` | éléments non réparés, échec de SFC, image *Repairable*, package en état incomplet |
| `INPLACE` | image *NonRepairable*, service de maintenance introuvable |

La réinitialisation de Windows Update n'est jamais proposée automatiquement : elle se lance à la main.
L'absence de fichiers `.mum` ne conduit pas à une réparation sur place ; sous Windows 11, elle est attendue pour les packages
installés par le client `UpdateAgent` ([détails](docs/PROGRAMME-PYTHON.md#erreurs-corrigées)).

### États des packages CBS (`CurrentState`)

| Valeur | État | Traitement |
|---|---|---|
| `0x00` | Absent | normal |
| `0x05` | Uninstall Pending | **signalé** |
| `0x10` | Resolving | **signalé** |
| `0x20` | Resolved | normal |
| `0x30` | Staging | **signalé** |
| `0x40` | Staged | normal |
| `0x50` | Superseded | normal |
| `0x60` | Install Pending | **signalé** |
| `0x65` | Partially Installed | **signalé** |
| `0x70` | Installed | normal (contrôle du `.mum`) |
| `0x80` | Permanent | normal (contrôle du `.mum`) |

Toute valeur hors table est signalée comme « Inconnu ».

### Codes d'erreur courants

| Code | Signification |
|---|---|
| `0x800F081F` | source introuvable : fournir une source de même build et UBR |
| `0x800F0906` | téléchargement des fichiers source impossible (Windows Update / WSUS) |
| `0x800F0907` | téléchargement bloqué par stratégie de groupe |
| `0x800F0915` | contenu de réparation introuvable |
| `0x800F0954` | contenu non fourni par WSUS : utiliser une source locale |
| `0x800F0831` | package prérequis absent du magasin |
| `0x800F0840` | session CBS corrompue |
| `0x800F082F` | session exclusive en attente |
| `0x80073712` | magasin endommagé ou manifeste manquant |
| `0x80070BC9` | redémarrage requis avant toute maintenance |
| `0xC1900210` | analyse de compatibilité : aucun problème |
| `0xC1900208` | analyse de compatibilité : problème bloquant |
| `0xC1900204` | choix de migration indisponible (édition différente) |

### Formats de source transmis à DISM

```text
/Source:"WIM:D:\sources\install.wim:2"
/Source:"ESD:D:\sources\install.esd:2"
/Source:"E:\Mount\Windows"
/Source:"\\SERVEUR_SAIN\C$\Windows"
```

Plusieurs sources peuvent être combinées ; `/LimitAccess` empêche le recours à Windows Update.

---

## Dépannage

| Symptôme | Cause / solution |
|---|---|
| L'exécutable est bloqué ou supprimé | SmartScreen ou antivirus, car il n'est pas signé : vérifiez son SHA-256, puis autorisez-le ou signez-le. |
| « Une autre instance est déjà en cours sur ce serveur » | Une seule instance peut tourner : fermez l'autre fenêtre ou attendez la fin de l'audit planifié. |
| Audit « INCOMPLET » | Un contrôle n'a pas abouti : lisez les constats de catégorie *Audit*, puis relancez avec `--audit --deep`. |
| `CheckHealth` dit « sain », mais le doute subsiste | `CheckHealth` ne relit que la dernière conclusion enregistrée : lancez `--audit --deep`. |
| `0x800F081F` malgré une source | Build, édition, mode ou révision différents : créez une source patchée. |
| TrustedInstaller ne s'arrête pas | Une maintenance est en cours : attendez ou redémarrez avant d'envisager l'option *Forcer*. |
| Image restée montée | `dism /Get-MountedImageInfo`, puis `dism /Unmount-Image /MountDir:<dossier> /Discard`. |

---

## Autres documents

- [docs/PROGRAMME-PYTHON.md](docs/PROGRAMME-PYTHON.md) : tâche planifiée, différences avec la 2.0, limites, construction,
  signature et organisation du code.
- [docs/SCRIPTS-POWERSHELL-2.0.md](docs/SCRIPTS-POWERSHELL-2.0.md) : manuel des anciens scripts `Repair-WinSxSStore.ps1` et
  `Repair-WinSxSStore-GUI.ps1`, conservés dans le dépôt. Préférez la 3.0 : ces scripts gardent des défauts connus.

---

## Références

- Microsoft - [CBS Servicing States Chart](https://learn.microsoft.com/en-us/archive/blogs/tip_of_the_day/tip-of-the-day-cbs-servicing-states-chart-refresher)
- Microsoft Learn - [Repair a Windows Image](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image)
- Microsoft Learn - [Configure a Windows Repair Source](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/configure-a-windows-repair-source)
- Microsoft Learn - [DISM Operating System Package Servicing Command-Line Options](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/dism-operating-system-package-servicing-command-line-options)
- Microsoft Learn - [Repair-WindowsImage](https://learn.microsoft.com/en-us/powershell/module/dism/repair-windowsimage)
- Microsoft Learn - [Supported upgrade paths / in-place repair](https://learn.microsoft.com/windows-server/get-started/supported-upgrade-paths)
- Microsoft Learn - [Windows upgrade error codes](https://learn.microsoft.com/windows/deployment/upgrade/upgrade-error-codes)
- Microsoft Learn - [Set-AuthenticodeSignature](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/set-authenticodesignature)
- Microsoft Learn - [about_Signing](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_signing)

---

## Licence

Distribué sous licence MIT - voir [LICENSE](LICENSE).

Copyright (c) 2026 EL Mouataz ABDELMOUJIB
