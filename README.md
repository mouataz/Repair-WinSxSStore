# Repair-WinSxSStore

Outils PowerShell d'**audit global** et de **réparation** du magasin de composants Windows
(WinSxS / Component Based Servicing) pour **Windows Server**.

Contrairement à une simple exécution de `DISM /RestoreHealth`, qui s'arrête dès qu'un payload
manque, ces outils analysent d'abord **l'ensemble** du système (journaux, registre CBS, verrous,
sessions, manifestes), produisent un **plan de remédiation ordonné**, puis exécutent les
corrections avec sauvegarde, vérification et procédure d'annulation.

| Script | Interface | Cas d'usage |
|---|---|---|
| `Repair-WinSxSStore.ps1` | Console (menu texte) | Server Core, sessions distantes, tâche planifiée (`-AuditOnly`) |
| `Repair-WinSxSStore-GUI.ps1` | Graphique (WinForms) | Serveurs avec Expérience utilisateur (Desktop Experience) |

Les deux scripts partagent le même moteur d'analyse et de réparation.

> **Version 3.0** : un programme Python, livré sous forme d'un exécutable unique (graphique, console et audit planifié),
> reprend les fonctions de ces deux scripts et corrige plusieurs de leurs défauts.
> Téléchargement : [Releases](https://github.com/mouataz/Repair-WinSxSStore/releases/latest).
> Documentation : [docs/PROGRAMME-PYTHON.md](docs/PROGRAMME-PYTHON.md).
>
> Validé sur Windows 11 (audit et réparation) ; **pas encore essayé sur un vrai Windows Server**. Commencez par `--audit`.

> [!WARNING]
> La levée du verrou `SessionsPending\Exclusive` et le déplacement de fichiers de session CBS
> sont des manipulations **non documentées par Microsoft**. Réalisez un **snapshot ou une
> sauvegarde système** avant toute action corrective en production, en particulier sur un
> contrôleur de domaine.

---

## Captures d'écran

**Audit global** : constats classés par sévérité, plan de remédiation et console intégrée.

![Onglet Audit & plan](docs/images/gui-audit.png)

**Réparation profonde** : synthèse des phases DISM / SFC / StartComponentCleanup et sortie en direct.

![Onglet Réparation](docs/images/gui-reparation.png)

---

## Sommaire

1. [Fonctionnalités](#fonctionnalités)
2. [Prérequis et compatibilité](#prérequis-et-compatibilité)
3. [Installation](#installation)
4. [Manuel d'utilisation - version console](#manuel-dutilisation---version-console)
5. [Manuel d'utilisation - version graphique](#manuel-dutilisation---version-graphique)
6. [Scénarios types](#scénarios-types)
7. [Fichiers produits](#fichiers-produits)
8. [Sauvegardes et retour arrière](#sauvegardes-et-retour-arrière)
9. [Documentation technique](#documentation-technique)
10. [Dépannage](#dépannage)
11. [Signature du code](#signature-du-code)
12. [Références](#références)
13. [Licence](#licence)

---

## Fonctionnalités

### Audit global
- Lecture **intégrale** de `CBS.log`, des journaux archivés `CbsPersist_*.log` / `.cab`
  (décompressés automatiquement) et de `dism.log`, sans arrêt à la première erreur.
- Extraction de **tous** les éléments corrompus `(p)` sans réparation `(fix)` correspondante,
  avec leur composant, fichier et **version**.
- Statistiques des codes HRESULT, avec mise en évidence des codes critiques
  (`0x800F081F`, `0x800F0915`, `0x800F0831`, `0x800F0840`, `0x800F082F`, `0x80073712`).
- Détection des verrous et attentes : `pending.xml`, `RebootPending`, `PackagesPending`,
  `RebootRequired` (Windows Update), `PendingFileRenameOperations`, `SessionsPending\Exclusive`.
- Contrôle d'intégrité des fichiers XML de `C:\Windows\Servicing\Sessions` (fichiers vides ou illisibles).
- États des packages CBS interprétés selon la table officielle Microsoft, et détection des
  packages `Installed` / `Permanent` dont le fichier `.mum` est absent.
- `DISM /CheckHealth`, `/ScanHealth` optionnel, erreurs du journal d'événements *Setup* (30 jours).
- Comparaison de la version des composants corrompus avec la build/UBR du serveur et avec les sources.
- Rapport texte + CSV, et **plan de remédiation** priorisé.

### Remédiation
- **Sources de réparation** : ISO, `install.wim`, `install.esd` (index choisi automatiquement
  selon l'édition, le mode Core/Desktop et la build), dossier Windows sain, partage UNC.
- **Source patchée** : export de l'index, montage, application hors ligne du SSU et de la LCU
  correspondant à l'UBR du serveur, puis utilisation du montage comme source.
- **Réparation profonde** : CheckHealth -> [ScanHealth] -> RestoreHealth multi-sources ->
  diagnostic post-échec complet -> SFC -> StartComponentCleanup **uniquement si le magasin est sain**.
- **Levée du verrou CBS** : arrêt de TrustedInstaller, export `.reg`, sauvegarde des ACL,
  propriétaire -> Administrateurs (récursif), Contrôle total, `Exclusive = 0`, quarantaine des
  sessions XML corrompues, contrôle post-redémarrage, annulation et restitution de la propriété
  à TrustedInstaller.
- Réinitialisation de Windows Update (`SoftwareDistribution`, `catroot2`) avec **restauration
  exacte** des types de démarrage d'origine.
- Gestion des packages : liste des états non standard, suppression, installation SSU puis LCU.
- Renommage de `pending.xml` (dernier recours, confirmation renforcée).
- **Réparation sur place** (in-place repair) : contrôle du média, analyse de compatibilité, lancement.

---

## Prérequis et compatibilité

| Élément | Console | Graphique |
|---|---|---|
| Systèmes visés | Windows Server 2012 R2, 2016, 2019, 2022, 2025 (FR / EN) | Idem, **avec Expérience utilisateur** |
| PowerShell | 4.0 minimum (5.1 recommandé) | 5.1 ou 7.x |
| Server Core | Oui | Non (WinForms indisponible) |
| Droits | Session **Administrateur** (`#Requires -RunAsAdministrator`) | Idem |
| Espace disque | 10 Go libres minimum sur le volume système (15 Go conseillés) | Idem, + 25 Go pour une source patchée |

Pour une source locale, le média doit avoir **la même build**, **la même édition** et **le même
mode** (Core ou Desktop Experience) que le serveur. Une révision au moins égale à l'UBR du serveur
évite les payloads manquants.

---

## Installation

```powershell
# 1. Télécharger le dépôt (ou les deux .ps1) dans un dossier local, par exemple :
New-Item -Path C:\Tools\Repair-WinSxSStore -ItemType Directory -Force
# ... copier les fichiers .ps1 dans ce dossier

# 2. Retirer la marque « fichier provenant d'Internet »
Get-ChildItem C:\Tools\Repair-WinSxSStore\*.ps1 | Unblock-File

# 3. Vérifier la syntaxe avant le premier lancement (aucune sortie = fichier correct)
$e = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    'C:\Tools\Repair-WinSxSStore\Repair-WinSxSStore.ps1', [ref]$null, [ref]$e)
$e | Format-List Message, Extent

# 4. Si les scripts sont signés, vérifier la signature
Get-AuthenticodeSignature C:\Tools\Repair-WinSxSStore\*.ps1 | Format-Table Status, Path
```

Lancement depuis une console PowerShell **exécutée en tant qu'administrateur** :

```powershell
Set-Location C:\Tools\Repair-WinSxSStore
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Repair-WinSxSStore.ps1        # console
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Repair-WinSxSStore-GUI.ps1    # graphique
```

> Les fichiers sont encodés en **UTF-8 avec BOM** (indispensable pour les accents sous
> Windows PowerShell 5.1) et avec des fins de ligne **CRLF**. Ne les réenregistrez pas avec un
> autre encodage : cela casserait l'affichage et invaliderait une éventuelle signature.

---

## Manuel d'utilisation - version console

### Paramètres

| Paramètre | Type | Défaut | Rôle |
|---|---|---|---|
| `-AuditOnly` | switch | - | Exécute uniquement l'audit, écrit le rapport et quitte (tâche planifiée, supervision). |
| `-KnownBadSessionIds` | string[] | 4 identifiants d'exemple | Sessions CBS connues comme corrompues (sans `.xml`), ajoutées à la détection automatique. |
| `-QuarantineRoot` | string | `C:\Temp` | Dossier des sauvegardes (`.reg`, ACL, `pending.xml`) et de la quarantaine (`BadSessions`). |
| `-PersistLogDays` | int (0-365) | `30` | Ancienneté maximale des journaux `CbsPersist` analysés. `0` = CBS.log seul. |

```powershell
.\Repair-WinSxSStore.ps1
.\Repair-WinSxSStore.ps1 -AuditOnly
.\Repair-WinSxSStore.ps1 -KnownBadSessionIds '31296043_473424606','31296045_1639585401' -QuarantineRoot D:\Backup
```

### Menu principal

| Option | Action |
|---|---|
| `[1]` | **Audit global** : journaux, registre, sessions, `.mum`, DISM, puis rapport et plan de remédiation. Propose `/ScanHealth` (10 à 30 min). |
| `[2]` | **Réparation guidée** : relance l'audit si nécessaire puis exécute le plan étape par étape, avec confirmation à chaque étape. S'arrête dès qu'un redémarrage est requis. |
| `[3]` | **Sources de réparation** : ajouter une source, créer une source patchée, vider la liste. |
| `[4]` | **Réinitialiser services et caches Windows Update**. |
| `[5]` | **Réparation profonde DISM + SFC** avec diagnostic post-échec. |
| `[6]` | **Remédiation chirurgicale CBS** (sous-menu ci-dessous). |
| `[7]` | **Réparation sur place** (in-place repair). |
| `[P]` | Afficher le dernier plan de remédiation. |
| `[Q]` | Quitter (démontage des ISO et, au choix, des images montées). |

### Sous-menu `[6]` - Remédiation chirurgicale CBS

| Option | Action |
|---|---|
| `[1]` | Lever le verrou `SessionsPending` (`Exclusive = 0`) et isoler les sessions XML corrompues. |
| `[2]` | Contrôler l'état après redémarrage (`0x800f0840` / `0x800f082f` / `Exclusive`). |
| `[3]` | Renommer `pending.xml` (dernier recours, confirmation « OUI »). |
| `[4]` | Supprimer un package CBS (`DISM /Remove-Package`). |
| `[5]` | Installer SSU puis LCU depuis un dossier (`.msu` / `.cab`). |
| `[6]` | Annuler le déblocage (réimport `.reg`, sessions remises en place, ACL d'origine). |
| `[7]` | Rendre la propriété de `SessionsPending` à TrustedInstaller. |

### Sous-menu `[3]` - Sources

| Option | Action |
|---|---|
| `[1]` | Ajouter une source : chemin d'un `.iso`, `.wim`, `.esd`, d'un dossier `Windows` ou d'un partage `\\SERVEUR\C$\Windows`. |
| `[2]` | Créer une source patchée (image exportée + SSU/LCU appliquées hors ligne). |
| `[3]` | Vider la liste des sources. |

---

## Manuel d'utilisation - version graphique

La fenêtre se compose de :

- **En-tête** : serveur, OS, édition, mode, version complète (build.UBR), dossier des journaux,
  et voyants `Exclusive`, *Redémarrage en attente*, `pending.xml`, nombre de sources, boutons
  *Actualiser* et *Redémarrer*.
- **Onglets** (détaillés ci-dessous).
- **Console intégrée** : sortie de DISM / SFC en direct, colorée par niveau
  (INFO, OK, WARN, ERR, étapes). Boutons *Effacer*, *Ouvrir le dossier des journaux*, *Ouvrir CBS.log*.
- **Barre d'état** : tâche en cours, durée, progression (pourcentage DISM lorsqu'il est disponible).

Les opérations longues s'exécutent dans un **runspace d'arrière-plan** : la fenêtre reste
réactive, les autres actions sont désactivées pendant une tâche, et la fermeture est refusée
tant que DISM ou SFC tourne (les interrompre peut endommager le magasin).

| Onglet | Utilisation |
|---|---|
| **1. Audit & plan** | *Lancer l'audit global* (option ScanHealth, nombre de jours de journaux CbsPersist). Les constats sont colorés par sévérité. Double-cliquez sur une étape du plan, ou utilisez *Exécuter l'étape sélectionnée*. *Ouvrir le rapport* affiche le rapport texte. |
| **2. Sources** | *Ajouter ISO / WIM / ESD* : une fenêtre liste les index et présélectionne celui qui correspond au serveur. *Ajouter un dossier Windows* ou saisir un chemin UNC. *Créer une source patchée* (la ligne sélectionnée sert de base). L'ordre de la liste est l'ordre transmis à DISM. |
| **3. Réparation** | Cochez les options (*ScanHealth*, *Autoriser Windows Update*, *SFC*, *StartComponentCleanup si sain*) puis *Lancer la réparation profonde*. La synthèse et les recommandations s'affichent à la fin. |
| **4. Verrou CBS & sessions** | Ajustez la liste des sessions connues et le dossier de sauvegarde, *Détecter les sessions*, cochez celles à isoler, puis *Lever le verrou + isoler la sélection* (confirmation « OUI »). Ensuite : *Contrôle post-redémarrage*, *Annuler le déblocage*, *Rendre la propriété à TrustedInstaller*. L'option *Forcer* autorise la poursuite si TrustedInstaller ne s'arrête pas. |
| **5. Packages & mises à jour** | *Lister les packages non standard*, *Supprimer la sélection*, installation SSU puis LCU depuis un dossier (option `/IgnoreCheck` déconseillée), *Renommer pending.xml*. |
| **6. Services & caches** | Réinitialisation de Windows Update. |
| **7. Réparation sur place** | Choisir un ISO ou `setup.exe`, *Contrôler le média* (build / édition / mode), *Analyse de compatibilité*, puis *Lancer la réparation sur place* (confirmation « OUI »). |

Si la session PowerShell n'est pas en mode STA, le script se relance automatiquement avec `-STA`.

---

## Scénarios types

### A. Mises à jour bloquées par `0x800f0840` / `0x800f082f` (verrou de session)

1. **Audit** (`[1]` ou onglet 1). Le plan doit contenir l'étape `UNLOCK`.
2. **Lever le verrou** (`[6] > [1]` ou onglet 4). Le script :
   1. arrête TrustedInstaller ;
   2. exporte `HKLM\...\Component Based Servicing\SessionsPending` vers
      `C:\Temp\SessionsPending.reg` (+ copie horodatée) et sauvegarde les ACL ;
   3. donne la propriété de la clé et des sous-clés au groupe Administrateurs (SID `S-1-5-32-544`,
      indépendant de la langue) et lui accorde le Contrôle total ;
   4. passe la valeur DWORD `Exclusive` à `0` et vérifie `0x00000000 (0)` ;
   5. applique `takeown` / `icacls` puis déplace les sessions XML sélectionnées de
      `C:\Windows\Servicing\Sessions` vers `C:\Temp\BadSessions` (manifeste CSV de restauration).
3. **Redémarrer** le serveur.
4. Relancer Windows Update, ou installer manuellement **le SSU puis la LCU** (`[6] > [5]` ou onglet 5).
5. **Contrôle post-redémarrage** (`[6] > [2]` ou onglet 4) : aucune occurrence de
   `CBS_E_SESSION_CORRUPT` (`0x800f0840`) ni de `CBS_E_EXCLUSIVE_WOULD_MERGE` (`0x800f082f`)
   ne doit apparaître depuis le démarrage.
6. **Rendre la propriété à TrustedInstaller** (`[6] > [7]` ou onglet 4).

### B. `DISM /RestoreHealth` échoue avec `0x800f081f` (source introuvable)

1. Audit : noter la version des composants non réparés (rapport, section *Composants non réparés par version*).
2. Ajouter une source ISO / WIM / ESD de même build et même édition (`[3] > [1]` ou onglet 2).
3. Si les composants corrompus sont plus récents que la source (révision > révision de l'image),
   créer une **source patchée** avec le SSU et la LCU de l'UBR du serveur (`[3] > [2]`).
   Alternative : ajouter `\\SERVEUR_SAIN\C$\Windows` d'un serveur de même build/UBR.
4. Lancer la réparation profonde (`[5]` ou onglet 3), de préférence avec `/LimitAccess`.
5. En cas d'échec persistant, le diagnostic liste **tous** les éléments non réparés
   (`Repair_Elements_Non_Repares.csv`) et indique la piste suivante.

### C. Magasin non réparable

Indices : `ImageHealthState = NonRepairable`, nombreux `.mum` manquants, services de maintenance absents.
Utiliser la **réparation sur place** (`[7]` ou onglet 7) avec un média de même version, même
édition et même mode, après sauvegarde complète. Réappliquer ensuite le SSU et la dernière LCU.

### D. Supervision

```powershell
# Audit quotidien sans interaction, rapport dans C:\WinSxS_Repair_Logs_<date>
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Tools\Repair-WinSxSStore\Repair-WinSxSStore.ps1 -AuditOnly
```

---

## Fichiers produits

Chaque exécution crée `C:\WinSxS_Repair_Logs_<aaaaMMjj_HHmmss>\` :

| Fichier | Contenu |
|---|---|
| `Session_Repair.log` / `GUI_Session.log` | Transcription (console) ou journal de la session (graphique) |
| `Audit_Global*.txt` | Rapport d'audit complet |
| `Audit_Constats.csv` | Constats (sévérité, catégorie, message, action) |
| `Audit_Composants_Corrompus.csv` | Éléments `(p)` non réparés avec leur version |
| `Repair_*.log`, `Audit_ScanHealth.log` | Journaux DISM de chaque phase |
| `Repair_Elements_Non_Repares.csv` | Éléments restant corrompus après RestoreHealth |
| `PatchSource_*.log`, `Add_*.log`, `Remove_Package.log` | Journaux DISM des opérations de packages |
| `Services_Config_Avant.xml` | Types de démarrage des services avant réinitialisation |
| `CbsPersist_Extraits\` | Journaux CBS archivés décompressés |

Dans `-QuarantineRoot` (défaut `C:\Temp`) :

| Fichier | Contenu |
|---|---|
| `SessionsPending.reg`, `SessionsPending_<horodatage>.reg` | Export de la clé avant modification |
| `SessionsPending_ACL_<horodatage>.clixml` | Propriétaire et DACL d'origine (clé et sous-clés) |
| `BadSessions\*.xml`, `BadSessions\Manifest_<horodatage>.csv` | Sessions isolées et chemins d'origine |
| `pending.xml.bak_<horodatage>` | Copie de `pending.xml` avant renommage |

---

## Sauvegardes et retour arrière

| Action | Sauvegarde | Annulation |
|---|---|---|
| Levée du verrou `SessionsPending` | `.reg` + ACL (CLIXML) | `[6] > [6]` ou *Annuler le déblocage* |
| Quarantaine des sessions | Manifeste CSV | `[6] > [6]` (remise en place) |
| Propriété Administrateurs | ACL d'origine | `[6] > [7]` ou *Rendre la propriété à TrustedInstaller* |
| `SoftwareDistribution` / `catroot2` | Renommés `.bak_<horodatage>` | Renommer manuellement à l'identique |
| `pending.xml` | Copie `.bak` + renommage `.old` | Restaurer le fichier manuellement |
| Source patchée | Image montée dans le dossier de travail | Démontage `-Discard` à la sortie, ou `dism /Cleanup-Mountpoints` |

Les actions de nettoyage (`StartComponentCleanup`) ne sont **jamais** lancées sur un magasin encore corrompu.
`WinSxS\Temp\PendingRenames` n'est jamais modifié.

---

## Documentation technique

### Architecture

- **Console** : un seul script, menu en boucle, fonctions d'audit et de remédiation.
- **Graphique** : le moteur est contenu dans une chaîne `$Script:EngineText`, chargée à la fois
  dans le thread de l'interface (opérations rapides) et dans un runspace dédié pour chaque tâche
  longue. Les messages passent par une file synchronisée lue toutes les 200 ms par un minuteur
  WinForms ; le résultat d'une tâche est restitué via une table de hachage synchronisée.
  Les décisions (confirmations, choix d'index, sessions à isoler) sont prises **avant** le
  lancement de la tâche : aucune interaction n'a lieu en arrière-plan.

### Logique du plan de remédiation

| Clé | Déclencheurs | Ordre |
|---|---|---|
| `DISK` | Moins de 10 Go libres | 1 |
| `UNLOCK` | `Exclusive ≠ 0`, sessions XML corrompues, `0x800f0840` / `0x800f082f` | 2 |
| `REBOOT` | `pending.xml`, `RebootPending`, `RebootRequired`, packages en état transitoire | 3 |
| `RESET` | Service de maintenance désactivé | 4 |
| `SOURCE` | Corruption sans source locale, `0x800f081f` / `0x800f0915` | 5 |
| `PATCHSOURCE` | Composants corrompus plus récents que les sources | 6 |
| `REPAIR` | Éléments `(p)` non réparés, `[SR] Cannot repair`, image *Repairable*, `.mum` manquants | 7 |
| `INPLACE` | Image *NonRepairable*, plus de 20 `.mum` manquants, service absent | 8 |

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

### Codes d'erreur interprétés

| Code | Signification |
|---|---|
| `0x800F081F` | Source introuvable : fournir une source de même build et UBR |
| `0x800F0906` | Téléchargement des fichiers source impossible (WU / WSUS) |
| `0x800F0907` | Téléchargement bloqué par stratégie de groupe |
| `0x800F0915` | Contenu de réparation introuvable |
| `0x800F0831` | Package prérequis absent du magasin |
| `0x800F0840` | Session CBS corrompue (`CBS_E_SESSION_CORRUPT`) |
| `0x800F082F` | Session exclusive en attente (`CBS_E_EXCLUSIVE_WOULD_MERGE`) |
| `0x80073712` | Magasin endommagé / manifeste manquant |
| `0x80070BC9` | Redémarrage requis avant toute maintenance |
| `0xC1900210` | Analyse de compatibilité : aucun problème |
| `0xC1900208` | Analyse de compatibilité : problème bloquant |
| `0xC1900204` | Choix de migration indisponible (édition différente) |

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
| Caractères accentués illisibles | Fichier réenregistré sans BOM : récupérer la version du dépôt (UTF-8 avec BOM). |
| `Unexpected token ',' in expression` | Version antérieure du script : mettre à jour depuis le dépôt. |
| `Argument types do not match` | Limitation de Windows PowerShell 5.1 sur `@()` appliqué à une `List[object]`, corrigée dans le dépôt. |
| `WinForms indisponible` | Server Core : utiliser `Repair-WinSxSStore.ps1`. |
| `TrustedInstaller est toujours 'Running'` | Une opération de maintenance est en cours (TiWorker) : attendre, redémarrer, ou cocher *Forcer* en connaissance de cause. |
| `0x800F081F` malgré une source | Build, édition ou mode différent, ou révision de la source inférieure à celle des composants : créer une source patchée. |
| Image restée montée | `dism /Get-MountedImageInfo` puis `dism /Unmount-Image /MountDir:<dossier> /Discard` ou `dism /Cleanup-Mountpoints`. |
| `File cannot be loaded ... not digitally signed` | Stratégie `AllSigned` / `RemoteSigned` : utiliser une version signée ou `Unblock-File`. |

---

## Signature du code

Les scripts peuvent être signés avec un certificat de signature de code (Authenticode) :

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
Get-ChildItem .\*.ps1 | ForEach-Object {
    Set-AuthenticodeSignature -FilePath $_.FullName -Certificate $cert -HashAlgorithm SHA256 -IncludeChain All -TimestampServer 'http://timestamp.digicert.com'
}
Get-AuthenticodeSignature .\*.ps1 | Format-Table Status, StatusMessage, Path
```

Le fichier `.gitattributes` désactive toute conversion de fin de ligne sur les `.ps1` afin que
la signature reste valide après un `git clone`.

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
