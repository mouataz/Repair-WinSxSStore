# Repair-WinSxSStore 3.0 - programme Python et exécutable

Portage en Python des deux scripts PowerShell 2.0. Un seul exécutable, `Repair-WinSxSStore.exe`,
fournit l'interface graphique, le menu console et l'audit planifié. Python n'a pas besoin d'être
installé sur le serveur.

> [!WARNING]
> La levée du verrou `SessionsPending\Exclusive` et le déplacement de sessions CBS ne sont **pas
> documentés par Microsoft**. Faites un snapshot ou une sauvegarde du serveur avant toute correction.

## Utilisation

| Commande | Effet |
|---|---|
| `Repair-WinSxSStore.exe` | interface graphique |
| `Repair-WinSxSStore.exe --console` | menu texte (Server Core, session distante) |
| `Repair-WinSxSStore.exe --audit` | audit seul, sans question, puis quitte |
| `Repair-WinSxSStore.exe --audit --deep` | idem, avec `DISM /ScanHealth` (10 à 30 min) |

Autres options : `--quarantine DOSSIER`, `--persist-days 0-365`, `--known-sessions ID,ID`, `--help`.
Les anciens noms `-AuditOnly`, `-QuarantineRoot`, `-PersistLogDays` et `-KnownBadSessionIds` restent
acceptés. Les droits administrateur sont demandés au lancement ; une seule instance peut tourner.

Codes de sortie de `--audit` : `0` sain, `1` constats à traiter ou audit incomplet, `2` constat critique,
`3` audit impossible. Exemple de tâche planifiée :

```powershell
$a = New-ScheduledTaskAction -Execute 'C:\Tools\Repair-WinSxSStore.exe' -Argument '--audit'
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 3am
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
Register-ScheduledTask -TaskName 'Audit WinSxS' -Action $a -Trigger $t -Principal $p
```

## Différences avec les scripts 2.0

### Erreurs corrigées
- Les lignes `(p) ... (w) (Fixed) ...`, qui signalent un élément **réparé**, étaient comptées comme non
  réparées : fausse corruption dans l'audit, et nettoyage refusé après une réparation réussie.
- Le **dernier contrôle complet** du magasin fait foi. Une corruption réparée depuis n'est plus signalée ;
  une corruption réapparue après réparation n'est plus masquée.
- `0x800F0840` / `0x800F082F` ne redemandent plus le déblocage si leur dernière occurrence précède le dernier
  démarrage. Auparavant, le plan revenait à cette étape tant que les journaux archivés en gardaient la trace.
- Un package en état incomplet alors qu'aucun redémarrage n'est en attente mène à la réparation, et non plus à
  un redémarrage sans fin.
- Un service désactivé dispose de sa propre étape. L'étape précédente (RESET) le laissait désactivé.
- Si la clé `SessionsPending` est absente, les sessions corrompues sont tout de même traitées.

- Des `.mum` absents de `servicing\Packages` ne mènent plus à la réparation sur place. DISM les recherche lui-même
  (« CBS MUM Missing ») : son contrôle complet fait foi. La liste est conservée dans `Audit_Mum_Absents.csv`.
  Sous Windows 11, l'absence est attendue pour les mises à jour installées par le client `UpdateAgent`
  ([constat du projet octofleet](https://github.com/BenediktSchackenberg/octofleet/pull/609), non documenté par Microsoft).

### Interventions plus sûres
- `Exclusive` est d'abord écrit au titre du privilège de restauration : **propriétaire et ACL restent intacts**.
  La prise de possession de la procédure 2.0 ne sert plus que de repli, après sauvegarde des ACL.
- Les ACL des sessions mises en quarantaine sont conservées et rétablies à l'annulation.
- `reset` : les services, dépendants compris, retrouvent leur état d'origine même en cas d'erreur.
- La réparation se termine par un `ScanHealth` complet (désactivable) : `CheckHealth` seul ne fait que relire la
  dernière conclusion enregistrée.
- Un contrôle qui échoue rend l'audit « incomplet » ; il ne conclut jamais à un magasin sain.

- Le résultat de chaque contrôle complet lancé par le programme est conservé (`Dernier_Controle_DISM.json`).
- Le détail de la réparation est conservé (`Repair_Elements_Repares.csv`, `Repair_Extrait_CBS.txt`), car Windows
  archive puis purge `CBS.log`.

### Efficacité
- Packages, journaux et journal *Setup* sont contrôlés en parallèle. `CheckHealth` attend la fin de la lecture des
  journaux, car il peut déclencher l'archivage de `CBS.log`.
- Les index WIM/ESD sont lus directement dans le fichier, sans un appel à DISM par index.
- La présence des `.mum` est vérifiée par un seul listage du dossier.

Les sauvegardes `.reg` et `.clixml` créées par les scripts 2.0 peuvent être restaurées avec ce programme.

## Limites
- **Validation** : audit et réparation par Windows Update validés sur un poste Windows 11. Pas encore essayé sur un vrai
  Windows Server. La levée du verrou CBS, les sources ISO / WIM, la source patchée et la réparation sur place n'ont pas
  été testées en conditions réelles. Commencez par `--audit` sur un serveur de test, avec un snapshot.
- PowerShell n'est plus utilisé que pour monter et démonter les ISO.
- DISM, SFC, `reg`, `takeown`, `icacls`, `sc`, `wevtutil`, `expand` et `shutdown` restent les outils de Windows.
- Sur Windows Server 2012 R2, le runtime C universel (KB2999226) doit être présent.
- Un exécutable PyInstaller non signé peut être bloqué par un antivirus ou par SmartScreen : signez-le.

## Construction et signature

Sous Windows, avec Python 3.12 64 bits :

```powershell
.\packaging\build.ps1
.\packaging\build.ps1 -CertificateThumbprint '<EMPREINTE>'
```

Le script crée un environnement isolé, passe les tests, construit `dist\Repair-WinSxSStore.exe`, le signe si une
empreinte est fournie, puis affiche son SHA-256. `dist\` n'est pas suivi par Git : l'exécutable se publie dans une
*release*.

## Organisation du code

| Fichier | Rôle |
|---|---|
| `winsxs_repair/logs.py` | analyse des journaux CBS / DISM |
| `winsxs_repair/wim.py` | métadonnées des fichiers WIM / ESD |
| `winsxs_repair/winapi.py` | registre, ACL, services, privilèges |
| `winsxs_repair/core.py` | contexte, constantes, exécution des outils |
| `winsxs_repair/audit.py` | audit, plan, rapports |
| `winsxs_repair/actions.py` | actions modifiantes |
| `winsxs_repair/console.py`, `gui.py` | interfaces, sans logique de réparation |

Tests : `python -m unittest`. Ceux de `tests/test_windows.py` demandent Windows et des droits administrateur ; ils
n'utilisent qu'une clé de registre et des dossiers temporaires.
