<#
.SYNOPSIS
    Audit global et réparation du magasin de composants Windows (WinSxS / CBS) pour Windows Server.

.DESCRIPTION
    Version 2.0 - réécriture complète.

    Principes :
      - Analyser TOUT avant d'agir : CBS.log, journaux CbsPersist archivés (.log/.cab), dism.log,
        registre CBS (états de packages, verrous, redémarrages en attente), intégrité des fichiers
        XML de sessions, présence des .mum, état DISM CheckHealth/ScanHealth, journal d'événements Setup.
      - Produire un PLAN de remédiation ordonné (déblocage -> redémarrage -> source -> réparation ->
        ultime recours) au lieu de lancer DISM à l'aveugle.
      - Après un échec de /RestoreHealth, faire un diagnostic post-mortem : liste COMPLÈTE des
        composants (p) non réparés, regroupés par version, et comparaison avec la version des sources.
      - Toute action modifiante : sauvegarde préalable, confirmation, vérification, et procédure
        d'annulation (restauration .reg, ACL d'origine, sessions remises en place).

    Fonctions principales :
      [1] Audit global intelligent + rapport (TXT/CSV) + plan de remédiation
      [2] Réparation guidée : exécute le plan étape par étape
      [3] Sources de réparation : ISO / WIM / ESD / dossier Windows / UNC, et création d'une source
          "patchée" (image exportée + montée + SSU/LCU appliquées) au même niveau UBR que le serveur
      [4] Réinitialisation services & caches Windows Update (types de démarrage préservés)
      [5] Réparation profonde DISM + SFC avec diagnostic post-échec
      [6] Remédiation chirurgicale CBS : levée du verrou SessionsPending (Exclusive=0) + quarantaine
          des sessions XML corrompues (0x800f0840), pending.xml, suppression/injection de packages,
          restauration/annulation
      [7] Réparation sur place (in-place repair)

.PARAMETER AuditOnly
    Exécute uniquement l'audit, écrit le rapport et quitte (utilisable en tâche planifiée).

.PARAMETER KnownBadSessionIds
    Identifiants de sessions CBS connues comme corrompues (sans .xml). S'ajoutent à la détection
    automatique depuis les journaux et le contrôle d'intégrité XML.

.PARAMETER QuarantineRoot
    Dossier racine pour les sauvegardes et la quarantaine (défaut : C:\Temp).

.PARAMETER PersistLogDays
    Ancienneté maximale (jours) des journaux CbsPersist archivés à analyser (défaut : 30).

.EXAMPLE
    .\Repair-WinSxSStore.ps1
.EXAMPLE
    .\Repair-WinSxSStore.ps1 -AuditOnly
.EXAMPLE
    .\Repair-WinSxSStore.ps1 -KnownBadSessionIds '31296043_473424606','31296045_1639585401'

.NOTES
    Compatibilité visée : Windows Server 2012 R2 / 2016 / 2019 / 2022 / 2025 (FR / EN), PowerShell 4.0+
    Prérequis       : session PowerShell en tant qu'Administrateur.
    AVERTISSEMENT   : la modification de SessionsPending\Exclusive et le déplacement de fichiers de
                      session sont des manipulations NON documentées par Microsoft. Faites un
                      snapshot / une sauvegarde système avant usage en production.
#>

[CmdletBinding()]
param(
    [switch]$AuditOnly,
    [string[]]$KnownBadSessionIds = @(
        '31296043_473424606',
        '31296045_1639585401',
        '31296418_2737855021',
        '31296420_1172554704'
    ),
    [string]$QuarantineRoot = 'C:\Temp',
    [ValidateRange(0, 365)]
    [int]$PersistLogDays = 30
)

#Requires -RunAsAdministrator
#Requires -Version 4.0

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

# ==============================================================================
# VARIABLES GLOBALES & INITIALISATION
# ==============================================================================
$Script:ToolVersion   = '2.0'
$Script:LogDir        = Join-Path $env:SystemDrive ("WinSxS_Repair_Logs_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
New-Item -Path $Script:LogDir -ItemType Directory -Force | Out-Null
$Script:TranscriptOn  = $false
try {
    Start-Transcript -Path (Join-Path $Script:LogDir 'Session_Repair.log') -Append | Out-Null
    $Script:TranscriptOn = $true
} catch { }

$Script:CbsRoot       = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
$Script:CbsSubKey     = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
$Script:SpSubKey      = "$($Script:CbsSubKey)\SessionsPending"
$Script:CbsLogPath    = Join-Path $env:SystemRoot 'Logs\CBS\CBS.log'
$Script:DismLogPath   = Join-Path $env:SystemRoot 'Logs\DISM\dism.log'
$Script:SessionsDir   = Join-Path $env:SystemRoot 'Servicing\Sessions'
$Script:PackagesDir   = Join-Path $env:SystemRoot 'servicing\Packages'
$Script:PendingXml    = Join-Path $env:SystemRoot 'WinSxS\pending.xml'
$Script:BadSessionsDir = Join-Path $QuarantineRoot 'BadSessions'

# SID indépendants de la langue (FR/EN)
$Script:SidAdmins           = 'S-1-5-32-544'
$Script:SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'

# Table officielle des états CBS (ApplicableState / CurrentState)
# Source : Microsoft, "Tip of the Day: CBS Servicing States Chart - Refresher"
$Script:CbsStateNames = @{
    0x00 = 'Absent';           0x05 = 'Uninstall Pending'; 0x10 = 'Resolving'
    0x20 = 'Resolved';         0x30 = 'Staging';           0x40 = 'Staged'
    0x50 = 'Superseded';       0x60 = 'Install Pending';   0x65 = 'Partially Installed'
    0x70 = 'Installed';        0x80 = 'Permanent'
}
# États transitoires / incomplets qui méritent attention (Superseded/Permanent/Staged sont NORMAUX)
$Script:CbsAbnormalStates = @(0x05, 0x10, 0x30, 0x60, 0x65)

# Codes d'erreur fréquents en maintenance CBS/DISM
$Script:HResultHints = @{
    '0x800F081F' = 'Source introuvable (CBS_E_SOURCE_MISSING) : fournir une source dont build ET UBR correspondent.'
    '0x800F0906' = 'Téléchargement des fichiers source impossible (WU/WSUS inaccessible).'
    '0x800F0907' = 'Téléchargement bloqué par stratégie de groupe (installation de composants / source de réparation).'
    '0x800F0915' = 'Contenu de réparation introuvable.'
    '0x800F0831' = 'Package prérequis absent du magasin (CBS_E_STORE_CORRUPTION).'
    '0x800F0840' = 'Session CBS corrompue (CBS_E_SESSION_CORRUPT).'
    '0x800F082F' = 'Session exclusive en attente (CBS_E_EXCLUSIVE_WOULD_MERGE).'
    '0x80073712' = 'Magasin de composants endommagé / manifeste manquant (ERROR_SXS_COMPONENT_STORE_CORRUPT).'
    '0x80070BC9' = 'Redémarrage requis avant toute opération de maintenance (ERROR_FAIL_REBOOT_REQUIRED).'
    '0x80070002' = 'Fichier introuvable (souvent bénin dans CBS.log, à corréler).'
    '0x80070490' = 'Élément introuvable (ERROR_NOT_FOUND, souvent bénin dans CBS.log, à corréler).'
}
$Script:CriticalHResults = @('0x800F081F','0x800F0915','0x800F0831','0x800F0840','0x800F082F','0x80073712')

# Informations système
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$osCim = Get-CimInstance -ClassName Win32_OperatingSystem
$osVer = [version]$osCim.Version
$ubr = 0; if ($null -ne $cv.UBR) { $ubr = [int]$cv.UBR }
$Script:OS = [pscustomobject]@{
    Caption          = $osCim.Caption
    EditionID        = $cv.EditionID
    InstallationType = $cv.InstallationType     # "Server" ou "Server Core"
    Major            = $osVer.Major
    Minor            = $osVer.Minor
    Build            = $osVer.Build
    UBR              = $ubr
    FullVersion      = ('{0}.{1}.{2}.{3}' -f $osVer.Major, $osVer.Minor, $osVer.Build, $ubr)
    Is64             = [Environment]::Is64BitOperatingSystem
}

# État de session
$Script:Sources          = New-Object System.Collections.Generic.List[object]
$Script:MountedIsos      = New-Object System.Collections.Generic.List[string]
$Script:MountedImageDirs = New-Object System.Collections.Generic.List[string]
$Script:Findings         = New-Object System.Collections.Generic.List[object]
$Script:LastAudit        = $null
$Script:LastRepair       = $null

# ==============================================================================
# FONCTIONS UTILITAIRES
# ==============================================================================
function Write-Banner {
    Clear-Host
    Write-Host ('=' * 88) -ForegroundColor Cyan
    Write-Host "  AUDIT GLOBAL & RÉPARATION DU MAGASIN DE COMPOSANTS (WinSxS / CBS)  -  v$($Script:ToolVersion)" -ForegroundColor White
    Write-Host ('=' * 88) -ForegroundColor Cyan
    Write-Host (" Serveur  : {0}" -f $env:COMPUTERNAME) -ForegroundColor Gray
    Write-Host (" OS       : {0} [{1} / {2}]" -f $Script:OS.Caption, $Script:OS.EditionID, $Script:OS.InstallationType) -ForegroundColor Gray
    Write-Host (" Version  : {0}" -f $Script:OS.FullVersion) -ForegroundColor Gray
    Write-Host (" Logs     : {0}" -f $Script:LogDir) -ForegroundColor Gray
    if ($Script:Sources.Count -gt 0) {
        foreach ($s in $Script:Sources) {
            Write-Host (" Source   : {0}" -f $s.Display) -ForegroundColor Green
        }
    } else {
        Write-Host " Source   : aucune (Windows Update / WSUS / stratégie par défaut)" -ForegroundColor Yellow
    }
    if ($Script:LastAudit) {
        Write-Host (" Audit    : {0} constat(s) - {1}" -f $Script:Findings.Count, $Script:LastAudit.Date) -ForegroundColor Gray
    }
    Write-Host ('=' * 88) -ForegroundColor Cyan
    Write-Host ''
}

function Write-Status {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERR', 'STEP')]
        [string]$Level = 'INFO'
    )
    $t = Get-Date -Format 'HH:mm:ss'
    switch ($Level) {
        'INFO' { Write-Host "[$t] [INFO] $Message" -ForegroundColor Cyan }
        'OK'   { Write-Host "[$t] [ OK ] $Message" -ForegroundColor Green }
        'WARN' { Write-Host "[$t] [WARN] $Message" -ForegroundColor Yellow }
        'ERR'  { Write-Host "[$t] [ERR ] $Message" -ForegroundColor Red }
        'STEP' { Write-Host "`n[$t] ==== $Message ====" -ForegroundColor Magenta }
    }
}

function Pause-Menu {
    if ($AuditOnly) { return }
    Write-Host "`nAppuyez sur une touche pour continuer..." -ForegroundColor DarkGray
    try { $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') } catch { [void](Read-Host) }
}

function Confirm-Action {
    param(
        [string]$Question,
        [switch]$DefaultYes,
        [switch]$Strong
    )
    if ($AuditOnly) { return $false }
    if ($Strong) {
        $a = Read-Host "$Question`n  -> Tapez OUI (en majuscules) pour confirmer"
        return ($a -ceq 'OUI')
    }
    $suffix = if ($DefaultYes) { '(O/N) [Défaut: O]' } else { '(O/N) [Défaut: N]' }
    $a = Read-Host "$Question $suffix"
    if ([string]::IsNullOrWhiteSpace($a)) { return [bool]$DefaultYes }
    return ($a -match '^[OoYy]')
}

function Format-HResult {
    param([int]$Code)
    $u = [BitConverter]::ToUInt32([BitConverter]::GetBytes($Code), 0)
    return ('0x{0:X8}' -f $u)
}

function Get-HResultHint {
    param([string]$Hex)
    $k = $Hex.ToUpper().Replace('0X', '0x')
    if ($Script:HResultHints.ContainsKey($k)) { return $Script:HResultHints[$k] }
    return $null
}

function Get-FreeSpaceGB {
    param([string]$Path)
    try {
        $root = [System.IO.Path]::GetPathRoot((Resolve-Path -LiteralPath $Path).ProviderPath)
        $di = New-Object System.IO.DriveInfo($root)
        return [math]::Round($di.AvailableFreeSpace / 1GB, 2)
    } catch { return $null }
}

function Invoke-Dism {
    <# Lance dism.exe avec journal dédié et renvoie code + hex + log. #>
    param(
        [string[]]$Arguments,
        [string]$LogName
    )
    $logFile = Join-Path $Script:LogDir $LogName
    $all = @($Arguments) + ('/LogPath:"{0}"' -f $logFile)
    Write-Status ("dism.exe {0}" -f ($all -join ' ')) 'INFO'
    $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\dism.exe') -ArgumentList $all -Wait -NoNewWindow -PassThru
    $hex = Format-HResult $p.ExitCode
    return [pscustomobject]@{
        ExitCode = $p.ExitCode
        Hex      = $hex
        Success  = ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010)
        Reboot   = ($p.ExitCode -eq 3010)
        Log      = $logFile
        Hint     = Get-HResultHint $hex
    }
}

function Add-Finding {
    param(
        [ValidateSet('CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'INFO')]
        [string]$Severity,
        [string]$Category,
        [string]$Message,
        [string]$Action = ''
    )
    $Script:Findings.Add([pscustomobject]@{
        Severity = $Severity
        Category = $Category
        Message  = $Message
        Action   = $Action
    })
}

# ==============================================================================
# PRIVILÈGES & ACL REGISTRE
# ==============================================================================
function Enable-Privilege {
    param([string[]]$Name)
    $definition = @"
using System;
using System.Runtime.InteropServices;
public static class WinSxSTokenManipulator {
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    internal static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    internal static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    internal static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);
    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct TokPriv1Luid { public int Count; public long Luid; public int Attr; }
    internal const int SE_PRIVILEGE_ENABLED = 0x00000002;
    internal const int TOKEN_QUERY = 0x00000008;
    internal const int TOKEN_ADJUST_PRIVILEGES = 0x00000020;
    public static bool AddPrivilege(string privilege) {
        IntPtr htok = IntPtr.Zero;
        try {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ref htok)) return false;
            TokPriv1Luid tp; tp.Count = 1; tp.Luid = 0; tp.Attr = SE_PRIVILEGE_ENABLED;
            if (!LookupPrivilegeValue(null, privilege, ref tp.Luid)) return false;
            if (!AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
            return Marshal.GetLastWin32Error() == 0;
        } catch { return false; }
        finally { if (htok != IntPtr.Zero) CloseHandle(htok); }
    }
}
"@
    if (-not ('WinSxSTokenManipulator' -as [type])) {
        Add-Type -TypeDefinition $definition -Language CSharp | Out-Null
    }
    foreach ($n in $Name) {
        if (-not [WinSxSTokenManipulator]::AddPrivilege($n)) {
            Write-Status "Privilège $n non activé (absent du jeton ?)." 'WARN'
        }
    }
}

function Get-RegistrySubKeyPathsRecursive {
    param([string]$SubKeyPath)
    $result = New-Object System.Collections.Generic.List[string]
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($SubKeyPath, $false)
        if ($k) {
            foreach ($n in $k.GetSubKeyNames()) {
                $child = "$SubKeyPath\$n"
                $result.Add($child)
                foreach ($c in (Get-RegistrySubKeyPathsRecursive -SubKeyPath $child)) { $result.Add($c) }
            }
            $k.Close()
        }
    } catch { }
    return ,$result
}

function Backup-RegistryKeySecurity {
    <# Sauvegarde propriétaire + DACL (SDDL) de la clé et de ses sous-clés dans un fichier CLIXML. #>
    param([string]$SubKeyPath, [string]$OutFile)
    $map = @{}
    $paths = New-Object System.Collections.Generic.List[string]
    $paths.Add($SubKeyPath)
    foreach ($c in (Get-RegistrySubKeyPathsRecursive -SubKeyPath $SubKeyPath)) { $paths.Add($c) }
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    foreach ($p in $paths) {
        try {
            $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree,
                [System.Security.AccessControl.RegistryRights]::ReadPermissions)
            $map[$p] = $k.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections)
            $k.Close()
        } catch {
            Write-Status "Lecture ACL impossible : $p ($($_.Exception.Message))" 'WARN'
        }
    }
    $map | Export-Clixml -Path $OutFile
    return $map.Count
}

function Restore-RegistryKeySecurity {
    param([string]$BackupFile)
    Enable-Privilege -Name 'SeTakeOwnershipPrivilege', 'SeRestorePrivilege', 'SeBackupPrivilege'
    $map = Import-Clixml -Path $BackupFile
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $rights = [System.Security.AccessControl.RegistryRights]'ChangePermissions, TakeOwnership, ReadPermissions'
    # Enfants d'abord (chemins les plus longs), racine en dernier
    $ok = 0; $ko = 0
    foreach ($p in ($map.Keys | Sort-Object { $_.Length } -Descending)) {
        try {
            $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
            if (-not $k) { continue }
            $sec = New-Object System.Security.AccessControl.RegistrySecurity
            $sec.SetSecurityDescriptorSddlForm($map[$p], $sections)
            $k.SetAccessControl($sec)
            $k.Close()
            $ok++
        } catch {
            $ko++
            Write-Status "Restauration ACL impossible : $p ($($_.Exception.Message))" 'WARN'
        }
    }
    Write-Status "ACL restaurées : $ok clé(s), échecs : $ko." $(if ($ko -eq 0) { 'OK' } else { 'WARN' })
}

function Grant-RegistryKeyFullControl {
    <# Équivalent automatisé de : Autorisations > Avancé > Propriétaire = Administrateurs
       (+ remplacer sur sous-conteneurs) puis Contrôle total pour Administrateurs. #>
    param([string]$SubKeyPath)
    Enable-Privilege -Name 'SeTakeOwnershipPrivilege', 'SeRestorePrivilege', 'SeBackupPrivilege'
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier($Script:SidAdmins)
    $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
        $adminSid,
        [System.Security.AccessControl.RegistryRights]::FullControl,
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow)

    $applyTo = {
        param([string]$Path)
        # 1. Propriétaire -> Administrateurs (ouverture avec TakeOwnership seul, lecture "None")
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::TakeOwnership)
        $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
        $acl.SetOwner($adminSid)
        $k.SetAccessControl($acl)
        $k.Close()
        # 2. Contrôle total -> Administrateurs
        $k2 = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')
        $acl2 = $k2.GetAccessControl()
        $acl2.SetAccessRule($rule)
        $k2.SetAccessControl($acl2)
        $k2.Close()
    }

    & $applyTo $SubKeyPath     # la racine d'abord (sinon énumération impossible)
    $children = Get-RegistrySubKeyPathsRecursive -SubKeyPath $SubKeyPath
    foreach ($c in $children) {
        try { & $applyTo $c } catch { Write-Status "Sous-clé non traitée : $c ($($_.Exception.Message))" 'WARN' }
    }
    return (1 + $children.Count)
}

# ==============================================================================
# LECTURE DES JOURNAUX
# ==============================================================================
function Get-LogMatches {
    <# Lecture en flux (fichier verrouillé toléré), filtre temporel optionnel, regex compilée. #>
    param(
        [string]$Path,
        [string[]]$Patterns,
        [datetime]$Since = [datetime]::MinValue
    )
    $out = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Path)) { return ,$out }
    $regex = New-Object System.Text.RegularExpressions.Regex(($Patterns -join '|'),
        ([System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled'))
    $useTime = ($Since -gt [datetime]::MinValue)
    $inWindow = -not $useTime
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $fs = $null; $sr = $null
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs)
        while ($null -ne ($line = $sr.ReadLine())) {
            if (-not $inWindow -and $line.Length -ge 19) {
                $ts = [datetime]::MinValue
                if ([datetime]::TryParseExact($line.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', $culture,
                        [System.Globalization.DateTimeStyles]::None, [ref]$ts) -and $ts -ge $Since) {
                    $inWindow = $true
                }
            }
            if ($inWindow -and $regex.IsMatch($line)) { $out.Add($line) }
        }
    } catch {
        Write-Status "Lecture impossible de $Path : $($_.Exception.Message)" 'WARN'
    } finally {
        if ($sr) { $sr.Dispose() }
        if ($fs) { $fs.Dispose() }
    }
    return ,$out
}

function Get-ServicingLogSet {
    <# CBS.log + CbsPersist_*.log/.cab récents (décompressés) + dism.log #>
    param([int]$Days = $PersistLogDays, [switch]$CbsOnly)
    $files = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $Script:CbsLogPath) { $files.Add($Script:CbsLogPath) }
    if ($Days -gt 0) {
        $cbsDir = Split-Path $Script:CbsLogPath
        $limit = (Get-Date).AddDays(-$Days)
        $extractDir = Join-Path $Script:LogDir 'CbsPersist_Extraits'
        $persist = Get-ChildItem -Path $cbsDir -Filter 'CbsPersist_*' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $limit }
        foreach ($f in $persist) {
            if ($f.Extension -ieq '.log') {
                $files.Add($f.FullName)
            } elseif ($f.Extension -ieq '.cab') {
                New-Item -Path $extractDir -ItemType Directory -Force | Out-Null
                & expand.exe $f.FullName '-F:*' $extractDir 2>&1 | Out-Null
            }
        }
        if (Test-Path $extractDir) {
            Get-ChildItem -Path $extractDir -Filter '*.log' -ErrorAction SilentlyContinue |
                ForEach-Object { if (-not $files.Contains($_.FullName)) { $files.Add($_.FullName) } }
        }
    }
    if (-not $CbsOnly -and (Test-Path -LiteralPath $Script:DismLogPath)) { $files.Add($Script:DismLogPath) }
    return ,$files
}

function Invoke-ServicingLogAnalysis {
    <# Analyse exhaustive (sans arrêt à la 1re erreur) de CBS/DISM.
       Renvoie : lignes d'erreur, comptage HRESULT, packages KB/RollupFix en échec,
       composants (p) non réparés / (fix) réparés avec leur version, sessions suspectes. #>
    param(
        [string[]]$Files,
        [datetime]$Since = [datetime]::MinValue
    )
    $patterns = @(
        '\[HRESULT\s*=\s*0x8',
        'CBS_E_[A-Z_]+',
        'ERROR_SXS_[A-Z_]+',
        'STATUS_SXS_[A-Z_]+',
        '\(p\)\s',
        '\(fix\)\s',
        'Total (Detected|Repaired|Operation)',
        '\[SR\] Cannot repair',
        '\[SR\] Could not reproject',
        'Missing replacement payload',
        'Error:?\s+0x8[0-9a-f]{7}'
    )

    $errorLines   = New-Object System.Collections.Generic.List[string]
    $hresults     = @{}
    $kbPackages   = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $sessionIds   = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $problems     = @{}   # clé : composant\fichier
    $fixed        = @{}
    $totals       = New-Object System.Collections.Generic.List[string]
    $srCannot     = 0

    $rxHr      = [regex]'(?i)(?:HRESULT\s*=\s*|Error:?\s+)(0x[0-9a-f]{8})'
    $rxKb      = [regex]'(?i)(Package_(?:\d+_)?for_(?:KB\d+|RollupFix|ServicingStack_\d+|DotNetRollup[^~]*)~[^\s,\]\)]+)'
    $rxSession = [regex]'\b(\d{8}_\d{6,10})\b'
    $rxP       = [regex]'^\s*(?:.*?\s)?\((?<tag>p|fix)\)\s+(?<type>(?:CSI|CBS)[^\t(]*?)(?:\t+|\s{2,}|\s+(?=\())(?:\((?<flag>[a-z]+)\)\s+)?(?<item>\S.*?)\s*$'
    $rxVer     = [regex]'_(?<ver>\d+\.\d+\.\d+\.\d+)_'
    $rxSessCtx = [regex]'(?i)0x800f0840|0x800f082f|SESSION_CORRUPT|EXCLUSIVE_WOULD_MERGE'

    foreach ($file in $Files) {
        $leaf = Split-Path $file -Leaf
        Write-Status "Analyse de $leaf ..." 'INFO'
        $lines = Get-LogMatches -Path $file -Patterns $patterns -Since $Since
        foreach ($line in $lines) {
            $errorLines.Add("[$leaf] $line")

            foreach ($m in $rxHr.Matches($line)) {
                $h = $m.Groups[1].Value.ToUpper().Replace('0X', '0x')
                if ($hresults.ContainsKey($h)) { $hresults[$h]++ } else { $hresults[$h] = 1 }
            }
            $mk = $rxKb.Match($line)
            if ($mk.Success -and ($line -match '(?i)fail|error|corrupt|0x8')) { [void]$kbPackages.Add($mk.Groups[1].Value) }

            if ($rxSessCtx.IsMatch($line)) {
                foreach ($ms in $rxSession.Matches($line)) { [void]$sessionIds.Add($ms.Groups[1].Value) }
            }
            if ($line -match '\[SR\] Cannot repair') { $srCannot++ }
            if ($line -match 'Total (Detected|Repaired|Operation)') { $totals.Add("[$leaf] $($line.Trim())") }

            $mp = $rxP.Match($line)
            if ($mp.Success) {
                $item = $mp.Groups['item'].Value
                $comp = $item; $fileName = ''
                $idx = $item.IndexOf('\')
                if ($idx -gt 0) { $comp = $item.Substring(0, $idx); $fileName = $item.Substring($idx + 1) }
                $ver = ''
                $mv = $rxVer.Match($comp)
                if ($mv.Success) { $ver = $mv.Groups['ver'].Value }
                $obj = [pscustomobject]@{
                    Type      = $mp.Groups['type'].Value.Trim()
                    Component = $comp
                    File      = $fileName
                    Version   = $ver
                    Log       = $leaf
                }
                $key = "$comp\$fileName|$($obj.Type)"
                if ($mp.Groups['tag'].Value -eq 'fix') { $fixed[$key] = $obj } else { $problems[$key] = $obj }
            }
        }
    }

    # Un problème (p) suivi d'un (fix) du même élément est considéré comme résolu
    $unresolved = @($problems.GetEnumerator() | Where-Object { -not $fixed.ContainsKey($_.Key) } | ForEach-Object { $_.Value })

    return [pscustomobject]@{
        ErrorLines     = $errorLines
        HResults       = $hresults
        KbPackages     = @($kbPackages)
        SessionIds     = @($sessionIds)
        Problems       = @($problems.Values)
        Fixed          = @($fixed.Values)
        Unresolved     = $unresolved
        Totals         = $totals
        SrCannotRepair = $srCannot
    }
}

# ==============================================================================
# CONTRÔLES SYSTÈME
# ==============================================================================
function Get-PendingState {
    $sp = "$($Script:CbsRoot)\SessionsPending"
    $excl = $null; $spValues = @()
    if (Test-Path $sp) {
        $props = Get-ItemProperty -Path $sp -ErrorAction SilentlyContinue
        if ($props) {
            $excl = $props.Exclusive
            $spValues = @($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } |
                ForEach-Object { '{0}={1}' -f $_.Name, $_.Value })
        }
    }
    $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    return [pscustomobject]@{
        PendingXml          = Test-Path -LiteralPath $Script:PendingXml
        CbsRebootPending    = Test-Path "$($Script:CbsRoot)\RebootPending"
        CbsPackagesPending  = Test-Path "$($Script:CbsRoot)\PackagesPending"
        WURebootRequired    = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        PendingFileRename   = [bool]$pfro
        SessionsPendingKey  = Test-Path $sp
        Exclusive           = $excl
        SessionsPendingVals = $spValues
    }
}

function Test-RebootPending {
    $p = Get-PendingState
    return ($p.PendingXml -or $p.CbsRebootPending -or $p.WURebootRequired)
}

function Get-CbsPackageStateReport {
    <# Lecture rapide (.NET) des états de packages + contrôle de présence des .mum #>
    $abnormal = New-Object System.Collections.Generic.List[object]
    $missingMum = New-Object System.Collections.Generic.List[string]
    $total = 0
    try {
        $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$($Script:CbsSubKey)\Packages", $false)
        if (-not $root) { return $null }
        foreach ($name in $root.GetSubKeyNames()) {
            $total++
            $k = $root.OpenSubKey($name, $false)
            if (-not $k) { continue }
            $raw = $k.GetValue('CurrentState')
            $k.Close()
            if ($null -eq $raw) { continue }
            $state = [int64]([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$raw), 0)))
            $label = if ($Script:CbsStateNames.ContainsKey([int]$state)) { $Script:CbsStateNames[[int]$state] } else { 'Inconnu' }
            if ($Script:CbsAbnormalStates -contains [int]$state -or $label -eq 'Inconnu') {
                $abnormal.Add([pscustomobject]@{ Package = $name; State = ('0x{0:X}' -f $state); Label = $label })
            }
            if ($state -eq 0x70 -or $state -eq 0x80) {
                if (-not [System.IO.File]::Exists((Join-Path $Script:PackagesDir "$name.mum"))) { $missingMum.Add($name) }
            }
        }
        $root.Close()
    } catch {
        Write-Status "Lecture du registre CBS\Packages impossible : $($_.Exception.Message)" 'WARN'
    }
    return [pscustomobject]@{ Total = $total; Abnormal = $abnormal; MissingMum = $missingMum }
}

function Test-SessionXmlIntegrity {
    <# Détecte les XML de session vides ou non analysables (session corrompue / tronquée). #>
    param([int]$MaxFiles = 5000)
    $bad = New-Object System.Collections.Generic.List[object]
    $denied = 0
    if (-not (Test-Path $Script:SessionsDir)) { return [pscustomobject]@{ Bad = $bad; Denied = 0; Checked = 0 } }
    $files = @(Get-ChildItem -Path $Script:SessionsDir -Filter '*.xml' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First $MaxFiles)
    foreach ($f in $files) {
        if ($f.Length -eq 0) {
            $bad.Add([pscustomobject]@{ Name = $f.Name; Reason = 'Fichier vide (0 octet)'; Date = $f.LastWriteTime }); continue
        }
        try {
            $doc = New-Object System.Xml.XmlDocument
            $doc.Load($f.FullName)
        } catch [System.UnauthorizedAccessException] {
            $denied++
        } catch {
            $msg = $_.Exception.Message
            if ($msg -match '(?i)access|accès') { $denied++ }
            else { $bad.Add([pscustomobject]@{ Name = $f.Name; Reason = "XML illisible : $msg"; Date = $f.LastWriteTime }) }
        }
    }
    return [pscustomobject]@{ Bad = $bad; Denied = $denied; Checked = $files.Count }
}

function Get-ServiceStartConfig {
    param([string]$Name)
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if (-not (Test-Path $k)) { return $null }
    $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    return [pscustomobject]@{
        Name             = $Name
        Start            = $p.Start
        DelayedAutostart = $p.DelayedAutostart
        WasRunning       = ($svc -and $svc.Status -eq 'Running')
    }
}

# ==============================================================================
# 1. AUDIT GLOBAL INTELLIGENT
# ==============================================================================
function Invoke-GlobalSystemAudit {
    param([switch]$NoPause, [switch]$Deep)
    if (-not $NoPause) { Write-Banner }
    $Script:Findings.Clear()
    Write-Status 'AUDIT GLOBAL DU MAGASIN DE COMPOSANTS' 'STEP'

    # --- A. Espace disque
    $free = Get-FreeSpaceGB $env:SystemDrive
    if ($null -ne $free) {
        if ($free -lt 10) {
            Add-Finding 'ÉLEVÉ' 'Disque' "Espace libre sur $($env:SystemDrive) : $free Go (< 10 Go). DISM/SFC/LCU peuvent échouer." 'DISK'
            Write-Status "Espace libre $($env:SystemDrive) : $free Go (insuffisant)" 'WARN'
        } else { Write-Status "Espace libre $($env:SystemDrive) : $free Go" 'OK' }
    }

    # --- B. Services
    foreach ($svcName in @('TrustedInstaller', 'wuauserv', 'bits', 'cryptsvc')) {
        $cfg = Get-ServiceStartConfig $svcName
        if (-not $cfg) {
            Add-Finding 'CRITIQUE' 'Services' "Service $svcName introuvable." 'INPLACE'
            Write-Status "Service $svcName introuvable" 'ERR'
        } elseif ($cfg.Start -eq 4) {
            Add-Finding 'ÉLEVÉ' 'Services' "Service $svcName désactivé (Start=4)." 'RESET'
            Write-Status "Service $svcName désactivé" 'WARN'
        } else {
            Write-Status "Service $svcName : Start=$($cfg.Start), en cours=$($cfg.WasRunning)" 'INFO'
        }
    }

    # --- C. Verrous et redémarrages en attente
    $pend = Get-PendingState
    if ($pend.PendingXml) {
        Add-Finding 'ÉLEVÉ' 'Transactions' 'pending.xml présent : transaction CBS en attente de redémarrage.' 'REBOOT'
        Write-Status 'pending.xml présent' 'WARN'
    }
    if ($pend.CbsRebootPending -or $pend.WURebootRequired) {
        Add-Finding 'ÉLEVÉ' 'Transactions' 'Redémarrage en attente (CBS RebootPending / WU RebootRequired).' 'REBOOT'
        Write-Status 'Redémarrage en attente détecté' 'WARN'
    }
    if ($pend.CbsPackagesPending) {
        Add-Finding 'MOYEN' 'Transactions' 'Clé CBS PackagesPending présente.' 'REBOOT'
    }
    if ($pend.PendingFileRename) {
        Add-Finding 'INFO' 'Transactions' 'PendingFileRenameOperations non vide (renommages au prochain démarrage).' ''
    }
    if ($pend.SessionsPendingKey) {
        if ($null -ne $pend.Exclusive -and [int64]$pend.Exclusive -ne 0) {
            Add-Finding 'CRITIQUE' 'Verrou CBS' ("SessionsPending\Exclusive = {0} (0x{1:X8}) : verrou exclusif actif." -f $pend.Exclusive, [int64]$pend.Exclusive) 'UNLOCK'
            Write-Status ("VERROU : SessionsPending\Exclusive = {0}" -f $pend.Exclusive) 'ERR'
        } else {
            Write-Status "SessionsPending\Exclusive = $($pend.Exclusive) (pas de verrou exclusif)" 'OK'
        }
        if ($pend.SessionsPendingVals.Count -gt 0) {
            Write-Status ("Valeurs SessionsPending : {0}" -f ($pend.SessionsPendingVals -join ' ; ')) 'INFO'
        }
    }

    # --- D. Intégrité des XML de session
    Write-Status 'Contrôle d''intégrité des fichiers de session XML...' 'INFO'
    $xmlCheck = Test-SessionXmlIntegrity
    if ($xmlCheck.Bad.Count -gt 0) {
        Add-Finding 'CRITIQUE' 'Sessions XML' ("{0} fichier(s) de session vide(s) ou illisible(s) dans Servicing\Sessions." -f $xmlCheck.Bad.Count) 'UNLOCK'
        Write-Status "$($xmlCheck.Bad.Count) session(s) XML corrompue(s)" 'ERR'
    } else {
        Write-Status "$($xmlCheck.Checked) fichier(s) XML contrôlé(s), aucun corrompu (accès refusés : $($xmlCheck.Denied))" 'OK'
    }

    # --- E. Registre CBS : états de packages + .mum manquants
    Write-Status 'Analyse des états de packages CBS et des manifestes .mum...' 'INFO'
    $pkg = Get-CbsPackageStateReport
    if ($pkg) {
        Write-Status "$($pkg.Total) package(s) CBS enregistrés" 'INFO'
        if ($pkg.Abnormal.Count -gt 0) {
            Add-Finding 'ÉLEVÉ' 'Packages' ("{0} package(s) en état transitoire/incomplet (Install/Uninstall Pending, Staging, Partially Installed...)." -f $pkg.Abnormal.Count) 'REBOOT'
            Write-Status "$($pkg.Abnormal.Count) package(s) en état anormal" 'WARN'
        }
        if ($pkg.MissingMum.Count -gt 0) {
            $sev = if ($pkg.MissingMum.Count -gt 20) { 'CRITIQUE' } else { 'ÉLEVÉ' }
            $act = if ($pkg.MissingMum.Count -gt 20) { 'INPLACE' } else { 'REPAIR' }
            Add-Finding $sev 'Manifestes' ("{0} package(s) Installed/Permanent sans fichier .mum dans servicing\Packages." -f $pkg.MissingMum.Count) $act
            Write-Status "$($pkg.MissingMum.Count) .mum manquant(s)" 'ERR'
        }
    }

    # --- F. Journaux CBS / CbsPersist / DISM
    Write-Status "Collecte des journaux (CBS.log, CbsPersist <= $PersistLogDays j, dism.log)..." 'INFO'
    $files = Get-ServicingLogSet
    $logs = Invoke-ServicingLogAnalysis -Files $files

    foreach ($h in $Script:CriticalHResults) {
        if ($logs.HResults.ContainsKey($h)) {
            $act = 'REPAIR'
            if ($h -in @('0x800F0840', '0x800F082F')) { $act = 'UNLOCK' }
            elseif ($h -in @('0x800F081F', '0x800F0915')) { $act = 'SOURCE' }
            Add-Finding 'ÉLEVÉ' 'Journaux' ("{0} x{1} : {2}" -f $h, $logs.HResults[$h], (Get-HResultHint $h)) $act
        }
    }
    if ($logs.Unresolved.Count -gt 0) {
        Add-Finding 'CRITIQUE' 'Corruption' ("{0} élément(s) (p) détecté(s) sans réparation (fix) correspondante." -f $logs.Unresolved.Count) 'REPAIR'
    }
    if ($logs.SrCannotRepair -gt 0) {
        Add-Finding 'ÉLEVÉ' 'SFC' ("{0} ligne(s) [SR] Cannot repair dans les journaux." -f $logs.SrCannotRepair) 'REPAIR'
    }
    if ($logs.SessionIds.Count -gt 0) {
        Add-Finding 'CRITIQUE' 'Sessions' ("Sessions citées avec 0x800f0840/0x800f082f : {0}" -f ($logs.SessionIds -join ', ')) 'UNLOCK'
    }

    # --- G. Analyse des versions des composants corrompus vs OS
    $versionInfo = Get-CorruptionVersionProfile -Items $logs.Unresolved
    if ($versionInfo.MaxRevision -gt 0) {
        Write-Status ("Composants non réparés : révision max {0} (OS : UBR {1})" -f $versionInfo.MaxRevision, $Script:OS.UBR) 'INFO'
    }

    # --- H. État DISM (CheckHealth rapide, ScanHealth optionnel)
    $health = $null
    try {
        Write-Status 'DISM CheckHealth (rapide)...' 'INFO'
        $health = (Repair-WindowsImage -Online -CheckHealth -ErrorAction Stop).ImageHealthState
        Write-Status "ImageHealthState (CheckHealth) : $health" $(if ("$health" -eq 'Healthy') { 'OK' } else { 'WARN' })
    } catch { Write-Status "CheckHealth impossible : $($_.Exception.Message)" 'WARN' }

    $doDeep = $Deep -or ((-not $AuditOnly) -and (Confirm-Action 'Lancer aussi DISM /ScanHealth (scan complet, 10 à 30 min) ?'))
    if ($doDeep) {
        $scanStart = Get-Date
        $r = Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/ScanHealth') -LogName 'Audit_ScanHealth.log'
        Write-Status "ScanHealth : code $($r.Hex)" $(if ($r.Success) { 'OK' } else { 'WARN' })
        $post = Invoke-ServicingLogAnalysis -Files @($Script:CbsLogPath) -Since $scanStart
        foreach ($t in $post.Totals) { Write-Status $t 'INFO' }
        if ($post.Unresolved.Count -gt 0) {
            Add-Finding 'CRITIQUE' 'Corruption' ("ScanHealth : {0} élément(s) corrompu(s) détecté(s) sur l'état actuel." -f $post.Unresolved.Count) 'REPAIR'
            $logs.Unresolved = @($logs.Unresolved) + @($post.Unresolved)
            $versionInfo = Get-CorruptionVersionProfile -Items $logs.Unresolved
        }
    }
    if ("$health" -eq 'NonRepairable') {
        Add-Finding 'CRITIQUE' 'DISM' 'Image déclarée NonRepairable par DISM.' 'INPLACE'
    } elseif ("$health" -eq 'Repairable') {
        Add-Finding 'ÉLEVÉ' 'DISM' 'Image déclarée Repairable (corruption déjà marquée).' 'REPAIR'
    }

    # --- I. Source et cohérence de version
    if (($logs.Unresolved.Count -gt 0 -or "$health" -eq 'Repairable') -and $Script:Sources.Count -eq 0) {
        Add-Finding 'ÉLEVÉ' 'Source' 'Corruption présente et aucune source locale configurée.' 'SOURCE'
    }
    if ($Script:Sources.Count -gt 0 -and $versionInfo.MaxRevision -gt 0) {
        $best = ($Script:Sources | Measure-Object -Property Revision -Maximum).Maximum
        if ($best -lt $versionInfo.MaxRevision) {
            Add-Finding 'ÉLEVÉ' 'Source' ("Les sources (révision max {0}) sont plus anciennes que des composants corrompus (révision {1}) : créer une source patchée." -f $best, $versionInfo.MaxRevision) 'PATCHSOURCE'
        }
    }

    # --- J. Journal d'événements Setup (30 j)
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Level = 2; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 50 -ErrorAction Stop)
        if ($ev.Count -gt 0) {
            Add-Finding 'MOYEN' 'Événements' ("{0} erreur(s) dans le journal Setup sur 30 jours." -f $ev.Count) ''
        }
    } catch { $ev = @() }

    # --- Rapport
    $Script:LastAudit = [pscustomobject]@{
        Date       = Get-Date
        Pending    = $pend
        XmlCheck   = $xmlCheck
        Packages   = $pkg
        Logs       = $logs
        Health     = $health
        Versions   = $versionInfo
        SetupEvents = $ev
        Files      = $files
    }
    $reportPath = Write-AuditReport
    Show-AuditSummary
    Write-Status "Rapport détaillé : $reportPath" 'OK'
    Show-RemediationPlan
    if (-not $NoPause) { Pause-Menu }
}

function Get-CorruptionVersionProfile {
    param([object[]]$Items)
    $groups = @{}
    $maxRev = 0
    foreach ($i in $Items) {
        if (-not $i.Version) { continue }
        $v = [version]$i.Version
        $key = $i.Version
        if ($groups.ContainsKey($key)) { $groups[$key]++ } else { $groups[$key] = 1 }
        if ($v.Build -eq $Script:OS.Build -and $v.Revision -gt $maxRev) { $maxRev = $v.Revision }
    }
    return [pscustomobject]@{ Groups = $groups; MaxRevision = $maxRev }
}

function Show-AuditSummary {
    $a = $Script:LastAudit
    if (-not $a) { return }
    Write-Host "`n----------------------- SYNTHÈSE DE L'AUDIT -----------------------" -ForegroundColor Yellow
    Write-Host (" Lignes d'erreur relevées          : {0}" -f $a.Logs.ErrorLines.Count)
    Write-Host (" Éléments corrompus non réparés    : {0}" -f $a.Logs.Unresolved.Count)
    Write-Host (" Packages KB/LCU cités en erreur   : {0}" -f $a.Logs.KbPackages.Count)
    Write-Host (" Sessions suspectes (logs)         : {0}" -f $a.Logs.SessionIds.Count)
    Write-Host (" Sessions XML corrompues (fichiers): {0}" -f $a.XmlCheck.Bad.Count)
    if ($a.Packages) {
        Write-Host (" Packages en état anormal          : {0}" -f $a.Packages.Abnormal.Count)
        Write-Host (" .mum manquants                    : {0}" -f $a.Packages.MissingMum.Count)
    }
    Write-Host (" État DISM (CheckHealth)           : {0}" -f $a.Health)
    if ($a.Logs.HResults.Count -gt 0) {
        Write-Host "`n Codes HRESULT les plus fréquents :" -ForegroundColor Cyan
        $a.Logs.HResults.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object {
            $hint = Get-HResultHint $_.Key
            $color = if ($Script:CriticalHResults -contains $_.Key) { 'Red' } else { 'Gray' }
            Write-Host ("   {0}  x{1,-6} {2}" -f $_.Key, $_.Value, $hint) -ForegroundColor $color
        }
    }
    if ($a.Versions.Groups.Count -gt 0) {
        Write-Host "`n Composants non réparés par version :" -ForegroundColor Cyan
        $a.Versions.Groups.GetEnumerator() | Sort-Object Name | ForEach-Object {
            Write-Host ("   {0,-22} {1} élément(s)" -f $_.Key, $_.Value)
        }
    }
    Write-Host '--------------------------------------------------------------------' -ForegroundColor Yellow
}

function Write-AuditReport {
    $a = $Script:LastAudit
    $txt = Join-Path $Script:LogDir 'Audit_Global.txt'
    $r = New-Object System.Collections.Generic.List[string]
    $r.Add("=== RAPPORT D'AUDIT WINSXS / CBS - $($a.Date) ===")
    $r.Add("Serveur : $($env:COMPUTERNAME) | $($Script:OS.Caption) | $($Script:OS.EditionID) / $($Script:OS.InstallationType) | $($Script:OS.FullVersion)")
    $r.Add("Journaux analysés :"); $a.Files | ForEach-Object { $r.Add("  - $_") }

    $r.Add("`n--- CONSTATS ($($Script:Findings.Count)) ---")
    $Script:Findings | ForEach-Object { $r.Add(("  [{0}] [{1}] {2}  => {3}" -f $_.Severity, $_.Category, $_.Message, $_.Action)) }

    $r.Add("`n--- VERROUS / ATTENTES ---")
    $a.Pending.PSObject.Properties | ForEach-Object { $r.Add(("  {0} = {1}" -f $_.Name, ($_.Value -join '; '))) }

    $r.Add("`n--- SESSIONS XML CORROMPUES ($($a.XmlCheck.Bad.Count)) ---")
    $a.XmlCheck.Bad | ForEach-Object { $r.Add("  * $($_.Name) [$($_.Date)] $($_.Reason)") }
    $r.Add("`n--- SESSIONS CITÉES EN ERREUR DANS LES JOURNAUX ($($a.Logs.SessionIds.Count)) ---")
    $a.Logs.SessionIds | ForEach-Object { $r.Add("  * $_.xml") }

    $r.Add("`n--- PACKAGES KB / LCU CITÉS EN ERREUR ($($a.Logs.KbPackages.Count)) ---")
    $a.Logs.KbPackages | Sort-Object | ForEach-Object { $r.Add("  * $_") }

    if ($a.Packages) {
        $r.Add("`n--- PACKAGES EN ÉTAT ANORMAL ($($a.Packages.Abnormal.Count)) ---")
        $a.Packages.Abnormal | ForEach-Object { $r.Add("  * $($_.Package) [$($_.State) $($_.Label)]") }
        $r.Add("`n--- PACKAGES INSTALLED/PERMANENT SANS .MUM ($($a.Packages.MissingMum.Count)) ---")
        $a.Packages.MissingMum | ForEach-Object { $r.Add("  * $_") }
    }

    $r.Add("`n--- ÉLÉMENTS CORROMPUS NON RÉPARÉS ($($a.Logs.Unresolved.Count)) ---")
    $a.Logs.Unresolved | Sort-Object Version, Component | ForEach-Object { $r.Add(("  * [{0}] {1}\{2} (v{3})" -f $_.Type, $_.Component, $_.File, $_.Version)) }

    $r.Add("`n--- TOTAUX DISM/CBS ---")
    $a.Logs.Totals | Select-Object -Last 20 | ForEach-Object { $r.Add("  $_") }

    $r.Add("`n--- HRESULT ---")
    $a.Logs.HResults.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { $r.Add(("  {0} x{1} {2}" -f $_.Key, $_.Value, (Get-HResultHint $_.Key))) }

    $r.Add("`n--- ÉVÉNEMENTS SETUP (erreurs, 30 j) ---")
    $a.SetupEvents | Select-Object -First 30 | ForEach-Object { $r.Add(("  {0} ID {1} : {2}" -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' '))) }

    $r.Add("`n--- 300 DERNIÈRES LIGNES D'ERREUR BRUTES ---")
    $a.Logs.ErrorLines | Select-Object -Last 300 | ForEach-Object { $r.Add($_) }

    $r | Out-File -FilePath $txt -Encoding UTF8
    $Script:Findings | Export-Csv -Path (Join-Path $Script:LogDir 'Audit_Constats.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    $a.Logs.Unresolved | Export-Csv -Path (Join-Path $Script:LogDir 'Audit_Composants_Corrompus.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    return $txt
}

# ==============================================================================
# PLAN DE REMÉDIATION
# ==============================================================================
function Get-RemediationPlan {
    $actions = @($Script:Findings | ForEach-Object { $_.Action } | Where-Object { $_ } | Select-Object -Unique)
    $catalog = [ordered]@{
        'DISK'        = 'Libérer de l''espace disque sur le volume système (> 15 Go conseillés).'
        'UNLOCK'      = 'Lever le verrou SessionsPending (Exclusive=0) et isoler les sessions XML corrompues, puis REDÉMARRER.'
        'REBOOT'      = 'Redémarrer le serveur pour finaliser les transactions en attente, puis relancer l''audit.'
        'RESET'       = 'Réinitialiser services et caches Windows Update (SoftwareDistribution / catroot2).'
        'SOURCE'      = 'Configurer une source locale (ISO/WIM/ESD) de MÊME build et MÊME édition.'
        'PATCHSOURCE' = 'Créer une source patchée (image + SSU/LCU de l''UBR actuel) pour fournir les payloads récents.'
        'REPAIR'      = 'Exécuter la réparation profonde DISM /RestoreHealth + SFC avec diagnostic post-échec.'
        'INPLACE'     = 'Ultime recours : réparation sur place (in-place repair) avec un média de même version/édition.'
    }
    $plan = New-Object System.Collections.Generic.List[object]
    foreach ($k in $catalog.Keys) {
        if ($actions -contains $k) { $plan.Add([pscustomobject]@{ Key = $k; Text = $catalog[$k] }) }
    }
    # Si de la corruption existe, la réparation fait toujours partie du plan après les prérequis
    if (($actions -contains 'SOURCE' -or $actions -contains 'PATCHSOURCE') -and -not ($actions -contains 'REPAIR')) {
        $plan.Add([pscustomobject]@{ Key = 'REPAIR'; Text = $catalog['REPAIR'] })
    }
    return ,$plan
}

function Show-RemediationPlan {
    if (-not $Script:LastAudit) { Write-Status 'Aucun audit disponible : lancez l''option [1].' 'WARN'; return }
    $plan = Get-RemediationPlan
    Write-Host "`n======================= PLAN DE REMÉDIATION =======================" -ForegroundColor Green
    if ($plan.Count -eq 0) {
        Write-Host ' Aucun problème bloquant détecté. Magasin a priori sain.' -ForegroundColor Green
    } else {
        $i = 1
        foreach ($p in $plan) { Write-Host (" {0}. [{1}] {2}" -f $i, $p.Key, $p.Text) -ForegroundColor White; $i++ }
        Write-Host "`n Utilisez l'option [2] pour exécuter ce plan étape par étape." -ForegroundColor Gray
    }
    Write-Host '====================================================================' -ForegroundColor Green
}

# ==============================================================================
# 2. RÉPARATION GUIDÉE
# ==============================================================================
function Invoke-GuidedRepair {
    Write-Banner
    Write-Status 'RÉPARATION GUIDÉE' 'STEP'
    if (-not $Script:LastAudit -or ((Get-Date) - $Script:LastAudit.Date).TotalMinutes -gt 30 -or
        (Confirm-Action 'Relancer un audit complet avant de construire le plan ?' -DefaultYes)) {
        Invoke-GlobalSystemAudit -NoPause
    }
    $plan = Get-RemediationPlan
    if ($plan.Count -eq 0) { Write-Status 'Rien à corriger.' 'OK'; Pause-Menu; return }

    foreach ($step in $plan) {
        Write-Host "`n>>> Étape [$($step.Key)] : $($step.Text)" -ForegroundColor Magenta
        if (-not (Confirm-Action 'Exécuter cette étape ?' -DefaultYes)) { continue }
        switch ($step.Key) {
            'DISK' {
                Write-Status 'Libérez de l''espace manuellement (ou StartComponentCleanup après réparation), puis relancez.' 'WARN'
            }
            'UNLOCK' {
                Unlock-CbsSessionsPendingAndQuarantineXml -NoRebootPrompt
                Write-Status 'Le déblocage EXIGE un redémarrage avant toute autre étape.' 'WARN'
                Request-Reboot
                return
            }
            'REBOOT' {
                Write-Status 'Les étapes suivantes échoueront tant que le redémarrage n''est pas fait.' 'WARN'
                Request-Reboot
                return
            }
            'RESET'       { Reset-UpdateAndComponentCaches -NoPause }
            'SOURCE'      { Add-RepairSource -NoPause }
            'PATCHSOURCE' { New-PatchedRepairSource -NoPause }
            'REPAIR'      { Invoke-DeepComponentRepair -NoPause }
            'INPLACE'     { Show-InPlaceRepairGuidance -NoPause }
        }
    }
    Write-Status 'Plan exécuté. Relancez l''audit [1] pour valider l''état final.' 'OK'
    Pause-Menu
}

function Request-Reboot {
    if (Confirm-Action 'Redémarrer le serveur maintenant ?') {
        Write-Status 'Redémarrage en cours...' 'WARN'
        Invoke-Cleanup -Silent
        Restart-Computer -Force
    } else {
        Write-Status 'Pensez à redémarrer puis relancer ce script (option [1]).' 'WARN'
    }
}

# ==============================================================================
# 3. SOURCES DE RÉPARATION
# ==============================================================================
function Get-ImageIndexDetails {
    param([string]$ImagePath)
    $list = New-Object System.Collections.Generic.List[object]
    $basic = @(Get-WindowsImage -ImagePath $ImagePath -ErrorAction Stop)
    foreach ($b in $basic) {
        try {
            $d = Get-WindowsImage -ImagePath $ImagePath -Index $b.ImageIndex -ErrorAction Stop
            $v = [version]$d.Version
            $rev = if ($v.Revision -gt 0) { $v.Revision } elseif ($d.SPBuild) { [int]$d.SPBuild } else { 0 }
            $list.Add([pscustomobject]@{
                Index            = $d.ImageIndex
                Name             = $d.ImageName
                EditionId        = $d.EditionId
                InstallationType = $d.InstallationType
                Build            = $v.Build
                Revision         = $rev
                Version          = ('{0}.{1}.{2}.{3}' -f $v.Major, $v.Minor, $v.Build, $rev)
            })
        } catch {
            $list.Add([pscustomobject]@{ Index = $b.ImageIndex; Name = $b.ImageName; EditionId = '?'; InstallationType = '?'; Build = 0; Revision = 0; Version = '?' })
        }
    }
    return ,$list
}

function Get-FolderSourceVersion {
    param([string]$WindowsDir)
    $nt = Join-Path $WindowsDir 'System32\ntoskrnl.exe'
    if (-not (Test-Path -LiteralPath $nt)) { return $null }
    $fv = (Get-Item -LiteralPath $nt).VersionInfo
    return [pscustomobject]@{
        Build    = $fv.FileBuildPart
        Revision = $fv.FilePrivatePart
        Version  = ('{0}.{1}.{2}.{3}' -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart, $fv.FilePrivatePart)
    }
}

function Add-RepairSource {
    param([switch]$NoPause)
    if (-not $NoPause) { Write-Banner }
    Write-Status 'AJOUT D''UNE SOURCE DE RÉPARATION' 'STEP'
    Write-Host 'Formats acceptés : .iso | install.wim | install.esd | dossier Windows sain (ex: E:\Mount\Windows ou \\SRV\C$\Windows)' -ForegroundColor Gray
    Write-Host "La source doit avoir la MÊME build ($($Script:OS.Build)) et idéalement un UBR >= $($Script:OS.UBR).`n" -ForegroundColor Gray

    $inputPath = (Read-Host 'Chemin de la source').Trim().Trim('"').Trim("'")
    if (-not $inputPath -or -not (Test-Path -LiteralPath $inputPath)) {
        Write-Status "Introuvable : $inputPath" 'ERR'; if (-not $NoPause) { Pause-Menu }; return
    }

    $item = Get-Item -LiteralPath $inputPath
    if ($item.PSIsContainer) {
        $winDir = $inputPath
        if (-not (Test-Path (Join-Path $winDir 'WinSxS')) -and (Test-Path (Join-Path $winDir 'Windows\WinSxS'))) { $winDir = Join-Path $winDir 'Windows' }
        if (-not (Test-Path (Join-Path $winDir 'WinSxS'))) {
            Write-Status 'Ce dossier ne contient pas de WinSxS : ce n''est pas un répertoire Windows.' 'ERR'
            if (-not $NoPause) { Pause-Menu }; return
        }
        $fv = Get-FolderSourceVersion $winDir
        if ($fv -and $fv.Build -ne $Script:OS.Build) {
            Write-Status "Build source $($fv.Build) <> build OS $($Script:OS.Build) : source inutilisable." 'ERR'
            if (-not $NoPause) { Pause-Menu }; return
        }
        $rev = 0; $ver = 'inconnue'
        if ($fv) { $rev = $fv.Revision; $ver = $fv.Version }
        $Script:Sources.Add([pscustomobject]@{
            Type = 'Folder'; Path = $winDir; Index = $null; Revision = $rev
            Arg = ('/Source:"{0}"' -f $winDir)
            Display = "Dossier $winDir (v$ver)"
        })
        Write-Status "Source ajoutée : $winDir (version estimée $ver)" 'OK'
        if ($rev -lt $Script:OS.UBR) { Write-Status "Révision source ($rev) < UBR du serveur ($($Script:OS.UBR)) : des payloads récents peuvent manquer." 'WARN' }
        if (-not $NoPause) { Pause-Menu }; return
    }

    $ext = $item.Extension.ToLower()
    $imagePath = $null
    if ($ext -eq '.iso') {
        $di = Get-DiskImage -ImagePath $item.FullName -ErrorAction SilentlyContinue
        if (-not ($di -and $di.Attached)) {
            Write-Status 'Montage de l''ISO...' 'INFO'
            $di = Mount-DiskImage -ImagePath $item.FullName -PassThru
            $Script:MountedIsos.Add($item.FullName)
        }
        $letter = ($di | Get-Volume).DriveLetter
        if (-not $letter) { Write-Status 'Lettre de lecteur de l''ISO introuvable.' 'ERR'; if (-not $NoPause) { Pause-Menu }; return }
        foreach ($cand in @("${letter}:\sources\install.wim", "${letter}:\sources\install.esd")) {
            if (Test-Path $cand) { $imagePath = $cand; break }
        }
        if (-not $imagePath) { Write-Status 'Ni install.wim ni install.esd dans \sources.' 'ERR'; if (-not $NoPause) { Pause-Menu }; return }
    } elseif ($ext -in @('.wim', '.esd')) {
        $imagePath = $item.FullName
    } else {
        Write-Status "Format non supporté : $ext" 'ERR'; if (-not $NoPause) { Pause-Menu }; return
    }

    Write-Status "Lecture des index de $imagePath ..." 'INFO'
    try { $images = Get-ImageIndexDetails -ImagePath $imagePath }
    catch { Write-Status "Lecture impossible : $($_.Exception.Message)" 'ERR'; if (-not $NoPause) { Pause-Menu }; return }
    $images | Format-Table Index, Name, EditionId, InstallationType, Version -AutoSize | Out-Host

    $match = $images | Where-Object {
        $_.EditionId -eq $Script:OS.EditionID -and $_.InstallationType -eq $Script:OS.InstallationType -and $_.Build -eq $Script:OS.Build
    } | Select-Object -First 1

    $chosen = $null
    if ($match) {
        Write-Status "Correspondance exacte : index $($match.Index) - $($match.Name) ($($match.Version))" 'OK'
        if (Confirm-Action 'Utiliser cet index ?' -DefaultYes) { $chosen = $match }
    } else {
        Write-Status "Aucun index ne correspond exactement à $($Script:OS.EditionID) / $($Script:OS.InstallationType) / build $($Script:OS.Build)." 'WARN'
    }
    if (-not $chosen) {
        $n = Read-Host 'Numéro d''index à utiliser (vide = annuler)'
        if ($n -match '^\d+$') { $chosen = $images | Where-Object { $_.Index -eq [int]$n } | Select-Object -First 1 }
    }
    if (-not $chosen) { Write-Status 'Aucune source ajoutée.' 'WARN'; if (-not $NoPause) { Pause-Menu }; return }

    if ($chosen.Build -and $chosen.Build -ne $Script:OS.Build) {
        Write-Status "Build de l'image ($($chosen.Build)) <> build OS ($($Script:OS.Build)) : DISM ne trouvera pas les payloads." 'ERR'
        if (-not (Confirm-Action 'Ajouter quand même ?')) { if (-not $NoPause) { Pause-Menu }; return }
    }
    if ($chosen.EditionId -ne '?' -and ($chosen.EditionId -ne $Script:OS.EditionID -or $chosen.InstallationType -ne $Script:OS.InstallationType)) {
        Write-Status 'Édition ou type d''installation différent (Core / Desktop Experience) : réparation partielle probable.' 'WARN'
    }
    if ($chosen.Revision -lt $Script:OS.UBR) {
        Write-Status "Image en révision $($chosen.Revision) < UBR serveur $($Script:OS.UBR) : les composants des CU récentes ne s'y trouvent pas. Pensez à [3] > source patchée." 'WARN'
    }

    $prefix = if ($imagePath -match '\.esd$') { 'ESD' } else { 'WIM' }
    $Script:Sources.Add([pscustomobject]@{
        Type = $prefix; Path = $imagePath; Index = $chosen.Index; Revision = $chosen.Revision
        Arg = ('/Source:"{0}:{1}:{2}"' -f $prefix, $imagePath, $chosen.Index)
        Display = "$prefix $imagePath : index $($chosen.Index) (v$($chosen.Version))"
    })
    Write-Status "Source ajoutée : $prefix ${imagePath}:$($chosen.Index)" 'OK'
    if (-not $NoPause) { Pause-Menu }
}

function New-PatchedRepairSource {
    <# Exporte l'index choisi en WIM modifiable, le monte, applique SSU/LCU de l'UBR courant,
       puis ajoute <montage>\Windows comme source. Méthode d'image montée documentée par Microsoft. #>
    param([switch]$NoPause)
    if (-not $NoPause) { Write-Banner }
    Write-Status 'CRÉATION D''UNE SOURCE PATCHÉE (même UBR que le serveur)' 'STEP'
    $imgSources = @($Script:Sources.ToArray() | Where-Object { $_.Type -in @('WIM', 'ESD') })
    if ($imgSources.Count -eq 0) {
        Write-Status 'Ajoutez d''abord une source ISO/WIM/ESD de même build.' 'WARN'
        Add-RepairSource -NoPause
        $imgSources = @($Script:Sources.ToArray() | Where-Object { $_.Type -in @('WIM', 'ESD') })
        if ($imgSources.Count -eq 0) { if (-not $NoPause) { Pause-Menu }; return }
    }
    $src = $imgSources[0]
    if ($imgSources.Count -gt 1) {
        for ($i = 0; $i -lt $imgSources.Count; $i++) { Write-Host (" [{0}] {1}" -f $i, $imgSources[$i].Display) }
        $n = Read-Host 'Source de base'
        if ($n -match '^\d+$' -and [int]$n -lt $imgSources.Count) { $src = $imgSources[[int]$n] }
    }

    Write-Host "`nTéléchargez depuis le Catalogue Microsoft Update le SSU et la LCU correspondant à l'UBR $($Script:OS.UBR)" -ForegroundColor Gray
    Write-Host '(ou la dernière LCU de cette build) et placez les .msu/.cab dans un même dossier.' -ForegroundColor Gray
    $pkgDir = (Read-Host 'Dossier des packages .msu/.cab').Trim().Trim('"')
    if (-not (Test-Path -LiteralPath $pkgDir)) { Write-Status 'Dossier introuvable.' 'ERR'; if (-not $NoPause) { Pause-Menu }; return }
    $pkgs = @(Get-OrderedUpdatePackages -Folder $pkgDir)
    if ($pkgs.Count -eq 0) { Write-Status 'Aucun .msu/.cab trouvé.' 'ERR'; if (-not $NoPause) { Pause-Menu }; return }

    $work = (Read-Host "Dossier de travail [Défaut: $($env:SystemDrive)\WinSxS_RepairSource]").Trim().Trim('"')
    if (-not $work) { $work = "$($env:SystemDrive)\WinSxS_RepairSource" }
    New-Item -Path $work -ItemType Directory -Force | Out-Null
    $free = Get-FreeSpaceGB $work
    if ($null -ne $free -and $free -lt 25) {
        Write-Status "Espace libre sur le volume de travail : $free Go (25 Go conseillés)." 'WARN'
        if (-not (Confirm-Action 'Continuer malgré tout ?')) { if (-not $NoPause) { Pause-Menu }; return }
    }
    $wim = Join-Path $work 'repair_source.wim'
    $mount = Join-Path $work 'Mount'
    if (Test-Path $wim) { Remove-Item $wim -Force }
    New-Item -Path $mount -ItemType Directory -Force | Out-Null

    try {
        Write-Status "Export de l'index $($src.Index) vers $wim ..." 'INFO'
        Export-WindowsImage -SourceImagePath $src.Path -SourceIndex $src.Index -DestinationImagePath $wim -CompressionType Max -ErrorAction Stop | Out-Null
        Write-Status "Montage de l'image dans $mount ..." 'INFO'
        Mount-WindowsImage -ImagePath $wim -Index 1 -Path $mount -ErrorAction Stop | Out-Null
        $Script:MountedImageDirs.Add($mount)
        foreach ($p in $pkgs) {
            Write-Status "Application hors ligne de $($p.Name) ..." 'INFO'
            $r = Invoke-Dism -Arguments @("/Image:`"$mount`"", '/Add-Package', "/PackagePath:`"$($p.FullName)`"") -LogName ("PatchSource_{0}.log" -f $p.BaseName)
            if ($r.Success) { Write-Status "$($p.Name) appliqué." 'OK' }
            else { Write-Status "$($p.Name) : échec $($r.Hex) $($r.Hint)" 'WARN' }
        }
        $winDir = Join-Path $mount 'Windows'
        $fv = Get-FolderSourceVersion $winDir
        $rev = 0; $ver = 'inconnue'
        if ($fv) { $rev = $fv.Revision; $ver = $fv.Version }
        $Script:Sources.Insert(0, [pscustomobject]@{
            Type = 'Folder'; Path = $winDir; Index = $null; Revision = $rev
            Arg = ('/Source:"{0}"' -f $winDir)
            Display = "Image patchée $winDir (v$ver)"
        })
        Write-Status "Source patchée prête (version estimée $ver) et placée en priorité." 'OK'
    } catch {
        Write-Status "Échec de création de la source patchée : $($_.Exception.Message)" 'ERR'
    }
    if (-not $NoPause) { Pause-Menu }
}

function Show-SourceMenu {
    Write-Banner
    Write-Host ' SOURCES DE RÉPARATION' -ForegroundColor White
    Write-Host '  [1] Ajouter une source (ISO / WIM / ESD / dossier / UNC)'
    Write-Host '  [2] Créer une source patchée (image + SSU/LCU de l''UBR actuel)'
    Write-Host '  [3] Vider la liste des sources'
    Write-Host "  [4] Retour`n"
    switch (Read-Host 'Choix') {
        '1' { Add-RepairSource }
        '2' { New-PatchedRepairSource }
        '3' { $Script:Sources.Clear(); Write-Status 'Liste des sources vidée.' 'OK'; Pause-Menu }
        default { return }
    }
}

# ==============================================================================
# 4. RÉINITIALISATION DES SERVICES & CACHES WINDOWS UPDATE
# ==============================================================================
function Reset-UpdateAndComponentCaches {
    param([switch]$NoPause)
    if (-not $NoPause) { Write-Banner }
    Write-Status 'RÉINITIALISATION DES SERVICES ET CACHES WINDOWS UPDATE' 'STEP'
    if (Test-RebootPending) {
        Write-Status 'Une transaction est en attente de redémarrage : réinitialiser maintenant peut aggraver la situation.' 'WARN'
        if (-not (Confirm-Action 'Continuer quand même ?')) { if (-not $NoPause) { Pause-Menu }; return }
    }

    $names = @('wuauserv', 'bits', 'cryptsvc', 'TrustedInstaller')
    $saved = @($names | ForEach-Object { Get-ServiceStartConfig $_ } | Where-Object { $_ })
    $saved | Export-Clixml -Path (Join-Path $Script:LogDir 'Services_Config_Avant.xml')

    foreach ($s in $saved) {
        Write-Status "Arrêt de $($s.Name)..." 'INFO'
        Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
        try { (Get-Service $s.Name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) }
        catch { Write-Status "$($s.Name) ne s'est pas arrêté dans le délai." 'WARN' }
    }

    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    foreach ($d in @("$env:SystemRoot\SoftwareDistribution", "$env:SystemRoot\System32\catroot2")) {
        if (-not (Test-Path $d)) { continue }
        $newName = "{0}.bak_{1}" -f (Split-Path $d -Leaf), $ts
        try {
            Rename-Item -Path $d -NewName $newName -ErrorAction Stop
            Write-Status "$d renommé en $newName" 'OK'
        } catch {
            Write-Status "Impossible de renommer $d : $($_.Exception.Message)" 'ERR'
        }
    }

    # Restauration EXACTE des types de démarrage d'origine (pas de forçage Automatic)
    foreach ($s in $saved) {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        if ($null -ne $s.Start) { Set-ItemProperty -Path $k -Name Start -Value $s.Start -Type DWord -ErrorAction SilentlyContinue }
        if ($null -ne $s.DelayedAutostart) { Set-ItemProperty -Path $k -Name DelayedAutostart -Value $s.DelayedAutostart -Type DWord -ErrorAction SilentlyContinue }
        if ($s.WasRunning -or $s.Name -eq 'cryptsvc') {
            Start-Service -Name $s.Name -ErrorAction SilentlyContinue
        }
        $st = (Get-Service $s.Name -ErrorAction SilentlyContinue).Status
        Write-Status "$($s.Name) : Start=$($s.Start), état=$st" 'OK'
    }
    if (-not $NoPause) { Pause-Menu }
}

# ==============================================================================
# 5. RÉPARATION PROFONDE (DISM + SFC + DIAGNOSTIC POST-ÉCHEC)
# ==============================================================================
function Invoke-DeepComponentRepair {
    param([switch]$NoPause)
    if (-not $NoPause) { Write-Banner }
    Write-Status 'RÉPARATION PROFONDE DU MAGASIN DE COMPOSANTS' 'STEP'

    if (Test-RebootPending) {
        Write-Status 'Redémarrage en attente : DISM risque d''échouer (0x80070BC9 / 0x800F082F).' 'WARN'
        if (-not (Confirm-Action 'Continuer sans redémarrer ?')) { if (-not $NoPause) { Pause-Menu }; return }
    }
    $excl = (Get-PendingState).Exclusive
    if ($null -ne $excl -and [int64]$excl -ne 0) {
        Write-Status "SessionsPending\Exclusive = $excl : levez d'abord le verrou (option [6] > [1])." 'ERR'
        if (-not (Confirm-Action 'Continuer malgré le verrou ?')) { if (-not $NoPause) { Pause-Menu }; return }
    }

    $summary = [ordered]@{}

    # Phase 1 - CheckHealth
    Write-Status 'PHASE 1/5 : DISM /CheckHealth' 'STEP'
    $r1 = Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/CheckHealth') -LogName 'Repair_1_CheckHealth.log'
    $summary['CheckHealth'] = $r1.Hex

    # Phase 2 - ScanHealth (optionnel : RestoreHealth rescane de toute façon)
    if (Confirm-Action 'PHASE 2/5 : exécuter /ScanHealth avant réparation (diagnostic complet, plus long) ?') {
        $r2 = Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/ScanHealth') -LogName 'Repair_2_ScanHealth.log'
        $summary['ScanHealth'] = $r2.Hex
    }

    # Phase 3 - RestoreHealth multi-sources
    Write-Status 'PHASE 3/5 : DISM /RestoreHealth' 'STEP'
    $args3 = @('/Online', '/Cleanup-Image', '/RestoreHealth')
    if ($Script:Sources.Count -gt 0) {
        foreach ($s in $Script:Sources) { $args3 += $s.Arg }
        if (-not (Confirm-Action 'Autoriser aussi Windows Update/WSUS en complément des sources locales ?')) {
            $args3 += '/LimitAccess'
        }
    } else {
        Write-Status 'Aucune source locale : DISM utilisera Windows Update / la stratégie configurée.' 'WARN'
    }
    $restoreStart = Get-Date
    $r3 = Invoke-Dism -Arguments $args3 -LogName 'Repair_3_RestoreHealth.log'
    $summary['RestoreHealth'] = $r3.Hex
    if ($r3.Success) {
        Write-Status "RestoreHealth terminé ($($r3.Hex))." 'OK'
    } else {
        Write-Status "RestoreHealth en échec : $($r3.Hex) $($r3.Hint)" 'ERR'
    }

    # Diagnostic post-RestoreHealth : TOUS les éléments, pas seulement le premier
    $post = Invoke-ServicingLogAnalysis -Files @($Script:CbsLogPath) -Since $restoreStart
    foreach ($t in $post.Totals) { Write-Status $t 'INFO' }
    Write-Status ("Éléments réparés (fix) : {0} | non réparés : {1}" -f $post.Fixed.Count, $post.Unresolved.Count) $(if ($post.Unresolved.Count -eq 0) { 'OK' } else { 'WARN' })
    if ($post.Unresolved.Count -gt 0) {
        $prof = Get-CorruptionVersionProfile -Items $post.Unresolved
        $csv = Join-Path $Script:LogDir 'Repair_Elements_Non_Repares.csv'
        $post.Unresolved | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        Write-Host "`n Éléments non réparés, par version de composant :" -ForegroundColor Cyan
        $prof.Groups.GetEnumerator() | Sort-Object Name | ForEach-Object { Write-Host ("   {0,-22} {1}" -f $_.Key, $_.Value) }
        Write-Host " Liste complète : $csv" -ForegroundColor Gray
        $bestSrc = 0
        if ($Script:Sources.Count -gt 0) { $bestSrc = ($Script:Sources | Measure-Object -Property Revision -Maximum).Maximum }
        Write-Host "`n RECOMMANDATION :" -ForegroundColor Yellow
        if ($Script:Sources.Count -eq 0) {
            Write-Host '  -> Configurez une source locale de même build/édition (option [3]).'
        } elseif ($prof.MaxRevision -gt $bestSrc) {
            Write-Host ("  -> Les composants manquants (rév. {0}) sont plus récents que vos sources (rév. {1})." -f $prof.MaxRevision, $bestSrc)
            Write-Host '     Créez une source patchée (option [3] > [2]) avec la LCU correspondante.'
        } else {
            Write-Host '  -> Les sources devraient contenir ces versions : vérifiez l''édition (Core/Desktop) ou'
            Write-Host '     ajoutez un dossier \\SERVEUR_SAIN\C$\Windows de même build/UBR. Sinon : in-place repair (option [7]).'
        }
    }

    # Phase 4 - SFC
    Write-Status 'PHASE 4/5 : SFC /SCANNOW' 'STEP'
    $sfcStart = Get-Date
    $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\sfc.exe') -ArgumentList '/scannow' -Wait -NoNewWindow -PassThru
    $sfcLines = Get-LogMatches -Path $Script:CbsLogPath -Since $sfcStart -Patterns @('\[SR\] Cannot repair', '\[SR\] Repairing corrupted file', '\[SR\] Repair complete', 'Verify complete')
    $cannot = @($sfcLines | Where-Object { $_ -match 'Cannot repair' })
    $repaired = @($sfcLines | Where-Object { $_ -match 'Repairing corrupted file' })
    $summary['SFC'] = "code $($p.ExitCode), réparés=$($repaired.Count), non réparables=$($cannot.Count)"
    if ($cannot.Count -gt 0) {
        Write-Status "$($cannot.Count) fichier(s) non réparables par SFC (session actuelle uniquement) :" 'ERR'
        $cannot | Select-Object -First 25 | ForEach-Object { Write-Host "  -> $_" -ForegroundColor Red }
    } else {
        Write-Status "SFC : aucun fichier non réparable dans cette session ($($repaired.Count) réparé(s))." 'OK'
    }

    # Phase 5 - Nettoyage seulement si le magasin a été réparé
    Write-Status 'PHASE 5/5 : StartComponentCleanup' 'STEP'
    if ($r3.Success -and $post.Unresolved.Count -eq 0) {
        if (Confirm-Action 'Lancer /StartComponentCleanup (purge des composants remplacés) ?' -DefaultYes) {
            $r5 = Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/StartComponentCleanup') -LogName 'Repair_5_Cleanup.log'
            $summary['Cleanup'] = $r5.Hex
        }
    } else {
        Write-Status 'Nettoyage ignoré : le magasin n''est pas sain (ne jamais purger un magasin corrompu).' 'WARN'
        $summary['Cleanup'] = 'ignoré'
    }

    $Script:LastRepair = [pscustomobject]@{ Date = Get-Date; Summary = $summary; Post = $post }
    Write-Host "`n------------------- SYNTHÈSE RÉPARATION -------------------" -ForegroundColor Yellow
    $summary.GetEnumerator() | ForEach-Object { Write-Host (" {0,-14}: {1}" -f $_.Key, $_.Value) }
    if ($r3.Reboot) { Write-Host ' Un redémarrage est requis (3010).' -ForegroundColor Yellow }
    Write-Host '-----------------------------------------------------------' -ForegroundColor Yellow
    if (-not $NoPause) { Pause-Menu }
}

# ==============================================================================
# 6. REMÉDIATION CHIRURGICALE CBS
# ==============================================================================
function Get-CandidateBadSessions {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $origin = @{}
    foreach ($id in $KnownBadSessionIds) {
        $n = ($id -replace '\.xml$', '') + '.xml'
        if ($set.Add($n)) { $origin[$n] = 'Paramètre KnownBadSessionIds' }
    }
    $files = Get-ServicingLogSet -CbsOnly
    $rxSess = [regex]'\b(\d{8}_\d{6,10})\b'
    foreach ($f in $files) {
        $lines = Get-LogMatches -Path $f -Patterns @('0x800f0840', '0x800f082f', 'SESSION_CORRUPT', 'EXCLUSIVE_WOULD_MERGE')
        foreach ($l in $lines) {
            foreach ($m in $rxSess.Matches($l)) {
                $n = $m.Groups[1].Value + '.xml'
                if ($set.Add($n)) { $origin[$n] = "Journal $(Split-Path $f -Leaf)" }
            }
        }
    }
    $xml = Test-SessionXmlIntegrity
    foreach ($b in $xml.Bad) { if ($set.Add($b.Name)) { $origin[$b.Name] = $b.Reason } }

    $result = foreach ($n in $set) {
        [pscustomobject]@{
            Name    = $n
            Present = Test-Path -LiteralPath (Join-Path $Script:SessionsDir $n)
            Origin  = $origin[$n]
        }
    }
    return @($result)
}

function Unlock-CbsSessionsPendingAndQuarantineXml {
    <# Automatisation de la procédure :
       net stop TrustedInstaller ; reg export SessionsPending ; propriétaire -> Administrateurs (récursif) ;
       Contrôle total Administrateurs ; Exclusive 4 -> 0 ; takeown/icacls/move des sessions XML ;
       redémarrage ; contrôle de CBS.log. #>
    param([switch]$NoRebootPrompt)

    Write-Status 'LEVÉE DU VERROU CBS (SessionsPending) & QUARANTAINE DES SESSIONS CORROMPUES' 'STEP'
    Write-Host 'ATTENTION : manipulation non documentée par Microsoft. Prérequis : snapshot/sauvegarde du serveur.' -ForegroundColor Red
    Write-Host 'Toutes les modifications sont sauvegardées et réversibles via [6] > [6].' -ForegroundColor Gray
    if (-not (Confirm-Action 'Poursuivre ?')) { return }

    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    New-Item -Path $QuarantineRoot -ItemType Directory -Force | Out-Null
    New-Item -Path $Script:BadSessionsDir -ItemType Directory -Force | Out-Null

    # 1. Arrêt de TrustedInstaller
    Write-Status '1. Arrêt de TrustedInstaller...' 'INFO'
    Stop-Service -Name TrustedInstaller -Force -ErrorAction SilentlyContinue
    try { (Get-Service TrustedInstaller).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) } catch { }
    $tiState = (Get-Service TrustedInstaller -ErrorAction SilentlyContinue).Status
    if ($tiState -ne 'Stopped') {
        Write-Status "TrustedInstaller est toujours '$tiState' (TiWorker actif ?). Les modifications peuvent être écrasées." 'WARN'
        if (-not (Confirm-Action 'Continuer ?')) { return }
    } else { Write-Status 'TrustedInstaller arrêté.' 'OK' }

    # 2. Sauvegardes : .reg (nom fixe + horodaté) + ACL d'origine
    $regFixed = Join-Path $QuarantineRoot 'SessionsPending.reg'
    $regStamped = Join-Path $QuarantineRoot "SessionsPending_$ts.reg"
    $aclBackup = Join-Path $QuarantineRoot "SessionsPending_ACL_$ts.clixml"
    Write-Status "2. Export de SessionsPending vers $regFixed ..." 'INFO'
    $regKey = 'HKLM\' + $Script:SpSubKey
    & reg.exe export $regKey $regFixed /y | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Status "Échec de reg export (code $LASTEXITCODE). Arrêt par sécurité." 'ERR'; return
    }
    Copy-Item -LiteralPath $regFixed -Destination $regStamped -Force
    $nAcl = Backup-RegistryKeySecurity -SubKeyPath $Script:SpSubKey -OutFile $aclBackup
    Write-Status "Sauvegardes : $regFixed, $regStamped, ACL ($nAcl clé(s)) -> $aclBackup" 'OK'

    # 3. Propriétaire + Contrôle total
    $psRegPath = "$($Script:CbsRoot)\SessionsPending"
    $exclusiveOk = $false
    if (Test-Path $psRegPath) {
        try {
            Write-Status '3. Propriétaire -> Administrateurs (sous-clés incluses) + Contrôle total...' 'INFO'
            $n = Grant-RegistryKeyFullControl -SubKeyPath $Script:SpSubKey
            Write-Status "$n clé(s) traitée(s)." 'OK'

            # 4. Exclusive -> 0
            $current = (Get-ItemProperty -Path $psRegPath -Name Exclusive -ErrorAction SilentlyContinue).Exclusive
            Write-Status "4. Valeur actuelle de Exclusive : $current" 'INFO'
            Set-ItemProperty -Path $psRegPath -Name Exclusive -Value 0 -Type DWord -Force -ErrorAction Stop
            $verify = (Get-ItemProperty -Path $psRegPath -Name Exclusive -ErrorAction Stop).Exclusive
            if ([int64]$verify -eq 0) {
                Write-Status 'VÉRIFICATION : Exclusive = 0x00000000 (0).' 'OK'
                $exclusiveOk = $true
            } else {
                Write-Status "Exclusive vaut toujours $verify." 'ERR'
            }
        } catch {
            Write-Status "Erreur sur SessionsPending : $($_.Exception.Message)" 'ERR'
        }
    } else {
        Write-Status 'Clé SessionsPending absente.' 'WARN'
    }

    # 5. Sessions XML corrompues
    Write-Status '5. Identification des sessions corrompues (paramètre + journaux + contrôle XML)...' 'INFO'
    $cands = @(Get-CandidateBadSessions)
    $present = @($cands | Where-Object { $_.Present })
    $cands | Format-Table Name, Present, Origin -AutoSize | Out-Host
    $moved = New-Object System.Collections.Generic.List[object]
    if ($present.Count -gt 0 -and (Confirm-Action "Déplacer les $($present.Count) fichier(s) présent(s) vers $($Script:BadSessionsDir) ?" -DefaultYes)) {
        foreach ($c in $present) {
            $src = Join-Path $Script:SessionsDir $c.Name
            Write-Status "   takeown / icacls / move : $($c.Name)" 'INFO'
            & takeown.exe /f $src /a | Out-Null
            & icacls.exe $src /grant '*S-1-5-32-544:F' | Out-Null   # SID Administrateurs (FR/EN)
            try {
                Move-Item -LiteralPath $src -Destination $Script:BadSessionsDir -Force -ErrorAction Stop
            } catch {
                Write-Status "   Déplacement impossible : $($_.Exception.Message)" 'ERR'
            }
            if (-not (Test-Path -LiteralPath $src) -and (Test-Path -LiteralPath (Join-Path $Script:BadSessionsDir $c.Name))) {
                Write-Status "   [VÉRIFIÉ] $($c.Name) -> $($Script:BadSessionsDir)" 'OK'
                $moved.Add([pscustomobject]@{ Name = $c.Name; OriginalPath = $src; Date = Get-Date })
            } else {
                Write-Status "   [ÉCHEC] $($c.Name)" 'ERR'
            }
        }
        if ($moved.Count -gt 0) {
            $manifest = Join-Path $Script:BadSessionsDir "Manifest_$ts.csv"
            $moved | Export-Csv -Path $manifest -NoTypeInformation -Encoding UTF8 -Delimiter ';'
            Write-Status "Manifeste de restauration : $manifest" 'OK'
        }
    } elseif ($present.Count -eq 0) {
        Write-Status 'Aucun fichier de session suspect présent (déjà déplacé ou inexistant).' 'INFO'
    }

    Write-Host "`n---------------- SYNTHÈSE DU DÉBLOCAGE CBS ----------------" -ForegroundColor Yellow
    Write-Host " Sauvegarde registre : $regFixed (+ $regStamped)"
    Write-Host " Sauvegarde ACL      : $aclBackup"
    Write-Host (" Valeur Exclusive    : {0}" -f $(if ($exclusiveOk) { '0x00000000 (0) - vérifiée' } else { 'NON MODIFIÉE' })) -ForegroundColor $(if ($exclusiveOk) { 'Green' } else { 'Red' })
    Write-Host " Sessions isolées    : $($moved.Count) dans $($Script:BadSessionsDir)"
    Write-Host '-----------------------------------------------------------' -ForegroundColor Yellow
    Write-Host "`nÉTAPES SUIVANTES :" -ForegroundColor Red
    Write-Host ' 1. Redémarrer le serveur.'
    Write-Host ' 2. Relancer Windows Update, ou installer manuellement le SSU puis la LCU (option [6] > [5]).'
    Write-Host ' 3. Relancer l''audit [1] : 0x800f0840 / 0x800f082f ne doivent plus apparaître après le redémarrage.'
    Write-Host ' 4. Une fois les mises à jour OK : [6] > [7] pour rendre la propriété de SessionsPending à TrustedInstaller.'

    if (-not $NoRebootPrompt) { Request-Reboot }
}

function Test-PostUnlockState {
    <# Vérifie, après redémarrage, l'absence des erreurs de session dans le CBS.log courant. #>
    Write-Status 'Contrôle post-déblocage du CBS.log courant...' 'INFO'
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $lines = Get-LogMatches -Path $Script:CbsLogPath -Since $boot -Patterns @('0x800f0840', '0x800f082f', 'SESSION_CORRUPT', 'EXCLUSIVE_WOULD_MERGE')
    if ($lines.Count -eq 0) {
        Write-Status "Aucune occurrence de 0x800f0840 / 0x800f082f depuis le démarrage ($boot)." 'OK'
    } else {
        Write-Status "$($lines.Count) occurrence(s) depuis le démarrage :" 'ERR'
        $lines | Select-Object -Last 10 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    }
    $excl = (Get-PendingState).Exclusive
    Write-Status "SessionsPending\Exclusive = $excl" $(if ($null -eq $excl -or [int64]$excl -eq 0) { 'OK' } else { 'ERR' })
}

function Undo-CbsUnlock {
    Write-Status 'ANNULATION DU DÉBLOCAGE' 'STEP'
    $regs = @(Get-ChildItem -Path $QuarantineRoot -Filter 'SessionsPending_*.reg' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    $manifests = @(Get-ChildItem -Path $Script:BadSessionsDir -Filter 'Manifest_*.csv' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    if ($regs.Count -gt 0 -and (Confirm-Action "Réimporter $($regs[0].FullName) ?")) {
        Stop-Service TrustedInstaller -Force -ErrorAction SilentlyContinue
        & reg.exe import $regs[0].FullName | Out-Null
        Write-Status "reg import : code $LASTEXITCODE" $(if ($LASTEXITCODE -eq 0) { 'OK' } else { 'ERR' })
    }
    if ($manifests.Count -gt 0 -and (Confirm-Action "Remettre en place les sessions listées dans $($manifests[0].Name) ?")) {
        foreach ($m in (Import-Csv -Path $manifests[0].FullName -Delimiter ';')) {
            $q = Join-Path $Script:BadSessionsDir $m.Name
            if (Test-Path -LiteralPath $q) {
                try { Move-Item -LiteralPath $q -Destination $m.OriginalPath -ErrorAction Stop; Write-Status "Restauré : $($m.Name)" 'OK' }
                catch { Write-Status "Échec : $($m.Name) ($($_.Exception.Message))" 'ERR' }
            }
        }
    }
    Restore-SessionsPendingOwnership
}

function Restore-SessionsPendingOwnership {
    $acls = @(Get-ChildItem -Path $QuarantineRoot -Filter 'SessionsPending_ACL_*.clixml' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    if ($acls.Count -eq 0) { Write-Status 'Aucune sauvegarde d''ACL trouvée.' 'WARN'; return }
    if (Confirm-Action "Restaurer propriétaire/ACL d'origine depuis $($acls[0].Name) ?" -DefaultYes) {
        Stop-Service TrustedInstaller -Force -ErrorAction SilentlyContinue
        Restore-RegistryKeySecurity -BackupFile $acls[0].FullName
    }
}

function Get-OrderedUpdatePackages {
    <# SSU d'abord (nom contenant ssu/servicingstack), puis le reste par numéro de KB. #>
    param([string]$Folder)
    $all = @(Get-ChildItem -Path $Folder -Include '*.msu', '*.cab' -Recurse -File -ErrorAction SilentlyContinue)
    $kbNum = { if ($_.Name -match '(?i)kb(\d+)') { [int64]$Matches[1] } else { [int64]::MaxValue } }
    $ssu = @($all | Where-Object { $_.Name -match '(?i)ssu|servicingstack' } | Sort-Object $kbNum)
    $rest = @($all | Where-Object { $_.Name -notmatch '(?i)ssu|servicingstack' } | Sort-Object $kbNum)
    return @($ssu + $rest)
}

function Invoke-SurgicalPackageRemediation {
    Write-Banner
    Write-Host ' REMÉDIATION CHIRURGICALE CBS' -ForegroundColor Yellow
    Write-Host '  [1] Lever le verrou SessionsPending (Exclusive=0) + isoler les sessions XML corrompues (0x800f0840)' -ForegroundColor Green
    Write-Host '  [2] Contrôler l''état après redémarrage (0x800f0840 / 0x800f082f / Exclusive)'
    Write-Host '  [3] Renommer pending.xml (dernier recours, transaction bloquée)'
    Write-Host '  [4] Supprimer un package CBS (DISM /Remove-Package)'
    Write-Host '  [5] Installer SSU / LCU depuis un dossier (.msu / .cab)'
    Write-Host '  [6] ANNULER le déblocage (réimport .reg, sessions remises, ACL d''origine)'
    Write-Host '  [7] Rendre la propriété de SessionsPending à TrustedInstaller (ACL d''origine)'
    Write-Host "  [8] Retour`n" -ForegroundColor Gray

    switch (Read-Host 'Votre choix [1-8]') {
        '1' { Unlock-CbsSessionsPendingAndQuarantineXml }
        '2' { Test-PostUnlockState }
        '3' {
            if (-not (Test-Path -LiteralPath $Script:PendingXml)) { Write-Status 'Aucun pending.xml.' 'INFO'; break }
            Write-Host 'pending.xml décrit des opérations de fichiers/registre à terminer au démarrage.' -ForegroundColor Red
            Write-Host 'Le renommer peut laisser des composants à moitié installés. Essayez d''abord un redémarrage, puis' -ForegroundColor Red
            Write-Host 'hors ligne depuis WinRE : dism /Image:C:\ /Cleanup-Image /RevertPendingActions (non supporté en ligne).' -ForegroundColor Red
            if (Confirm-Action 'Renommer pending.xml malgré tout ?' -Strong) {
                $bak = Join-Path $QuarantineRoot ("pending.xml.bak_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
                New-Item -Path $QuarantineRoot -ItemType Directory -Force | Out-Null
                & takeown.exe /f $Script:PendingXml /a | Out-Null
                & icacls.exe $Script:PendingXml /grant '*S-1-5-32-544:F' | Out-Null
                Copy-Item -LiteralPath $Script:PendingXml -Destination $bak -Force
                try {
                    Rename-Item -LiteralPath $Script:PendingXml -NewName ('pending.xml.old_{0}' -f (Get-Date -Format 'yyyyMMdd_HHmmss')) -ErrorAction Stop
                    Write-Status "pending.xml renommé (copie : $bak). Redémarrez." 'OK'
                } catch { Write-Status "Échec : $($_.Exception.Message)" 'ERR' }
            }
        }
        '4' {
            Write-Status 'Packages en état non standard :' 'INFO'
            $pk = @(Get-WindowsPackage -Online | Where-Object { "$($_.PackageState)" -notin @('Installed', 'Superseded', 'Permanent') })
            $pk | Select-Object PackageName, PackageState, ReleaseType | Format-Table -AutoSize | Out-Host
            $name = (Read-Host 'PackageName exact à supprimer (vide = annuler)').Trim()
            if ($name -and (Confirm-Action "Supprimer $name ?")) {
                $r = Invoke-Dism -Arguments @('/Online', '/Remove-Package', "/PackageName:$name", '/NoRestart') -LogName 'Remove_Package.log'
                Write-Status "Résultat : $($r.Hex) $($r.Hint)" $(if ($r.Success) { 'OK' } else { 'ERR' })
            }
        }
        '5' {
            $dir = (Read-Host 'Dossier contenant les .msu/.cab (SSU puis LCU)').Trim().Trim('"')
            if (-not (Test-Path -LiteralPath $dir)) { Write-Status 'Dossier introuvable.' 'ERR'; break }
            $files = @(Get-OrderedUpdatePackages -Folder $dir)
            Write-Status "Ordre d'installation :" 'INFO'
            $files | ForEach-Object { Write-Host "   - $($_.Name)" }
            $ignore = Confirm-Action 'Ajouter /IgnoreCheck (ignore la vérification d''applicabilité, déconseillé) ?'
            foreach ($f in $files) {
                $a = @('/Online', '/Add-Package', "/PackagePath:`"$($f.FullName)`"", '/NoRestart')
                if ($ignore) { $a += '/IgnoreCheck' }
                $r = Invoke-Dism -Arguments $a -LogName ("Add_{0}.log" -f $f.BaseName)
                Write-Status "$($f.Name) : $($r.Hex) $($r.Hint)" $(if ($r.Success) { 'OK' } else { 'ERR' })
                if ($r.Reboot -and $f.Name -match '(?i)ssu|servicingstack') {
                    Write-Status 'Le SSU demande un redémarrage : redémarrez avant d''installer la LCU.' 'WARN'
                    break
                }
            }
        }
        '6' { Undo-CbsUnlock }
        '7' { Restore-SessionsPendingOwnership }
        default { return }
    }
    Pause-Menu
}

# ==============================================================================
# 7. RÉPARATION SUR PLACE (IN-PLACE REPAIR)
# ==============================================================================
function Show-InPlaceRepairGuidance {
    param([switch]$NoPause)
    if (-not $NoPause) { Write-Banner }
    Write-Status 'RÉPARATION SUR PLACE (IN-PLACE REPAIR)' 'STEP'
    Write-Host @"
Quand le magasin est trop endommagé (ruche COMPONENTS, nombreux .mum/manifestes manquants,
image NonRepairable), relancer setup.exe d'un média de MÊME version et MÊME édition
reconstruit WinSxS tout en conservant rôles, applications et données.

Précautions :
  - Sauvegarde complète / snapshot AVANT.
  - Procédure Microsoft prévue pour des serveurs hors cluster (et hors Azure).
  - Contrôleur de domaine, Exchange, SQL : vérifier les prérequis spécifiques du produit.
  - L'édition et le mode (Core / Desktop Experience) du média doivent correspondre.
  - Après l'opération : réappliquer SSU + dernière LCU.
"@ -ForegroundColor White

    $setup = $null
    foreach ($iso in $Script:MountedIsos) {
        $l = (Get-DiskImage -ImagePath $iso | Get-Volume).DriveLetter
        if ($l -and (Test-Path "${l}:\setup.exe")) { $setup = "${l}:\setup.exe"; break }
    }
    if (-not $setup) {
        $pth = (Read-Host 'Chemin de setup.exe ou de l''ISO (vide = afficher seulement)').Trim().Trim('"')
        if ($pth -match '\.iso$' -and (Test-Path -LiteralPath $pth)) {
            $di = Mount-DiskImage -ImagePath $pth -PassThru; $Script:MountedIsos.Add($pth)
            $l = ($di | Get-Volume).DriveLetter; $setup = "${l}:\setup.exe"
        } elseif ($pth -and (Test-Path -LiteralPath $pth)) { $setup = $pth }
    }
    if (-not $setup) {
        Write-Host "`nCommande type : D:\setup.exe /auto upgrade /dynamicupdate disable /eula accept" -ForegroundColor Cyan
        if (-not $NoPause) { Pause-Menu }; return
    }

    $wim = Join-Path (Split-Path $setup) 'sources\install.wim'
    if (-not (Test-Path $wim)) { $wim = Join-Path (Split-Path $setup) 'sources\install.esd' }
    if (Test-Path $wim) {
        $imgs = Get-ImageIndexDetails -ImagePath $wim
        $ok = $imgs | Where-Object { $_.EditionId -eq $Script:OS.EditionID -and $_.InstallationType -eq $Script:OS.InstallationType -and $_.Build -eq $Script:OS.Build }
        if ($ok) { Write-Status "Média compatible : index $($ok[0].Index) $($ok[0].Name) ($($ok[0].Version))" 'OK' }
        else { Write-Status 'Aucun index de même build/édition/mode sur ce média : in-place repair impossible avec lui.' 'ERR'; if (-not $NoPause) { Pause-Menu }; return }
    }

    Write-Host "`n [1] Analyse de compatibilité seule : $setup /auto upgrade /compat scanonly /dynamicupdate disable /eula accept"
    Write-Host " [2] Lancer la réparation sur place  : $setup /auto upgrade /dynamicupdate disable /eula accept"
    Write-Host " [3] Retour"
    switch (Read-Host 'Choix') {
        '1' {
            Start-Process -FilePath $setup -ArgumentList '/auto upgrade /compat scanonly /dynamicupdate disable /eula accept' -Wait
            Write-Status 'Analyse terminée : consultez C:\$WINDOWS.~BT\Sources\Panther (CompatData*.xml, setupact.log).' 'INFO'
        }
        '2' {
            if (Confirm-Action 'Le serveur redémarrera plusieurs fois. Sauvegarde faite ?' -Strong) {
                Invoke-Cleanup -Silent -KeepIso
                Start-Process -FilePath $setup -ArgumentList '/auto upgrade /dynamicupdate disable /eula accept'
            }
        }
    }
    if (-not $NoPause) { Pause-Menu }
}

# ==============================================================================
# NETTOYAGE / SORTIE
# ==============================================================================
function Invoke-Cleanup {
    param([switch]$Silent, [switch]$KeepIso)
    foreach ($m in @($Script:MountedImageDirs)) {
        $keep = $false
        if (-not $Silent -and -not $AuditOnly) { $keep = Confirm-Action "Conserver l'image montée $m (source patchée réutilisable) ?" }
        if (-not $keep) {
            Write-Status "Démontage (discard) de $m ..." 'INFO'
            try { Dismount-WindowsImage -Path $m -Discard -ErrorAction Stop | Out-Null; [void]$Script:MountedImageDirs.Remove($m) }
            catch { Write-Status "Démontage impossible : $($_.Exception.Message) (dism /Cleanup-Mountpoints)" 'WARN' }
        }
    }
    if (-not $KeepIso) {
        foreach ($iso in @($Script:MountedIsos)) {
            Write-Status "Démontage de l'ISO $iso" 'INFO'
            Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue | Out-Null
            [void]$Script:MountedIsos.Remove($iso)
        }
    }
    if ($Script:TranscriptOn) {
        try { Stop-Transcript | Out-Null } catch { }
        $Script:TranscriptOn = $false
    }
}

# ==============================================================================
# POINT D'ENTRÉE
# ==============================================================================
try {
    if ($AuditOnly) {
        Invoke-GlobalSystemAudit -NoPause -Deep:$false
        return
    }
    do {
        Write-Banner
        Write-Host ' MENU PRINCIPAL' -ForegroundColor White
        Write-Host '  [1] Audit global intelligent (journaux, registre, sessions, .mum, DISM) + plan' -ForegroundColor Cyan
        Write-Host '  [2] Réparation guidée (exécute le plan étape par étape)' -ForegroundColor Green
        Write-Host '  [3] Sources de réparation (ISO / WIM / ESD / dossier / source patchée)' -ForegroundColor Cyan
        Write-Host '  [4] Réinitialiser services & caches Windows Update' -ForegroundColor Cyan
        Write-Host '  [5] Réparation profonde DISM + SFC (diagnostic post-échec)' -ForegroundColor Green
        Write-Host '  [6] Remédiation chirurgicale CBS (verrou SessionsPending, sessions XML, pending.xml, packages)' -ForegroundColor Yellow
        Write-Host '  [7] Réparation sur place (in-place repair)' -ForegroundColor Magenta
        Write-Host '  [P] Afficher le dernier plan de remédiation' -ForegroundColor Gray
        Write-Host "  [Q] Quitter`n" -ForegroundColor Gray

        $choice = (Read-Host 'Sélectionnez une option').Trim().ToUpper()
        switch ($choice) {
            '1' { Invoke-GlobalSystemAudit }
            '2' { Invoke-GuidedRepair }
            '3' { Show-SourceMenu }
            '4' { Reset-UpdateAndComponentCaches }
            '5' { Invoke-DeepComponentRepair }
            '6' { Invoke-SurgicalPackageRemediation }
            '7' { Show-InPlaceRepairGuidance }
            'P' { Show-RemediationPlan; Pause-Menu }
            'Q' { }
            default { Write-Status 'Option invalide.' 'WARN'; Start-Sleep -Seconds 1 }
        }
    } while ($choice -ne 'Q')
}
finally {
    Invoke-Cleanup
    Write-Host "`nSession terminée. Journaux et rapports : $($Script:LogDir)" -ForegroundColor Green
}
