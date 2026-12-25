<#
.SYNOPSIS
    Version graphique (WinForms) de l'outil d'audit et de réparation du magasin de composants
    Windows Server (WinSxS / CBS).

.DESCRIPTION
    Repair-WinSxSStore-GUI.ps1 - v2.0-GUI

    Même moteur que la version console v2.0, exécuté dans un runspace d'arrière-plan :
    l'interface reste réactive pendant DISM / SFC, la sortie des outils est diffusée en
    direct dans la console intégrée et la progression DISM alimente la barre de progression.

    Onglets :
      1. Audit & plan        : audit global, constats colorés par sévérité, plan de remédiation,
                               exécution de l'étape sélectionnée
      2. Sources             : ISO / WIM / ESD (choix d'index automatique), dossier Windows / UNC,
                               création d'une source patchée (SSU/LCU appliquées hors ligne)
      3. Réparation          : CheckHealth -> [ScanHealth] -> RestoreHealth -> SFC -> [Cleanup]
                               avec diagnostic post-échec
      4. Verrou CBS          : levée du verrou SessionsPending (Exclusive=0), quarantaine des
                               sessions XML corrompues, contrôle post-redémarrage, annulation,
                               restitution de la propriété à TrustedInstaller
      5. Packages & MAJ      : packages en état non standard, suppression, installation SSU/LCU,
                               pending.xml
      6. Services & caches   : réinitialisation Windows Update (types de démarrage préservés)
      7. Réparation sur place: contrôle du média, analyse de compatibilité, lancement

.PARAMETER KnownBadSessionIds
    Identifiants de sessions connues comme corrompues (pré-remplis dans l'onglet Verrou CBS).

.PARAMETER QuarantineRoot
    Dossier de sauvegardes et de quarantaine (défaut C:\Temp).

.NOTES
    Prérequis : Windows Server avec Expérience utilisateur (WinForms indisponible sur Server Core :
                utilisez alors Repair-WinSxSStore.ps1), PowerShell 5.1 ou 7.x, session Administrateur.
    AVERTISSEMENT : la modification de SessionsPending\Exclusive et le déplacement de fichiers de
                    session sont des manipulations NON documentées par Microsoft.
                    Snapshot / sauvegarde système obligatoire avant usage en production.
#>

[CmdletBinding()]
param(
    [string[]]$KnownBadSessionIds = @(
        '31296043_473424606',
        '31296045_1639585401',
        '31296418_2737855021',
        '31296420_1172554704'
    ),
    [string]$QuarantineRoot = 'C:\Temp'
)

#Requires -RunAsAdministrator
#Requires -Version 5.1

# ------------------------------------------------------------------------------
# Relance en STA si nécessaire (requis par les boîtes de dialogue WinForms)
# ------------------------------------------------------------------------------
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
    $exe = (Get-Process -Id $PID).Path
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`"")
    Start-Process -FilePath $exe -ArgumentList $argList
    return
}

try {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
} catch {
    Write-Host "WinForms indisponible (Server Core ?). Utilisez la version console Repair-WinSxSStore.ps1." -ForegroundColor Red
    return
}
[System.Windows.Forms.Application]::EnableVisualStyles()

# ==============================================================================
# CONFIGURATION PARTAGÉE (thread interface <-> runspace d'arrière-plan)
# ==============================================================================
$Script:LogDir = Join-Path $env:SystemDrive ("WinSxS_Repair_Logs_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
New-Item -Path $Script:LogDir -ItemType Directory -Force | Out-Null

$Script:Sync = [hashtable]::Synchronized(@{
    Queue   = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    Percent = -1
    Result  = $null
    Config  = [hashtable]::Synchronized(@{
        LogDir         = $Script:LogDir
        LogFile        = (Join-Path $Script:LogDir 'GUI_Session.log')
        QuarantineRoot = $QuarantineRoot
        PersistLogDays = 30
    })
})
$Sync = $Script:Sync   # le moteur référence $Sync

# ==============================================================================
# MOTEUR (exécuté à l'identique dans le thread UI et dans chaque runspace de tâche)
# ==============================================================================
$Script:EngineText = @'
$ErrorActionPreference = 'Continue'

$Script:CbsRoot       = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
$Script:CbsSubKey     = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
$Script:SpSubKey      = "$($Script:CbsSubKey)\SessionsPending"
$Script:CbsLogPath    = Join-Path $env:SystemRoot 'Logs\CBS\CBS.log'
$Script:DismLogPath   = Join-Path $env:SystemRoot 'Logs\DISM\dism.log'
$Script:SessionsDir   = Join-Path $env:SystemRoot 'Servicing\Sessions'
$Script:PackagesDir   = Join-Path $env:SystemRoot 'servicing\Packages'
$Script:PendingXml    = Join-Path $env:SystemRoot 'WinSxS\pending.xml'
$Script:SidAdmins     = 'S-1-5-32-544'

# Table officielle des états CBS (Microsoft, "CBS Servicing States Chart - Refresher")
$Script:CbsStateNames = @{
    0x00 = 'Absent';      0x05 = 'Uninstall Pending'; 0x10 = 'Resolving'
    0x20 = 'Resolved';    0x30 = 'Staging';           0x40 = 'Staged'
    0x50 = 'Superseded';  0x60 = 'Install Pending';   0x65 = 'Partially Installed'
    0x70 = 'Installed';   0x80 = 'Permanent'
}
$Script:CbsAbnormalStates = @(0x05, 0x10, 0x30, 0x60, 0x65)

$Script:HResultHints = @{
    '0x800F081F' = 'Source introuvable (CBS_E_SOURCE_MISSING) : fournir une source de même build ET UBR.'
    '0x800F0906' = 'Téléchargement des fichiers source impossible (WU/WSUS inaccessible).'
    '0x800F0907' = 'Téléchargement bloqué par stratégie de groupe.'
    '0x800F0915' = 'Contenu de réparation introuvable.'
    '0x800F0831' = 'Package prérequis absent du magasin (CBS_E_STORE_CORRUPTION).'
    '0x800F0840' = 'Session CBS corrompue (CBS_E_SESSION_CORRUPT).'
    '0x800F082F' = 'Session exclusive en attente (CBS_E_EXCLUSIVE_WOULD_MERGE).'
    '0x80073712' = 'Magasin endommagé / manifeste manquant (ERROR_SXS_COMPONENT_STORE_CORRUPT).'
    '0x80070BC9' = 'Redémarrage requis avant toute maintenance (ERROR_FAIL_REBOOT_REQUIRED).'
    '0x80070002' = 'Fichier introuvable (souvent bénin dans CBS.log).'
    '0x80070490' = 'Élément introuvable (souvent bénin dans CBS.log).'
    '0xC1900210' = 'Analyse de compatibilité : aucun problème trouvé.'
    '0xC1900208' = 'Analyse de compatibilité : problème bloquant (application/pilote incompatible).'
    '0xC1900204' = 'Le choix de migration demandé n''est pas disponible (édition différente ?).'
}
$Script:CriticalHResults = @('0x800F081F','0x800F0915','0x800F0831','0x800F0840','0x800F082F','0x80073712')

# --- Informations système
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$osCim = Get-CimInstance -ClassName Win32_OperatingSystem
$osVer = [version]$osCim.Version
$ubr = 0; if ($null -ne $cv.UBR) { $ubr = [int]$cv.UBR }
$Script:OS = [pscustomobject]@{
    Caption          = $osCim.Caption
    EditionID        = $cv.EditionID
    InstallationType = $cv.InstallationType
    Build            = $osVer.Build
    UBR              = $ubr
    FullVersion      = ('{0}.{1}.{2}.{3}' -f $osVer.Major, $osVer.Minor, $osVer.Build, $ubr)
    LastBoot         = $osCim.LastBootUpTime
}

# ------------------------------------------------------------------------------
# Utilitaires
# ------------------------------------------------------------------------------
function Write-Status {
    param([string]$Message, [ValidateSet('INFO','OK','WARN','ERR','STEP','TOOL')][string]$Level = 'INFO')
    $t = Get-Date -Format 'HH:mm:ss'
    $Sync.Queue.Enqueue([pscustomobject]@{ Time = $t; Level = $Level; Message = $Message })
    try { [System.IO.File]::AppendAllText($Sync.Config.LogFile, ("[{0}] [{1}] {2}`r`n" -f $t, $Level, $Message), [System.Text.Encoding]::UTF8) } catch { }
}

function Format-HResult {
    param([int]$Code)
    $u = [BitConverter]::ToUInt32([BitConverter]::GetBytes($Code), 0)
    return ('0x{0:X8}' -f $u)
}

function Get-HResultHint {
    param([string]$Hex)
    if (-not $Hex) { return $null }
    $k = $Hex.ToUpper().Replace('0X', '0x')
    if ($Script:HResultHints.ContainsKey($k)) { return $Script:HResultHints[$k] }
    return $null
}

function Get-FreeSpaceGB {
    param([string]$Path)
    try {
        $root = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($Path))
        $di = New-Object System.IO.DriveInfo($root)
        return [math]::Round($di.AvailableFreeSpace / 1GB, 2)
    } catch { return $null }
}

function Get-OemEncoding {
    try { return [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage) }
    catch { return [System.Text.Encoding]::Default }
}

function Invoke-ExternalTool {
    <# Exécute un outil, diffuse sa sortie ligne par ligne, transforme les lignes de pourcentage
       en progression (barre de l'interface) et renvoie le code de sortie. #>
    param([string]$FilePath, [string]$Arguments, [System.Text.Encoding]$Encoding)
    if (-not $Encoding) { $Encoding = Get-OemEncoding }
    Write-Status ("{0} {1}" -f (Split-Path $FilePath -Leaf), $Arguments) 'INFO'
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = $Encoding
    $psi.StandardErrorEncoding = $Encoding
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $rxPct = [regex]'(\d{1,3}(?:[.,]\d+)?)\s?%'
    while ($null -ne ($line = $p.StandardOutput.ReadLine())) {
        $l = $line.Trim([char]0, ' ', "`t")
        if (-not $l) { continue }
        $m = $rxPct.Match($l)
        if ($m.Success -and $l.Length -lt 90 -and $l -notmatch '(?i)error|erreur|0x8') {
            $v = 0.0
            if ([double]::TryParse($m.Groups[1].Value.Replace(',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$v)) {
                $Sync.Percent = [int][math]::Min(100, [math]::Max(0, $v))
            }
            continue
        }
        Write-Status $l 'TOOL'
    }
    $p.WaitForExit()
    $err = $errTask.Result
    if ($err) { foreach ($e in ($err -split "`r?`n")) { if ($e.Trim()) { Write-Status $e.Trim() 'WARN' } } }
    $Sync.Percent = -1
    return $p.ExitCode
}

function Invoke-Dism {
    param([string[]]$Arguments, [string]$LogName)
    $logFile = Join-Path $Sync.Config.LogDir $LogName
    $argLine = (@($Arguments) + ('/LogPath:"{0}"' -f $logFile)) -join ' '
    $code = Invoke-ExternalTool -FilePath (Join-Path $env:SystemRoot 'System32\dism.exe') -Arguments $argLine
    $hex = Format-HResult $code
    return [pscustomobject]@{
        ExitCode = $code
        Hex      = $hex
        Success  = ($code -eq 0 -or $code -eq 3010)
        Reboot   = ($code -eq 3010)
        Log      = $logFile
        Hint     = (Get-HResultHint $hex)
    }
}

# ------------------------------------------------------------------------------
# Privilèges & ACL registre
# ------------------------------------------------------------------------------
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
    public static bool AddPrivilege(string privilege) {
        IntPtr htok = IntPtr.Zero;
        try {
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, ref htok)) return false;
            TokPriv1Luid tp; tp.Count = 1; tp.Luid = 0; tp.Attr = 2;
            if (!LookupPrivilegeValue(null, privilege, ref tp.Luid)) return false;
            if (!AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
            return Marshal.GetLastWin32Error() == 0;
        } catch { return false; }
        finally { if (htok != IntPtr.Zero) CloseHandle(htok); }
    }
}
"@
    if (-not ('WinSxSTokenManipulator' -as [type])) { Add-Type -TypeDefinition $definition -Language CSharp | Out-Null }
    foreach ($n in $Name) {
        if (-not [WinSxSTokenManipulator]::AddPrivilege($n)) { Write-Status "Privilège $n non activé." 'WARN' }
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
        } catch { Write-Status "Lecture ACL impossible : $p ($($_.Exception.Message))" 'WARN' }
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
    $ok = 0; $ko = 0
    foreach ($p in ($map.Keys | Sort-Object { $_.Length } -Descending)) {
        try {
            $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
            if (-not $k) { continue }
            $sec = New-Object System.Security.AccessControl.RegistrySecurity
            $sec.SetSecurityDescriptorSddlForm($map[$p], $sections)
            $k.SetAccessControl($sec)
            $k.Close()
            $ok++
        } catch { $ko++; Write-Status "Restauration ACL impossible : $p ($($_.Exception.Message))" 'WARN' }
    }
    $lvl = 'OK'; if ($ko -gt 0) { $lvl = 'WARN' }
    Write-Status "ACL restaurées : $ok clé(s), échecs : $ko." $lvl
    return ($ko -eq 0)
}

function Grant-RegistryKeyFullControl {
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
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::TakeOwnership)
        $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
        $acl.SetOwner($adminSid)
        $k.SetAccessControl($acl)
        $k.Close()
        $k2 = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')
        $acl2 = $k2.GetAccessControl()
        $acl2.SetAccessRule($rule)
        $k2.SetAccessControl($acl2)
        $k2.Close()
    }
    & $applyTo $SubKeyPath
    $children = Get-RegistrySubKeyPathsRecursive -SubKeyPath $SubKeyPath
    foreach ($c in $children) {
        try { & $applyTo $c } catch { Write-Status "Sous-clé non traitée : $c ($($_.Exception.Message))" 'WARN' }
    }
    return (1 + $children.Count)
}

# ------------------------------------------------------------------------------
# Journaux
# ------------------------------------------------------------------------------
function Get-LogMatches {
    param([string]$Path, [string[]]$Patterns, [datetime]$Since = [datetime]::MinValue)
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
                        [System.Globalization.DateTimeStyles]::None, [ref]$ts) -and $ts -ge $Since) { $inWindow = $true }
            }
            if ($inWindow -and $regex.IsMatch($line)) { $out.Add($line) }
        }
    } catch { Write-Status "Lecture impossible de $Path : $($_.Exception.Message)" 'WARN' }
    finally { if ($sr) { $sr.Dispose() }; if ($fs) { $fs.Dispose() } }
    return ,$out
}

function Get-ServicingLogSet {
    param([int]$Days = 30, [switch]$CbsOnly)
    $files = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $Script:CbsLogPath) { $files.Add($Script:CbsLogPath) }
    if ($Days -gt 0) {
        $cbsDir = Split-Path $Script:CbsLogPath
        $limit = (Get-Date).AddDays(-$Days)
        $extractDir = Join-Path $Sync.Config.LogDir 'CbsPersist_Extraits'
        $persist = Get-ChildItem -Path $cbsDir -Filter 'CbsPersist_*' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $limit }
        foreach ($f in $persist) {
            if ($f.Extension -ieq '.log') { $files.Add($f.FullName) }
            elseif ($f.Extension -ieq '.cab') {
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
    param([string[]]$Files, [datetime]$Since = [datetime]::MinValue)
    $patterns = @(
        '\[HRESULT\s*=\s*0x8', 'CBS_E_[A-Z_]+', 'ERROR_SXS_[A-Z_]+', 'STATUS_SXS_[A-Z_]+',
        '\(p\)\s', '\(fix\)\s', 'Total (Detected|Repaired|Operation)', '\[SR\] Cannot repair',
        '\[SR\] Could not reproject', 'Missing replacement payload', 'Error:?\s+0x8[0-9a-f]{7}'
    )
    $errorLines = New-Object System.Collections.Generic.List[string]
    $hresults   = @{}
    $kbPackages = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $sessionIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $problems   = @{}
    $fixed      = @{}
    $totals     = New-Object System.Collections.Generic.List[string]
    $srCannot   = 0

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
            if ($rxSessCtx.IsMatch($line)) { foreach ($ms in $rxSession.Matches($line)) { [void]$sessionIds.Add($ms.Groups[1].Value) } }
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
                $obj = [pscustomobject]@{ Type = $mp.Groups['type'].Value.Trim(); Component = $comp; File = $fileName; Version = $ver; Log = $leaf }
                $key = "$comp\$fileName|$($obj.Type)"
                if ($mp.Groups['tag'].Value -eq 'fix') { $fixed[$key] = $obj } else { $problems[$key] = $obj }
            }
        }
    }
    $unresolved = @($problems.GetEnumerator() | Where-Object { -not $fixed.ContainsKey($_.Key) } | ForEach-Object { $_.Value })
    return [pscustomobject]@{
        ErrorLines = $errorLines; HResults = $hresults; KbPackages = @($kbPackages); SessionIds = @($sessionIds)
        Problems = @($problems.Values); Fixed = @($fixed.Values); Unresolved = $unresolved
        Totals = $totals; SrCannotRepair = $srCannot
    }
}

function Get-CorruptionVersionProfile {
    param([object[]]$Items)
    $groups = @{}; $maxRev = 0
    foreach ($i in $Items) {
        if (-not $i.Version) { continue }
        $v = [version]$i.Version
        if ($groups.ContainsKey($i.Version)) { $groups[$i.Version]++ } else { $groups[$i.Version] = 1 }
        if ($v.Build -eq $Script:OS.Build -and $v.Revision -gt $maxRev) { $maxRev = $v.Revision }
    }
    return [pscustomobject]@{ Groups = $groups; MaxRevision = $maxRev }
}

# ------------------------------------------------------------------------------
# Contrôles système
# ------------------------------------------------------------------------------
function Get-PendingState {
    $sp = "$($Script:CbsRoot)\SessionsPending"
    $excl = $null; $spValues = @()
    if (Test-Path $sp) {
        $props = Get-ItemProperty -Path $sp -ErrorAction SilentlyContinue
        if ($props) {
            $excl = $props.Exclusive
            $spValues = @($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value })
        }
    }
    $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    return [pscustomobject]@{
        PendingXml          = (Test-Path -LiteralPath $Script:PendingXml)
        CbsRebootPending    = (Test-Path "$($Script:CbsRoot)\RebootPending")
        CbsPackagesPending  = (Test-Path "$($Script:CbsRoot)\PackagesPending")
        WURebootRequired    = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        PendingFileRename   = [bool]$pfro
        SessionsPendingKey  = (Test-Path $sp)
        Exclusive           = $excl
        SessionsPendingVals = $spValues
    }
}

function Test-RebootPending {
    $p = Get-PendingState
    return ($p.PendingXml -or $p.CbsRebootPending -or $p.WURebootRequired)
}

function Get-CbsPackageStateReport {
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
            $state = [int64]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$raw), 0))
            $label = 'Inconnu'
            if ($Script:CbsStateNames.ContainsKey([int]$state)) { $label = $Script:CbsStateNames[[int]$state] }
            if ($Script:CbsAbnormalStates -contains [int]$state -or $label -eq 'Inconnu') {
                $abnormal.Add([pscustomobject]@{ Package = $name; State = ('0x{0:X}' -f $state); Label = $label })
            }
            if ($state -eq 0x70 -or $state -eq 0x80) {
                if (-not [System.IO.File]::Exists((Join-Path $Script:PackagesDir "$name.mum"))) { $missingMum.Add($name) }
            }
        }
        $root.Close()
    } catch { Write-Status "Lecture du registre CBS\Packages impossible : $($_.Exception.Message)" 'WARN' }
    return [pscustomobject]@{ Total = $total; Abnormal = $abnormal; MissingMum = $missingMum }
}

function Test-SessionXmlIntegrity {
    param([int]$MaxFiles = 5000)
    $bad = New-Object System.Collections.Generic.List[object]
    $denied = 0
    if (-not (Test-Path $Script:SessionsDir)) { return [pscustomobject]@{ Bad = $bad; Denied = 0; Checked = 0 } }
    $files = @(Get-ChildItem -Path $Script:SessionsDir -Filter '*.xml' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First $MaxFiles)
    foreach ($f in $files) {
        if ($f.Length -eq 0) { $bad.Add([pscustomobject]@{ Name = $f.Name; Reason = 'Fichier vide (0 octet)'; Date = $f.LastWriteTime }); continue }
        try { $doc = New-Object System.Xml.XmlDocument; $doc.Load($f.FullName) }
        catch [System.UnauthorizedAccessException] { $denied++ }
        catch {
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
    return [pscustomobject]@{ Name = $Name; Start = $p.Start; DelayedAutostart = $p.DelayedAutostart; WasRunning = [bool]($svc -and $svc.Status -eq 'Running') }
}

# ------------------------------------------------------------------------------
# Audit
# ------------------------------------------------------------------------------
function Get-RemediationPlan {
    param([object[]]$Findings)
    $actions = @($Findings | ForEach-Object { $_.Action } | Where-Object { $_ } | Select-Object -Unique)
    $catalog = [ordered]@{
        'DISK'        = 'Libérer de l''espace disque sur le volume système (> 15 Go conseillés).'
        'UNLOCK'      = 'Lever le verrou SessionsPending et isoler les sessions XML corrompues, puis REDÉMARRER.'
        'REBOOT'      = 'Redémarrer le serveur pour finaliser les transactions en attente, puis relancer l''audit.'
        'RESET'       = 'Réinitialiser services et caches Windows Update.'
        'SOURCE'      = 'Configurer une source locale (ISO/WIM/ESD) de même build et même édition.'
        'PATCHSOURCE' = 'Créer une source patchée (image + SSU/LCU de l''UBR actuel).'
        'REPAIR'      = 'Réparation profonde DISM /RestoreHealth + SFC avec diagnostic post-échec.'
        'INPLACE'     = 'Ultime recours : réparation sur place avec un média de même version/édition.'
    }
    $plan = New-Object System.Collections.Generic.List[object]
    foreach ($k in $catalog.Keys) { if ($actions -contains $k) { $plan.Add([pscustomobject]@{ Key = $k; Text = $catalog[$k] }) } }
    if (($actions -contains 'SOURCE' -or $actions -contains 'PATCHSOURCE') -and -not ($actions -contains 'REPAIR')) {
        $plan.Add([pscustomobject]@{ Key = 'REPAIR'; Text = $catalog['REPAIR'] })
    }
    return $plan.ToArray()
}

function Invoke-AuditEngine {
    param([switch]$Deep, [object[]]$Sources = @(), [int]$PersistLogDays = 30)
    $findings = New-Object System.Collections.Generic.List[object]
    $add = {
        param($Severity, $Category, $Message, $Action)
        $findings.Add([pscustomobject]@{ Severity = $Severity; Category = $Category; Message = $Message; Action = $Action })
    }
    Write-Status 'AUDIT GLOBAL DU MAGASIN DE COMPOSANTS' 'STEP'

    $free = Get-FreeSpaceGB "$($env:SystemDrive)\"
    if ($null -ne $free) {
        if ($free -lt 10) { & $add 'ÉLEVÉ' 'Disque' "Espace libre sur $($env:SystemDrive) : $free Go (< 10 Go)." 'DISK'; Write-Status "Espace libre : $free Go (insuffisant)" 'WARN' }
        else { Write-Status "Espace libre $($env:SystemDrive) : $free Go" 'OK' }
    }

    foreach ($svcName in @('TrustedInstaller', 'wuauserv', 'bits', 'cryptsvc')) {
        $cfg = Get-ServiceStartConfig $svcName
        if (-not $cfg) { & $add 'CRITIQUE' 'Services' "Service $svcName introuvable." 'INPLACE'; Write-Status "Service $svcName introuvable" 'ERR' }
        elseif ($cfg.Start -eq 4) { & $add 'ÉLEVÉ' 'Services' "Service $svcName désactivé (Start=4)." 'RESET'; Write-Status "Service $svcName désactivé" 'WARN' }
        else { Write-Status "Service $svcName : Start=$($cfg.Start), en cours=$($cfg.WasRunning)" 'INFO' }
    }

    $pend = Get-PendingState
    if ($pend.PendingXml) { & $add 'ÉLEVÉ' 'Transactions' 'pending.xml présent : transaction CBS en attente.' 'REBOOT' }
    if ($pend.CbsRebootPending -or $pend.WURebootRequired) { & $add 'ÉLEVÉ' 'Transactions' 'Redémarrage en attente (CBS RebootPending / WU RebootRequired).' 'REBOOT' }
    if ($pend.CbsPackagesPending) { & $add 'MOYEN' 'Transactions' 'Clé CBS PackagesPending présente.' 'REBOOT' }
    if ($pend.PendingFileRename) { & $add 'INFO' 'Transactions' 'PendingFileRenameOperations non vide.' '' }
    if ($pend.SessionsPendingKey) {
        if ($null -ne $pend.Exclusive -and [int64]$pend.Exclusive -ne 0) {
            & $add 'CRITIQUE' 'Verrou CBS' ("SessionsPending\Exclusive = {0} (0x{1:X8}) : verrou exclusif actif." -f $pend.Exclusive, [int64]$pend.Exclusive) 'UNLOCK'
            Write-Status "VERROU : SessionsPending\Exclusive = $($pend.Exclusive)" 'ERR'
        } else { Write-Status "SessionsPending\Exclusive = $($pend.Exclusive) (pas de verrou)" 'OK' }
    }

    Write-Status 'Contrôle d''intégrité des fichiers de session XML...' 'INFO'
    $xmlCheck = Test-SessionXmlIntegrity
    if ($xmlCheck.Bad.Count -gt 0) {
        & $add 'CRITIQUE' 'Sessions XML' ("{0} fichier(s) de session vide(s) ou illisible(s)." -f $xmlCheck.Bad.Count) 'UNLOCK'
        Write-Status "$($xmlCheck.Bad.Count) session(s) XML corrompue(s)" 'ERR'
    } else { Write-Status "$($xmlCheck.Checked) XML contrôlé(s), aucun corrompu (accès refusés : $($xmlCheck.Denied))" 'OK' }

    Write-Status 'Analyse des états de packages CBS et des .mum...' 'INFO'
    $pkg = Get-CbsPackageStateReport
    if ($pkg) {
        Write-Status "$($pkg.Total) package(s) CBS enregistrés" 'INFO'
        if ($pkg.Abnormal.Count -gt 0) { & $add 'ÉLEVÉ' 'Packages' ("{0} package(s) en état transitoire/incomplet." -f $pkg.Abnormal.Count) 'REBOOT' }
        if ($pkg.MissingMum.Count -gt 0) {
            $sev = 'ÉLEVÉ'; $act = 'REPAIR'
            if ($pkg.MissingMum.Count -gt 20) { $sev = 'CRITIQUE'; $act = 'INPLACE' }
            & $add $sev 'Manifestes' ("{0} package(s) Installed/Permanent sans .mum." -f $pkg.MissingMum.Count) $act
        }
    }

    Write-Status "Collecte des journaux (CBS.log, CbsPersist <= $PersistLogDays j, dism.log)..." 'INFO'
    $files = Get-ServicingLogSet -Days $PersistLogDays
    $logs = Invoke-ServicingLogAnalysis -Files $files
    foreach ($h in $Script:CriticalHResults) {
        if ($logs.HResults.ContainsKey($h)) {
            $act = 'REPAIR'
            if ($h -in @('0x800F0840', '0x800F082F')) { $act = 'UNLOCK' }
            elseif ($h -in @('0x800F081F', '0x800F0915')) { $act = 'SOURCE' }
            & $add 'ÉLEVÉ' 'Journaux' ("{0} x{1} : {2}" -f $h, $logs.HResults[$h], (Get-HResultHint $h)) $act
        }
    }
    if ($logs.Unresolved.Count -gt 0) { & $add 'CRITIQUE' 'Corruption' ("{0} élément(s) (p) sans réparation (fix)." -f $logs.Unresolved.Count) 'REPAIR' }
    if ($logs.SrCannotRepair -gt 0) { & $add 'ÉLEVÉ' 'SFC' ("{0} ligne(s) [SR] Cannot repair." -f $logs.SrCannotRepair) 'REPAIR' }
    if ($logs.SessionIds.Count -gt 0) { & $add 'CRITIQUE' 'Sessions' ("Sessions citées avec 0x800f0840/0x800f082f : {0}" -f ($logs.SessionIds -join ', ')) 'UNLOCK' }

    $health = $null
    try {
        Write-Status 'DISM CheckHealth...' 'INFO'
        $health = "$((Repair-WindowsImage -Online -CheckHealth -ErrorAction Stop).ImageHealthState)"
        $lvl = 'WARN'; if ($health -eq 'Healthy') { $lvl = 'OK' }
        Write-Status "ImageHealthState : $health" $lvl
    } catch { Write-Status "CheckHealth impossible : $($_.Exception.Message)" 'WARN' }

    if ($Deep) {
        $scanStart = Get-Date
        $r = Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/ScanHealth') -LogName 'Audit_ScanHealth.log'
        $lvl = 'WARN'; if ($r.Success) { $lvl = 'OK' }
        Write-Status "ScanHealth : $($r.Hex)" $lvl
        $post = Invoke-ServicingLogAnalysis -Files @($Script:CbsLogPath) -Since $scanStart
        foreach ($t in $post.Totals) { Write-Status $t 'INFO' }
        if ($post.Unresolved.Count -gt 0) {
            & $add 'CRITIQUE' 'Corruption' ("ScanHealth : {0} élément(s) corrompu(s) sur l'état actuel." -f $post.Unresolved.Count) 'REPAIR'
            $logs.Unresolved = @($logs.Unresolved) + @($post.Unresolved)
        }
    }
    if ($health -eq 'NonRepairable') { & $add 'CRITIQUE' 'DISM' 'Image déclarée NonRepairable.' 'INPLACE' }
    elseif ($health -eq 'Repairable') { & $add 'ÉLEVÉ' 'DISM' 'Image déclarée Repairable.' 'REPAIR' }

    $versionInfo = Get-CorruptionVersionProfile -Items $logs.Unresolved
    if (($logs.Unresolved.Count -gt 0 -or $health -eq 'Repairable') -and $Sources.Count -eq 0) {
        & $add 'ÉLEVÉ' 'Source' 'Corruption présente et aucune source locale configurée.' 'SOURCE'
    }
    if ($Sources.Count -gt 0 -and $versionInfo.MaxRevision -gt 0) {
        $best = ($Sources | Measure-Object -Property Revision -Maximum).Maximum
        if ($best -lt $versionInfo.MaxRevision) {
            & $add 'ÉLEVÉ' 'Source' ("Sources (rév. max {0}) plus anciennes que des composants corrompus (rév. {1})." -f $best, $versionInfo.MaxRevision) 'PATCHSOURCE'
        }
    }

    $ev = @()
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Level = 2; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 50 -ErrorAction Stop)
        if ($ev.Count -gt 0) { & $add 'MOYEN' 'Événements' ("{0} erreur(s) dans le journal Setup (30 j)." -f $ev.Count) '' }
    } catch { }

    $audit = [pscustomobject]@{
        Kind = 'Audit'; Date = (Get-Date); Findings = $findings.ToArray(); Plan = @(Get-RemediationPlan -Findings $findings.ToArray())
        Pending = $pend; XmlCheck = $xmlCheck; Packages = $pkg; Logs = $logs; Health = $health
        Versions = $versionInfo; SetupEvents = $ev; Files = @($files); ReportPath = $null
    }
    $audit.ReportPath = Write-AuditReport -Audit $audit
    Write-Status "Rapport : $($audit.ReportPath)" 'OK'
    return $audit
}

function Write-AuditReport {
    param($Audit)
    $a = $Audit
    $txt = Join-Path $Sync.Config.LogDir ("Audit_Global_{0}.txt" -f (Get-Date -Format 'HHmmss'))
    $r = New-Object System.Collections.Generic.List[string]
    $r.Add("=== RAPPORT D'AUDIT WINSXS / CBS - $($a.Date) ===")
    $r.Add("Serveur : $($env:COMPUTERNAME) | $($Script:OS.Caption) | $($Script:OS.EditionID) / $($Script:OS.InstallationType) | $($Script:OS.FullVersion)")
    $r.Add('Journaux analysés :'); $a.Files | ForEach-Object { $r.Add("  - $_") }
    $r.Add("`n--- CONSTATS ($($a.Findings.Count)) ---")
    $a.Findings | ForEach-Object { $r.Add(("  [{0}] [{1}] {2}  => {3}" -f $_.Severity, $_.Category, $_.Message, $_.Action)) }
    $r.Add("`n--- PLAN ---")
    $i = 1; foreach ($p in $a.Plan) { $r.Add(("  {0}. [{1}] {2}" -f $i, $p.Key, $p.Text)); $i++ }
    $r.Add("`n--- VERROUS / ATTENTES ---")
    $a.Pending.PSObject.Properties | ForEach-Object { $r.Add(("  {0} = {1}" -f $_.Name, ($_.Value -join '; '))) }
    $r.Add("`n--- SESSIONS XML CORROMPUES ($($a.XmlCheck.Bad.Count)) ---")
    $a.XmlCheck.Bad | ForEach-Object { $r.Add("  * $($_.Name) [$($_.Date)] $($_.Reason)") }
    $r.Add("`n--- SESSIONS CITÉES EN ERREUR ($($a.Logs.SessionIds.Count)) ---")
    $a.Logs.SessionIds | ForEach-Object { $r.Add("  * $_.xml") }
    $r.Add("`n--- PACKAGES KB / LCU CITÉS EN ERREUR ($($a.Logs.KbPackages.Count)) ---")
    $a.Logs.KbPackages | Sort-Object | ForEach-Object { $r.Add("  * $_") }
    if ($a.Packages) {
        $r.Add("`n--- PACKAGES EN ÉTAT ANORMAL ($($a.Packages.Abnormal.Count)) ---")
        $a.Packages.Abnormal | ForEach-Object { $r.Add("  * $($_.Package) [$($_.State) $($_.Label)]") }
        $r.Add("`n--- PACKAGES SANS .MUM ($($a.Packages.MissingMum.Count)) ---")
        $a.Packages.MissingMum | ForEach-Object { $r.Add("  * $_") }
    }
    $r.Add("`n--- ÉLÉMENTS CORROMPUS NON RÉPARÉS ($($a.Logs.Unresolved.Count)) ---")
    $a.Logs.Unresolved | Sort-Object Version, Component | ForEach-Object { $r.Add(("  * [{0}] {1}\{2} (v{3})" -f $_.Type, $_.Component, $_.File, $_.Version)) }
    $r.Add("`n--- TOTAUX ---"); $a.Logs.Totals | Select-Object -Last 20 | ForEach-Object { $r.Add("  $_") }
    $r.Add("`n--- HRESULT ---")
    $a.Logs.HResults.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { $r.Add(("  {0} x{1} {2}" -f $_.Key, $_.Value, (Get-HResultHint $_.Key))) }
    $r.Add("`n--- ÉVÉNEMENTS SETUP ---")
    $a.SetupEvents | Select-Object -First 30 | ForEach-Object { $r.Add(("  {0} ID {1} : {2}" -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' '))) }
    $r.Add("`n--- 300 DERNIÈRES LIGNES D'ERREUR ---")
    $a.Logs.ErrorLines | Select-Object -Last 300 | ForEach-Object { $r.Add($_) }
    $r | Out-File -FilePath $txt -Encoding UTF8
    $a.Findings | Export-Csv -Path (Join-Path $Sync.Config.LogDir 'Audit_Constats.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    $a.Logs.Unresolved | Export-Csv -Path (Join-Path $Sync.Config.LogDir 'Audit_Composants_Corrompus.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    return $txt
}

# ------------------------------------------------------------------------------
# Sources
# ------------------------------------------------------------------------------
function Get-ImageIndexDetails {
    param([string]$ImagePath)
    $list = New-Object System.Collections.Generic.List[object]
    $basic = @(Get-WindowsImage -ImagePath $ImagePath -ErrorAction Stop)
    foreach ($b in $basic) {
        try {
            $d = Get-WindowsImage -ImagePath $ImagePath -Index $b.ImageIndex -ErrorAction Stop
            $v = [version]$d.Version
            $rev = 0
            if ($v.Revision -gt 0) { $rev = $v.Revision } elseif ($d.SPBuild) { $rev = [int]$d.SPBuild }
            $verText = ('{0}.{1}.{2}.{3}' -f $v.Major, $v.Minor, $v.Build, $rev)
            $match = ($d.EditionId -eq $Script:OS.EditionID -and $d.InstallationType -eq $Script:OS.InstallationType -and $v.Build -eq $Script:OS.Build)
            $list.Add([pscustomobject]@{
                Index = $d.ImageIndex; Name = $d.ImageName; EditionId = $d.EditionId
                InstallationType = $d.InstallationType; Build = $v.Build; Revision = $rev
                Version = $verText; Match = $match
            })
        } catch {
            $list.Add([pscustomobject]@{ Index = $b.ImageIndex; Name = $b.ImageName; EditionId = '?'; InstallationType = '?'; Build = 0; Revision = 0; Version = '?'; Match = $false })
        }
    }
    return ,$list
}

function Get-FolderSourceVersion {
    param([string]$WindowsDir)
    $nt = Join-Path $WindowsDir 'System32\ntoskrnl.exe'
    if (-not (Test-Path -LiteralPath $nt)) { return $null }
    $fv = (Get-Item -LiteralPath $nt).VersionInfo
    $verText = ('{0}.{1}.{2}.{3}' -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart, $fv.FilePrivatePart)
    return [pscustomobject]@{ Build = $fv.FileBuildPart; Revision = $fv.FilePrivatePart; Version = $verText }
}

function New-ImageSourceObject {
    param([string]$ImagePath, $Image)
    $prefix = 'WIM'; if ($ImagePath -match '(?i)\.esd$') { $prefix = 'ESD' }
    return [pscustomobject]@{
        Type = $prefix; Path = $ImagePath; Index = $Image.Index; Revision = $Image.Revision; Version = $Image.Version
        Arg = ('/Source:"{0}:{1}:{2}"' -f $prefix, $ImagePath, $Image.Index)
    }
}

function Test-FolderSource {
    param([string]$Path)
    $winDir = $Path.TrimEnd('\')
    if (-not (Test-Path (Join-Path $winDir 'WinSxS')) -and (Test-Path (Join-Path $winDir 'Windows\WinSxS'))) { $winDir = Join-Path $winDir 'Windows' }
    if (-not (Test-Path (Join-Path $winDir 'WinSxS'))) { return [pscustomobject]@{ Ok = $false; Error = 'Pas de dossier WinSxS : ce n''est pas un répertoire Windows.' } }
    $fv = Get-FolderSourceVersion $winDir
    $rev = 0; $ver = 'inconnue'
    if ($fv) {
        if ($fv.Build -ne $Script:OS.Build) { return [pscustomobject]@{ Ok = $false; Error = "Build source $($fv.Build) <> build OS $($Script:OS.Build)." } }
        $rev = $fv.Revision; $ver = $fv.Version
    }
    return [pscustomobject]@{
        Ok = $true; Error = $null
        Source = [pscustomobject]@{ Type = 'Dossier'; Path = $winDir; Index = $null; Revision = $rev; Version = $ver; Arg = ('/Source:"{0}"' -f $winDir) }
    }
}

function Resolve-SourceMedia {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    $mounted = $null
    $imagePath = $null
    if ($item.Extension -ieq '.iso') {
        $di = Get-DiskImage -ImagePath $item.FullName -ErrorAction SilentlyContinue
        if (-not ($di -and $di.Attached)) {
            Write-Status 'Montage de l''ISO...' 'INFO'
            $di = Mount-DiskImage -ImagePath $item.FullName -PassThru -ErrorAction Stop
            $mounted = $item.FullName
        }
        $letter = ($di | Get-Volume).DriveLetter
        if (-not $letter) { throw 'Lettre de lecteur de l''ISO introuvable.' }
        foreach ($cand in @("${letter}:\sources\install.wim", "${letter}:\sources\install.esd")) { if (Test-Path $cand) { $imagePath = $cand; break } }
        if (-not $imagePath) { throw 'Ni install.wim ni install.esd dans \sources.' }
    } elseif ($item.Extension -in @('.wim', '.esd', '.WIM', '.ESD')) {
        $imagePath = $item.FullName
    } else { throw "Format non supporté : $($item.Extension)" }
    Write-Status "Lecture des index de $imagePath ..." 'INFO'
    $images = Get-ImageIndexDetails -ImagePath $imagePath
    return [pscustomobject]@{ Kind = 'Media'; ImagePath = $imagePath; Images = $images.ToArray(); MountedIso = $mounted; SetupPath = (Join-Path (Split-Path (Split-Path $imagePath)) 'setup.exe') }
}

function Get-OrderedUpdatePackages {
    param([string]$Folder)
    $all = @(Get-ChildItem -Path $Folder -Include '*.msu', '*.cab' -Recurse -File -ErrorAction SilentlyContinue)
    $kbNum = { if ($_.Name -match '(?i)kb(\d+)') { [int64]$Matches[1] } else { [int64]::MaxValue } }
    $ssu = @($all | Where-Object { $_.Name -match '(?i)ssu|servicingstack' } | Sort-Object $kbNum)
    $rest = @($all | Where-Object { $_.Name -notmatch '(?i)ssu|servicingstack' } | Sort-Object $kbNum)
    return @($ssu + $rest)
}

function New-PatchedSourceEngine {
    param($BaseSource, [string]$PackageFolder, [string]$WorkDir)
    Write-Status 'CRÉATION D''UNE SOURCE PATCHÉE' 'STEP'
    $pkgs = @(Get-OrderedUpdatePackages -Folder $PackageFolder)
    if ($pkgs.Count -eq 0) { Write-Status 'Aucun .msu/.cab trouvé.' 'ERR'; return $null }
    New-Item -Path $WorkDir -ItemType Directory -Force | Out-Null
    $wim = Join-Path $WorkDir 'repair_source.wim'
    $mount = Join-Path $WorkDir 'Mount'
    if (Test-Path $wim) { Remove-Item $wim -Force }
    New-Item -Path $mount -ItemType Directory -Force | Out-Null
    $mountedOk = $false
    try {
        Write-Status "Export de l'index $($BaseSource.Index) vers $wim ..." 'INFO'
        Export-WindowsImage -SourceImagePath $BaseSource.Path -SourceIndex $BaseSource.Index -DestinationImagePath $wim -CompressionType Max -ErrorAction Stop | Out-Null
        Write-Status "Montage de l'image dans $mount ..." 'INFO'
        Mount-WindowsImage -ImagePath $wim -Index 1 -Path $mount -ErrorAction Stop | Out-Null
        $mountedOk = $true
        foreach ($p in $pkgs) {
            $r = Invoke-Dism -Arguments @("/Image:`"$mount`"", '/Add-Package', "/PackagePath:`"$($p.FullName)`"") -LogName ("PatchSource_{0}.log" -f $p.BaseName)
            if ($r.Success) { Write-Status "$($p.Name) appliqué." 'OK' } else { Write-Status "$($p.Name) : échec $($r.Hex) $($r.Hint)" 'WARN' }
        }
        $winDir = Join-Path $mount 'Windows'
        $fv = Get-FolderSourceVersion $winDir
        $rev = 0; $ver = 'inconnue'
        if ($fv) { $rev = $fv.Revision; $ver = $fv.Version }
        Write-Status "Source patchée prête (version estimée $ver)." 'OK'
        return [pscustomobject]@{
            Kind = 'Patched'; MountDir = $mount
            Source = [pscustomobject]@{ Type = 'Patchée'; Path = $winDir; Index = $null; Revision = $rev; Version = $ver; Arg = ('/Source:"{0}"' -f $winDir) }
        }
    } catch {
        Write-Status "Échec : $($_.Exception.Message)" 'ERR'
        if ($mountedOk) { return [pscustomobject]@{ Kind = 'Patched'; MountDir = $mount; Source = $null } }
        return $null
    }
}

# ------------------------------------------------------------------------------
# Réparation
# ------------------------------------------------------------------------------
function Invoke-RepairEngine {
    param([object[]]$Sources = @(), [bool]$AllowWU = $false, [bool]$ScanHealth = $false, [bool]$RunSfc = $true, [bool]$Cleanup = $true)
    Write-Status 'RÉPARATION PROFONDE DU MAGASIN DE COMPOSANTS' 'STEP'
    $summary = [ordered]@{}
    $reco = New-Object System.Collections.Generic.List[string]

    Write-Status 'PHASE 1/5 : CheckHealth' 'STEP'
    $summary['CheckHealth'] = (Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/CheckHealth') -LogName 'Repair_1_CheckHealth.log').Hex

    if ($ScanHealth) {
        Write-Status 'PHASE 2/5 : ScanHealth' 'STEP'
        $summary['ScanHealth'] = (Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/ScanHealth') -LogName 'Repair_2_ScanHealth.log').Hex
    } else { $summary['ScanHealth'] = 'ignoré' }

    Write-Status 'PHASE 3/5 : RestoreHealth' 'STEP'
    $a = @('/Online', '/Cleanup-Image', '/RestoreHealth')
    if ($Sources.Count -gt 0) {
        foreach ($s in $Sources) { $a += $s.Arg }
        if (-not $AllowWU) { $a += '/LimitAccess' }
    } else { Write-Status 'Aucune source locale : Windows Update / stratégie configurée.' 'WARN' }
    $restoreStart = Get-Date
    $r3 = Invoke-Dism -Arguments $a -LogName 'Repair_3_RestoreHealth.log'
    $summary['RestoreHealth'] = ("{0} {1}" -f $r3.Hex, $r3.Hint).Trim()
    if ($r3.Success) { Write-Status "RestoreHealth terminé ($($r3.Hex))." 'OK' } else { Write-Status "RestoreHealth en échec : $($r3.Hex) $($r3.Hint)" 'ERR' }

    $post = Invoke-ServicingLogAnalysis -Files @($Script:CbsLogPath) -Since $restoreStart
    foreach ($t in $post.Totals) { Write-Status $t 'INFO' }
    $lvl = 'OK'; if ($post.Unresolved.Count -gt 0) { $lvl = 'WARN' }
    Write-Status ("Réparés (fix) : {0} | non réparés : {1}" -f $post.Fixed.Count, $post.Unresolved.Count) $lvl
    $summary['Éléments réparés'] = $post.Fixed.Count
    $summary['Non réparés'] = $post.Unresolved.Count
    if ($post.Unresolved.Count -gt 0) {
        $prof = Get-CorruptionVersionProfile -Items $post.Unresolved
        $csv = Join-Path $Sync.Config.LogDir 'Repair_Elements_Non_Repares.csv'
        $post.Unresolved | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        $prof.Groups.GetEnumerator() | Sort-Object Name | ForEach-Object { Write-Status ("   version {0} : {1} élément(s)" -f $_.Key, $_.Value) 'WARN' }
        $reco.Add("Liste complète des éléments non réparés : $csv")
        $bestSrc = 0
        if ($Sources.Count -gt 0) { $bestSrc = ($Sources | Measure-Object -Property Revision -Maximum).Maximum }
        if ($Sources.Count -eq 0) { $reco.Add('Configurez une source locale de même build/édition (onglet Sources).') }
        elseif ($prof.MaxRevision -gt $bestSrc) { $reco.Add(("Composants manquants (rév. {0}) plus récents que les sources (rév. {1}) : créez une source patchée." -f $prof.MaxRevision, $bestSrc)) }
        else { $reco.Add('Vérifiez l''édition (Core/Desktop) de la source ou ajoutez \\SERVEUR_SAIN\C$\Windows de même build/UBR ; sinon réparation sur place.') }
    }

    if ($RunSfc) {
        Write-Status 'PHASE 4/5 : SFC /SCANNOW' 'STEP'
        $sfcStart = Get-Date
        $code = Invoke-ExternalTool -FilePath (Join-Path $env:SystemRoot 'System32\sfc.exe') -Arguments '/scannow' -Encoding ([System.Text.Encoding]::Unicode)
        $sfcLines = Get-LogMatches -Path $Script:CbsLogPath -Since $sfcStart -Patterns @('\[SR\] Cannot repair', '\[SR\] Repairing corrupted file')
        $cannot = @($sfcLines | Where-Object { $_ -match 'Cannot repair' })
        $repaired = @($sfcLines | Where-Object { $_ -match 'Repairing corrupted file' })
        $summary['SFC'] = "code $code, réparés=$($repaired.Count), non réparables=$($cannot.Count)"
        if ($cannot.Count -gt 0) {
            Write-Status "$($cannot.Count) fichier(s) non réparables par SFC :" 'ERR'
            $cannot | Select-Object -First 25 | ForEach-Object { Write-Status "  -> $_" 'ERR' }
        } else { Write-Status "SFC : aucun fichier non réparable ($($repaired.Count) réparé(s))." 'OK' }
    } else { $summary['SFC'] = 'ignoré' }

    if ($Cleanup -and $r3.Success -and $post.Unresolved.Count -eq 0) {
        Write-Status 'PHASE 5/5 : StartComponentCleanup' 'STEP'
        $summary['Cleanup'] = (Invoke-Dism -Arguments @('/Online', '/Cleanup-Image', '/StartComponentCleanup') -LogName 'Repair_5_Cleanup.log').Hex
    } elseif ($Cleanup) {
        Write-Status 'Nettoyage ignoré : magasin non sain (ne jamais purger un magasin corrompu).' 'WARN'
        $summary['Cleanup'] = 'ignoré (magasin non sain)'
    } else { $summary['Cleanup'] = 'non demandé' }

    return [pscustomobject]@{ Kind = 'Repair'; Summary = $summary; Recommendations = @($reco); Reboot = $r3.Reboot; Success = ($r3.Success -and $post.Unresolved.Count -eq 0) }
}

function Reset-CachesEngine {
    Write-Status 'RÉINITIALISATION DES SERVICES ET CACHES WINDOWS UPDATE' 'STEP'
    $names = @('wuauserv', 'bits', 'cryptsvc', 'TrustedInstaller')
    $saved = @($names | ForEach-Object { Get-ServiceStartConfig $_ } | Where-Object { $_ })
    $saved | Export-Clixml -Path (Join-Path $Sync.Config.LogDir 'Services_Config_Avant.xml')
    foreach ($s in $saved) {
        Write-Status "Arrêt de $($s.Name)..." 'INFO'
        Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
        try { (Get-Service $s.Name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) } catch { Write-Status "$($s.Name) non arrêté dans le délai." 'WARN' }
    }
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    foreach ($d in @("$env:SystemRoot\SoftwareDistribution", "$env:SystemRoot\System32\catroot2")) {
        if (-not (Test-Path $d)) { continue }
        $newName = "{0}.bak_{1}" -f (Split-Path $d -Leaf), $ts
        try { Rename-Item -Path $d -NewName $newName -ErrorAction Stop; Write-Status "$d renommé en $newName" 'OK' }
        catch { Write-Status "Impossible de renommer $d : $($_.Exception.Message)" 'ERR' }
    }
    foreach ($s in $saved) {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        if ($null -ne $s.Start) { Set-ItemProperty -Path $k -Name Start -Value $s.Start -Type DWord -ErrorAction SilentlyContinue }
        if ($null -ne $s.DelayedAutostart) { Set-ItemProperty -Path $k -Name DelayedAutostart -Value $s.DelayedAutostart -Type DWord -ErrorAction SilentlyContinue }
        if ($s.WasRunning -or $s.Name -eq 'cryptsvc') { Start-Service -Name $s.Name -ErrorAction SilentlyContinue }
        Write-Status "$($s.Name) : Start=$($s.Start), état=$((Get-Service $s.Name -ErrorAction SilentlyContinue).Status)" 'OK'
    }
    return [pscustomobject]@{ Kind = 'Reset' }
}

# ------------------------------------------------------------------------------
# Verrou CBS & sessions
# ------------------------------------------------------------------------------
function Get-CandidateBadSessions {
    param([string[]]$KnownIds = @())
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $origin = @{}
    foreach ($id in $KnownIds) {
        if (-not $id.Trim()) { continue }
        $n = ($id.Trim() -replace '\.xml$', '') + '.xml'
        if ($set.Add($n)) { $origin[$n] = 'Liste connue' }
    }
    Write-Status 'Recherche des sessions citées avec 0x800f0840 / 0x800f082f...' 'INFO'
    $rxSess = [regex]'\b(\d{8}_\d{6,10})\b'
    foreach ($f in (Get-ServicingLogSet -Days $Sync.Config.PersistLogDays -CbsOnly)) {
        foreach ($l in (Get-LogMatches -Path $f -Patterns @('0x800f0840', '0x800f082f', 'SESSION_CORRUPT', 'EXCLUSIVE_WOULD_MERGE'))) {
            foreach ($m in $rxSess.Matches($l)) {
                $n = $m.Groups[1].Value + '.xml'
                if ($set.Add($n)) { $origin[$n] = "Journal $(Split-Path $f -Leaf)" }
            }
        }
    }
    Write-Status 'Contrôle d''intégrité des XML de session...' 'INFO'
    foreach ($b in (Test-SessionXmlIntegrity).Bad) { if ($set.Add($b.Name)) { $origin[$b.Name] = $b.Reason } }
    $items = foreach ($n in $set) {
        [pscustomobject]@{ Name = $n; Present = (Test-Path -LiteralPath (Join-Path $Script:SessionsDir $n)); Origin = $origin[$n] }
    }
    Write-Status "$(@($items).Count) session(s) candidate(s)." 'OK'
    return [pscustomobject]@{ Kind = 'Sessions'; Items = @($items) }
}

function Invoke-UnlockEngine {
    param([string[]]$SessionNames = @(), [bool]$ForceIfTiRunning = $false)
    Write-Status 'LEVÉE DU VERROU CBS (SessionsPending) & QUARANTAINE' 'STEP'
    $qRoot = $Sync.Config.QuarantineRoot
    $badDir = Join-Path $qRoot 'BadSessions'
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    New-Item -Path $qRoot -ItemType Directory -Force | Out-Null
    New-Item -Path $badDir -ItemType Directory -Force | Out-Null
    $res = [pscustomobject]@{ Kind = 'Unlock'; ExclusiveOk = $false; Moved = 0; Failed = 0; RegBackup = $null; AclBackup = $null; Aborted = $false }

    Write-Status '1. Arrêt de TrustedInstaller...' 'INFO'
    Stop-Service -Name TrustedInstaller -Force -ErrorAction SilentlyContinue
    try { (Get-Service TrustedInstaller).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) } catch { }
    $ti = "$((Get-Service TrustedInstaller -ErrorAction SilentlyContinue).Status)"
    if ($ti -ne 'Stopped') {
        Write-Status "TrustedInstaller est '$ti' (TiWorker actif ?)." 'WARN'
        if (-not $ForceIfTiRunning) { Write-Status 'Abandon par sécurité (option « Forcer » non cochée).' 'ERR'; $res.Aborted = $true; return $res }
    } else { Write-Status 'TrustedInstaller arrêté.' 'OK' }

    $regFixed = Join-Path $qRoot 'SessionsPending.reg'
    $regStamped = Join-Path $qRoot "SessionsPending_$ts.reg"
    $aclBackup = Join-Path $qRoot "SessionsPending_ACL_$ts.clixml"
    Write-Status "2. reg export vers $regFixed ..." 'INFO'
    & reg.exe export ('HKLM\' + $Script:SpSubKey) $regFixed /y 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Status "Échec de reg export (code $LASTEXITCODE). Abandon." 'ERR'; $res.Aborted = $true; return $res }
    Copy-Item -LiteralPath $regFixed -Destination $regStamped -Force
    $n = Backup-RegistryKeySecurity -SubKeyPath $Script:SpSubKey -OutFile $aclBackup
    $res.RegBackup = $regFixed; $res.AclBackup = $aclBackup
    Write-Status "Sauvegardes : $regFixed, $regStamped, ACL ($n clé(s))" 'OK'

    $psRegPath = "$($Script:CbsRoot)\SessionsPending"
    if (Test-Path $psRegPath) {
        try {
            Write-Status '3. Propriétaire -> Administrateurs (sous-clés incluses) + Contrôle total...' 'INFO'
            $cnt = Grant-RegistryKeyFullControl -SubKeyPath $Script:SpSubKey
            Write-Status "$cnt clé(s) traitée(s)." 'OK'
            $current = (Get-ItemProperty -Path $psRegPath -Name Exclusive -ErrorAction SilentlyContinue).Exclusive
            Write-Status "4. Exclusive actuel : $current" 'INFO'
            Set-ItemProperty -Path $psRegPath -Name Exclusive -Value 0 -Type DWord -Force -ErrorAction Stop
            $verify = (Get-ItemProperty -Path $psRegPath -Name Exclusive -ErrorAction Stop).Exclusive
            if ([int64]$verify -eq 0) { Write-Status 'VÉRIFICATION : Exclusive = 0x00000000 (0).' 'OK'; $res.ExclusiveOk = $true }
            else { Write-Status "Exclusive vaut toujours $verify." 'ERR' }
        } catch { Write-Status "Erreur sur SessionsPending : $($_.Exception.Message)" 'ERR' }
    } else { Write-Status 'Clé SessionsPending absente.' 'WARN' }

    Write-Status '5. Quarantaine des sessions sélectionnées...' 'INFO'
    $moved = New-Object System.Collections.Generic.List[object]
    foreach ($name in $SessionNames) {
        $src = Join-Path $Script:SessionsDir $name
        if (-not (Test-Path -LiteralPath $src)) { Write-Status "   Absent : $name" 'INFO'; continue }
        & takeown.exe /f $src /a 2>&1 | Out-Null
        & icacls.exe $src /grant '*S-1-5-32-544:F' 2>&1 | Out-Null
        try { Move-Item -LiteralPath $src -Destination $badDir -Force -ErrorAction Stop } catch { Write-Status "   Déplacement impossible : $($_.Exception.Message)" 'ERR' }
        if (-not (Test-Path -LiteralPath $src) -and (Test-Path -LiteralPath (Join-Path $badDir $name))) {
            Write-Status "   [VÉRIFIÉ] $name -> $badDir" 'OK'
            $moved.Add([pscustomobject]@{ Name = $name; OriginalPath = $src; Date = (Get-Date) })
        } else { Write-Status "   [ÉCHEC] $name" 'ERR'; $res.Failed++ }
    }
    if ($moved.Count -gt 0) {
        $manifest = Join-Path $badDir "Manifest_$ts.csv"
        $moved | Export-Csv -Path $manifest -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        Write-Status "Manifeste de restauration : $manifest" 'OK'
    }
    $res.Moved = $moved.Count
    Write-Status 'Étapes suivantes : redémarrer, installer SSU puis LCU, puis « Contrôle post-redémarrage ».' 'WARN'
    return $res
}

function Test-PostUnlockEngine {
    Write-Status 'CONTRÔLE POST-DÉBLOCAGE' 'STEP'
    $boot = $Script:OS.LastBoot
    $lines = Get-LogMatches -Path $Script:CbsLogPath -Since $boot -Patterns @('0x800f0840', '0x800f082f', 'SESSION_CORRUPT', 'EXCLUSIVE_WOULD_MERGE')
    if ($lines.Count -eq 0) { Write-Status "Aucune occurrence de 0x800f0840 / 0x800f082f depuis le démarrage ($boot)." 'OK' }
    else { Write-Status "$($lines.Count) occurrence(s) depuis le démarrage :" 'ERR'; $lines | Select-Object -Last 10 | ForEach-Object { Write-Status "  $_" 'ERR' } }
    $excl = (Get-PendingState).Exclusive
    $lvl = 'ERR'; if ($null -eq $excl -or [int64]$excl -eq 0) { $lvl = 'OK' }
    Write-Status "SessionsPending\Exclusive = $excl" $lvl
    return [pscustomobject]@{ Kind = 'PostCheck'; Occurrences = $lines.Count; Exclusive = $excl }
}

function Undo-UnlockEngine {
    param([bool]$ReimportReg, [bool]$RestoreSessions, [bool]$RestoreAcl)
    Write-Status 'ANNULATION DU DÉBLOCAGE' 'STEP'
    $qRoot = $Sync.Config.QuarantineRoot
    $badDir = Join-Path $qRoot 'BadSessions'
    Stop-Service TrustedInstaller -Force -ErrorAction SilentlyContinue
    if ($ReimportReg) {
        $reg = Get-ChildItem -Path $qRoot -Filter 'SessionsPending_*.reg' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($reg) { & reg.exe import $reg.FullName 2>&1 | Out-Null; $lvl = 'ERR'; if ($LASTEXITCODE -eq 0) { $lvl = 'OK' }; Write-Status "reg import $($reg.Name) : code $LASTEXITCODE" $lvl }
        else { Write-Status 'Aucune sauvegarde .reg trouvée.' 'WARN' }
    }
    if ($RestoreSessions) {
        $man = Get-ChildItem -Path $badDir -Filter 'Manifest_*.csv' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($man) {
            foreach ($m in (Import-Csv -Path $man.FullName -Delimiter ';')) {
                $q = Join-Path $badDir $m.Name
                if (Test-Path -LiteralPath $q) {
                    try { Move-Item -LiteralPath $q -Destination $m.OriginalPath -ErrorAction Stop; Write-Status "Restauré : $($m.Name)" 'OK' }
                    catch { Write-Status "Échec : $($m.Name) ($($_.Exception.Message))" 'ERR' }
                }
            }
        } else { Write-Status 'Aucun manifeste trouvé.' 'WARN' }
    }
    if ($RestoreAcl) { [void](Restore-OwnershipEngine) }
    return [pscustomobject]@{ Kind = 'Undo' }
}

function Restore-OwnershipEngine {
    $qRoot = $Sync.Config.QuarantineRoot
    $acl = Get-ChildItem -Path $qRoot -Filter 'SessionsPending_ACL_*.clixml' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $acl) { Write-Status 'Aucune sauvegarde d''ACL trouvée.' 'WARN'; return [pscustomobject]@{ Kind = 'Acl'; Ok = $false } }
    Stop-Service TrustedInstaller -Force -ErrorAction SilentlyContinue
    Write-Status "Restauration des ACL d'origine depuis $($acl.Name)..." 'INFO'
    $ok = Restore-RegistryKeySecurity -BackupFile $acl.FullName
    return [pscustomobject]@{ Kind = 'Acl'; Ok = $ok }
}

# ------------------------------------------------------------------------------
# Packages
# ------------------------------------------------------------------------------
function Get-NonStandardPackagesEngine {
    Write-Status 'Lecture des packages (Get-WindowsPackage -Online)...' 'INFO'
    $pk = @(Get-WindowsPackage -Online -ErrorAction Stop | Where-Object { "$($_.PackageState)" -notin @('Installed', 'Superseded', 'Permanent') } |
        ForEach-Object { [pscustomobject]@{ PackageName = $_.PackageName; PackageState = "$($_.PackageState)"; ReleaseType = "$($_.ReleaseType)"; InstallTime = "$($_.InstallTime)" } })
    Write-Status "$($pk.Count) package(s) en état non standard." 'OK'
    return [pscustomobject]@{ Kind = 'Packages'; Items = $pk }
}

function Remove-PackageEngine {
    param([string[]]$Names)
    foreach ($n in $Names) {
        $r = Invoke-Dism -Arguments @('/Online', '/Remove-Package', "/PackageName:$n", '/NoRestart') -LogName 'Remove_Package.log'
        $lvl = 'ERR'; if ($r.Success) { $lvl = 'OK' }
        Write-Status "$n : $($r.Hex) $($r.Hint)" $lvl
    }
    return [pscustomobject]@{ Kind = 'Remove' }
}

function Install-UpdatePackagesEngine {
    param([string]$Folder, [bool]$IgnoreCheck = $false)
    Write-Status 'INSTALLATION DES PACKAGES SSU / LCU' 'STEP'
    $reboot = $false
    foreach ($f in (Get-OrderedUpdatePackages -Folder $Folder)) {
        $a = @('/Online', '/Add-Package', "/PackagePath:`"$($f.FullName)`"", '/NoRestart')
        if ($IgnoreCheck) { $a += '/IgnoreCheck' }
        $r = Invoke-Dism -Arguments $a -LogName ("Add_{0}.log" -f $f.BaseName)
        $lvl = 'ERR'; if ($r.Success) { $lvl = 'OK' }
        Write-Status "$($f.Name) : $($r.Hex) $($r.Hint)" $lvl
        if ($r.Reboot) { $reboot = $true }
        if ($r.Reboot -and $f.Name -match '(?i)ssu|servicingstack') { Write-Status 'Le SSU demande un redémarrage : redémarrez avant la LCU.' 'WARN'; break }
    }
    return [pscustomobject]@{ Kind = 'Install'; Reboot = $reboot }
}

function Rename-PendingXmlEngine {
    $qRoot = $Sync.Config.QuarantineRoot
    if (-not (Test-Path -LiteralPath $Script:PendingXml)) { Write-Status 'Aucun pending.xml.' 'INFO'; return [pscustomobject]@{ Kind = 'Pending'; Ok = $false } }
    New-Item -Path $qRoot -ItemType Directory -Force | Out-Null
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $bak = Join-Path $qRoot "pending.xml.bak_$ts"
    & takeown.exe /f $Script:PendingXml /a 2>&1 | Out-Null
    & icacls.exe $Script:PendingXml /grant '*S-1-5-32-544:F' 2>&1 | Out-Null
    Copy-Item -LiteralPath $Script:PendingXml -Destination $bak -Force
    try {
        Rename-Item -LiteralPath $Script:PendingXml -NewName "pending.xml.old_$ts" -ErrorAction Stop
        Write-Status "pending.xml renommé (copie : $bak). Redémarrez." 'OK'
        return [pscustomobject]@{ Kind = 'Pending'; Ok = $true }
    } catch { Write-Status "Échec : $($_.Exception.Message)" 'ERR'; return [pscustomobject]@{ Kind = 'Pending'; Ok = $false } }
}

# ------------------------------------------------------------------------------
# Réparation sur place
# ------------------------------------------------------------------------------
function Test-InPlaceMediaEngine {
    param([string]$Path)
    $mounted = $null
    $setup = $null
    if ($Path -match '(?i)\.iso$') {
        $media = Resolve-SourceMedia -Path $Path
        $mounted = $media.MountedIso
        $setup = $media.SetupPath
        $images = $media.Images
    } else {
        $setup = $Path
        $root = Split-Path $setup
        $img = Join-Path $root 'sources\install.wim'
        if (-not (Test-Path $img)) { $img = Join-Path $root 'sources\install.esd' }
        if (-not (Test-Path $img)) { throw 'install.wim / install.esd introuvable à côté de setup.exe.' }
        $images = Get-ImageIndexDetails -ImagePath $img
    }
    $match = $images | Where-Object { $_.Match } | Select-Object -First 1
    if ($match) { Write-Status "Média compatible : index $($match.Index) $($match.Name) ($($match.Version))" 'OK' }
    else { Write-Status 'Aucun index de même build / édition / mode sur ce média.' 'ERR' }
    return [pscustomobject]@{ Kind = 'InPlaceMedia'; SetupPath = $setup; Compatible = [bool]$match; Match = $match; MountedIso = $mounted }
}

function Invoke-CompatScanEngine {
    param([string]$SetupPath)
    Write-Status 'ANALYSE DE COMPATIBILITÉ (setup.exe /compat scanonly)' 'STEP'
    $p = Start-Process -FilePath $SetupPath -ArgumentList '/auto upgrade /quiet /noreboot /dynamicupdate disable /eula accept /compat scanonly' -Wait -PassThru
    $hex = Format-HResult $p.ExitCode
    $lvl = 'WARN'; if ($hex -eq '0xC1900210') { $lvl = 'OK' }
    Write-Status "Code de sortie : $hex $(Get-HResultHint $hex)" $lvl
    Write-Status 'Détails : C:\$WINDOWS.~BT\Sources\Panther (CompatData*.xml, setupact.log).' 'INFO'
    return [pscustomobject]@{ Kind = 'Compat'; Hex = $hex }
}
'@

# Chargement du moteur dans le thread de l'interface (fonctions rapides : état, dossiers...)
. ([scriptblock]::Create($Script:EngineText))

# ==============================================================================
# ÉTAT DE L'INTERFACE
# ==============================================================================
$Script:Sources          = New-Object System.Collections.Generic.List[object]
$Script:MountedIsos      = New-Object System.Collections.Generic.List[string]
$Script:MountedImageDirs = New-Object System.Collections.Generic.List[string]
$Script:LastAudit        = $null
$Script:CurrentTask      = $null
$Script:BusyControls     = New-Object System.Collections.Generic.List[object]

# ==============================================================================
# FONCTIONS UTILITAIRES UI
# ==============================================================================
function New-Btn {
    param([string]$Text, [int]$Width = 190, [switch]$Busy)
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text; $b.Width = $Width; $b.Height = 32
    $b.Margin = New-Object System.Windows.Forms.Padding(4)
    if ($Busy) { $Script:BusyControls.Add($b) }
    return $b
}

function New-Flow {
    $f = New-Object System.Windows.Forms.FlowLayoutPanel
    $f.Dock = 'Top'; $f.AutoSize = $true; $f.WrapContents = $true
    $f.Padding = New-Object System.Windows.Forms.Padding(4)
    return $f
}

function New-Label {
    param([string]$Text, [switch]$Wrap)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text; $l.AutoSize = $true
    $l.Margin = New-Object System.Windows.Forms.Padding(6, 10, 6, 4)
    if ($Wrap) { $l.MaximumSize = New-Object System.Drawing.Size(1100, 0) }
    return $l
}

function New-Grid {
    param([switch]$Editable)
    $g = New-Object System.Windows.Forms.DataGridView
    $g.Dock = 'Fill'
    $g.AllowUserToAddRows = $false; $g.AllowUserToDeleteRows = $false
    $g.ReadOnly = -not $Editable
    $g.SelectionMode = 'FullRowSelect'
    $g.AutoSizeColumnsMode = 'Fill'
    $g.RowHeadersVisible = $false
    $g.BackgroundColor = [System.Drawing.SystemColors]::Window
    if ($Editable) {
        $g.Add_CurrentCellDirtyStateChanged({ param($s, $e) if ($s.IsCurrentCellDirty) { [void]$s.CommitEdit('CurrentCellChange') } })
    }
    return $g
}

function ConvertTo-DataTable {
    param([object[]]$Items, [string[]]$Columns, [hashtable]$Headers = @{}, [string]$CheckColumn)
    $dt = New-Object System.Data.DataTable
    if ($CheckColumn) { [void]$dt.Columns.Add($CheckColumn, [bool]) }
    foreach ($c in $Columns) {
        $h = $c; if ($Headers.ContainsKey($c)) { $h = $Headers[$c] }
        $col = $dt.Columns.Add($h, [string])
        if ($CheckColumn) { $col.ReadOnly = $true }
    }
    foreach ($i in $Items) {
        $row = $dt.NewRow()
        foreach ($c in $Columns) {
            $h = $c; if ($Headers.ContainsKey($c)) { $h = $Headers[$c] }
            $row[$h] = "$($i.$c)"
        }
        $dt.Rows.Add($row)
    }
    return ,$dt
}

function Show-Msg {
    param([string]$Text, [string]$Title = 'WinSxS Repair', [string]$Buttons = 'OK', [string]$Icon = 'Information')
    return [System.Windows.Forms.MessageBox]::Show($Script:Form, $Text, $Title,
        [System.Windows.Forms.MessageBoxButtons]::$Buttons, [System.Windows.Forms.MessageBoxIcon]::$Icon)
}

function Confirm-Ui {
    param([string]$Text, [string]$Icon = 'Question')
    return ((Show-Msg -Text $Text -Buttons 'YesNo' -Icon $Icon) -eq [System.Windows.Forms.DialogResult]::Yes)
}

function Show-StrongConfirm {
    param([string]$Text)
    $f = New-Object System.Windows.Forms.Form
    $f.Text = 'Confirmation renforcée'; $f.StartPosition = 'CenterParent'
    $f.FormBorderStyle = 'FixedDialog'; $f.MinimizeBox = $false; $f.MaximizeBox = $false
    $f.ClientSize = New-Object System.Drawing.Size(520, 230)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = "$Text`r`n`r`nTapez OUI (en majuscules) pour confirmer :"
    $l.SetBounds(12, 12, 496, 120); $l.ForeColor = [System.Drawing.Color]::DarkRed
    $t = New-Object System.Windows.Forms.TextBox; $t.SetBounds(12, 140, 200, 24)
    $ok = New-Object System.Windows.Forms.Button; $ok.Text = 'Confirmer'; $ok.SetBounds(300, 185, 100, 30); $ok.DialogResult = 'OK'
    $ca = New-Object System.Windows.Forms.Button; $ca.Text = 'Annuler'; $ca.SetBounds(408, 185, 100, 30); $ca.DialogResult = 'Cancel'
    $f.Controls.AddRange(@($l, $t, $ok, $ca)); $f.AcceptButton = $ok; $f.CancelButton = $ca
    $r = $f.ShowDialog($Script:Form)
    $val = $t.Text
    $f.Dispose()
    return ($r -eq 'OK' -and $val -ceq 'OUI')
}

function Select-ImageIndexDialog {
    param([object[]]$Images, [string]$ImagePath)
    $f = New-Object System.Windows.Forms.Form
    $f.Text = "Choix de l'index - $ImagePath"; $f.StartPosition = 'CenterParent'
    $f.ClientSize = New-Object System.Drawing.Size(860, 380)
    $info = New-Label ("Serveur : {0} / {1} / build {2} (UBR {3}). La ligne correspondante est présélectionnée." -f $Script:OS.EditionID, $Script:OS.InstallationType, $Script:OS.Build, $Script:OS.UBR)
    $info.Dock = 'Top'
    $g = New-Grid
    $g.MultiSelect = $false
    $g.DataSource = ConvertTo-DataTable -Items $Images -Columns @('Index', 'Name', 'EditionId', 'InstallationType', 'Version', 'Match') -Headers @{ Name = 'Nom'; EditionId = 'Édition'; InstallationType = 'Type'; Match = 'Correspond' }
    $pnl = New-Object System.Windows.Forms.FlowLayoutPanel; $pnl.Dock = 'Bottom'; $pnl.FlowDirection = 'RightToLeft'; $pnl.Height = 44
    $ca = New-Btn 'Annuler' 110; $ca.DialogResult = 'Cancel'
    $ok = New-Btn 'Utiliser cet index' 160; $ok.DialogResult = 'OK'
    $pnl.Controls.AddRange(@($ca, $ok))
    $f.Controls.Add($g); $f.Controls.Add($info); $f.Controls.Add($pnl)
    $f.AcceptButton = $ok; $f.CancelButton = $ca
    $f.Add_Shown({
        for ($i = 0; $i -lt $g.Rows.Count; $i++) {
            if ("$($g.Rows[$i].Cells['Correspond'].Value)" -eq 'True') {
                $g.ClearSelection(); $g.Rows[$i].Selected = $true; $g.CurrentCell = $g.Rows[$i].Cells[0]
                $g.Rows[$i].DefaultCellStyle.BackColor = [System.Drawing.Color]::Honeydew
                break
            }
        }
    })
    $chosen = $null
    if ($f.ShowDialog($Script:Form) -eq 'OK' -and $g.SelectedRows.Count -gt 0) {
        $idx = [int]$g.SelectedRows[0].Cells['Index'].Value
        $chosen = $Images | Where-Object { $_.Index -eq $idx } | Select-Object -First 1
    }
    $f.Dispose()
    return $chosen
}

function Select-Folder {
    param([string]$Description, [string]$Initial = '')
    $d = New-Object System.Windows.Forms.FolderBrowserDialog
    $d.Description = $Description; $d.ShowNewFolderButton = $true
    if ($Initial -and (Test-Path $Initial)) { $d.SelectedPath = $Initial }
    if ($d.ShowDialog($Script:Form) -eq 'OK') { return $d.SelectedPath }
    return $null
}

function Select-File {
    param([string]$Filter, [string]$Title)
    $d = New-Object System.Windows.Forms.OpenFileDialog
    $d.Filter = $Filter; $d.Title = $Title; $d.Multiselect = $false
    if ($d.ShowDialog($Script:Form) -eq 'OK') { return $d.FileName }
    return $null
}

function Add-LogLine {
    param([string]$Time, [string]$Level, [string]$Text)
    $color = switch ($Level) {
        'OK'   { [System.Drawing.Color]::LightGreen }
        'WARN' { [System.Drawing.Color]::Gold }
        'ERR'  { [System.Drawing.Color]::Tomato }
        'STEP' { [System.Drawing.Color]::Violet }
        'TOOL' { [System.Drawing.Color]::Silver }
        default { [System.Drawing.Color]::LightSkyBlue }
    }
    $rtb = $Script:LogBox
    if ($rtb.TextLength -gt 1500000) { $rtb.Select(0, 500000); $rtb.SelectedText = '' }
    $rtb.SelectionStart = $rtb.TextLength
    $rtb.SelectionLength = 0
    $rtb.SelectionColor = $color
    $prefix = "[$Time] [$Level] "
    if ($Level -eq 'STEP') { $prefix = "`r`n[$Time] ==== " }
    $rtb.AppendText("$prefix$Text`r`n")
    $rtb.SelectionStart = $rtb.TextLength
    $rtb.ScrollToCaret()
}

function Set-Busy {
    param([bool]$Busy, [string]$Name = '')
    foreach ($c in $Script:BusyControls) { $c.Enabled = -not $Busy }
    if ($Busy) {
        $Script:StatusLabel.Text = "Tâche en cours : $Name ..."
        $Script:Progress.Style = 'Marquee'
        $Script:Form.Cursor = [System.Windows.Forms.Cursors]::AppStarting
    } else {
        $Script:StatusLabel.Text = 'Prêt.'
        $Script:Progress.Style = 'Blocks'; $Script:Progress.Value = 0
        $Script:Form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
}

# ==============================================================================
# EXÉCUTION DES TÂCHES EN ARRIÈRE-PLAN
# ==============================================================================
function Start-EngineTask {
    param([string]$Name, [scriptblock]$Task, [hashtable]$Arguments = @{}, [scriptblock]$OnComplete)
    if ($Script:CurrentTask) { [void](Show-Msg "Une tâche est déjà en cours : $($Script:CurrentTask.Name)." -Icon 'Warning'); return }
    $Script:Sync.Result = $null
    $Script:Sync.Percent = -1
    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = 'STA'
    $rs.ThreadOptions = 'ReuseThread'
    $rs.Open()
    $rs.SessionStateProxy.SetVariable('Sync', $Script:Sync)
    $rs.SessionStateProxy.SetVariable('TaskArgs', $Arguments)
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    $code = $Script:EngineText + "`r`n" + @'
try {
    $Sync.Result = & ([scriptblock]::Create($TaskArgs.__Task))
} catch {
    Write-Status ("Erreur dans la tâche : " + $_.Exception.Message) 'ERR'
}
'@
    $Arguments['__Task'] = $Task.ToString()
    [void]$ps.AddScript($code)
    $handle = $ps.BeginInvoke()
    $Script:CurrentTask = @{ Name = $Name; PS = $ps; RS = $rs; Handle = $handle; OnComplete = $OnComplete; Start = Get-Date }
    Set-Busy $true $Name
}

function Get-TaskResult {
    param($Raw, [string]$Kind)
    $c = @($Raw) | Where-Object { $_ -and $_.PSObject.Properties['Kind'] -and $_.Kind -eq $Kind } | Select-Object -Last 1
    return $c
}

function Invoke-TimerTick {
    $msg = $null; $n = 0
    while ($n -lt 400 -and $Script:Sync.Queue.TryDequeue([ref]$msg)) { Add-LogLine $msg.Time $msg.Level $msg.Message; $n++ }
    if ($Script:CurrentTask) {
        $pct = $Script:Sync.Percent
        if ($pct -ge 0) {
            if ($Script:Progress.Style -ne 'Blocks') { $Script:Progress.Style = 'Blocks' }
            $Script:Progress.Value = [math]::Min(100, [int]$pct)
        } elseif ($Script:Progress.Style -ne 'Marquee') { $Script:Progress.Style = 'Marquee' }
        $el = (Get-Date) - $Script:CurrentTask.Start
        $Script:StatusLabel.Text = ("Tâche en cours : {0} ({1:hh\:mm\:ss})" -f $Script:CurrentTask.Name, $el)
        if ($Script:CurrentTask.Handle.IsCompleted) {
            $t = $Script:CurrentTask
            $Script:CurrentTask = $null
            try { [void]$t.PS.EndInvoke($t.Handle) } catch { Add-LogLine (Get-Date -Format 'HH:mm:ss') 'ERR' $_.Exception.Message }
            foreach ($e in $t.PS.Streams.Error) { Add-LogLine (Get-Date -Format 'HH:mm:ss') 'ERR' $e.ToString() }
            while ($Script:Sync.Queue.TryDequeue([ref]$msg)) { Add-LogLine $msg.Time $msg.Level $msg.Message }
            $result = $Script:Sync.Result
            $t.PS.Dispose(); $t.RS.Close(); $t.RS.Dispose()
            Set-Busy $false
            Update-Header
            if ($t.OnComplete) {
                try { & $t.OnComplete $result } catch { Add-LogLine (Get-Date -Format 'HH:mm:ss') 'ERR' ("Post-traitement : " + $_.Exception.Message) }
            }
        }
    }
}

# ==============================================================================
# ACTIONS
# ==============================================================================
function Update-Header {
    try {
        $p = Get-PendingState
        $Script:LblExcl.Text = "Exclusive : $($p.Exclusive)"
        $Script:LblExcl.ForeColor = if ($null -ne $p.Exclusive -and [int64]$p.Exclusive -ne 0) { [System.Drawing.Color]::Red } else { [System.Drawing.Color]::DarkGreen }
        $reb = ($p.PendingXml -or $p.CbsRebootPending -or $p.WURebootRequired)
        $Script:LblReboot.Text = "Redémarrage en attente : $(if ($reb) { 'OUI' } else { 'non' })"
        $Script:LblReboot.ForeColor = if ($reb) { [System.Drawing.Color]::DarkOrange } else { [System.Drawing.Color]::DarkGreen }
        $Script:LblPending.Text = "pending.xml : $(if ($p.PendingXml) { 'présent' } else { 'absent' })"
        $Script:LblPending.ForeColor = if ($p.PendingXml) { [System.Drawing.Color]::DarkOrange } else { [System.Drawing.Color]::DarkGreen }
        $Script:LblSources.Text = "Sources : $($Script:Sources.Count)"
        if ($Script:LblVerrouState) {
            $Script:LblVerrouState.Text = ("État actuel : SessionsPending\Exclusive = {0}   |   Valeurs : {1}" -f $p.Exclusive, ($p.SessionsPendingVals -join ' ; '))
        }
    } catch { }
}

function Update-SourcesGrid {
    $items = @($Script:Sources.ToArray() | ForEach-Object { [pscustomobject]@{ Type = $_.Type; Path = $_.Path; Index = $_.Index; Version = $_.Version; Revision = $_.Revision } })
    $Script:GridSources.DataSource = ConvertTo-DataTable -Items $items -Columns @('Type', 'Path', 'Index', 'Version', 'Revision') -Headers @{ Path = 'Chemin'; Revision = 'Révision (UBR)' }
    $warn = ''
    foreach ($s in $Script:Sources) { if ($s.Revision -lt $Script:OS.UBR) { $warn = "Au moins une source a une révision < UBR du serveur ($($Script:OS.UBR)) : des payloads récents peuvent manquer." } }
    $Script:LblSourceWarn.Text = $warn
    Update-Header
}

function Update-AuditView {
    param($Raw)
    $a = Get-TaskResult $Raw 'Audit'
    if (-not $a) { return }
    $Script:LastAudit = $a
    $Script:GridFindings.DataSource = ConvertTo-DataTable -Items $a.Findings -Columns @('Severity', 'Category', 'Message', 'Action') -Headers @{ Severity = 'Sévérité'; Category = 'Catégorie' }
    $Script:ListPlan.Items.Clear()
    $i = 1
    foreach ($p in $a.Plan) { [void]$Script:ListPlan.Items.Add(("{0}. [{1}] {2}" -f $i, $p.Key, $p.Text)); $i++ }
    if ($a.Plan.Count -eq 0) { [void]$Script:ListPlan.Items.Add('Aucun problème bloquant détecté. Magasin a priori sain.') }
    else { $Script:ListPlan.SelectedIndex = 0 }
    $Script:LblAuditSummary.Text = ("Constats : {0}  |  Non réparés : {1}  |  Sessions XML corrompues : {2}  |  .mum manquants : {3}  |  CheckHealth : {4}  |  Rapport : {5}" -f `
        $a.Findings.Count, $a.Logs.Unresolved.Count, $a.XmlCheck.Bad.Count, $(if ($a.Packages) { $a.Packages.MissingMum.Count } else { '?' }), $a.Health, $a.ReportPath)
}

function Invoke-Audit {
    $Script:Sync.Config.PersistLogDays = [int]$Script:NumDays.Value
    Start-EngineTask -Name 'Audit global' -Task {
        Invoke-AuditEngine -Deep:$TaskArgs.Deep -Sources $TaskArgs.Sources -PersistLogDays $TaskArgs.Days
    } -Arguments @{ Deep = $Script:ChkDeep.Checked; Sources = $Script:Sources.ToArray(); Days = [int]$Script:NumDays.Value } -OnComplete { param($r) Update-AuditView $r }
}

function Invoke-AddImageSource {
    $path = Select-File -Filter 'Images Windows (*.iso;*.wim;*.esd)|*.iso;*.wim;*.esd|Tous les fichiers (*.*)|*.*' -Title 'Source ISO / WIM / ESD'
    if (-not $path) { return }
    Start-EngineTask -Name 'Lecture de la source' -Task { Resolve-SourceMedia -Path $TaskArgs.Path } -Arguments @{ Path = $path } -OnComplete {
        param($r)
        $m = Get-TaskResult $r 'Media'
        if (-not $m) { return }
        if ($m.MountedIso) { $Script:MountedIsos.Add($m.MountedIso) }
        $img = Select-ImageIndexDialog -Images $m.Images -ImagePath $m.ImagePath
        if (-not $img) { return }
        if ($img.Build -and $img.Build -ne $Script:OS.Build) {
            if (-not (Confirm-Ui "Build de l'image ($($img.Build)) différente de la build du serveur ($($Script:OS.Build)) : DISM ne trouvera pas les payloads.`r`nAjouter quand même ?" 'Warning')) { return }
        }
        if (-not $img.Match -and $img.EditionId -ne '?') {
            [void](Show-Msg 'Édition ou mode (Core / Desktop Experience) différent du serveur : réparation partielle probable.' -Icon 'Warning')
        }
        $Script:Sources.Add((New-ImageSourceObject -ImagePath $m.ImagePath -Image $img))
        Add-LogLine (Get-Date -Format 'HH:mm:ss') 'OK' "Source ajoutée : $($m.ImagePath) index $($img.Index) ($($img.Version))"
        Update-SourcesGrid
    }
}

function Invoke-AddFolderSource {
    param([string]$Path)
    if (-not $Path) { $Path = Select-Folder -Description 'Dossier Windows sain (ex. E:\Mount\Windows) - pour un partage UNC, saisissez le chemin dans la zone de texte.' }
    if (-not $Path) { return }
    if (-not (Test-Path -LiteralPath $Path)) { [void](Show-Msg "Introuvable : $Path" -Icon 'Error'); return }
    $t = Test-FolderSource -Path $Path
    if (-not $t.Ok) { [void](Show-Msg $t.Error -Icon 'Error'); return }
    $Script:Sources.Add($t.Source)
    Add-LogLine (Get-Date -Format 'HH:mm:ss') 'OK' "Source ajoutée : $($t.Source.Path) (v$($t.Source.Version))"
    Update-SourcesGrid
}

function Invoke-PatchedSource {
    $imgSources = @($Script:Sources.ToArray() | Where-Object { $_.Type -in @('WIM', 'ESD') })
    if ($imgSources.Count -eq 0) { [void](Show-Msg 'Ajoutez d''abord une source ISO / WIM / ESD de même build.' -Icon 'Warning'); return }
    $base = $imgSources[0]
    if ($Script:GridSources.SelectedRows.Count -gt 0) {
        $sel = $Script:Sources[$Script:GridSources.SelectedRows[0].Index]
        if ($sel.Type -in @('WIM', 'ESD')) { $base = $sel }
    }
    [void](Show-Msg ("Base : {0} index {1}`r`n`r`nÉtape 1 : choisissez le dossier contenant le SSU et la LCU (.msu/.cab) correspondant à l'UBR {2} du serveur (Catalogue Microsoft Update).`r`nÉtape 2 : choisissez le dossier de travail (25 Go libres conseillés)." -f $base.Path, $base.Index, $Script:OS.UBR))
    $pkgDir = Select-Folder -Description 'Dossier des packages SSU / LCU (.msu / .cab)'
    if (-not $pkgDir) { return }
    $pkgs = @(Get-OrderedUpdatePackages -Folder $pkgDir)
    if ($pkgs.Count -eq 0) { [void](Show-Msg 'Aucun .msu/.cab dans ce dossier.' -Icon 'Error'); return }
    $work = Select-Folder -Description 'Dossier de travail (export + montage de l''image)' -Initial "$($env:SystemDrive)\"
    if (-not $work) { return }
    $work = Join-Path $work 'WinSxS_RepairSource'
    $free = Get-FreeSpaceGB $work
    if ($null -ne $free -and $free -lt 25) {
        if (-not (Confirm-Ui "Espace libre sur ce volume : $free Go (25 Go conseillés). Continuer ?" 'Warning')) { return }
    }
    if (-not (Confirm-Ui ("Packages appliqués dans cet ordre :`r`n - {0}`r`n`r`nLancer la création de la source patchée ?" -f (($pkgs | ForEach-Object { $_.Name }) -join "`r`n - ")))) { return }
    Start-EngineTask -Name 'Création de la source patchée' -Task {
        New-PatchedSourceEngine -BaseSource $TaskArgs.Base -PackageFolder $TaskArgs.Pkg -WorkDir $TaskArgs.Work
    } -Arguments @{ Base = $base; Pkg = $pkgDir; Work = $work } -OnComplete {
        param($r)
        $p = Get-TaskResult $r 'Patched'
        if (-not $p) { return }
        if ($p.MountDir) { $Script:MountedImageDirs.Add($p.MountDir) }
        if ($p.Source) { $Script:Sources.Insert(0, $p.Source); Update-SourcesGrid; [void](Show-Msg "Source patchée prête et placée en priorité :`r`n$($p.Source.Path) (v$($p.Source.Version))") }
    }
}

function Invoke-Repair {
    if (Test-RebootPending) {
        if (-not (Confirm-Ui 'Un redémarrage est en attente : DISM risque d''échouer (0x80070BC9 / 0x800F082F). Continuer sans redémarrer ?' 'Warning')) { return }
    }
    $excl = (Get-PendingState).Exclusive
    if ($null -ne $excl -and [int64]$excl -ne 0) {
        if (-not (Confirm-Ui "SessionsPending\Exclusive = $excl : levez d'abord le verrou (onglet Verrou CBS). Continuer malgré tout ?" 'Warning')) { return }
    }
    if ($Script:Sources.Count -eq 0 -and -not (Confirm-Ui 'Aucune source locale : DISM utilisera Windows Update / WSUS. Continuer ?')) { return }
    Start-EngineTask -Name 'Réparation profonde DISM + SFC' -Task {
        Invoke-RepairEngine -Sources $TaskArgs.Sources -AllowWU $TaskArgs.AllowWU -ScanHealth $TaskArgs.Scan -RunSfc $TaskArgs.Sfc -Cleanup $TaskArgs.Cleanup
    } -Arguments @{
        Sources = $Script:Sources.ToArray(); AllowWU = $Script:ChkAllowWU.Checked; Scan = $Script:ChkScan.Checked
        Sfc = $Script:ChkSfc.Checked; Cleanup = $Script:ChkCleanup.Checked
    } -OnComplete {
        param($r)
        $rep = Get-TaskResult $r 'Repair'
        if (-not $rep) { return }
        $lines = New-Object System.Collections.Generic.List[string]
        $lines.Add("=== Réparation du $(Get-Date) ===")
        foreach ($k in $rep.Summary.Keys) { $lines.Add(("{0,-18}: {1}" -f $k, $rep.Summary[$k])) }
        if ($rep.Recommendations.Count -gt 0) { $lines.Add(''); $lines.Add('RECOMMANDATIONS :'); foreach ($x in $rep.Recommendations) { $lines.Add(" -> $x") } }
        $Script:TxtRepair.Text = ($lines -join "`r`n")
        if ($rep.Reboot) { [void](Show-Msg 'DISM demande un redémarrage (3010).' -Icon 'Warning') }
        elseif ($rep.Success) { [void](Show-Msg 'Réparation terminée : aucun élément non réparé détecté. Relancez l''audit pour valider.') }
        else { [void](Show-Msg 'Réparation incomplète : consultez la synthèse et les recommandations.' -Icon 'Warning') }
    }
}

function Invoke-ResetCaches {
    $msg = "Arrêt de wuauserv, bits, cryptsvc, TrustedInstaller ; renommage de SoftwareDistribution et catroot2 ; restauration des types de démarrage d'origine.`r`n`r`nContinuer ?"
    if (Test-RebootPending) { $msg = "ATTENTION : une transaction est en attente de redémarrage.`r`n`r`n" + $msg }
    if (-not (Confirm-Ui $msg 'Warning')) { return }
    Start-EngineTask -Name 'Réinitialisation des caches' -Task { Reset-CachesEngine } -OnComplete { param($r) }
}

function Get-KnownIdsFromUi {
    return @($Script:TxtKnownIds.Text -split '[,;\s]+' | Where-Object { $_ })
}

function Invoke-DetectSessions {
    $Script:Sync.Config.QuarantineRoot = $Script:TxtQuarantine.Text
    Start-EngineTask -Name 'Détection des sessions corrompues' -Task { Get-CandidateBadSessions -KnownIds $TaskArgs.Ids } -Arguments @{ Ids = (Get-KnownIdsFromUi) } -OnComplete {
        param($r)
        $s = Get-TaskResult $r 'Sessions'
        if (-not $s) { return }
        $dt = ConvertTo-DataTable -Items $s.Items -Columns @('Name', 'Present', 'Origin') -Headers @{ Name = 'Fichier'; Present = 'Présent'; Origin = 'Origine' } -CheckColumn 'Isoler'
        foreach ($row in $dt.Rows) { $row['Isoler'] = ($row['Présent'] -eq 'True') }
        $Script:GridSessions.DataSource = $dt
    }
}

function Invoke-Unlock {
    $Script:GridSessions.EndEdit()
    $selected = @()
    $dt = $Script:GridSessions.DataSource
    if ($dt) { $selected = @($dt.Rows | Where-Object { $_['Isoler'] -eq $true } | ForEach-Object { "$($_['Fichier'])" }) }
    if ($selected.Count -eq 0) {
        if (-not (Confirm-Ui "Aucune session sélectionnée (lancez « Détecter les sessions »).`r`nAppliquer uniquement Exclusive = 0 ?" 'Warning')) { return }
    }
    $txt = @"
Procédure exécutée :
 1. Arrêt de TrustedInstaller
 2. reg export SessionsPending -> $($Script:TxtQuarantine.Text)\SessionsPending.reg (+ copie horodatée) et sauvegarde des ACL
 3. Propriétaire -> Administrateurs (sous-clés incluses) + Contrôle total Administrateurs
 4. Exclusive -> 0 et vérification
 5. takeown / icacls / déplacement de $($selected.Count) session(s) vers $($Script:TxtQuarantine.Text)\BadSessions

Manipulation NON documentée par Microsoft. Snapshot / sauvegarde du serveur réalisé ?
"@
    if (-not (Show-StrongConfirm $txt)) { return }
    $Script:Sync.Config.QuarantineRoot = $Script:TxtQuarantine.Text
    Start-EngineTask -Name 'Levée du verrou CBS' -Task {
        Invoke-UnlockEngine -SessionNames $TaskArgs.Names -ForceIfTiRunning $TaskArgs.Force
    } -Arguments @{ Names = $selected; Force = $Script:ChkForceTi.Checked } -OnComplete {
        param($r)
        $u = Get-TaskResult $r 'Unlock'
        if (-not $u -or $u.Aborted) { [void](Show-Msg 'Déblocage interrompu : voir la console.' -Icon 'Error'); return }
        $txt = ("Exclusive : {0}`r`nSessions isolées : {1} (échecs : {2})`r`nSauvegarde registre : {3}`r`nSauvegarde ACL : {4}`r`n`r`nÉtapes suivantes : redémarrer, installer SSU puis LCU, puis « Contrôle post-redémarrage ».`r`n`r`nRedémarrer maintenant ?" -f `
            $(if ($u.ExclusiveOk) { '0x00000000 (0) - vérifiée' } else { 'NON MODIFIÉE' }), $u.Moved, $u.Failed, $u.RegBackup, $u.AclBackup)
        if (Confirm-Ui $txt) { Invoke-Reboot -NoConfirm }
        Invoke-DetectSessions
    }
}

function Invoke-Undo {
    $reg = Confirm-Ui 'Réimporter la dernière sauvegarde .reg de SessionsPending ?'
    $ses = Confirm-Ui 'Remettre en place les sessions du dernier manifeste de quarantaine ?'
    $acl = Confirm-Ui 'Restaurer le propriétaire et les ACL d''origine de SessionsPending ?'
    if (-not ($reg -or $ses -or $acl)) { return }
    $Script:Sync.Config.QuarantineRoot = $Script:TxtQuarantine.Text
    Start-EngineTask -Name 'Annulation du déblocage' -Task {
        Undo-UnlockEngine -ReimportReg $TaskArgs.Reg -RestoreSessions $TaskArgs.Ses -RestoreAcl $TaskArgs.Acl
    } -Arguments @{ Reg = $reg; Ses = $ses; Acl = $acl } -OnComplete { param($r) }
}

function Invoke-RestoreAcl {
    if (-not (Confirm-Ui 'Rendre la propriété de SessionsPending à TrustedInstaller (ACL d''origine sauvegardées) ?')) { return }
    $Script:Sync.Config.QuarantineRoot = $Script:TxtQuarantine.Text
    Start-EngineTask -Name 'Restauration des ACL' -Task { Restore-OwnershipEngine } -OnComplete { param($r) }
}

function Invoke-LoadPackages {
    Start-EngineTask -Name 'Lecture des packages' -Task { Get-NonStandardPackagesEngine } -OnComplete {
        param($r)
        $p = Get-TaskResult $r 'Packages'
        if (-not $p) { return }
        $Script:GridPackages.DataSource = ConvertTo-DataTable -Items $p.Items -Columns @('PackageName', 'PackageState', 'ReleaseType', 'InstallTime') -Headers @{ PackageName = 'Package'; PackageState = 'État'; ReleaseType = 'Type'; InstallTime = 'Installé le' }
    }
}

function Invoke-RemovePackages {
    $names = @($Script:GridPackages.SelectedRows | ForEach-Object { "$($_.Cells['Package'].Value)" } | Where-Object { $_ })
    if ($names.Count -eq 0) { [void](Show-Msg 'Sélectionnez au moins un package.' -Icon 'Warning'); return }
    if (-not (Confirm-Ui ("Supprimer ces package(s) ?`r`n - {0}" -f ($names -join "`r`n - ")) 'Warning')) { return }
    Start-EngineTask -Name 'Suppression de packages' -Task { Remove-PackageEngine -Names $TaskArgs.Names } -Arguments @{ Names = $names } -OnComplete { param($r) Invoke-LoadPackages }
}

function Invoke-InstallPackages {
    $dir = $Script:TxtPkgFolder.Text.Trim().Trim('"')
    if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { [void](Show-Msg 'Dossier introuvable.' -Icon 'Error'); return }
    $files = @(Get-OrderedUpdatePackages -Folder $dir)
    if ($files.Count -eq 0) { [void](Show-Msg 'Aucun .msu/.cab dans ce dossier.' -Icon 'Error'); return }
    if (-not (Confirm-Ui ("Ordre d'installation (SSU d'abord) :`r`n - {0}`r`n`r`nInstaller ?" -f (($files | ForEach-Object { $_.Name }) -join "`r`n - ")))) { return }
    Start-EngineTask -Name 'Installation SSU / LCU' -Task { Install-UpdatePackagesEngine -Folder $TaskArgs.Dir -IgnoreCheck $TaskArgs.Ignore } -Arguments @{ Dir = $dir; Ignore = $Script:ChkIgnore.Checked } -OnComplete {
        param($r)
        $i = Get-TaskResult $r 'Install'
        if ($i -and $i.Reboot -and (Confirm-Ui 'Un redémarrage est requis. Redémarrer maintenant ?')) { Invoke-Reboot -NoConfirm }
    }
}

function Invoke-RenamePending {
    if (-not (Test-Path -LiteralPath $Script:PendingXml)) { [void](Show-Msg 'Aucun pending.xml présent.'); return }
    $txt = "pending.xml décrit des opérations de fichiers/registre à terminer au démarrage. Le renommer peut laisser des composants à moitié installés.`r`nEssayez d'abord un redémarrage, puis depuis WinRE : dism /Image:C:\ /Cleanup-Image /RevertPendingActions (non supporté en ligne).`r`n`r`nRenommer malgré tout (une copie sera conservée) ?"
    if (-not (Show-StrongConfirm $txt)) { return }
    $Script:Sync.Config.QuarantineRoot = $Script:TxtQuarantine.Text
    Start-EngineTask -Name 'Renommage de pending.xml' -Task { Rename-PendingXmlEngine } -OnComplete { param($r) }
}

function Invoke-CheckInPlaceMedia {
    $path = $Script:TxtInPlace.Text.Trim().Trim('"')
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { [void](Show-Msg 'Indiquez un ISO ou un setup.exe existant.' -Icon 'Error'); return }
    $Script:BtnCompat.Tag = $null; $Script:BtnLaunch.Tag = $null
    Start-EngineTask -Name 'Contrôle du média' -Task { Test-InPlaceMediaEngine -Path $TaskArgs.Path } -Arguments @{ Path = $path } -OnComplete {
        param($r)
        $m = Get-TaskResult $r 'InPlaceMedia'
        if (-not $m) { return }
        if ($m.MountedIso) { $Script:MountedIsos.Add($m.MountedIso) }
        if ($m.Compatible) {
            $Script:BtnCompat.Tag = $m.SetupPath; $Script:BtnLaunch.Tag = $m.SetupPath
            $Script:LblInPlace.Text = "Média compatible : $($m.SetupPath) - index $($m.Match.Index) $($m.Match.Name) ($($m.Match.Version))"
            $Script:LblInPlace.ForeColor = [System.Drawing.Color]::DarkGreen
        } else {
            $Script:LblInPlace.Text = 'Média NON compatible (build / édition / mode différent).'
            $Script:LblInPlace.ForeColor = [System.Drawing.Color]::Red
        }
    }
}

function Invoke-CompatScan {
    if (-not $Script:BtnCompat.Tag) { [void](Show-Msg 'Contrôlez d''abord le média.' -Icon 'Warning'); return }
    Start-EngineTask -Name 'Analyse de compatibilité' -Task { Invoke-CompatScanEngine -SetupPath $TaskArgs.Setup } -Arguments @{ Setup = $Script:BtnCompat.Tag } -OnComplete { param($r) }
}

function Invoke-LaunchInPlace {
    if (-not $Script:BtnLaunch.Tag) { [void](Show-Msg 'Contrôlez d''abord le média.' -Icon 'Warning'); return }
    $txt = "Lancement de : $($Script:BtnLaunch.Tag) /auto upgrade /dynamicupdate disable /eula accept`r`n`r`nLe serveur redémarrera plusieurs fois. Procédure prévue pour des serveurs hors cluster ; vérifiez les prérequis des rôles (AD DS, Exchange, SQL...).`r`nSauvegarde complète réalisée ?"
    if (-not (Show-StrongConfirm $txt)) { return }
    Start-Process -FilePath $Script:BtnLaunch.Tag -ArgumentList '/auto upgrade /dynamicupdate disable /eula accept'
    Add-LogLine (Get-Date -Format 'HH:mm:ss') 'WARN' 'Réparation sur place lancée.'
}

function Invoke-Reboot {
    param([switch]$NoConfirm)
    if (-not $NoConfirm -and -not (Confirm-Ui 'Redémarrer le serveur maintenant ?' 'Warning')) { return }
    Invoke-UiCleanup -Silent
    Restart-Computer -Force
}

function Invoke-PlanStep {
    if (-not $Script:LastAudit -or $Script:LastAudit.Plan.Count -eq 0) { [void](Show-Msg 'Lancez d''abord un audit.'); return }
    $i = $Script:ListPlan.SelectedIndex
    if ($i -lt 0 -or $i -ge $Script:LastAudit.Plan.Count) { $i = 0 }
    switch ($Script:LastAudit.Plan[$i].Key) {
        'DISK'        { [void](Show-Msg 'Libérez de l''espace sur le volume système, puis relancez l''audit.') }
        'UNLOCK'      { $Script:Tabs.SelectedTab = $Script:TabLock; Invoke-DetectSessions }
        'REBOOT'      { Invoke-Reboot }
        'RESET'       { $Script:Tabs.SelectedTab = $Script:TabSvc; Invoke-ResetCaches }
        'SOURCE'      { $Script:Tabs.SelectedTab = $Script:TabSrc; Invoke-AddImageSource }
        'PATCHSOURCE' { $Script:Tabs.SelectedTab = $Script:TabSrc; Invoke-PatchedSource }
        'REPAIR'      { $Script:Tabs.SelectedTab = $Script:TabRepair; Invoke-Repair }
        'INPLACE'     { $Script:Tabs.SelectedTab = $Script:TabInPlace }
    }
}

function Invoke-UiCleanup {
    param([switch]$Silent)
    foreach ($m in @($Script:MountedImageDirs)) {
        $keep = $false
        if (-not $Silent) { $keep = Confirm-Ui "Conserver l'image montée $m (source patchée réutilisable) ?`r`nNon = démontage sans enregistrement (discard)." }
        if (-not $keep) {
            try { Dismount-WindowsImage -Path $m -Discard -ErrorAction Stop | Out-Null; [void]$Script:MountedImageDirs.Remove($m) }
            catch { Add-LogLine (Get-Date -Format 'HH:mm:ss') 'WARN' "Démontage impossible de $m : $($_.Exception.Message) (dism /Cleanup-Mountpoints)" }
        }
    }
    foreach ($iso in @($Script:MountedIsos)) {
        Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue | Out-Null
        [void]$Script:MountedIsos.Remove($iso)
    }
}

# ==============================================================================
# CONSTRUCTION DE LA FENÊTRE
# ==============================================================================
$Script:Form = New-Object System.Windows.Forms.Form
$Script:Form.Text = "WinSxS / CBS - Audit & réparation du magasin de composants - $($env:COMPUTERNAME)"
$Script:Form.Size = New-Object System.Drawing.Size(1280, 900)
$Script:Form.MinimumSize = New-Object System.Drawing.Size(1000, 700)
$Script:Form.StartPosition = 'CenterScreen'
$Script:Form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$Script:Form.AutoScaleMode = 'Dpi'

# --- En-tête
$header = New-Object System.Windows.Forms.TableLayoutPanel
$header.Dock = 'Top'; $header.Height = 64; $header.ColumnCount = 2; $header.RowCount = 1
$header.BackColor = [System.Drawing.Color]::FromArgb(32, 45, 64)
[void]$header.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 55)))
[void]$header.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 45)))
$lblInfo = New-Object System.Windows.Forms.Label
$lblInfo.Dock = 'Fill'; $lblInfo.ForeColor = [System.Drawing.Color]::White
$lblInfo.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
$lblInfo.Text = ("{0}`r`n{1} [{2} / {3}]  -  version {4}`r`nJournaux : {5}" -f $env:COMPUTERNAME, $Script:OS.Caption, $Script:OS.EditionID, $Script:OS.InstallationType, $Script:OS.FullVersion, $Script:LogDir)
$lblInfo.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)
$state = New-Object System.Windows.Forms.FlowLayoutPanel
$state.Dock = 'Fill'; $state.BackColor = [System.Drawing.Color]::WhiteSmoke; $state.Padding = New-Object System.Windows.Forms.Padding(4)
$Script:LblExcl = New-Label 'Exclusive : ?'
$Script:LblReboot = New-Label 'Redémarrage : ?'
$Script:LblPending = New-Label 'pending.xml : ?'
$Script:LblSources = New-Label 'Sources : 0'
foreach ($l in @($Script:LblExcl, $Script:LblReboot, $Script:LblPending, $Script:LblSources)) { $l.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold) }
$btnRefresh = New-Btn 'Actualiser' 90
$btnRefresh.Add_Click({ Update-Header })
$btnReboot = New-Btn 'Redémarrer' 100 -Busy
$btnReboot.Add_Click({ Invoke-Reboot })
$state.Controls.AddRange(@($Script:LblExcl, $Script:LblReboot, $Script:LblPending, $Script:LblSources, $btnRefresh, $btnReboot))
$header.Controls.Add($lblInfo, 0, 0); $header.Controls.Add($state, 1, 0)

# --- Barre d'état
$status = New-Object System.Windows.Forms.StatusStrip
$Script:StatusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel
$Script:StatusLabel.Text = 'Prêt.'; $Script:StatusLabel.Spring = $true; $Script:StatusLabel.TextAlign = 'MiddleLeft'
$Script:Progress = New-Object System.Windows.Forms.ToolStripProgressBar
$Script:Progress.Size = New-Object System.Drawing.Size(300, 18); $Script:Progress.MarqueeAnimationSpeed = 30
[void]$status.Items.Add($Script:StatusLabel); [void]$status.Items.Add($Script:Progress)

# --- Séparation onglets / console
$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = 'Fill'; $split.Orientation = 'Horizontal'
$Script:LogBox = New-Object System.Windows.Forms.RichTextBox
$Script:LogBox.Dock = 'Fill'; $Script:LogBox.ReadOnly = $true
$Script:LogBox.BackColor = [System.Drawing.Color]::FromArgb(20, 22, 28); $Script:LogBox.ForeColor = [System.Drawing.Color]::Gainsboro
$Script:LogBox.Font = New-Object System.Drawing.Font('Consolas', 9); $Script:LogBox.WordWrap = $false
$logBar = New-Flow
$btnClearLog = New-Btn 'Effacer la console' 140; $btnClearLog.Add_Click({ $Script:LogBox.Clear() })
$btnOpenLogs = New-Btn 'Ouvrir le dossier des journaux' 210; $btnOpenLogs.Add_Click({ Start-Process explorer.exe $Script:LogDir })
$btnCbs = New-Btn 'Ouvrir CBS.log' 130; $btnCbs.Add_Click({ Start-Process notepad.exe $Script:CbsLogPath })
$logBar.Controls.AddRange(@($btnClearLog, $btnOpenLogs, $btnCbs))
$split.Panel2.Controls.Add($Script:LogBox); $split.Panel2.Controls.Add($logBar)

$Script:Tabs = New-Object System.Windows.Forms.TabControl
$Script:Tabs.Dock = 'Fill'
$split.Panel1.Controls.Add($Script:Tabs)

function New-Tab { param([string]$Text) $t = New-Object System.Windows.Forms.TabPage; $t.Text = $Text; $t.Padding = New-Object System.Windows.Forms.Padding(4); [void]$Script:Tabs.TabPages.Add($t); return $t }

# --- Onglet 1 : Audit & plan
$tabAudit = New-Tab '1. Audit & plan'
$fa = New-Flow
$btnAudit = New-Btn 'Lancer l''audit global' 190 -Busy; $btnAudit.Add_Click({ Invoke-Audit })
$Script:ChkDeep = New-Object System.Windows.Forms.CheckBox; $Script:ChkDeep.Text = 'Inclure DISM /ScanHealth (10 à 30 min)'; $Script:ChkDeep.AutoSize = $true; $Script:ChkDeep.Margin = New-Object System.Windows.Forms.Padding(8, 10, 8, 4)
$lblDays = New-Label 'Journaux CbsPersist (jours) :'
$Script:NumDays = New-Object System.Windows.Forms.NumericUpDown; $Script:NumDays.Minimum = 0; $Script:NumDays.Maximum = 365; $Script:NumDays.Value = 30; $Script:NumDays.Width = 60; $Script:NumDays.Margin = New-Object System.Windows.Forms.Padding(4, 8, 4, 4)
$btnReport = New-Btn 'Ouvrir le rapport' 150; $btnReport.Add_Click({ if ($Script:LastAudit -and $Script:LastAudit.ReportPath) { Start-Process notepad.exe $Script:LastAudit.ReportPath } })
$fa.Controls.AddRange(@($btnAudit, $Script:ChkDeep, $lblDays, $Script:NumDays, $btnReport))
$Script:LblAuditSummary = New-Label 'Aucun audit effectué.' -Wrap; $Script:LblAuditSummary.Dock = 'Top'
$splitAudit = New-Object System.Windows.Forms.SplitContainer; $splitAudit.Dock = 'Fill'; $splitAudit.Orientation = 'Horizontal'
$Script:GridFindings = New-Grid
$Script:GridFindings.Add_DataBindingComplete({
    param($s, $e)
    foreach ($row in $s.Rows) {
        $c = switch ("$($row.Cells[0].Value)") {
            'CRITIQUE' { [System.Drawing.Color]::MistyRose }
            'ÉLEVÉ'    { [System.Drawing.Color]::LemonChiffon }
            'MOYEN'    { [System.Drawing.Color]::AliceBlue }
            default    { [System.Drawing.Color]::White }
        }
        $row.DefaultCellStyle.BackColor = $c
    }
    if ($s.Columns.Count -ge 4) { $s.Columns[0].FillWeight = 12; $s.Columns[1].FillWeight = 14; $s.Columns[2].FillWeight = 62; $s.Columns[3].FillWeight = 12 }
})
$splitAudit.Panel1.Controls.Add($Script:GridFindings)
$planBar = New-Flow
$planBar.Controls.Add((New-Label 'PLAN DE REMÉDIATION (double-clic ou bouton pour exécuter l''étape) :'))
$btnStep = New-Btn 'Exécuter l''étape sélectionnée' 220 -Busy; $btnStep.Add_Click({ Invoke-PlanStep })
$planBar.Controls.Add($btnStep)
$Script:ListPlan = New-Object System.Windows.Forms.ListBox; $Script:ListPlan.Dock = 'Fill'; $Script:ListPlan.Font = New-Object System.Drawing.Font('Segoe UI', 10)
$Script:ListPlan.Add_DoubleClick({ if (-not $Script:CurrentTask) { Invoke-PlanStep } })
$splitAudit.Panel2.Controls.Add($Script:ListPlan); $splitAudit.Panel2.Controls.Add($planBar)
$tabAudit.Controls.Add($splitAudit); $tabAudit.Controls.Add($Script:LblAuditSummary); $tabAudit.Controls.Add($fa)

# --- Onglet 2 : Sources
$Script:TabSrc = New-Tab '2. Sources'
$fs = New-Flow
$btnAddImg = New-Btn 'Ajouter ISO / WIM / ESD...' 200 -Busy; $btnAddImg.Add_Click({ Invoke-AddImageSource })
$btnAddDir = New-Btn 'Ajouter un dossier Windows...' 210 -Busy; $btnAddDir.Add_Click({ Invoke-AddFolderSource })
$Script:TxtUnc = New-Object System.Windows.Forms.TextBox; $Script:TxtUnc.Width = 260; $Script:TxtUnc.Margin = New-Object System.Windows.Forms.Padding(4, 9, 4, 4); $Script:TxtUnc.Text = '\\SERVEUR_SAIN\C$\Windows'
$btnAddUnc = New-Btn 'Ajouter ce chemin' 140 -Busy; $btnAddUnc.Add_Click({ Invoke-AddFolderSource -Path $Script:TxtUnc.Text.Trim() })
$btnPatch = New-Btn 'Créer une source patchée...' 210 -Busy; $btnPatch.Add_Click({ Invoke-PatchedSource })
$btnDelSrc = New-Btn 'Retirer la sélection' 150 -Busy; $btnDelSrc.Add_Click({
    if ($Script:GridSources.SelectedRows.Count -gt 0) { $Script:Sources.RemoveAt($Script:GridSources.SelectedRows[0].Index); Update-SourcesGrid }
})
$btnClrSrc = New-Btn 'Vider' 80 -Busy; $btnClrSrc.Add_Click({ $Script:Sources.Clear(); Update-SourcesGrid })
$fs.Controls.AddRange(@($btnAddImg, $btnAddDir, $Script:TxtUnc, $btnAddUnc, $btnPatch, $btnDelSrc, $btnClrSrc))
$lblSrcInfo = New-Label ("Les sources doivent avoir la build {0} et la même édition / le même mode ({1} / {2}). Une révision >= UBR {3} évite les payloads manquants. L'ordre de la liste est l'ordre transmis à DISM." -f $Script:OS.Build, $Script:OS.EditionID, $Script:OS.InstallationType, $Script:OS.UBR) -Wrap
$lblSrcInfo.Dock = 'Top'
$Script:LblSourceWarn = New-Label '' -Wrap; $Script:LblSourceWarn.Dock = 'Top'; $Script:LblSourceWarn.ForeColor = [System.Drawing.Color]::DarkOrange
$Script:GridSources = New-Grid; $Script:GridSources.MultiSelect = $false
$Script:TabSrc.Controls.Add($Script:GridSources); $Script:TabSrc.Controls.Add($Script:LblSourceWarn); $Script:TabSrc.Controls.Add($lblSrcInfo); $Script:TabSrc.Controls.Add($fs)

# --- Onglet 3 : Réparation
$Script:TabRepair = New-Tab '3. Réparation'
$fr = New-Flow
$Script:ChkScan = New-Object System.Windows.Forms.CheckBox; $Script:ChkScan.Text = '/ScanHealth avant réparation'; $Script:ChkScan.AutoSize = $true
$Script:ChkAllowWU = New-Object System.Windows.Forms.CheckBox; $Script:ChkAllowWU.Text = 'Autoriser Windows Update en complément des sources (sinon /LimitAccess)'; $Script:ChkAllowWU.AutoSize = $true
$Script:ChkSfc = New-Object System.Windows.Forms.CheckBox; $Script:ChkSfc.Text = 'SFC /SCANNOW'; $Script:ChkSfc.AutoSize = $true; $Script:ChkSfc.Checked = $true
$Script:ChkCleanup = New-Object System.Windows.Forms.CheckBox; $Script:ChkCleanup.Text = 'StartComponentCleanup si le magasin est sain'; $Script:ChkCleanup.AutoSize = $true; $Script:ChkCleanup.Checked = $true
foreach ($c in @($Script:ChkScan, $Script:ChkAllowWU, $Script:ChkSfc, $Script:ChkCleanup)) { $c.Margin = New-Object System.Windows.Forms.Padding(8, 10, 8, 4) }
$btnRepair = New-Btn 'Lancer la réparation profonde' 230 -Busy; $btnRepair.Add_Click({ Invoke-Repair })
$fr.Controls.AddRange(@($btnRepair, $Script:ChkScan, $Script:ChkAllowWU, $Script:ChkSfc, $Script:ChkCleanup))
$lblRep = New-Label 'Séquence : CheckHealth -> [ScanHealth] -> RestoreHealth (toutes les sources) -> analyse de TOUS les éléments (p)/(fix) -> [SFC] -> [StartComponentCleanup uniquement si sain].' -Wrap
$lblRep.Dock = 'Top'
$Script:TxtRepair = New-Object System.Windows.Forms.TextBox
$Script:TxtRepair.Multiline = $true; $Script:TxtRepair.ReadOnly = $true; $Script:TxtRepair.Dock = 'Fill'; $Script:TxtRepair.ScrollBars = 'Both'
$Script:TxtRepair.Font = New-Object System.Drawing.Font('Consolas', 10)
$Script:TabRepair.Controls.Add($Script:TxtRepair); $Script:TabRepair.Controls.Add($lblRep); $Script:TabRepair.Controls.Add($fr)

# --- Onglet 4 : Verrou CBS & sessions
$Script:TabLock = New-Tab '4. Verrou CBS & sessions'
$fl1 = New-Flow
$fl1.Controls.Add((New-Label 'Sessions connues (séparées par virgule) :'))
$Script:TxtKnownIds = New-Object System.Windows.Forms.TextBox; $Script:TxtKnownIds.Width = 520; $Script:TxtKnownIds.Margin = New-Object System.Windows.Forms.Padding(4, 9, 4, 4)
$Script:TxtKnownIds.Text = ($KnownBadSessionIds -join ', ')
$fl1.Controls.Add($Script:TxtKnownIds)
$fl1.Controls.Add((New-Label 'Dossier de sauvegarde :'))
$Script:TxtQuarantine = New-Object System.Windows.Forms.TextBox; $Script:TxtQuarantine.Width = 160; $Script:TxtQuarantine.Margin = New-Object System.Windows.Forms.Padding(4, 9, 4, 4); $Script:TxtQuarantine.Text = $QuarantineRoot
$fl1.Controls.Add($Script:TxtQuarantine)
$fl2 = New-Flow
$btnDetect = New-Btn 'Détecter les sessions' 170 -Busy; $btnDetect.Add_Click({ Invoke-DetectSessions })
$btnUnlock = New-Btn 'Lever le verrou + isoler la sélection' 260 -Busy; $btnUnlock.Add_Click({ Invoke-Unlock })
$btnUnlock.BackColor = [System.Drawing.Color]::FromArgb(255, 235, 205)
$Script:ChkForceTi = New-Object System.Windows.Forms.CheckBox; $Script:ChkForceTi.Text = 'Forcer si TrustedInstaller ne s''arrête pas'; $Script:ChkForceTi.AutoSize = $true; $Script:ChkForceTi.Margin = New-Object System.Windows.Forms.Padding(8, 10, 8, 4)
$btnPost = New-Btn 'Contrôle post-redémarrage' 200 -Busy; $btnPost.Add_Click({ Start-EngineTask -Name 'Contrôle post-redémarrage' -Task { Test-PostUnlockEngine } -OnComplete { param($r) } })
$btnUndo = New-Btn 'Annuler le déblocage...' 180 -Busy; $btnUndo.Add_Click({ Invoke-Undo })
$btnAcl = New-Btn 'Rendre la propriété à TrustedInstaller' 270 -Busy; $btnAcl.Add_Click({ Invoke-RestoreAcl })
$fl2.Controls.AddRange(@($btnDetect, $btnUnlock, $Script:ChkForceTi, $btnPost, $btnUndo, $btnAcl))
$Script:LblVerrouState = New-Label 'État actuel : ?' -Wrap; $Script:LblVerrouState.Dock = 'Top'
$lblLockInfo = New-Label 'Cochez les sessions à mettre en quarantaine. Après le déblocage : redémarrer, installer SSU puis LCU, lancer « Contrôle post-redémarrage », puis « Rendre la propriété à TrustedInstaller ».' -Wrap
$lblLockInfo.Dock = 'Top'
$Script:GridSessions = New-Grid -Editable
$Script:TabLock.Controls.Add($Script:GridSessions); $Script:TabLock.Controls.Add($lblLockInfo); $Script:TabLock.Controls.Add($Script:LblVerrouState); $Script:TabLock.Controls.Add($fl2); $Script:TabLock.Controls.Add($fl1)

# --- Onglet 5 : Packages & mises à jour
$tabPkg = New-Tab '5. Packages & mises à jour'
$fp1 = New-Flow
$btnLoadPk = New-Btn 'Lister les packages non standard' 240 -Busy; $btnLoadPk.Add_Click({ Invoke-LoadPackages })
$btnRemPk = New-Btn 'Supprimer la sélection' 170 -Busy; $btnRemPk.Add_Click({ Invoke-RemovePackages })
$btnPending = New-Btn 'Renommer pending.xml...' 190 -Busy; $btnPending.Add_Click({ Invoke-RenamePending })
$fp1.Controls.AddRange(@($btnLoadPk, $btnRemPk, $btnPending))
$fp2 = New-Flow
$fp2.Controls.Add((New-Label 'Dossier SSU / LCU :'))
$Script:TxtPkgFolder = New-Object System.Windows.Forms.TextBox; $Script:TxtPkgFolder.Width = 420; $Script:TxtPkgFolder.Margin = New-Object System.Windows.Forms.Padding(4, 9, 4, 4)
$btnBrowsePk = New-Btn 'Parcourir...' 100; $btnBrowsePk.Add_Click({ $d = Select-Folder -Description 'Dossier contenant les .msu / .cab'; if ($d) { $Script:TxtPkgFolder.Text = $d } })
$Script:ChkIgnore = New-Object System.Windows.Forms.CheckBox; $Script:ChkIgnore.Text = '/IgnoreCheck (déconseillé)'; $Script:ChkIgnore.AutoSize = $true; $Script:ChkIgnore.Margin = New-Object System.Windows.Forms.Padding(8, 10, 8, 4)
$btnInstPk = New-Btn 'Installer (SSU puis LCU)' 190 -Busy; $btnInstPk.Add_Click({ Invoke-InstallPackages })
$fp2.Controls.AddRange(@($Script:TxtPkgFolder, $btnBrowsePk, $Script:ChkIgnore, $btnInstPk))
$Script:GridPackages = New-Grid
$tabPkg.Controls.Add($Script:GridPackages); $tabPkg.Controls.Add($fp2); $tabPkg.Controls.Add($fp1)

# --- Onglet 6 : Services & caches
$Script:TabSvc = New-Tab '6. Services & caches'
$fsv = New-Flow
$btnReset = New-Btn 'Réinitialiser services et caches Windows Update' 330 -Busy; $btnReset.Add_Click({ Invoke-ResetCaches })
$fsv.Controls.Add($btnReset)
$lblSvc = New-Label "Arrête wuauserv, bits, cryptsvc et TrustedInstaller, renomme SoftwareDistribution et catroot2 (horodatés, donc réversibles), puis restaure EXACTEMENT les types de démarrage d'origine (sauvegardés dans Services_Config_Avant.xml) et redémarre les services qui tournaient.`r`n`r`nWinSxS\Temp\PendingRenames n'est jamais touché." -Wrap
$lblSvc.Dock = 'Top'
$Script:TabSvc.Controls.Add($lblSvc); $Script:TabSvc.Controls.Add($fsv)

# --- Onglet 7 : Réparation sur place
$Script:TabInPlace = New-Tab '7. Réparation sur place'
$fi = New-Flow
$fi.Controls.Add((New-Label 'ISO ou setup.exe :'))
$Script:TxtInPlace = New-Object System.Windows.Forms.TextBox; $Script:TxtInPlace.Width = 420; $Script:TxtInPlace.Margin = New-Object System.Windows.Forms.Padding(4, 9, 4, 4)
$btnBrowseIp = New-Btn 'Parcourir...' 100; $btnBrowseIp.Add_Click({ $p = Select-File -Filter 'ISO ou setup.exe|*.iso;setup.exe' -Title 'Média de même version et édition'; if ($p) { $Script:TxtInPlace.Text = $p } })
$btnCheckIp = New-Btn 'Contrôler le média' 150 -Busy; $btnCheckIp.Add_Click({ Invoke-CheckInPlaceMedia })
$Script:BtnCompat = New-Btn 'Analyse de compatibilité' 180 -Busy; $Script:BtnCompat.Add_Click({ Invoke-CompatScan })
$Script:BtnLaunch = New-Btn 'Lancer la réparation sur place' 220 -Busy; $Script:BtnLaunch.Add_Click({ Invoke-LaunchInPlace })
$Script:BtnLaunch.BackColor = [System.Drawing.Color]::FromArgb(255, 228, 225)
$fi.Controls.AddRange(@($Script:TxtInPlace, $btnBrowseIp, $btnCheckIp, $Script:BtnCompat, $Script:BtnLaunch))
$Script:LblInPlace = New-Label 'Média non contrôlé.' -Wrap; $Script:LblInPlace.Dock = 'Top'
$lblIp = New-Label @"
Ultime recours quand le magasin est trop endommagé (ruche COMPONENTS, nombreux .mum manquants, image NonRepairable).
setup.exe d'un média de MÊME version, MÊME édition et MÊME mode (Core / Desktop Experience) reconstruit WinSxS en conservant rôles, applications et données.

Précautions : sauvegarde complète / snapshot avant ; procédure prévue pour des serveurs hors cluster ;
vérifier les prérequis propres aux rôles (AD DS, Exchange, SQL...) ; réappliquer SSU + dernière LCU ensuite.
Analyse de compatibilité : 0xC1900210 = aucun problème ; 0xC1900208 = problème bloquant.
"@ -Wrap
$lblIp.Dock = 'Top'
$Script:TabInPlace.Controls.Add($Script:LblInPlace); $Script:TabInPlace.Controls.Add($lblIp); $Script:TabInPlace.Controls.Add($fi)

# --- Assemblage (ordre d'ajout : Fill d'abord, puis Top/Bottom)
$Script:Form.Controls.Add($split)
$Script:Form.Controls.Add($status)
$Script:Form.Controls.Add($header)

# --- Minuteur de rafraîchissement
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 200
$timer.Add_Tick({ Invoke-TimerTick })

$Script:Form.Add_Shown({
    try { $split.SplitterDistance = [int]($split.Height * 0.62) } catch { }
    try { $splitAudit.SplitterDistance = [int]($splitAudit.Height * 0.62) } catch { }
    Update-Header
    Update-SourcesGrid
    Write-Status ("Interface prête. Serveur {0}, {1} ({2} / {3}), version {4}." -f $env:COMPUTERNAME, $Script:OS.Caption, $Script:OS.EditionID, $Script:OS.InstallationType, $Script:OS.FullVersion) 'OK'
    Write-Status 'Commencez par l''onglet 1 : « Lancer l''audit global ».' 'INFO'
    $timer.Start()
})

$Script:Form.Add_FormClosing({
    param($s, $e)
    if ($Script:CurrentTask) {
        [void](Show-Msg "Une tâche est en cours ($($Script:CurrentTask.Name)). Interrompre DISM/SFC peut endommager le magasin : attendez la fin." -Icon 'Warning')
        $e.Cancel = $true
        return
    }
    $timer.Stop()
    Invoke-UiCleanup
})

[void]$Script:Form.ShowDialog()
$Script:Form.Dispose()
