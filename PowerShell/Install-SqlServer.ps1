#requires -Version 5.1
<#
.SYNOPSIS
 Settings-driven SQL installation with target-side signed ODBC 17/18 downloads.
.DESCRIPTION
 Revision: 2026-11-26-remote-odbc-download-1.
 Based on the user's 2026-11-24-source-recovery-1 settings-driven source.
 TEXT-REVIEWED ONLY; NOT parsed or executed in Windows PowerShell here.
 Requires 64-bit Windows PowerShell 5.1 on controller and execution target.

 IMPORTANT SETTINGS MIGRATION
 sqlOdbc17MsiPath now means an absolute HTTPS DOWNLOAD URL, not a local file.
 sqlOdbc18MsiPath is the separate absolute HTTPS DOWNLOAD URL for Driver 18.
 sqlOdbc17Version / sqlOdbc18Version are required package ProductVersion values.
 The package downloaded must match that exact configured version. Normal mode
 preserves a sufficient newer installed driver; it never deliberately downgrades.
 URLs select the actual bytes: changing a version does not select another URL.
 Use approved Microsoft package links. No hardcoded download URL/catalog exists.
 Local paths/UNC values in these two settings are deliberately rejected.
 Old application odbcDriverMsiPath is NOT silently interpreted as a URL.

 NORMAL ORDER (on the target)
 Read-only detection -> validate SQL/media plan -> check reboot/servicing state
 -> stage/verify BOTH required driver packages -> Driver 17 -> Driver 18
 -> verify both architectures and versions -> SQL Setup if needed -> SQL checks.
 A driver reboot result stops immediately with 3010 BEFORE SQL Setup. The next
 invocation rechecks drivers, reuses validated cached packages, and continues.
 A missing/invalid download, driver failure or unresolved reboot never falls
 through into SQL Setup. This cannot guarantee that SQL Setup itself succeeds.
 The sa prompt occurs on the controller only AFTER prerequisites are ready and
 a new SQL instance needs installation. Existing sa passwords are not changed.

 DRIVER 17 REPAIR
 -SqlOdbc17Only -RepairSqlOdbc17 preserves explicit isolated same-package repair.
 It requires matching installed ProductCode, PackageCode, ProductVersion and
 language, no transforms/patches, and a valid signed x64 English source MSI.
 An arbitrary latest Driver 17 download cannot replace an exact recovery MSI.
 Recovery uses msiexec /fv (repair/recache), NOT a file-copy-only operation.
 It never starts SQL Setup or the Driver 18 stage. It never directly edits the
 Windows Installer registry/cache. Use a reviewed maintenance/recovery plan.

 CACHE / LOGS / INTERRUPTION
 Default target cache root: C:\Temp\OnBaseSqlInstaller (configurable via
 sqlOdbcDownloadDirectory; it must be a dedicated subfolder under C:\Temp).
 Packages: <root>\ODBC17|ODBC18\<version>\<SHA256>\msodbcsql.msi.
 Logs: <root>\Logs. Retain packages, especially registered repair sources.
 Temp-cleanup software can delete these sources; this cache is NOT permanent
 Windows Installer cache storage. Windows Installer alone manages its cache.
 Downloads use .partial files; failed downloads are deleted. Only verified
 Microsoft-signed, x64, English, matching-version packages enter the cache.
 Hashes identify bytes; they are not independently approved pinned checksums.
 Normal TLS validation is mandatory, including each HTTPS redirect.
 Download settings contain URLs, not passwords or access tokens.

 An exclusive file lock prevents concurrent runs through this script. An
 installer-active.json marker blocks replay after interruption/timeout. Do not
 delete it merely to retry: assess PID/start time, MSI/SQL logs and servicing
 state first. No installer is forcibly killed. If an assessed obsolete marker
 needs clearing, an administrator must archive it manually; no bypass switch.
 -DetectOnly is read-only: no directory creation, downloads, locks or installers.
 It may report that a download/install WOULD be needed, not that it succeeded.

 SWITCHES / COMPATIBILITY
 CLI values override JSON; JSON overrides defaults.
 -SkipOdbc skips ONLY Driver 18, retaining Driver 17.
 -SqlOdbc17Only excludes SQL and Driver 18; repair authorization is CLI-only.
 Application driver identity is now explicitly Driver 18. OdbcVersion and
 OdbcDriverName are retained only for compatible callers requesting Driver 18.
 This script installs drivers, NOT a DSN, SSMS or the OnBase database.
 In Remote mode it restarts the target and waits; use -NoAutoReboot to return 3010 instead."
 The controller/coordinator owns reboot handling.
 SQL versions 2016/2017/2019/2022 and ISO/full-directory media are retained.
 Replace can uninstall ALL other-major instances; backups are NOT restored.
 SQL Setup receives SAPWD on its process command line; it is not printed here.
 Protect administrative access, setup logs, dumps and the package directories.
 Previous partial/failed SQL setup requires assessment, not automatic replay.
 Endpoint/delegation/proxy trust and required network access are not configured.

 EXIT: 0 ready/detection succeeded; 3010 stop/reboot/reassess; 1 manual action.
 Overall structured ExitCode agrees with the script's process exit code.
 Individual MSI outcomes are retained separately in driver reports.
.EXAMPLE
 .\PowerShell\Install-SqlServer.ps1 -SettingsFilePath .\Settings.json -DetectOnly
.EXAMPLE
 .\PowerShell\Install-SqlServer.ps1 -SettingsFilePath .\Settings.json
.EXAMPLE
 .\PowerShell\Install-SqlServer.ps1 -SqlOdbc17Only -RepairSqlOdbc17 -DetectOnly
.EXAMPLE
 .\PowerShell\Install-SqlServer.ps1 -SqlOdbc17Only -RepairSqlOdbc17
#>
[CmdletBinding()]
param(
    [Alias('SettingsPath')]
    [string]$SettingsFilePath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'Settings.json'),
    [ValidateSet('Local','Remote')][string]$DeploymentMode = 'Local',
    [string]$TargetMachine = '',
    [pscredential]$Credential,
    [string]$ConfigurationName = '',
    [string]$SqlSetupPath = '',
    [string]$InstanceName = 'SQL2K22',
    [ValidateRange(13,16)][int]$TargetMajorVersion = 16,
    [string]$SqlVersion = '',
    [string]$SqlInstance = '',
    [pscredential]$SaCredential,
    [string[]]$SysAdminAccounts = @('BUILTIN\Administrators'),
    [Alias('OnSqlVersionMismatch')]
    [ValidateSet('Stop','SideBySide','Replace')][string]$OnVersionMismatch = 'Stop',
    [switch]$SkipBackup,
    [string]$BackupPath = 'C:\Temp\SqlBackup',
    [string]$SqlOdbc17MsiPath = '',
    [string]$SqlOdbc18MsiPath = '',
    [string]$SqlOdbc17Version = '',
    [string]$SqlOdbc18Version = '',
    [string]$SqlOdbcDownloadDirectory = 'C:\Temp\OnBaseSqlInstaller',
    [ValidateRange(30,7200)][int]$OdbcDownloadTimeoutSeconds = 600,
    [string]$OdbcDriverName = 'ODBC Driver 18 for SQL Server',
    [string]$OdbcVersion = '',
    # Retained only to return an explicit migration error for legacy callers.
    [string]$OdbcDriverMsiPath = '',
    [switch]$SqlOdbc17Only,
    [switch]$RepairSqlOdbc17,
    [switch]$SkipOdbc,
    [switch]$DetectOnly,
    [switch]$NonInteractive,
    [switch]$NoAutoReboot,
    [ValidateRange(1,5)][int]$MaxRebootCycles = 3,
    [ValidateRange(120,3600)][int]$RebootTimeoutSeconds = 1200,
    [ValidateRange(5,120)][int]$RebootPollSeconds = 15,
    [ValidateRange(1,1048576)][int]$MinFreeSpaceGB = 10,
    [ValidateRange(1,1440)][int]$TimeoutMinutes = 60
)
$ErrorActionPreference = 'Stop'
$session = $null
$exitCode = 1
$saForInstall = $null
$wasBound = @{}
foreach ($key in $PSBoundParameters.Keys) { $wasBound[$key] = $true }

function Get-SettingValue {
    param($Object,[string]$Name)
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property -or $null -eq $property.Value) { return $null }
    if ($property.Value -is [string] -and [string]::IsNullOrWhiteSpace($property.Value)) { return $null }
    return $property.Value
}
function ConvertTo-PackageVersion {
    param([string]$Text,[int]$Major,[string]$Label)
    [version]$parsed = $null
    if (-not [version]::TryParse($Text,[ref]$parsed) -or $parsed.Major -ne $Major -or $parsed.Build -lt 0) {
        throw "$Label must be the exact MSI ProductVersion for Driver $Major (at least major.minor.build)."
    }
    return [version]('{0}.{1}.{2}.{3}' -f $parsed.Major,$parsed.Minor,$parsed.Build,([math]::Max(0,$parsed.Revision)))
}
function Assert-DownloadUrl {
    param([string]$Text,[string]$Label)
    [uri]$uri = $null
    if ([string]::IsNullOrWhiteSpace($Text) -or -not [uri]::TryCreate($Text,[UriKind]::Absolute,[ref]$uri)) {
        throw "$Label must contain an absolute HTTPS MSI download URL, not the old local/share MSI path."
    }
    if ($uri.Scheme -ne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.Fragment) {
        throw "$Label requires HTTPS with a host, no embedded credentials and no fragment."
    }
}
function Test-SaCredentialValue {
    param([pscredential]$Value)
    if ($null -eq $Value) { return $false }
    $plain = $null
    try {
        $plain = $Value.GetNetworkCredential().Password
        if ([string]::IsNullOrEmpty($plain) -or $plain.Length -lt 8 -or
            $plain -match '["\r\n\x00]' -or $plain.EndsWith('\')) { return $false }
        $classes = 0
        if ($plain -cmatch '[A-Z]') { $classes++ }
        if ($plain -cmatch '[a-z]') { $classes++ }
        if ($plain -match '[0-9]') { $classes++ }
        if ($plain -match '[^A-Za-z0-9]') { $classes++ }
        return ($classes -ge 3)
    } finally { $plain = $null }
}
# Used only when sqlOdbc17Version/sqlOdbc18Version is blank: reads the
# ProductVersion of the MSI the URL serves right now. The VM still verifies
# signature, product, architecture, language and this exact version.
function Resolve-OdbcPackageVersion {
 param([string]$Url,[string]$Label)
  [string]$file=Join-Path $env:TEMP ('odbc-'+[guid]::NewGuid().ToString('N')+'.msi')
 $wi=$null;$db=$null;$view=$null;$record=$null
 $previousProtocol=[Net.ServicePointManager]::SecurityProtocol
 $previousProgress=$ProgressPreference
 try{
  [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
  $ProgressPreference='SilentlyContinue'
  Invoke-WebRequest -Uri $Url -OutFile $file -UseBasicParsing -ErrorAction Stop
  $wi=New-Object -ComObject WindowsInstaller.Installer
  $db=$wi.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$wi,[object[]]@([string]$file,[int]0))
  $view=$db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@("SELECT Value FROM Property WHERE Property='ProductVersion'"))
  $null=$view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)
  $record=$view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)
  if($null -eq $record){throw "${Label}: downloaded MSI has no ProductVersion."}
  $text=[string]$record.GetType().InvokeMember('StringData','GetProperty',$null,$record,@(1))
  $null=$view.GetType().InvokeMember('Close','InvokeMethod',$null,$view,$null)
  Write-Host "[Settings] $Label not set; URL currently serves version $text."
  return $text
 }catch{throw "${Label} is blank and could not be read from $Url on the controller: $($_.Exception.Message)"}
 finally{
  foreach($o in @($record,$view,$db,$wi)){if($o){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o)}}
  [Net.ServicePointManager]::SecurityProtocol=$previousProtocol
  $ProgressPreference=$previousProgress
  Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
 }
}

$sqlScript = {
    param([hashtable]$Options,[pscredential]$SaCred,[string]$Mode)
    $ErrorActionPreference = 'Stop'
    $pc = $env:COMPUTERNAME
    $root = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
    $instance = [string]$Options.InstanceName
    $targetMajor = [int]$Options.TargetMajorVersion
    $driver17Only = [bool]$Options.SqlOdbc17Only
    $repair17 = [bool]$Options.RepairSqlOdbc17
    $include18 = (-not $driver17Only -and -not [bool]$Options.SkipOdbc)
    $detect = ($Mode -eq 'Detect')
    $cacheRoot = [string]$Options.SqlOdbcDownloadDirectory
    $lock = $null
    $markerPath = $null
    $markerOwned = $false
    $sqlSetupCode = $null
    $plans = @()
    $reports = @{
        '17' = [pscustomobject]@{ Major=17; Status='NotRun'; RequestedVersion=$Options.SqlOdbc17Version; InstalledVersion=''; Action=''; SourceHost=''; CachedMsi=''; Sha256=''; LogPath=''; MsiExitCode=$null; ProductCode=''; PackageCode=''; InstalledPackageCode=''; LocalPackage=''; CacheVerified=$false }
        '18' = [pscustomobject]@{ Major=18; Status='Skipped'; RequestedVersion=$Options.SqlOdbc18Version; InstalledVersion=''; Action=''; SourceHost=''; CachedMsi=''; Sha256=''; LogPath=''; MsiExitCode=$null; ProductCode=''; PackageCode=''; InstalledPackageCode=''; LocalPackage=''; CacheVerified=$false }
    }
    function Get-Value {
        param($Object,[string]$Name)
        if ($null -ne $Object) {
            $p = $Object.PSObject.Properties[$Name]
            if ($null -ne $p) { return $p.Value }
        }
        return $null
    }
    function Normalize-Version {
        param([string]$Text)
        [version]$v = $null
        if (-not [version]::TryParse($Text,[ref]$v) -or $v.Build -lt 0) { throw 'Unrecognized package/installed version.' }
        return [version]('{0}.{1}.{2}.{3}' -f $v.Major,$v.Minor,$v.Build,([math]::Max(0,$v.Revision)))
    }
    function Normalize-Guid {
        param([string]$Value)
        $g = [guid]::Empty
        if (-not [guid]::TryParse($Value,[ref]$g) -or $g -eq [guid]::Empty) { throw 'MSI identity GUID is missing or invalid; maintenance refused.' }
        return $g.ToString('B').ToUpperInvariant()
    }
    function Get-SqlInstances {
        $path = "$root\Instance Names\SQL"
        if (-not (Test-Path -LiteralPath $path)) { return }
        $map = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        foreach ($p in $map.PSObject.Properties) {
            if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') -or $p.MemberType -ne 'NoteProperty') { continue }
            $id = [string]$p.Value
            $setup = Get-ItemProperty -LiteralPath "$root\$id\Setup" -ErrorAction Stop
            $auth = Get-ItemProperty -LiteralPath "$root\$id\MSSQLServer" -ErrorAction Stop
            $text = [string](Get-Value $setup 'Version')
            if (-not $text) { $text = [string](Get-Value $setup 'PatchLevel') }
            [version]$v = $null
            if (-not [version]::TryParse($text,[ref]$v)) { throw "SQL instance '$($p.Name)' version unreadable; assess partial setup." }
            $serviceName = if ($p.Name -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { 'MSSQL$' + $p.Name }
            $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            [pscustomobject]@{
                Instance=$p.Name
                Server=$(if ($p.Name -eq 'MSSQLSERVER') { $pc } else { "$pc\$($p.Name)" })
                Major=$v.Major
                Version=$(if (Get-Value $setup 'PatchLevel') { Get-Value $setup 'PatchLevel' } else { $text })
                Edition=(Get-Value $setup 'Edition')
                MixedMode=((Get-Value $auth 'LoginMode') -eq 2)
                Service=$serviceName
                Status=$(if ($service) { [string]$service.Status } else { 'NotFound' })
            }
        }
    }
    function Get-DriverState {
        param([int]$Major)
        $name = "ODBC Driver $Major for SQL Server"
        $entries = @(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { ([string](Get-Value $_ 'DisplayName')).Trim() -ieq "Microsoft $name" })
        if ($entries.Count -gt 1) { throw "Duplicate native x64 Driver $Major MSI registrations; assess before maintenance." }
        $v = $null; $product = ''
        if ($entries.Count -eq 1) {
            $v = Normalize-Version ([string](Get-Value $entries[0] 'DisplayVersion'))
            if ($v.Major -ne $Major) { throw "Unexpected Driver $Major registered version." }
            $product = Normalize-Guid ([string](Get-Value $entries[0] 'PSChildName'))
        }
        # Enumerate rather than treating an access-denied inventory as an absent driver.
        $d64 = @(Get-OdbcDriver -Platform '64-bit' -ErrorAction Stop | Where-Object { $_.Name -eq $name })
        $d32 = @(Get-OdbcDriver -Platform '32-bit' -ErrorAction Stop | Where-Object { $_.Name -eq $name })
        [pscustomobject]@{ Version=$v; ProductCode=$product; Count=$entries.Count; Has64=($d64.Count -gt 0); Has32=($d32.Count -gt 0) }
    }
    function New-Result {
        param([string]$Status,[string]$Message,$Selected,[bool]$Reboot=$false)
        $inventory = @(); $inventoryError = $null
        try { $inventory = @(Get-SqlInstances) } catch { $inventoryError = $_.Exception.Message }
        $d32 = @(); $d64 = @(); $odbcError = $null; $missing = @()
        if ($include18) {
            try {
                $d32 = @(Get-OdbcDriver -Platform '32-bit' -ErrorAction Stop | Where-Object { $_.Name -like '*SQL*' } | Select-Object -ExpandProperty Name)
                $d64 = @(Get-OdbcDriver -Platform '64-bit' -ErrorAction Stop | Where-Object { $_.Name -like '*SQL*' } | Select-Object -ExpandProperty Name)
                if ($d32 -notcontains 'ODBC Driver 18 for SQL Server') { $missing += '32-bit' }
                if ($d64 -notcontains 'ODBC Driver 18 for SQL Server') { $missing += '64-bit' }
            } catch { $odbcError = $_.Exception.Message; $missing = @('Unknown') }
        }
        $code = if ($Reboot) { 3010 } elseif ($Status -in @('Ready','PrerequisitesReady','Skipped','NotInstalled')) { 0 } else { 1 }
        [pscustomobject]@{
            Computer=$pc; Status=$Status; Message=$Message; ExitCode=$code; RebootRequired=$Reboot
            SqlInstance=$(if ($Selected) { $Selected.Server } else { $null })
            SqlSetupExitCode=$sqlSetupCode; Instances=$inventory; SqlInventoryError=$inventoryError
            OdbcSkipped=(-not $include18); OdbcDrivers32=$d32; OdbcDrivers64=$d64; OdbcMissing=$missing; OdbcInventoryError=$odbcError
            SqlOdbc17Only=$driver17Only; SqlOdbc17RepairRequested=$repair17
            SqlOdbc17Status=$reports['17'].Status; SqlOdbc17Version=$reports['17'].InstalledVersion
            SqlOdbc17MsiPath=$Options.SqlOdbc17MsiPath; SqlOdbc17CachedMsi=$reports['17'].CachedMsi
            SqlOdbc17LogPath=$reports['17'].LogPath; SqlOdbc17Sha256=$reports['17'].Sha256
            SqlOdbc17ProductCode=$reports['17'].ProductCode; SqlOdbc17PackageCode=$reports['17'].PackageCode
            SqlOdbc17InstalledPackageCode=$reports['17'].InstalledPackageCode
            SqlOdbc17LocalPackage=$reports['17'].LocalPackage; SqlOdbc17CacheVerified=$reports['17'].CacheVerified
            SqlOdbc17MsiExitCode=$reports['17'].MsiExitCode
            SqlOdbc18Status=$reports['18'].Status; SqlOdbc18Version=$reports['18'].InstalledVersion
            SqlOdbc18CachedMsi=$reports['18'].CachedMsi; SqlOdbc18LogPath=$reports['18'].LogPath
            DriverReports=@($reports['17'],$reports['18'])
        }
    }
    function Test-PendingReboot {
        if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) { return $true }
        $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
        return (@((Get-Value $sm 'PendingFileRenameOperations') | Where-Object { $_ }).Count -gt 0)
    }
    function Assert-NoReparse {
        param([string]$Path)
        $cursor = [IO.Path]::GetFullPath($Path)
        while ($cursor) {
            if (Test-Path -LiteralPath $cursor) {
                $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not allowed in provisioning storage paths.' }
            }
            $parent = Split-Path -Parent $cursor
            if (-not $parent -or $parent -eq $cursor) { break }
            $cursor = $parent
        }
    }
    function Protect-Directory {
        param([string]$Path)
        Assert-NoReparse $Path
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null }
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer) { throw 'Expected a provisioning directory.' }
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $acl.SetOwner($admins)
        foreach ($sidText in @('S-1-5-32-544','S-1-5-18')) {
            $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
            $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,
                [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
                [Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
            [void]$acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    }
    function Assert-NoActiveMarker {
        if (Test-Path -LiteralPath $markerPath) {
            throw "An unresolved installer marker exists: $markerPath. Assess process identity, servicing and logs before an administrator archives it. No retry/SQL Setup authorized."
        }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress') {
            throw 'Windows Installer reports an active operation; no new installer started.'
        }
    }
    function Invoke-Proc {
        param([string]$Exe,[string]$Arguments,[int]$Minutes,[string]$Label,[string]$LogPath)
        Assert-NoActiveMarker
        $marker = [ordered]@{ Label=$Label; StartedUtc=[DateTime]::UtcNow.ToString('o'); ProcessId=$null; ProcessStartUtc=$null; LogPath=$LogPath; State='LaunchPending' }
        $marker | ConvertTo-Json | Set-Content -LiteralPath $markerPath -Encoding UTF8 -ErrorAction Stop
        $markerOwned = $false
        try {
            $process = Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru -ErrorAction Stop
        } catch {
            Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
            throw 'Installer could not be launched; no automatic retry. Review paths, elevation and logs.'
        }
        $markerOwned = $true
        $null = $process.Handle
        $marker.ProcessId = $process.Id
        try { $marker.ProcessStartUtc = $process.StartTime.ToUniversalTime().ToString('o') } catch { $marker.ProcessStartUtc = 'Unavailable' }
        $marker.State = 'RunningOrUncertain'
        $marker | ConvertTo-Json | Set-Content -LiteralPath $markerPath -Encoding UTF8 -ErrorAction Stop
        if (-not $process.WaitForExit($Minutes * 60000)) {
            throw "Installer wait exceeded $Minutes minutes; PID $($process.Id) was NOT killed. Inspect $LogPath and $markerPath before further maintenance."
        }
        $process.WaitForExit()
        $code = [int]$process.ExitCode
        # A known process result is recorded. Do not remove the marker after a
        # timeout, transport loss, or unexpected interruption.
        $marker.State = 'Returned'; $marker['ExitCode'] = $code
        $marker | ConvertTo-Json | Set-Content -LiteralPath $markerPath -Encoding UTF8 -ErrorAction Stop
        Remove-Item -LiteralPath $markerPath -Force -ErrorAction Stop
        $process.Dispose()
        return $code
    }
    function Invoke-Sql {
        param([string]$Server,[string]$Sql)
        $b = [System.Data.SqlClient.SqlConnectionStringBuilder]::new()
        $b.DataSource=$Server; $b.InitialCatalog='master'; $b.IntegratedSecurity=$true; $b.TrustServerCertificate=$true
        $connection = [System.Data.SqlClient.SqlConnection]::new($b.ConnectionString)
        $command = $null; $reader = $null
        try {
            $connection.Open(); $command=$connection.CreateCommand()
            $command.CommandText=$Sql; $command.CommandTimeout=3600
            $table=[Data.DataTable]::new(); $reader=$command.ExecuteReader(); $table.Load($reader)
            return ,$table
        } finally {
            if ($reader) { $reader.Dispose() }; if ($command) { $command.Dispose() }; $connection.Dispose()
        }
    }
    function Read-MsiProperties {
        param([string]$Path)
        $wi=$null; $db=$null; $summary=$null; $properties=@{}
        try {
            $wi=New-Object -ComObject WindowsInstaller.Installer
            $db=$wi.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$wi,@($Path,0))
            foreach ($name in @('ProductName','ProductVersion','ProductCode','ProductLanguage','Manufacturer')) {
                $view=$null; $record=$null
                try {
                    $query="SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$name'"
                    $view=$db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@($query))
                    $null=$view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)
                    $record=$view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)
                    if ($null -eq $record) { throw "MSI property '$name' is absent." }
                    $properties[$name]=[string]$record.GetType().InvokeMember('StringData','GetProperty',$null,$record,@(1))
                } finally {
                    if ($view) { $null=$view.GetType().InvokeMember('Close','InvokeMethod',$null,$view,$null) }
                    if ($record) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record) }
                    if ($view) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view) }
                }
            }
            $summary=$db.GetType().InvokeMember('SummaryInformation','GetProperty',$null,$db,@(0))
            $properties.Template=[string]$summary.GetType().InvokeMember('Property','GetProperty',$null,$summary,@(7))
            $properties.PackageCode=[string]$summary.GetType().InvokeMember('Property','GetProperty',$null,$summary,@(9))
            return $properties
        } finally {
            if ($summary) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary) }
            if ($db) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db) }
            if ($wi) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($wi) }
        }
    }
    function Get-InstalledMsiIdentity {
        param([string]$ProductCode)
        $product=Normalize-Guid $ProductCode
        $wi=$null; $patches=$null; $values=@{}
        try {
            $wi=New-Object -ComObject WindowsInstaller.Installer
            foreach ($name in @('PackageCode','VersionString','Language','LocalPackage','Transforms')) {
                $values[$name]=[string]$wi.GetType().InvokeMember('ProductInfo','GetProperty',$null,$wi,@($product,$name))
            }
            $patches=$wi.GetType().InvokeMember('Patches','GetProperty',$null,$wi,@($product))
            if ($null -eq $patches) { throw 'Could not enumerate installed product patches.' }
            $count=[int]$patches.GetType().InvokeMember('Count','GetProperty',$null,$patches,$null)
            [pscustomobject]@{ ProductCode=$product; PackageCode=(Normalize-Guid $values.PackageCode); Version=(Normalize-Version $values.VersionString); Language=$values.Language; LocalPackage=$values.LocalPackage; Transforms=$values.Transforms; PatchCount=$count }
        } catch { throw 'Cannot establish registered MSI identity/patch state. No recovery bypass is permitted.' }
        finally {
            if ($patches) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($patches) }
            if ($wi) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($wi) }
        }
    }
    function Assert-RepairIdentity {
        param($Properties,$Installed)
        if ($Installed.Count -ne 1 -or $null -eq $Installed.Version) { throw 'Driver 17 recovery requires exactly one installed x64 MSI registration.' }
        $identity=Get-InstalledMsiIdentity $Installed.ProductCode
        if ((Normalize-Guid $Properties.ProductCode) -ine $identity.ProductCode -or
            (Normalize-Guid $Properties.PackageCode) -ine $identity.PackageCode -or
            (Normalize-Version $Properties.ProductVersion) -ne $identity.Version -or
            $Installed.Version -ne $identity.Version -or
            [string]$Properties.ProductLanguage -ne $identity.Language -or
            ($Properties.Template -split ';')[0] -ine 'x64') { throw 'Driver 17 recovery source does not match registered ProductCode, PackageCode, version, architecture and language.' }
        if ($identity.PatchCount -ne 0 -or -not [string]::IsNullOrWhiteSpace($identity.Transforms)) { throw 'Patched/transformed Driver 17 requires a reviewed package-specific maintenance procedure.' }
        return $identity
    }
    function Assert-SignedPackage {
        param([string]$Path,[int]$Major,[version]$ExpectedVersion)
        Assert-NoReparse $Path
        $signature=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
            $null -eq $signature.SignerCertificate -or
            $signature.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { throw "Driver $Major MSI does not have a valid Microsoft Corporation signature." }
        $p=Read-MsiProperties $Path
        if ($p.ProductName -ine "Microsoft ODBC Driver $Major for SQL Server" -or
            (Normalize-Version $p.ProductVersion) -ne $ExpectedVersion -or
            ($p.Template -split ';')[0] -ine 'x64' -or $p.ProductLanguage -ne '1033') { throw "Downloaded Driver $Major package must match its configured exact version, x64 architecture and English language (1033)." }
        $p.ProductCode=Normalize-Guid $p.ProductCode; $p.PackageCode=Normalize-Guid $p.PackageCode
        return $p
    }
    function Get-DriverPlan {
        param([int]$Major,[string]$Url,[string]$VersionText)
        $wanted=Normalize-Version $VersionText
        if ($wanted.Major -ne $Major) { throw "Driver $Major requested version has wrong major." }
        $installed=Get-DriverState $Major
        $action='Install'
        if ($repair17 -and $Major -eq 17) {
            if ($installed.Count -ne 1 -or $installed.Version -ne $wanted) { throw 'Driver 17 repair requires the configured exact installed version; it never installs/upgrades another version.' }
            $identity=Get-InstalledMsiIdentity $installed.ProductCode
            if ($identity.Version -ne $wanted -or $identity.Language -ne '1033' -or $identity.PatchCount -ne 0 -or
                -not [string]::IsNullOrWhiteSpace($identity.Transforms)) { throw 'Registered Driver 17 identity/language/patch state is not supported by isolated recovery.' }
            $action='RepairSource'
            $reports['17'].InstalledPackageCode=$identity.PackageCode
            $reports['17'].LocalPackage=$identity.LocalPackage
        } elseif ($installed.Count -eq 1) {
            if ($installed.Version -ge $wanted) {
                if (-not $installed.Has64 -or -not $installed.Has32) { throw "Driver $Major same/newer product has incomplete ODBC registrations. Assess maintenance; no forced reinstall/downgrade." }
                $action='Skip'
            } else {
                if (-not $installed.Has64) { throw "Driver $Major MSI/ODBC registration is inconsistent; assess before upgrading." }
                $action='Upgrade'
            }
        } elseif ($installed.Has64 -or $installed.Has32) { throw "Driver $Major registrations exist without an identifiable native MSI product; assess before installing." }
        $report=$reports[[string]$Major]
        $report.Action=$action; $report.Status='Planned'+$action; $report.InstalledVersion=[string]$installed.Version
        $report.SourceHost=([uri]$Url).Host
        [pscustomobject]@{ Major=$Major; Url=$Url; Version=$wanted; Action=$action; State=$installed; Properties=$null; Path=''; Sha256='' }
    }
    function Receive-HttpsFile {
        param([string]$Url,[string]$Destination)
        $uri=[uri]$Url
        $previousProtocol=[Net.ServicePointManager]::SecurityProtocol
        $previousCallback=[Net.ServicePointManager]::ServerCertificateValidationCallback
        $clock=[Diagnostics.Stopwatch]::StartNew()
        try {
            [Net.ServicePointManager]::ServerCertificateValidationCallback=$null
            [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
            for ($redirect=0; $redirect -le 5; $redirect++) {
                if ($uri.Scheme -ne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.Fragment) { throw 'Every download redirect must remain an absolute HTTPS URL without embedded credentials.' }
                $remaining=[int]([int]$Options.OdbcDownloadTimeoutSeconds*1000-$clock.ElapsedMilliseconds)
                if ($remaining -le 0) { throw 'ODBC download exceeded its configured deadline.' }
                $request=[Net.HttpWebRequest]::Create($uri)
                $request.AllowAutoRedirect=$false; $request.UseDefaultCredentials=$false
                $request.Timeout=[math]::Min(30000,$remaining)
                $request.ReadWriteTimeout=[math]::Min(30000,$remaining)
                $response=$null; $input=$null; $output=$null
                try {
                    $response=[Net.HttpWebResponse]$request.GetResponse()
                    $status=[int]$response.StatusCode
                    if ($status -in @(301,302,303,307,308)) {
                        if ($redirect -eq 5) { throw 'Too many download redirects.' }
                        $location=$response.Headers['Location']
                        if (-not $location) { throw 'Download redirect has no Location.' }
                        $uri=[uri]::new($uri,$location)
                        continue
                    }
                    if ($status -ne 200) { throw 'ODBC download did not return HTTP 200.' }
                    $input=$response.GetResponseStream()
                    $output=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                    $buffer=New-Object byte[] 65536
                    $total=[long]0
                    while (($count=$input.Read($buffer,0,$buffer.Length)) -gt 0) {
                        if ($clock.Elapsed.TotalSeconds -ge [int]$Options.OdbcDownloadTimeoutSeconds) { throw 'ODBC download deadline exceeded.' }
                        $total+=$count
                        if ($total -gt 536870912) { throw 'ODBC MSI exceeds the 512 MiB download safety limit.' }
                        $output.Write($buffer,0,$count)
                    }
                    if ($total -le 0 -or ($response.ContentLength -ge 0 -and $response.ContentLength -ne $total)) { throw 'ODBC download is empty or incomplete.' }
                    $output.Flush()
                    return
                } finally {
                    if ($output) { $output.Dispose() }; if ($input) { $input.Dispose() }
                    if ($response) { $response.Dispose() }; $request.Abort()
                }
            }
            throw 'ODBC download did not complete.'
        } finally {
            $clock.Stop()
            [Net.ServicePointManager]::ServerCertificateValidationCallback=$previousCallback
            [Net.ServicePointManager]::SecurityProtocol=$previousProtocol
        }
    }
    function Set-PlanPackage {
        param($Plan,[string]$Path,$Properties,[string]$Hash)
        if ($Plan.Action -eq 'RepairSource') { $null=Assert-RepairIdentity $Properties (Get-DriverState 17) }
        $Plan.Path=$Path; $Plan.Properties=$Properties; $Plan.Sha256=$Hash
        $r=$reports[[string]$Plan.Major]
        $r.CachedMsi=$Path; $r.ProductCode=$Properties.ProductCode; $r.PackageCode=$Properties.PackageCode; $r.Sha256=$Hash
    }
    function Stage-DriverPackage {
        param($Plan)
        if ($Plan.Action -eq 'Skip') { return }
        $family=Join-Path $cacheRoot ('ODBC'+$Plan.Major)
        Protect-Directory $family
        $versionRoot=Join-Path $family $Plan.Version.ToString()
        Protect-Directory $versionRoot
        foreach ($directory in @(Get-ChildItem -LiteralPath $versionRoot -Directory -Force -ErrorAction Stop)) {
            if ($directory.Name -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Unexpected item in version-specific package cache; review cache contents.' }
            Assert-NoReparse $directory.FullName
            $candidate=Join-Path $directory.FullName 'msodbcsql.msi'
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
            $hash=(Get-FileHash -LiteralPath $candidate -Algorithm SHA256 -ErrorAction Stop).Hash
            if ($hash -ine $directory.Name) { throw 'Cached MSI hash does not match its protected cache directory.' }
            $p=Assert-SignedPackage $candidate $Plan.Major $Plan.Version
            if ($Plan.Action -eq 'RepairSource') {
                $identity=Get-InstalledMsiIdentity (Get-DriverState 17).ProductCode
                if ($p.ProductCode -ine $identity.ProductCode -or $p.PackageCode -ine $identity.PackageCode) { continue }
            }
            Set-PlanPackage $Plan $candidate $p $hash
            Write-Host "[$pc] Reusing verified Driver $($Plan.Major) package $($Plan.Version)."
            return
        }
        $incomingRoot=Join-Path $cacheRoot 'Incoming'; Protect-Directory $incomingRoot
        $partial=Join-Path $incomingRoot ('download-'+[guid]::NewGuid().ToString('N')+'.msi.partial')
        $downloadedMsi=Join-Path $incomingRoot ('verified-'+[guid]::NewGuid().ToString('N')+'.msi')
        try {
            Write-Host "[$pc] Downloading Driver $($Plan.Major) on target from configured HTTPS host $(([uri]$Plan.Url).Host)..."
            Receive-HttpsFile $Plan.Url $partial
            # Rename only within protected incoming storage; not accepted as a
            # final package until signature, MSI identity/version and hash pass.
            Move-Item -LiteralPath $partial -Destination $downloadedMsi -ErrorAction Stop
            $p=Assert-SignedPackage $downloadedMsi $Plan.Major $Plan.Version
            if ($Plan.Action -eq 'RepairSource') { $null=Assert-RepairIdentity $p (Get-DriverState 17) }
            $hash=(Get-FileHash -LiteralPath $downloadedMsi -Algorithm SHA256 -ErrorAction Stop).Hash
            $packageRoot=Join-Path $versionRoot $hash; Protect-Directory $packageRoot
            $final=Join-Path $packageRoot 'msodbcsql.msi'
            if (Test-Path -LiteralPath $final) { throw 'Cache package appeared during staging; do not overwrite it automatically.' }
            Move-Item -LiteralPath $downloadedMsi -Destination $final -ErrorAction Stop
            Set-PlanPackage $Plan $final $p $hash
        } finally {
            foreach ($path in @($partial,$downloadedMsi)) {
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
            }
        }
    }
    function Assert-DriversReady {
        foreach ($plan in $plans) {
            $state=Get-DriverState $plan.Major
            if ($state.Count -ne 1 -or $null -eq $state.Version -or $state.Version -lt $plan.Version -or -not $state.Has64 -or -not $state.Has32) {
                throw "Driver $($plan.Major) required version/both-architecture registrations are not ready. SQL Setup will not start."
            }
        }
    }
    function Verify-RecachedDriver17 {
        param($Plan)
        $state=Get-DriverState 17
        $identity=Assert-RepairIdentity $Plan.Properties $state
        if (-not $state.Has64 -or -not $state.Has32 -or -not $identity.LocalPackage -or
            -not (Test-Path -LiteralPath $identity.LocalPackage -PathType Leaf)) { throw 'Driver 17 maintenance returned success but driver registrations/registered LocalPackage are not verified.' }
        $p=Read-MsiProperties $identity.LocalPackage
        # Cached MSI bytes/signature may differ after Windows Installer strips
        # embedded payload. Compare package identity, not source/cache hashes.
        if ((Normalize-Guid $p.ProductCode) -ine $Plan.Properties.ProductCode -or
            (Normalize-Guid $p.PackageCode) -ine $Plan.Properties.PackageCode -or
            (Normalize-Version $p.ProductVersion) -ne $Plan.Version -or $p.ProductLanguage -ne '1033' -or
            ($p.Template -split ';')[0] -ine 'x64') { throw 'Registered cached Driver 17 MSI identity does not match the approved recovery source.' }
        $reports['17'].CacheVerified=$true; $reports['17'].LocalPackage=$identity.LocalPackage
    }
    function Install-DriverPlan {
        param($Plan)
        $r=$reports[[string]$Plan.Major]
        if ($Plan.Action -eq 'Skip') {
            $r.Status='SkippedSameOrNewer'
            Write-Host "[$pc] Driver $($Plan.Major) $($Plan.State.Version) already satisfies $($Plan.Version); no download/reinstall."
            return $false
        }
        if (Test-PendingReboot) { $r.Status='RebootRequired'; return $true }
        if ((Get-FileHash -LiteralPath $Plan.Path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $Plan.Sha256) { throw 'Staged driver bytes changed before installation.' }
        $p=Assert-SignedPackage $Plan.Path $Plan.Major $Plan.Version
        $now=Get-DriverState $Plan.Major
        if ($Plan.Action -eq 'RepairSource') {
            $null=Assert-RepairIdentity $p $now
        } elseif ($now.Count -eq 1 -and $now.Version -ge $Plan.Version) {
            if (-not $now.Has32 -or -not $now.Has64) { throw 'Driver state changed to an incomplete same/newer installation; assess before servicing.' }
            $r.Status='SkippedSameOrNewer'; $r.InstalledVersion=[string]$now.Version
            return $false
        }
        $logRoot=Join-Path $cacheRoot 'Logs'
        $log=Join-Path $logRoot ('ODBC{0}-{1}-{2:yyyyMMdd-HHmmss}-{3}.log' -f $Plan.Major,$Plan.Action,(Get-Date),[guid]::NewGuid().ToString('N'))
        $r.LogPath=$log
        if ($Plan.Action -eq 'RepairSource') {
            $r.Status='RepairingSource'
            Write-Warning "[$pc] Explicit same-package Driver 17 repair/recache; SQL and Driver 18 will not run."
            $arguments='/fv "{0}" /qn /norestart /L*v "{1}"' -f $Plan.Path,$log
        } else {
            $r.Status='Installing'
            $arguments='/i "{0}" /qn /norestart IACCEPTMSODBCSQLLICENSETERMS=YES ADDLOCAL=ALL /L*v "{1}"' -f $Plan.Path,$log
        }
        $code=Invoke-Proc (Join-Path $env:WINDIR 'System32\msiexec.exe') $arguments 15 ('ODBC'+$Plan.Major+'-'+$Plan.Action) $log
        $r.MsiExitCode=$code
        if ($code -in @(3010,1641)) { $r.Status='RebootRequired'; return $true }
        if ($code -ne 0) { $r.Status='Failed'; throw "Driver $($Plan.Major) maintenance failed with exit $code. See $log. SQL Setup was not started by this run; do not substitute another recovery MSI or edit Installer cache/registry."
        }
        $after=Get-DriverState $Plan.Major
        if ($after.Count -ne 1 -or $after.Version -lt $Plan.Version -or -not $after.Has64 -or -not $after.Has32) { $r.Status='VerificationFailed'; throw "Driver $($Plan.Major) returned success but both-architecture/version checks failed; SQL Setup not authorized." }
        $r.InstalledVersion=[string]$after.Version
        if ($Plan.Action -eq 'RepairSource') { Verify-RecachedDriver17 $Plan; $r.Status='RepairedAndRecached' }
        else { $r.Status='InstalledOrUpgraded' }
        if (Test-PendingReboot) { $r.Status='RebootRequired'; return $true }
        return $false
    }
    function Get-SqlPlan {
        $all=@(Get-SqlInstances)
        $same=$all | Where-Object { $_.Instance -eq $instance } | Select-Object -First 1
        $match=$all | Where-Object { $_.Instance -eq $instance -and $_.Major -eq $targetMajor } | Select-Object -First 1
        $others=@($all | Where-Object { $_.Major -ne $targetMajor })
        $replace=@()
        if ($null -eq $match) {
            if ($same -and $Options.OnVersionMismatch -ne 'Replace') { throw 'Requested instance name is occupied by a different SQL major; choose a different name or assess explicit Replace.' }
            if ($others.Count -gt 0 -and $Options.OnVersionMismatch -eq 'Stop') { throw 'Other SQL major versions exist; explicitly assess SideBySide or Replace.' }
            if ($Options.OnVersionMismatch -eq 'Replace') { $replace=$others }
            if (-not $same) {
                $serviceName=if ($instance -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { 'MSSQL$'+$instance }
                $defaultId='MSSQL{0}.{1}' -f $targetMajor,$instance
                $data=Join-Path $env:ProgramFiles ("Microsoft SQL Server\$defaultId\MSSQL\DATA")
                if ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or
                    (Test-Path -LiteralPath "$root\$defaultId") -or (Test-Path -LiteralPath $data)) { throw 'Possible partial SQL instance found; assess prior Setup logs. Isolated Driver 17 maintenance remains available via SqlOdbc17Only.' }
            }
        } elseif ($match.Status -eq 'NotFound') { throw 'SQL registry instance has no service; assess the partial installation.' }
        [pscustomobject]@{ All=$all; Selected=$match; NeedInstall=($null -eq $match); ReplaceCandidates=@($replace) }
    }
    function Assert-SqlSource {
        param($Plan)
        if (-not $Plan.NeedInstall) { return }
        $source=[string]$Options.SqlSetupPath
        if (-not $source -or -not (Test-Path -LiteralPath $source)) { throw 'New SQL installation needs an accessible target-local/UNC ISO or complete SQL media directory in sqlSetupPath.' }
        if ([IO.Path]::GetExtension($source) -ieq '.iso') {
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'SQL ISO source must be a file.' }
        } elseif (-not (Test-Path -LiteralPath (Join-Path $source 'setup.exe') -PathType Leaf)) { throw 'SQL source must be an ISO or full media directory containing setup.exe; no EXE downloader.' }
        $free=[math]::Round((Get-PSDrive C).Free/1GB,1)
        if ($free -lt [int]$Options.MinFreeSpaceGB) { throw 'Insufficient free space on C: for the configured SQL threshold; allow additional media/package staging space.' }
    }
    function Install-SqlPlan {
        param($Plan)
        Assert-SqlSource $Plan
        Assert-DriversReady
        if (-not $Plan.NeedInstall) { return 0 }
        if ($null -eq $SaCred) { throw 'A new SQL installation needs SaCredential from the controller.' }
        $source=[string]$Options.SqlSetupPath
        $stageRoot=Join-Path $cacheRoot ('SQL-'+[guid]::NewGuid().ToString('N'))
        Protect-Directory $stageRoot
        $media=Join-Path $stageRoot 'Media'; Protect-Directory $media
        Write-Host "[$pc] Staging full SQL installation media..."
        if ([IO.Path]::GetExtension($source) -ieq '.iso') {
            $iso=Join-Path $stageRoot (Split-Path $source -Leaf)
            Copy-Item -LiteralPath $source -Destination $iso -ErrorAction Stop
            $image=Mount-DiskImage -ImagePath $iso -PassThru -ErrorAction Stop
            try {
                $volumes=@($image | Get-Volume | Where-Object { $_.DriveLetter })
                if ($volumes.Count -ne 1) { throw 'Cannot resolve exactly one mounted SQL ISO volume.' }
                & robocopy.exe ('{0}:\' -f $volumes[0].DriveLetter) $media /E /NFL /NDL /NJH /NJS /R:2 /W:5 | Out-Null
                $copyCode=$LASTEXITCODE
            } finally { Dismount-DiskImage -ImagePath $iso -ErrorAction Stop | Out-Null }
        } else {
            & robocopy.exe $source $media /E /NFL /NDL /NJH /NJS /R:2 /W:5 | Out-Null
            $copyCode=$LASTEXITCODE
        }
        if ($copyCode -ge 8) { throw "SQL media copy failed, robocopy exit $copyCode." }
        $setupExe=Join-Path $media 'setup.exe'
        if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) { throw 'setup.exe absent after SQL media staging.' }
        # Retained SQL replacement policy. It is not authorized by driver repair.
        if ($Plan.ReplaceCandidates.Count -gt 0) {
            Write-Warning 'Replace can remove ALL other-major instances; backups are not automatically restored.'
            foreach ($old in $Plan.ReplaceCandidates) {
                if (-not [bool]$Options.SkipBackup) {
                    if ($old.Status -ne 'Running') { Start-Service -Name $old.Service -ErrorAction Stop }
                    New-Item -ItemType Directory -Path $Options.BackupPath -Force -ErrorAction Stop | Out-Null
                    $info=Invoke-Sql $old.Server "SELECT CAST(SERVERPROPERTY('InstanceDefaultBackupPath') AS nvarchar(400)) AS p"
                    $backupDir=[string]$info.Rows[0].p
                    if (-not $backupDir) { $backupDir=[string]$Options.BackupPath }
                    $table=Invoke-Sql $old.Server 'SELECT name, state_desc FROM sys.databases WHERE database_id > 4'
                    if (@($table.Rows | Where-Object { $_.state_desc -ne 'ONLINE' }).Count -gt 0) { throw 'Not every user database is ONLINE; stop Replace and assess backups.' }
                    foreach ($db in $table.Rows) {
                        $name=[string]$db.name
                        $safe=$name -replace '[\\/:*?"<>|]','_'
                        $file=Join-Path $backupDir ('{0}_{1}_{2:yyyyMMdd-HHmmss}_{3}.bak' -f $old.Instance,$safe,(Get-Date),[guid]::NewGuid().ToString('N'))
                        $sql="BACKUP DATABASE [{0}] TO DISK=N'{1}' WITH COPY_ONLY, INIT" -f $name.Replace(']',']]'),$file.Replace("'","''")
                        $null=Invoke-Sql $old.Server $sql
                        if ($backupDir.TrimEnd('\') -ine ([string]$Options.BackupPath).TrimEnd('\')) { Copy-Item -LiteralPath $file -Destination $Options.BackupPath -Force -ErrorAction Stop }
                    }
                } else { Write-Warning 'SkipBackup was explicitly selected.' }
                $pattern='C:\Program Files\Microsoft SQL Server\{0}0\Setup Bootstrap\SQL*\setup.exe' -f $old.Major
                $oldSetup=Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
                if (-not $oldSetup) { throw 'SQL uninstall bootstrap not found; no replacement attempted.' }
                if (Test-PendingReboot) { return 3010 }
                $arguments='/Q /ACTION=Uninstall /FEATURES=SQL /INSTANCENAME={0}' -f $old.Instance
                $summary='C:\Program Files\Microsoft SQL Server\{0}0\Setup Bootstrap\Log\Summary.txt' -f $old.Major
                $code=Invoke-Proc $oldSetup $arguments ([int]$Options.TimeoutMinutes) ('SQL-Uninstall-'+$old.Instance) $summary
                if ($code -in @(3010,1641)) { return 3010 }
                if ($code -ne 0) { throw "SQL uninstall failed with exit $code. Review Setup logs before retry." }
            }
        }
        Assert-DriversReady
        if (Test-PendingReboot) { return 3010 }
        $accounts=@(@($Options.SysAdminAccounts)+@([Security.Principal.WindowsIdentity]::GetCurrent().Name) | Select-Object -Unique)
        foreach ($account in $accounts) {
            if ([string]::IsNullOrWhiteSpace([string]$account) -or [string]$account -match '["\r\n\x00]' -or ([string]$account).EndsWith('\')) { throw 'Unsafe SQL sysadmin account argument.' }
        }
        $adminArgs=($accounts | ForEach-Object { '"'+$_+'"' }) -join ' '
        $password=$null; $arguments=$null
        try {
            $password=$SaCred.GetNetworkCredential().Password
            $arguments=('/Q /ACTION=Install /IACCEPTSQLSERVERLICENSETERMS /SUPPRESSPRIVACYSTATEMENTNOTICE /FEATURES=SQLENGINE ' +
                '/INSTANCENAME={0} /SQLSYSADMINACCOUNTS={1} /SECURITYMODE=SQL /SAPWD="{2}" ' +
                '/TCPENABLED=1 /NPENABLED=1 /SQLSVCSTARTUPTYPE=Automatic /BROWSERSVCSTARTUPTYPE=Automatic /UPDATEENABLED=False') -f $instance,$adminArgs,$password
            $summary='C:\Program Files\Microsoft SQL Server\{0}0\Setup Bootstrap\Log\Summary.txt' -f $targetMajor
            Write-Host "[$pc] Both requested ODBC prerequisites are ready. Installing exact SQL instance '$instance'."
            $code=Invoke-Proc $setupExe $arguments ([int]$Options.TimeoutMinutes) ('SQL-Install-'+$instance) $summary
        } finally { $password=$null; $arguments=$null }
        if ($code -in @(3010,1641)) { return 3010 }
        if ($code -ne 0) { throw "SQL Setup failed with exit $code. Inspect $summary and component logs/partial instance state; no automatic retry." }
        return 0
    }

    try {
        if ($Mode -notin @('Detect','Prerequisites','Execute')) { throw 'Invalid target operation mode.' }
        if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1) { throw 'Target must run 64-bit Windows PowerShell 5.1.' }
        if ($repair17 -and -not $driver17Only) { throw 'Driver 17 repair must be isolated with SqlOdbc17Only.' }
        if (-not $detect) {
            $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
            if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrative execution is required on the target.' }
            Protect-Directory $cacheRoot
            $lockPath=Join-Path $cacheRoot 'installer.lock'
            Assert-NoReparse $lockPath
            try { $lock=[IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
            catch { throw 'Another provisioning execution holds the target lock, or the lock cannot be opened.' }
            $markerPath=Join-Path $cacheRoot 'installer-active.json'
            Assert-NoReparse $markerPath
            Assert-NoActiveMarker
        }
        # SQL policy/partial-state checks are deliberately bypassed ONLY by the
        # explicitly isolated Driver 17 mode, not by normal prerequisite work.
        $sqlPlan=$null
        if (-not $driver17Only) { $sqlPlan=Get-SqlPlan }
        $plans=@(Get-DriverPlan 17 ([string]$Options.SqlOdbc17MsiPath) ([string]$Options.SqlOdbc17Version))
        if ($include18) { $plans+=Get-DriverPlan 18 ([string]$Options.SqlOdbc18MsiPath) ([string]$Options.SqlOdbc18Version) }
        if ($detect) {
            foreach ($p in $plans) { Write-Host "[$pc] Driver $($p.Major): $($p.Action); requested=$($p.Version); installed=$($p.State.Version). No downloads/changes." }
            if ($driver17Only) { return New-Result 'Skipped' 'Read-only Driver 17 plan only. Source package identity/signature can be established only after it is available; no recovery performed.' $null }
            if ($sqlPlan.ReplaceCandidates.Count -gt 0) { Write-Warning ('Replace would remove: '+($sqlPlan.ReplaceCandidates.Server -join ', ')) }
            if ($sqlPlan.NeedInstall) { return New-Result 'NotInstalled' 'Read-only plan: drivers will be prepared before new SQL installation. This is not prerequisite/media readiness certification.' $null }
            return New-Result 'Skipped' 'Exact SQL instance/version found. Read-only driver plan; no setup/password change.' $sqlPlan.Selected
        }
        if (Test-PendingReboot) { return New-Result 'RebootRequired' 'Pending reboot detected; stop, restart and reassess before driver/SQL installers.' $null $true }
        if (-not $driver17Only) { Assert-SqlSource $sqlPlan }
        Protect-Directory (Join-Path $cacheRoot 'Logs')
        # Stage BOTH sources before installing either. Bad/missing Driver 18
        # download must not first remove/install Driver 17 or start SQL Setup.
        foreach ($p in $plans) { Stage-DriverPackage $p }
        foreach ($p in $plans) {
            if (Install-DriverPlan $p) { return New-Result 'RebootRequired' "Driver $($p.Major)/Windows requires reboot; SQL Setup and subsequent stages were not started. Restart and rerun with the same settings." $null $true }
        }
        Assert-DriversReady
        if ($driver17Only) {
            $message=if ($repair17) { 'Isolated Driver 17 repair/recache verified. SQL and Driver 18 were not run; this does not certify SQL Setup readiness.' } else { 'Isolated Driver 17 install/upgrade/skip completed; SQL and Driver 18 were not run.' }
            return New-Result 'Ready' $message $null
        }
        if (Test-PendingReboot) { return New-Result 'RebootRequired' 'A restart is required before SQL Setup; no SQL Setup started.' $null $true }
        if ($Mode -eq 'Prerequisites') {
            return New-Result 'PrerequisitesReady' 'Requested drivers verified. Controller may now collect a new sa credential if installation is still required.' $sqlPlan.Selected
        }
        # Re-read under the execution lock; do not trust the earlier inventory.
        $sqlPlan=Get-SqlPlan
        $sqlSetupCode=Install-SqlPlan $sqlPlan
        if ($sqlSetupCode -eq 3010) { return New-Result 'RebootRequired' 'SQL maintenance requires reboot; stop dependent stages, restart and reassess.' $null $true }
        $selected=@(Get-SqlInstances) | Where-Object { $_.Instance -eq $instance -and $_.Major -eq $targetMajor } | Select-Object -First 1
        if (-not $selected) { throw 'Exact SQL instance/major version absent after setup; assess media and SQL Setup state.' }
        if ($selected.Status -ne 'Running') {
            Set-Service -Name $selected.Service -StartupType Automatic -ErrorAction Stop
            Start-Service -Name $selected.Service -ErrorAction Stop
            (Get-Service -Name $selected.Service).WaitForStatus('Running',[TimeSpan]::FromSeconds(60))
        }
        if ($selected.Instance -ne 'MSSQLSERVER') {
            $browser=Get-Service SQLBrowser -ErrorAction SilentlyContinue
            if (-not $browser) { throw 'SQL Browser absent; assess named-instance discovery/ports.' }
            Set-Service SQLBrowser -StartupType Automatic -ErrorAction Stop
            if ($browser.Status -ne 'Running') { Start-Service SQLBrowser -ErrorAction Stop }
            (Get-Service SQLBrowser).WaitForStatus('Running',[TimeSpan]::FromSeconds(60))
        }
        $selected=@(Get-SqlInstances) | Where-Object { $_.Instance -eq $instance -and $_.Major -eq $targetMajor } | Select-Object -First 1
        if ($selected.Status -ne 'Running') { throw 'SQL service did not reach Running.' }
        if (-not $selected.MixedMode) { return New-Result 'ActionRequired' 'Existing SQL uses Windows-only authentication. Configure Mixed Mode separately; no existing sa password reset.' $selected }
        Assert-DriversReady
        $message='Exact SQL instance/major, running services, Mixed Mode and requested driver versions/architectures verified. Real database-login testing belongs in database initialization.'
        if (-not $include18) { $message+=' Driver 18 was explicitly excluded; this does not certify application ODBC readiness.' }
        return New-Result 'Ready' $message $selected
    } catch {
        foreach ($key in @('17','18')) {
            if ($reports[$key].Status -in @('Installing','RepairingSource')) { $reports[$key].Status='FailedOrInterrupted' }
        }
        return New-Result 'Failed' $_.Exception.Message $null
    } finally { if ($lock) { $lock.Dispose() } }
}

function Get-TargetBootTime {
 param($Session)
 [datetime](Invoke-Command -Session $Session -ErrorAction Stop -ScriptBlock {
  (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
 })
}
# Restart the VM, block until it is back, then return so the caller re-runs the same step.
function Restart-TargetAndWait {
 param([string]$Reason)
 if ($DeploymentMode -ne 'Remote' -or -not $script:session) { throw 'Automatic reboot is supported only in Remote mode.' }
 $before = Get-TargetBootTime $script:session
 Write-Host "`n[REBOOT] $Reason" -ForegroundColor Yellow
 Write-Host "[REBOOT] Restarting $TargetMachine (last boot $($before.ToLocalTime()))..."
 # shutdown.exe returns immediately, so the session isn't cut mid-command.
 $rc = Invoke-Command -Session $script:session -ErrorAction Stop -ScriptBlock {
  & "$env:WINDIR\System32\shutdown.exe" /r /t 10 /d p:4:1 /c 'OnBase provisioning: prerequisite reboot' | Out-Null
  $LASTEXITCODE
 }
 if ($rc -ne 0) { throw "shutdown.exe on $TargetMachine returned $rc; reboot not started." }
 Remove-PSSession -Session $script:session -ErrorAction SilentlyContinue
 $script:session = $null

 $watch = [Diagnostics.Stopwatch]::StartNew(); $last = 'Restart requested.'
 Start-Sleep -Seconds 30
 while ($watch.Elapsed.TotalSeconds -lt $RebootTimeoutSeconds) {
  $s = $null
  try {
   $s = New-PSSession @sp
   $now = Get-TargetBootTime $s
   if ($now -le $before.AddSeconds(5)) {
    $last = 'VM still running on the old boot (shutdown not finished yet).'
   } else {
    $busy = Invoke-Command -Session $s -ErrorAction Stop -ScriptBlock {
     Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress'
    }
    if (-not $busy) {
     $script:session = $s
     Write-Host "[REBOOT] $TargetMachine is back (boot $($now.ToLocalTime()), $([int]$watch.Elapsed.TotalSeconds)s). Continuing." -ForegroundColor Green
     return
    }
    $last = 'VM is up; Windows Installer still busy.'
   }
  } catch { $last = $_.Exception.Message }
  if ($s -and $script:session -ne $s) { Remove-PSSession -Session $s -ErrorAction SilentlyContinue }
  Write-Host "[REBOOT] Waiting for $TargetMachine ($([int]$watch.Elapsed.TotalSeconds)s): $last"
  Start-Sleep -Seconds $RebootPollSeconds
 }
 throw "$TargetMachine did not come back within $RebootTimeoutSeconds s. Last: $last. Check the VM console, then rerun."
}

function Invoke-TargetSql {
    param([hashtable]$Options,[pscredential]$SaValue,[string]$Mode)
    $outputs=if ($session) { Invoke-Command -Session $session -ScriptBlock $sqlScript -ArgumentList @($Options,$SaValue,$Mode) -ErrorAction Stop }
             else { & $sqlScript $Options $SaValue $Mode }
    $report=@($outputs | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['Status'] }) | Select-Object -Last 1
    if (-not $report) { throw 'Target returned no structured report.' }
    return $report
}
function Write-Report {
    param($Report)
    Write-Host "`n[$($Report.Computer)] $($Report.Status): $($Report.Message)"
    foreach ($r in @($Report.DriverReports)) {
        Write-Host "ODBC $($r.Major): $($r.Status); requested=$($r.RequestedVersion); installed=$($r.InstalledVersion)"
        if ($r.CachedMsi) { Write-Host "  Retained signed package: $($r.CachedMsi)" }
        if ($r.LogPath) { Write-Host "  MSI log: $($r.LogPath); MSI exit: $($r.MsiExitCode)" }
        if ($r.CacheVerified) { Write-Host '  Registered Windows Installer cached-package identity verified after repair.' }
    }
    if ($Report.SqlInventoryError) { Write-Warning 'SQL inventory could not be fully read; see result.SqlInventoryError.' }
    if ($Report.OdbcInventoryError) { Write-Warning 'ODBC inventory could not be fully read; see result.OdbcInventoryError.' }
    $Report.Instances | Format-Table Instance,Version,Edition,Status,MixedMode -AutoSize | Out-String | Write-Host
}

try {
    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess -or
        $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1) { throw 'Use 64-bit Windows PowerShell 5.1 on the controller.' }
    if ($RepairSqlOdbc17 -and -not $SqlOdbc17Only) { throw 'RepairSqlOdbc17 requires isolated SqlOdbc17Only, including for detection.' }
    $settings=$null
    if (Test-Path -LiteralPath $SettingsFilePath -PathType Leaf) {
        try { $settings=Get-Content -LiteralPath $SettingsFilePath -Raw | ConvertFrom-Json -ErrorAction Stop }
        catch { throw 'Settings file could not be read/parsed. Raw parser output suppressed to avoid disclosing secrets.' }
        if ($settings -isnot [pscustomobject] -or $settings -is [array]) { throw 'Settings must contain one JSON object.' }
        Write-Host "[Settings] Loaded: $SettingsFilePath"
    } elseif ($wasBound.ContainsKey('SettingsFilePath')) { throw 'Explicit settings file not found.' }
    else { Write-Warning 'Default settings absent; all required inputs must be supplied explicitly.' }
    $mapping=@{
        DeploymentMode='deploymentMode'; TargetMachine='machineName'; ConfigurationName='configurationName'
        SqlSetupPath='sqlSetupPath'; SqlVersion='sqlVersion'; SqlInstance='sqlInstance'
        OnVersionMismatch='onSqlVersionMismatch'; SysAdminAccounts='sysAdminAccounts'
        BackupPath='sqlBackupPath'; MinFreeSpaceGB='sqlMinFreeSpaceGB'; TimeoutMinutes='sqlTimeoutMinutes'
        SqlOdbc17MsiPath='sqlOdbc17MsiPath'; SqlOdbc18MsiPath='sqlOdbc18MsiPath'
        SqlOdbc17Version='sqlOdbc17Version'; SqlOdbc18Version='sqlOdbc18Version'
        SqlOdbcDownloadDirectory='sqlOdbcDownloadDirectory'; OdbcDownloadTimeoutSeconds='odbcDownloadTimeoutSeconds'
        OdbcDriverName='odbcDriverName'; OdbcVersion='odbcVersion'; OdbcDriverMsiPath='odbcDriverMsiPath'
    }
    foreach ($name in $mapping.Keys) {
        if (-not $wasBound.ContainsKey($name)) {
            $value=Get-SettingValue $settings $mapping[$name]
            if ($null -ne $value) { Set-Variable -Name $name -Value $value -Scope Script }
        }
    }
    if ($DeploymentMode -notin @('Local','Remote') -or $OnVersionMismatch -notin @('Stop','SideBySide','Replace')) { throw 'Invalid deploymentMode or onSqlVersionMismatch.' }
    if ($MinFreeSpaceGB -lt 1 -or $MinFreeSpaceGB -gt 1048576 -or $TimeoutMinutes -lt 1 -or $TimeoutMinutes -gt 1440 -or
        $OdbcDownloadTimeoutSeconds -lt 30 -or $OdbcDownloadTimeoutSeconds -gt 7200) { throw 'Configured timeout/free-space threshold is out of range.' }
    if (-not $SqlOdbc17Only -and -not $SkipOdbc) {
        if ($OdbcDriverMsiPath) { throw 'Legacy odbcDriverMsiPath is no longer the application source. Move its approved HTTPS URL to sqlOdbc18MsiPath; do not put a filesystem path there.' }
        if (($OdbcVersion -and $OdbcVersion -ne '18') -or $OdbcDriverName -ine 'ODBC Driver 18 for SQL Server') { throw 'The separate application stage in this revision is explicitly Driver 18. Use sqlOdbc18MsiPath/sqlOdbc18Version.' }
    }
    Assert-DownloadUrl $SqlOdbc17MsiPath 'sqlOdbc17MsiPath'
    if ([string]::IsNullOrWhiteSpace($SqlOdbc17Version)) { $SqlOdbc17Version=Resolve-OdbcPackageVersion $SqlOdbc17MsiPath 'sqlOdbc17Version' }
    $SqlOdbc17Version=(ConvertTo-PackageVersion $SqlOdbc17Version 17 'sqlOdbc17Version').ToString()
    if (-not $SqlOdbc17Only -and -not $SkipOdbc) {
    Assert-DownloadUrl $SqlOdbc18MsiPath 'sqlOdbc18MsiPath'
    if ([string]::IsNullOrWhiteSpace($SqlOdbc18Version)) { $SqlOdbc18Version=Resolve-OdbcPackageVersion $SqlOdbc18MsiPath 'sqlOdbc18Version' }
    $SqlOdbc18Version=(ConvertTo-PackageVersion $SqlOdbc18Version 18 'sqlOdbc18Version').ToString()
    }
    if ($SqlOdbcDownloadDirectory -match '["\r\n\x00]' -or $SqlOdbcDownloadDirectory -notmatch '(?i)^C:\\Temp\\[^\\]') {
        throw 'sqlOdbcDownloadDirectory must be a dedicated absolute subfolder under C:\Temp, not C:\Temp itself.'
    }
    $SqlOdbcDownloadDirectory=[IO.Path]::GetFullPath($SqlOdbcDownloadDirectory).TrimEnd('\')
    if (-not $SqlOdbcDownloadDirectory.StartsWith('C:\Temp\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Normalized download directory must remain under C:\Temp.' }
    $versionMap=@{ '2016'=13; '2017'=14; '2019'=15; '2022'=16 }
    $versionNames=@{ 13='SQL Server 2016'; 14='SQL Server 2017'; 15='SQL Server 2019'; 16='SQL Server 2022' }
    if ($SqlVersion) {
        if (-not $versionMap.ContainsKey([string]$SqlVersion)) { throw 'Unsupported SQL year.' }
        $mapped=[int]$versionMap[[string]$SqlVersion]
        if ($wasBound.ContainsKey('TargetMajorVersion')) {
            if ($wasBound.ContainsKey('SqlVersion') -and $mapped -ne $TargetMajorVersion) { throw 'Explicit SQL year and major version conflict.' }
        } else { $TargetMajorVersion=$mapped }
    }
    if ($SqlInstance) {
        $parts=@($SqlInstance -split '\\')
        if ($parts.Count -ne 2 -or -not $parts[0] -or -not $parts[1]) { throw 'sqlInstance must use HOST\INSTANCE.' }
        if ($wasBound.ContainsKey('InstanceName')) {
            if ($wasBound.ContainsKey('SqlInstance') -and $InstanceName -ine $parts[1]) { throw 'Explicit instance inputs conflict.' }
        } else { $InstanceName=$parts[1] }
        $expected=if ($DeploymentMode -eq 'Remote') { $TargetMachine } else { $env:COMPUTERNAME }
        if ($wasBound.ContainsKey('TargetMachine') -and -not $wasBound.ContainsKey('SqlInstance')) { Write-Host 'Explicit target overrides settings SQL host; instance portion retained.' }
        elseif ($expected -and $parts[0].Split('.')[0] -ine $expected.Split('.')[0]) {
            if (-not ($DeploymentMode -eq 'Local' -and $parts[0] -in @('.','(local)','localhost'))) { throw 'Target and sqlInstance host do not match.' }
        }
    } elseif (-not $wasBound.ContainsKey('InstanceName')) {
        $InstanceName=switch ($TargetMajorVersion) { 13 {'SQL2K16'}; 14 {'SQL2K17'}; 15 {'SQL2K19'}; 16 {'SQL2K22'} }
    }
    if ($InstanceName -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,15}$') { throw 'Invalid SQL instance name.' }
    if ($SqlSetupPath) {
        if ($SqlSetupPath -match '["\r\n\x00]' -or $SqlSetupPath -notmatch '^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)' -or
            [IO.Path]::GetExtension($SqlSetupPath) -ieq '.exe') { throw 'sqlSetupPath must be an absolute target-local/UNC ISO or full media directory, not an EXE/URL.' }
    }
    if (-not [IO.Path]::IsPathRooted($BackupPath) -or $BackupPath -match '["\r\n\x00]') { throw 'BackupPath must be a safe absolute filesystem path.' }
    if ($DeploymentMode -eq 'Remote') {
        if ([string]::IsNullOrWhiteSpace($TargetMachine) -or $TargetMachine -match '[\s\[\]\(\)/\\]|^https?:') { throw 'Remote mode needs a plain target hostname/FQDN.' }
        if (-not $Credential) {
            if ($NonInteractive) { throw 'Credential required in non-interactive Remote mode.' }
            $prompt=@{ Message="Windows provisioning credentials for $TargetMachine" }
            $user=[string](Get-SettingValue $settings 'remoteUsername')
            if ($user) { $prompt.UserName=$user }
            $Credential=Get-Credential @prompt
            if (-not $Credential) { throw 'Remote credential prompt cancelled.' }
        }
        $sp=@{ ComputerName=$TargetMachine; Credential=$Credential; Authentication='Negotiate'; ErrorAction='Stop' }
        if ($ConfigurationName) { $sp.ConfigurationName=$ConfigurationName }
        $session=New-PSSession @sp
    }
    $options=@{
        SqlSetupPath=$SqlSetupPath; InstanceName=$InstanceName; TargetMajorVersion=$TargetMajorVersion; TargetName=$versionNames[$TargetMajorVersion]
        SysAdminAccounts=$SysAdminAccounts; OnVersionMismatch=$OnVersionMismatch; SkipBackup=[bool]$SkipBackup; BackupPath=$BackupPath
        SqlOdbc17MsiPath=$SqlOdbc17MsiPath; SqlOdbc18MsiPath=$SqlOdbc18MsiPath
        SqlOdbc17Version=$SqlOdbc17Version; SqlOdbc18Version=$SqlOdbc18Version
        SqlOdbcDownloadDirectory=$SqlOdbcDownloadDirectory; OdbcDownloadTimeoutSeconds=$OdbcDownloadTimeoutSeconds
        SqlOdbc17Only=[bool]$SqlOdbc17Only; RepairSqlOdbc17=[bool]$RepairSqlOdbc17; SkipOdbc=[bool]$SkipOdbc
        MinFreeSpaceGB=$MinFreeSpaceGB; TimeoutMinutes=$TimeoutMinutes
    }
    Write-Host "Deployment=$DeploymentMode; target=$(if ($DeploymentMode -eq 'Remote') {$TargetMachine} else {$env:COMPUTERNAME}); SQL=$($options.TargetName)\$InstanceName"
    Write-Host "Target cache=$SqlOdbcDownloadDirectory; normal order=Driver 17 -> Driver 18 -> SQL (reboot checkpoints stop the run)."
    $detection=Invoke-TargetSql $options $null 'Detect'; Write-Report $detection
    if ($detection.Status -notin @('Skipped','NotInstalled')) { $result=$detection }
    elseif ($DetectOnly) { $result=$detection }
    else {
        # No sa prompt until signed drivers are installed/verified and no reboot
        # is outstanding. Driver-only recovery cannot reach SQL execution.
        $cycle=0
        while ($true) {
        $prerequisites=Invoke-TargetSql $options $null 'Prerequisites'; Write-Report $prerequisites
        if (-not $prerequisites.RebootRequired -or $NoAutoReboot -or $DeploymentMode -ne 'Remote') { break }
        if ($cycle -ge $MaxRebootCycles) {
        throw "Target still reports a pending reboot after $MaxRebootCycles automatic restarts. Inspect PendingFileRenameOperations before retrying."
        }
        $cycle++
        Restart-TargetAndWait "ODBC/Windows reboot required (cycle $cycle of $MaxRebootCycles): $($prerequisites.Message)"
        }
        if ($SqlOdbc17Only -or $prerequisites.Status -ne 'PrerequisitesReady') { $result=$prerequisites }
        else {
            $current=Invoke-TargetSql $options $null 'Detect'
            if ($current.Status -notin @('Skipped','NotInstalled')) { $result=$current }
            else {
                if ($current.Status -eq 'NotInstalled') {
                    if ($OnVersionMismatch -eq 'Replace') { Write-Warning 'Replace can uninstall ALL other-major SQL instances. Backups are not restored automatically.' }
                    if (-not $SaCredential) {
                        if ($NonInteractive) { throw 'A new SQL install requires SaCredential in non-interactive mode.' }
                        do {
                            $SaCredential=Get-Credential -UserName 'sa' -Message "NEW sa password for $InstanceName; existing Windows/hsi credentials are different"
                            if (-not $SaCredential) { throw 'New sa credential prompt cancelled.' }
                            $valid=Test-SaCredentialValue $SaCredential
                            if (-not $valid) { Write-Warning 'Baseline: 8+ characters, 3 character classes; no double quote/newline/NUL/trailing backslash. SQL/OS policy may be stricter.' }
                        } until ($valid)
                    } elseif (-not (Test-SaCredentialValue $SaCredential)) { throw 'New sa password fails baseline argument-safety/complexity checks.' }
                    $saForInstall=$SaCredential
                }
                 $result=Invoke-TargetSql $options $saForInstall 'Execute'; Write-Report $result
                if ($result.RebootRequired -and -not $NoAutoReboot -and $DeploymentMode -eq 'Remote') {
                Restart-TargetAndWait 'SQL Setup requested a restart.'
                $result=Invoke-TargetSql $options $saForInstall 'Execute'; Write-Report $result
                }
            }
        }
    }
    $exitCode=[int]$result.ExitCode
    Write-Output $result
} catch {
    $exitCode=1
    Write-Warning "SQL provisioning failed: $($_.Exception.Message)"
    Write-Output ([pscustomobject]@{ Computer=$(if ($DeploymentMode -eq 'Remote') {$TargetMachine} else {$env:COMPUTERNAME}); Status='Failed'; Message=$_.Exception.Message; RebootRequired=$false; ExitCode=1 })
} finally {
    if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
    $saForInstall=$null
}
exit $exitCode
