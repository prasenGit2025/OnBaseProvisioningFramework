#Requires -Version 5.1
<#
.SYNOPSIS
 Settings-driven OnBase AppServer64 installation with protected reboot checkpoints.
.DESCRIPTION
 Revision: 2026-11-25-settings-config-fixes (checkpoint schema 2).
 Based on the supplied reboot-aware installer, not the older six-step script.
 Retains OperationId / ResumeAfterReboot and the coordinator result envelope.
 This child never requests an automatic restart. The companion coordinator on
 a separate workstation owns reboot, polling, endpoint verification and resume.

 Precedence: explicit parameter > Settings.json > documented default.
 Omitted SettingsPath resolves to the parent of this script's directory.
 Sources are evaluated ON the target. An exact .msi source is required.
 appServer.vcRedistMinimumVersion is REQUIRED; no hardcoded VC++ minimum/URL.
 A sufficient x64 runtime is preserved. Downloads require HTTPS throughout
 redirects and a valid Microsoft Corporation signature. Installers use norestart.

 HsiCredential is consumed; there is no JSON/embedded password fallback.
 Supply it again on resume. No credentials/raw MSI arguments enter checkpoints.
 Web.config and protected backups necessarily contain the configured SQL secret.
 Never put credentials/connection strings in ExtraMsiArgs.

 One connectionStrings/add entry (including [DataSourceName]) is updated in
 place. For multiple entries, ConnectionStringEntryName explicitly selects the
 EXISTING name; DsnName supplies the desired destination name. Unrelated entries
 are preserved. External/encrypted sections require separate handling.
 SQL client remains System.Data.SqlClient, using its connection-string builder.
 appServer.sqlEncrypt defaults true; sqlTrustServerCertificate defaults false.
 Both are Boolean settings. Establish SQL/server HTTPS trust before deployment.
 No certificate-validation bypass is used for downloads or service probes.

 IIS/WCF prerequisites: missing required Windows features are enabled
 automatically (appServer.enableWindowsFeatures, default true; set false for
 the previous detect-only behaviour). Server uses Install-WindowsFeature
 (Web-*/NET-WCF-*), Windows 10/11 uses Enable-WindowsOptionalFeature -All
 (IIS-*/WCF-*). A required reboot checkpoints FeaturePendingReboot and returns
 3010 before any VC++/uninstall/MSI work; resume rechecks features, then
 continues normally. Assert-Prerequisites still verifies the final state.
  Protected IIS/Web.config/ACL backups precede servicing.
 Target-side exclusive locking prevents overlapping executions. Staged media is
 SHA256 checked. Backups and operation-specific logs are retained after success.
 App pool gets RX at the code root, Modify only in writable directories.
 Existing shared/inherited broad ACLs are reported, not silently deleted.
 Required Service.asmx health is polled; failure returns nonzero and keeps state.

 Schema 1 pending checkpoints are NOT migrated/replayed. Use their original
 matching revisions or an operator-reviewed recovery. Schema 2 resume requires
 matching nonsecret inputs (including VC++ minimum), computer, new boot, MSI hash.
 Prerequisite reboot -> recheck VC++ then continue.
 Uninstall reboot -> process remaining verified product-family removals only.
 Successful MSI reboot -> configuration/probe only; never rerun that MSI.
 Known MsiFailed state permits a separately initiated NEW operation after the
 operator reviews rollback/backups/logs; no failed operation auto-replay occurs.
 Unknown/in-progress servicing and failed post-MSI configuration block new work.
 Timeouts never kill installers and never authorize restart/retry.
 Process exit equals result.ExitCode; MsiExitCode preserves the raw MSI outcome.
 There is no general installed-version MSI skip policy in this revision.
.NOTES
 Not parsed or executed in Windows PowerShell here. Back up the current script,
 syntax-check and test in an approved lab with the matching coordinator first.
 Existing IIS/Web.config changes remain intentional reconciliation, not detect-only.
#>
[CmdletBinding()]
param(
    [ValidateSet('Local','Remote')][string]$DeploymentMode,
    [Alias('TargetComputer')][string]$TargetMachine,
    [string]$SourceMsiPath,
    [AllowEmptyString()][string]$ExtraMsiArgs,
    [Parameter(Position=0)][pscredential]$Credential,
    [pscredential]$ShareCredential,
    [string]$ConfigurationName,
    [switch]$UninstallExisting,
    [ValidateRange(1,1440)][int]$TimeoutMinutes=15,
    [Alias('SettingsFilePath')][string]$SettingsPath,
    [guid]$OperationId=[guid]::Empty,
    [switch]$ResumeAfterReboot,
    [pscredential]$HsiCredential,
    [string]$SqlInstance,
    [string]$DatabaseName,
    [Alias('DataSource')][string]$DsnName,
    [string]$ConnectionStringEntryName,
    [ValidateRange(15,1800)][int]$HealthTimeoutSeconds=120,
    [ValidateRange(1,60)][int]$HealthPollSeconds=10
)
$ErrorActionPreference='Stop'
$boundInputs=@{}
foreach($key in $PSBoundParameters.Keys){$boundInputs[$key]=$PSBoundParameters[$key]}
function Get-ConfigProperty {
    param($Object,[string[]]$PropertyPath,$Default=$null)
    $current=$Object
    foreach($part in $PropertyPath){
        if($null -eq $current){return $Default}
        $property=$current.PSObject.Properties[$part]
        if($null -eq $property){return $Default}
        $current=$property.Value
    }
    if($null -ne $current -and -not [string]::IsNullOrWhiteSpace([string]$current)){return $current}
    return $Default
}
function Resolve-SettingInput {
    param([string]$Name,[string[]]$Path,$Default=$null)
    if($boundInputs.ContainsKey($Name)){return $boundInputs[$Name]}
    return (Get-ConfigProperty $settings $Path $Default)
}
function Convert-SettingBoolean {
    param($Value,[string]$Name)
    if($Value -is [bool]){return $Value}
    [bool]$parsed=$false
    if([bool]::TryParse([string]$Value,[ref]$parsed)){return $parsed}
    throw "$Name must be true or false."
}

# Three target arguments: transport, SQL credential, optional share credential.
# Only transport.Payload is fingerprinted; operation/resume flags are excluded.
$installScript={
    param($Transport,[pscredential]$DatabaseCredential,[pscredential]$SourceCredential)
    $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
    $Options=$Transport.Payload
    $operation=[string]$Transport.OperationId
    $isResume=[bool]$Transport.ResumeAfterReboot
    $state=$null; $ownsState=$false; $statePath=$null; $stateDirectory=$null
    $backupDirectory=$null; $lockHandle=$null; $installerMayBeRunning=$false
    $vcBefore=$null; $vcAfter=$null; $prereqCode=$null; $prereqLog=$null; $msiExit=$null
    $probeUrl=''; $probeStatus='Not run'
    $logFile=Join-Path 'C:\Temp' ('AppServerInstall_{0}.log' -f $operation)
        # Single source of truth for required Windows features (used by enable + verify).
    $requiredServerFeatures=@('Web-Server','Web-Asp-Net45','Web-Net-Ext45','Web-ISAPI-Ext','Web-ISAPI-Filter','Web-Scripting-Tools','NET-WCF-HTTP-Activation45')
    $requiredClientFeatures=@('IIS-WebServerRole','IIS-ASPNET45','IIS-NetFxExtensibility45','IIS-ISAPIExtensions','IIS-ISAPIFilter','IIS-ManagementScriptingTools','WCF-HTTP-Activation45')

    function New-StageResult {
        param([string]$Stage,[int]$Code,[string]$Message)
            $canResume=($ownsState -and $null -ne $state -and $state.Phase -in @(
            'FeaturePendingReboot','PrerequisitePendingReboot','UninstallPendingReboot','MsiPendingReboot'))
        [pscustomobject]@{
            Computer=$env:COMPUTERNAME;Stage=$Stage;ExitCode=$Code;MsiExitCode=$msiExit
            RebootRequired=($Code -eq 3010);ResumeSupported=$true
            ResumeAvailable=($Code -eq 3010 -and $canResume)
            OperationId=$operation;CheckpointPath=$statePath;Message=$Message
            VcVersionBefore=[string]$vcBefore;VcVersionAfter=[string]$vcAfter
            PrerequisiteExitCode=$prereqCode;PrerequisiteLog=$prereqLog
            ProbeUrl=$probeUrl;ProbeStatus=$probeStatus;Log=$logFile
            BackupDirectory=$backupDirectory
        }
    }
    function Get-BootTicks {
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        return [string]$os.LastBootUpTime.ToUniversalTime().Ticks
    }
    function Assert-OrdinaryPath {
        param([string]$Path,[switch]$Directory)
        $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Refusing reparse point: $Path"}
        if($Directory -and -not $item.PSIsContainer){throw "Expected directory: $Path"}
        if(-not $Directory -and $item.PSIsContainer){throw "Expected file: $Path"}
    }
    function Get-ProtectedAcl {
        param([switch]$Directory)
        $admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        if($Directory){$acl=[Security.AccessControl.DirectorySecurity]::new()}
        else{$acl=[Security.AccessControl.FileSecurity]::new()}
        $acl.SetAccessRuleProtection($true,$false); $acl.SetOwner($admin)
        foreach($sidText in @('S-1-5-18','S-1-5-32-544')){
            $sid=[Security.Principal.SecurityIdentifier]::new($sidText)
            if($Directory){
                $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',
                    [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
                    [Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
            }else{$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow')}
            [void]$acl.AddAccessRule($rule)
        }
        return $acl
    }
    function Protect-Directory {
        param([string]$Path)
        if(-not (Test-Path -LiteralPath $Path)){New-Item -ItemType Directory -Path $Path -ErrorAction Stop|Out-Null}
        Assert-OrdinaryPath -Path $Path -Directory
        Set-Acl -LiteralPath $Path -AclObject (Get-ProtectedAcl -Directory) -ErrorAction Stop
    }
    function New-ProtectedFile {
        param([string]$Path)
        if(-not (Test-Path -LiteralPath $Path)){
            $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            $stream.Dispose()
        }
        Assert-OrdinaryPath -Path $Path
        Set-Acl -LiteralPath $Path -AclObject (Get-ProtectedAcl) -ErrorAction Stop
    }
    function Save-State {
        $state.UpdatedUtc=[DateTime]::UtcNow.ToString('o')
        $temporary=Join-Path $stateDirectory ('state_'+[guid]::NewGuid().ToString('N')+'.tmp')
        try{
            $state|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $temporary -Encoding UTF8 -ErrorAction Stop
            Move-Item -LiteralPath $temporary -Destination $statePath -Force -ErrorAction Stop
        }finally{
            if(Test-Path -LiteralPath $temporary){Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue}
        }
    }
    function Set-Phase {param([string]$Name) $state.Phase=$Name;Save-State}
    function Copy-Source {
        param([string]$Source,[string]$Destination)
        $drive=$null
        try{
            $readPath=$Source
            if($Source.StartsWith('\\') -and $SourceCredential){
                $parts=$Source.TrimStart('\').Split('\')
                if($parts.Count -lt 3){throw 'Source must identify a file, not a share root.'}
                $root='\\{0}\{1}' -f $parts[0],$parts[1]
                $relative=$parts[2..($parts.Count-1)] -join '\'
                $drive='OBSource'+[guid]::NewGuid().ToString('N').Substring(0,8)
                New-PSDrive -Name $drive -PSProvider FileSystem -Root $root -Credential $SourceCredential -Scope Local -ErrorAction Stop|Out-Null
                $readPath='{0}:\{1}' -f $drive,$relative
            }
            if(-not (Test-Path -LiteralPath $readPath -PathType Leaf)){throw "Source unreadable on $env:COMPUTERNAME`: $Source"}
            Copy-Item -LiteralPath $readPath -Destination $Destination -Force -ErrorAction Stop
            $sourceHash=(Get-FileHash -LiteralPath $readPath -Algorithm SHA256 -ErrorAction Stop).Hash
            $localHash=(Get-FileHash -LiteralPath $Destination -Algorithm SHA256 -ErrorAction Stop).Hash
            if($sourceHash -ne $localHash){throw 'Staged file hash does not match source.'}
            return $localHash
        }finally{if($drive){Remove-PSDrive -Name $drive -Force -ErrorAction SilentlyContinue}}
    }
    function Get-MsiMetadata {
        param([string]$Path)
        $installer=$null;$database=$null
        try{
            $installer=New-Object -ComObject WindowsInstaller.Installer
            $database=$installer.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$installer,@($Path,0))
            $values=@{}
            foreach($name in @('ProductName','ProductVersion','ProductCode','UpgradeCode','SecureCustomProperties')){
                $view=$null;$record=$null
                try{
                    $query="SELECT Value FROM Property WHERE Property='$name'"
                    $view=$database.GetType().InvokeMember('OpenView','InvokeMethod',$null,$database,@($query))
                    $null=$view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)
                    $record=$view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)
                    $values[$name]=if($record){
                        [string]$record.GetType().InvokeMember('StringData','GetProperty',$null,$record,@(1))
                    }else{''}
                }finally{
                    if($view){try{$null=$view.GetType().InvokeMember('Close','InvokeMethod',$null,$view,$null)}catch{}}
                    if($record){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)}
                    if($view){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)}
                }
            }
            return [pscustomobject]$values
        }finally{
            if($database){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)}
            if($installer){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)}
        }
    }
    function Get-VerifiedUninstallProducts {
        param([string]$UpgradeCode)
        $keys=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
        $candidates=@(Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue|Where-Object {
            $_.DisplayName -match '^(Hyland|OnBase).*Application Server' -and
            $_.PSChildName -match '^\{[a-fA-F0-9-]{36}\}$'
        }|Sort-Object PSChildName -Unique)
        $installer=$null
        try{
            if($candidates.Count){$installer=New-Object -ComObject WindowsInstaller.Installer}
            foreach($candidate in $candidates){
                $productCode=[string]$candidate.PSChildName
                $cached=[string]$installer.GetType().InvokeMember('ProductInfo','GetProperty',$null,$installer,@($productCode,'LocalPackage'))
                if(-not $cached -or -not (Test-Path -LiteralPath $cached -PathType Leaf)){
                    throw "Cannot verify product family for $productCode. No uninstallation started."
                }
                $metadata=Get-MsiMetadata -Path $cached
                if($metadata.UpgradeCode -ieq $UpgradeCode){$productCode}
            }
        }finally{if($installer){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)}}
    }
    function Get-VcX64RuntimeVersion {
        $versions=[Collections.Generic.List[Version]]::new()
        foreach($view in @([Microsoft.Win32.RegistryView]::Registry64,[Microsoft.Win32.RegistryView]::Registry32)){
            $base=$null;$key=$null
            try{
                $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
                $key=$base.OpenSubKey('SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64')
                if($null -eq $key -or [int]$key.GetValue('Installed',0) -ne 1){continue}
                [version]$parsed=$null
                $text=([string]$key.GetValue('Version','')).Trim() -replace '^[vV]',''
                if([version]::TryParse($text,[ref]$parsed)){[void]$versions.Add($parsed)}
                else{
                    $major=$key.GetValue('Major',$null);$minor=$key.GetValue('Minor',$null)
                    $build=$key.GetValue('Bld',$null);$revision=$key.GetValue('Rbld',0)
                    if($null -ne $major -and $null -ne $minor -and $null -ne $build){
                        $text='{0}.{1}.{2}.{3}' -f $major,$minor,$build,$revision
                        if([version]::TryParse($text,[ref]$parsed)){[void]$versions.Add($parsed)}
                    }
                }
            }finally{if($key){$key.Dispose()};if($base){$base.Dispose()}}
        }
        if($versions.Count){return ($versions|Sort-Object -Descending|Select-Object -First 1)}
        return $null
    }
    function Receive-HttpsFile {
        param([string]$Url,[string]$Destination)
        [uri]$uri=$null
        if(-not [uri]::TryCreate($Url,[UriKind]::Absolute,[ref]$uri)){throw 'Invalid prerequisite download URL.'}
        for($redirect=0;$redirect -le 5;$redirect++){
            if($uri.Scheme -ne 'https' -or -not $uri.Host -or $uri.UserInfo){throw 'Prerequisite download/redirects require HTTPS, a host and no embedded credentials.'}
            $response=$null;$inputStream=$null;$outputStream=$null
            try{
                $request=[Net.HttpWebRequest]::Create($uri)
                $request.AllowAutoRedirect=$false;$request.Timeout=600000;$request.ReadWriteTimeout=600000
                $response=$request.GetResponse();$code=[int]$response.StatusCode
                if($code -in @(301,302,303,307,308)){
                    $location=[string]$response.Headers['Location']
                    if(-not $location -or $redirect -eq 5){throw 'Missing redirect destination or too many prerequisite redirects.'}
                    $uri=[uri]::new($uri,$location);continue
                }
                if($code -ne 200){throw "Prerequisite download returned HTTP $code."}
                $inputStream=$response.GetResponseStream()
                $outputStream=[IO.File]::Open($Destination,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $inputStream.CopyTo($outputStream);return
            }finally{
                if($outputStream){$outputStream.Dispose()};if($inputStream){$inputStream.Dispose()};if($response){$response.Close()}
            }
        }
        throw 'Prerequisite download did not complete.'
    }
    function Invoke-TrackedInstaller {
        param([string]$Executable,[string]$Arguments,[string]$Kind,[int]$Minutes)
        $process=$null
        try{
            $process=Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru -ErrorAction Stop
            $null=$process.Handle
            $state.ActiveInstallerPid=$process.Id
            $state.InstallerStartUtc=$process.StartTime.ToUniversalTime().ToString('o');Save-State
            if(-not $process.WaitForExit($Minutes*60000)){
                throw "$Kind exceeded $Minutes minutes. PID $($process.Id) was NOT killed; inspect servicing before retry/restart."
            }
            $process.WaitForExit();$code=[int]$process.ExitCode
            $state.LastInstallerExitCode=$code;$state.ActiveInstallerPid=$null;Save-State
            return $code
        }finally{if($process){$process.Dispose()}}
    }
    function Get-PropertyArgument {
        param([string]$Arguments,[string]$Name)
        $pattern='(?i)(?:^|\s)'+[regex]::Escape($Name)+'\s*=\s*(?:"(?<value>[^"]*)"|(?<value>[^\s"]+))'
        $found=[regex]::Matches($Arguments,$pattern)
        if($found.Count -gt 1){throw "Duplicate MSI property: $Name"}
        if($found.Count -eq 1){return [string]$found[0].Groups['value'].Value}
        return $null
    }
    # Loads Microsoft.Web.Administration explicitly. Importing WebAdministration does not
    # guarantee it is loaded (seen on Windows 11). Tries the GAC first, then the IIS directory.
    function Initialize-IisManagementAssembly {
        $typeName='Microsoft.Web.Administration.ServerManager'
        if($typeName -as [type]){return}
        try{
            Add-Type -AssemblyName 'Microsoft.Web.Administration, Version=7.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35' -ErrorAction Stop
        }catch{}
        if($typeName -as [type]){return}
        $dll=Join-Path $env:SystemRoot 'System32\inetsrv\Microsoft.Web.Administration.dll'
        if(Test-Path -LiteralPath $dll -PathType Leaf){Add-Type -Path $dll -ErrorAction Stop}
        if(-not ($typeName -as [type])){
            throw "Microsoft.Web.Administration is not available on $env:COMPUTERNAME (GAC or $dll). Check that the IIS management features are enabled."
        }
    }
    function Assert-Prerequisites {
        Import-Module WebAdministration -ErrorAction Stop
        $null=Get-Command Backup-WebConfiguration -ErrorAction Stop
         Initialize-IisManagementAssembly
        foreach($serviceName in @('WAS','W3SVC')){
            $service=Get-Service -Name $serviceName -ErrorAction Stop
            if($service.Status -ne 'Running'){throw "Required service $serviceName is not running. Prepare IIS first."}
        }
        $release=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction Stop
        if([int]$release.Release -lt 528040){throw '.NET Framework 4.8 or later is required by this preflight.'}
        $missing=[Collections.Generic.List[string]]::new()
        if(Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue){
            foreach($feature in $requiredServerFeatures){
                $item=Get-WindowsFeature -Name $feature -ErrorAction Stop
                if(-not $item -or -not $item.Installed){[void]$missing.Add($feature)}
            }
        }elseif(Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue){
            foreach($feature in $requiredClientFeatures){
                $item=Get-WindowsOptionalFeature -Online -FeatureName $feature -ErrorAction Stop
                if([string]$item.State -ne 'Enabled'){[void]$missing.Add($feature)}
            }
        }else{throw 'Required IIS/WCF feature state cannot be verified through this endpoint. Prepare/validate prerequisites using an approved management route.'}
        if($missing.Count){throw "Required features not enabled: $($missing -join ', '). Prepare them and handle any reboot before this operation."}
    }

        <#
     Install-RequiredWindowsFeatures
     - Enables only the required IIS/WCF features that are missing; already-enabled
       features are skipped (no change, no restart).
     - Windows Server + ServerManager -> Install-WindowsFeature (dependencies included).
       Windows 10/11 (or no ServerManager) -> Enable-WindowsOptionalFeature -All -NoRestart
       (-All adds parents such as WCF-Services45 and WAS-*).
     - Stops if a required feature does not exist on this OS edition.
     - Never restarts Windows. Returns $true when a reboot is needed (including features
       already in EnablePending); the caller checkpoints FeaturePendingReboot and returns 3010.
     - Starts WAS/W3SVC when no reboot is needed, so Assert-Prerequisites can pass.
     - appServer.enableWindowsFeatures=false -> does nothing (detect-only as before).
    #>
    function Install-RequiredWindowsFeatures {
        if(-not [bool]$Options.EnableWindowsFeatures){return $false}
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        Import-Module ServerManager -ErrorAction SilentlyContinue
        $useServer=($os.ProductType -ne 1) -and [bool](Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue)
        $reboot=$false
        if($useServer){
            $items=@(Get-WindowsFeature -Name $requiredServerFeatures -ErrorAction Stop)
            $known=@($items|ForEach-Object {$_.Name})
            $unknown=@($requiredServerFeatures|Where-Object {$_ -notin $known})
            if($unknown.Count){throw "Required features not available on '$($os.Caption)': $($unknown -join ', ')"}
            $missing=@($items|Where-Object {-not $_.Installed}|ForEach-Object {$_.Name})
            if(-not $missing.Count){Write-Host "[$env:COMPUTERNAME] [SKIP] Required IIS/WCF features already installed." -ForegroundColor Green;return $false}
            Write-Host "[$env:COMPUTERNAME] Windows Server - installing missing features: $($missing -join ', ')" -ForegroundColor Yellow
            Set-Phase 'FeatureInProgress'
            $r=Install-WindowsFeature -Name $missing -IncludeManagementTools -ErrorAction Stop
            if(-not $r.Success){throw "Install-WindowsFeature failed for: $($missing -join ', ')"}
            $reboot=([string]$r.RestartNeeded -eq 'Yes')
        }else{
            $states=@{}
            foreach($name in $requiredClientFeatures){
                $item=Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction SilentlyContinue
                if(-not $item){throw "Required feature $name not available on '$($os.Caption)'."}
                $states[$name]=[string]$item.State
            }
            $missing=@($requiredClientFeatures|Where-Object {$states[$_] -notin @('Enabled','EnablePending')})
            $pending=@($requiredClientFeatures|Where-Object {$states[$_] -eq 'EnablePending'})
            if(-not $missing.Count -and -not $pending.Count){Write-Host "[$env:COMPUTERNAME] [SKIP] Required IIS/WCF features already enabled." -ForegroundColor Green;return $false}
            if($missing.Count){
                Write-Host "[$env:COMPUTERNAME] Client OS - enabling missing features: $($missing -join ', ')" -ForegroundColor Yellow
                Set-Phase 'FeatureInProgress'
                $r=Enable-WindowsOptionalFeature -Online -All -NoRestart -FeatureName $missing -ErrorAction Stop
                $reboot=[bool]$r.RestartNeeded
                foreach($name in $requiredClientFeatures){
                    $now=[string](Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction Stop).State
                    if($now -notin @('Enabled','EnablePending')){throw "Feature $name not enabled after Enable-WindowsOptionalFeature (state $now)."}
                    if($now -eq 'EnablePending'){$reboot=$true}
                }
            }else{$reboot=$true}
        }
        if(-not $reboot){
            foreach($svc in @('WAS','W3SVC')){
                if(Get-Service -Name $svc -ErrorAction SilentlyContinue){
                    Set-Service -Name $svc -StartupType Automatic -ErrorAction Stop
                    Start-Service -Name $svc -ErrorAction Stop
                }
            }
            Write-Host "[$env:COMPUTERNAME] Required IIS/WCF features enabled; no reboot needed." -ForegroundColor Green
        }
        return $reboot
    }

    function New-SqlConnectionString {
        param([string]$Password)
        $builder=[Data.SqlClient.SqlConnectionStringBuilder]::new()
        $builder['Data Source']=[string]$Options.SqlInstance
        $builder['Initial Catalog']=[string]$Options.DatabaseName
        $builder['Integrated Security']=$false
        $builder['User ID']=$DatabaseCredential.UserName
        $builder['Password']=$Password
        $builder['Encrypt']=[bool]$Options.SqlEncrypt
        $builder['TrustServerCertificate']=[bool]$Options.SqlTrustServerCertificate
        $builder['Connect Timeout']=15
        return $builder.ConnectionString
    }
    function Test-DatabaseCredential {
        $password=$null;$connectionString=$null;$connection=$null
        try{
            $password=$DatabaseCredential.GetNetworkCredential().Password
            $connectionString=New-SqlConnectionString -Password $password
            $connection=[Data.SqlClient.SqlConnection]::new($connectionString);$connection.Open()
            $command=$connection.CreateCommand()
            try{
                $command.CommandText='SELECT 1';$command.CommandTimeout=15
                if([int]$command.ExecuteScalar() -ne 1){throw 'Unexpected SQL connectivity response.'}
            }finally{$command.Dispose()}
        }catch{throw 'SQL validation failed. Check instance, database, HsiCredential and configured SQL certificate policy. No connection string/password was logged.'}
        finally{if($connection){$connection.Dispose()};$password=$null;$connectionString=$null}
    }
    function Backup-Installation {
        if($state.BackupDirectory){Assert-OrdinaryPath -Path $state.BackupDirectory -Directory;return}
        $backupRoot=Join-Path $env:ProgramData 'OnBaseProvisioning-AppServerBackups';Protect-Directory -Path $backupRoot
        $directory=Join-Path $backupRoot $operation;Protect-Directory -Path $directory
        $iisBackupName='OnBase-AppServer-'+$operation
        Backup-WebConfiguration -Name $iisBackupName -ErrorAction Stop|Out-Null
        $existingConfig=Join-Path $physicalPath 'Web.config'
        if(Test-Path -LiteralPath $existingConfig -PathType Leaf){
            Assert-OrdinaryPath -Path $existingConfig
            $copy=Join-Path $directory 'Web.config.before-install'
            Copy-Item -LiteralPath $existingConfig -Destination $copy -ErrorAction Stop
            Set-Acl -LiteralPath $copy -AclObject (Get-ProtectedAcl)
        }
        $records=@()
        foreach($folder in @($physicalPath,(Join-Path $physicalPath 'App_Data'),(Join-Path $physicalPath 'Logs'),$tempFsPath)){
            if(Test-Path -LiteralPath $folder){
                Assert-OrdinaryPath -Path $folder -Directory
                $records += [pscustomobject]@{Path=$folder;Sddl=(Get-Acl -LiteralPath $folder -ErrorAction Stop).Sddl}
            }
        }
        ConvertTo-Json -InputObject @($records) -Depth 5|Set-Content -LiteralPath (Join-Path $directory 'directory-acls.json') -Encoding UTF8
        $state.BackupDirectory=$directory;$state.IisBackupName=$iisBackupName;Save-State
    }
    function Read-ConfigurationXml {
        param([string]$Path)
        $reader=$null
        try{
            $readerSettings=[Xml.XmlReaderSettings]::new()
            $readerSettings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$readerSettings.XmlResolver=$null
            $reader=[Xml.XmlReader]::Create($Path,$readerSettings)
            $document=[Xml.XmlDocument]::new();$document.PreserveWhitespace=$true;$document.XmlResolver=$null
            $document.Load($reader)
            return ,$document
        }finally{if($reader){$reader.Dispose()}}
    }
    function Update-ApplicationConfiguration {
        $path=Join-Path $physicalPath 'Web.config'
        if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw "Required Web.config is missing: $path"}
        Assert-OrdinaryPath -Path $path
        $copy=Join-Path $backupDirectory 'Web.config.before-script-update'
        if(-not (Test-Path -LiteralPath $copy)){
            Copy-Item -LiteralPath $path -Destination $copy -ErrorAction Stop
            Set-Acl -LiteralPath $copy -AclObject (Get-ProtectedAcl)
        }
        $document=Read-ConfigurationXml -Path $path
        $configuration=$document.SelectSingleNode('/configuration')
        if($null -eq $configuration){throw 'Web.config has no configuration root.'}
        $section=$configuration.SelectSingleNode('connectionStrings')
        if($null -eq $section){$section=$document.CreateElement('connectionStrings');[void]$configuration.AppendChild($section)}
        if($section.HasAttribute('configSource') -or $section.HasAttribute('configProtectionProvider') -or $section.SelectSingleNode('*[local-name()="EncryptedData"]')){
            throw 'External/protected connectionStrings requires a separately reviewed update; no Web.config changes saved.'
        }
        $entries=@($section.SelectNodes('add'));$selected=$null
        if(-not [string]::IsNullOrWhiteSpace([string]$Options.ConnectionStringEntryName)){
            $matches=@($entries|Where-Object {$_.GetAttribute('name') -ceq [string]$Options.ConnectionStringEntryName})
            if($matches.Count -ne 1){throw 'ConnectionStringEntryName must select exactly one existing connectionStrings/add element.'}
            $selected=$matches[0]
        }elseif($entries.Count -eq 1){$selected=$entries[0]}
        elseif($entries.Count -gt 1){throw 'Multiple connection strings exist. Explicitly select the existing entry using ConnectionStringEntryName; no Web.config changes saved.'}
        else{$selected=$document.CreateElement('add');[void]$section.AppendChild($selected)}
        $duplicates=@($entries|Where-Object {
            -not [object]::ReferenceEquals($_,$selected) -and $_.GetAttribute('name') -ieq [string]$Options.DsnName
        })
        if($duplicates.Count){throw 'Desired connection name conflicts with another entry. Reconcile/select explicitly.'}
        $password=$null;$connectionString=$null
        try{
            $password=$DatabaseCredential.GetNetworkCredential().Password
            $connectionString=New-SqlConnectionString -Password $password
            $selected.SetAttribute('name',[string]$Options.DsnName)
            $selected.SetAttribute('connectionString',$connectionString)
            $selected.SetAttribute('providerName','System.Data.SqlClient')
        }finally{$password=$null;$connectionString=$null}
        $appSettings=$configuration.SelectSingleNode('appSettings')
        if($appSettings){
            if($appSettings.HasAttribute('configSource') -or $appSettings.HasAttribute('file') -or $appSettings.HasAttribute('configProtectionProvider')){
                throw 'External/protected appSettings requires a separately reviewed IdS update; no Web.config changes saved.'
            }
            $idsKeys=@($appSettings.SelectNodes("add[@key='IdentityServerAddress' or @key='Hyland.IdentityService.Url']"))
            foreach($key in $idsKeys){$key.SetAttribute('value',('{0}://{1}/{2}' -f 'https',$fqdn,$Options.IdpApp))}
            if(-not $idsKeys.Count){Write-Warning 'No supported IdS app-setting key exists; no unverified key was added.'}
            #---------------------
            $dmsKey=$appSettings.SelectSingleNode("add[@key='dmsdatasource']")
            if($dmsKey){$dmsKey.SetAttribute('value',[string]$Options.DsnName)}
            else{Write-Warning 'No dmsdatasource key exists; no unverified key was added.'}
            #---------------------
        }else{Write-Warning 'No appSettings section exists; no unverified IdS settings were added.'}

        #---------------
        $identityNode=$configuration.SelectSingleNode('system.web/identity')
        if($identityNode){
            [void]$identityNode.ParentNode.RemoveChild($identityNode)
            Write-Warning "[$env:COMPUTERNAME] Removed system.web/identity (registry ASPNET_SETREG impersonation); the App Server runs as the pool identity."
        }
        #----------------
        # Secure an empty same-directory temporary file before writing secrets.
        $temporary=Join-Path $physicalPath ('.onbase-'+[guid]::NewGuid().ToString('N')+'.config')
        try{
            New-ProtectedFile -Path $temporary
            $document.Save($temporary)
            $check=Read-ConfigurationXml -Path $temporary
            if(-not $check.SelectSingleNode('/configuration/connectionStrings')){throw 'Edited XML validation failed.'}
            $check=$null
            # PowerShell turns $null into "" for .NET string parameters; [NullString]::Value passes a real null (no backup file).
            [IO.File]::Replace($temporary,$path,[NullString]::Value,$false)
        }finally{
            $document=$null
            if(Test-Path -LiteralPath $temporary){Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue}
        }
        Write-Host "[$env:COMPUTERNAME] Connection entry updated in place; provider/IdS attributes reconciled. No secrets printed." -ForegroundColor Green
    }
    function Grant-ApplicationPermissions {
        $poolSid=([Security.Principal.NTAccount]::new("IIS AppPool\$appPoolName")).Translate([Security.Principal.SecurityIdentifier])
        $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $prop=[Security.AccessControl.PropagationFlags]::None
        $entries=@(
            @{Path=$physicalPath;Rights=[Security.AccessControl.FileSystemRights]::ReadAndExecute},
            @{Path=(Join-Path $physicalPath 'App_Data');Rights=[Security.AccessControl.FileSystemRights]::Modify},
            @{Path=(Join-Path $physicalPath 'Logs');Rights=[Security.AccessControl.FileSystemRights]::Modify},
            @{Path=$tempFsPath;Rights=[Security.AccessControl.FileSystemRights]::Modify}
        )
        foreach($entry in $entries){
            if(-not (Test-Path -LiteralPath $entry.Path)){New-Item -ItemType Directory -Path $entry.Path -Force -ErrorAction Stop|Out-Null}
            Assert-OrdinaryPath -Path $entry.Path -Directory
            $acl=Get-Acl -LiteralPath $entry.Path -ErrorAction Stop
            foreach($sidText in @('S-1-5-18','S-1-5-32-544')){
                $sid=[Security.Principal.SecurityIdentifier]::new($sidText)
                $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,$prop,'Allow')
                [void]$acl.AddAccessRule($rule)
            }
            $rule=[Security.AccessControl.FileSystemAccessRule]::new($poolSid,$entry.Rights,$inherit,$prop,'Allow')
            $acl.SetAccessRule($rule)
            Set-Acl -LiteralPath $entry.Path -AclObject $acl -ErrorAction Stop
            foreach($ace in $acl.Access){
                try{$aceSid=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value}catch{continue}
                $writeMask=[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete
                if($ace.AccessControlType -eq 'Allow' -and ($aceSid -eq 'S-1-5-32-568' -or $aceSid -eq $poolSid.Value) -and
                    $entry.Path -eq $physicalPath -and ($ace.FileSystemRights -band $writeMask)){
                    Write-Warning "Existing root write access remains for $($ace.IdentityReference). Review inherited/shared ACLs explicitly; unrelated grants were not deleted."
                }
            }
        }
        $configPath=Join-Path $physicalPath 'Web.config'
        $configAcl=Get-Acl -LiteralPath $configPath -ErrorAction Stop
        $configAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($poolSid,'ReadAndExecute','Allow'))
        Set-Acl -LiteralPath $configPath -AclObject $configAcl -ErrorAction Stop
    }
    function Invoke-HealthProbe {
        param([string]$Url,[int]$Seconds,[int]$Interval)
        $watch=[Diagnostics.Stopwatch]::StartNew();$last='Not attempted'
        $savedProtocol=[Net.ServicePointManager]::SecurityProtocol
        $savedCallback=[Net.ServicePointManager]::ServerCertificateValidationCallback
        try{
            [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
            [Net.ServicePointManager]::ServerCertificateValidationCallback=$null
            while($watch.Elapsed.TotalSeconds -lt $Seconds){
                $response=$null
                try{
                    $remaining=[Math]::Max(1,[int][Math]::Ceiling($Seconds-$watch.Elapsed.TotalSeconds))
                    $request=[Net.HttpWebRequest]::Create($Url);$request.AllowAutoRedirect=$false
                    $request.Timeout=[Math]::Min(90000,$remaining*1000);$request.ReadWriteTimeout=$request.Timeout
                    $response=$request.GetResponse();$code=[int]$response.StatusCode
                    if($code -ge 200 -and $code -le 299){return "$code OK"}
                    $last="HTTP $code (redirect is not service success)"
                }catch [Net.WebException]{
                    $exception=$_.Exception
                    if($exception.Response){$response=$exception.Response;$last="HTTP $([int]$response.StatusCode): $($exception.Status)"}
                    else{$last="$($exception.Status): $($exception.Message)"}
                }catch{$last="Error: $($_.Exception.Message)"}
                finally{if($response){$response.Close()}}
                $remaining=$Seconds-$watch.Elapsed.TotalSeconds
                if($remaining -le 0){break}
                Start-Sleep -Milliseconds ([int]([Math]::Min($Interval,$remaining)*1000))
            }
            return $last
        }finally{
            $watch.Stop()
            [Net.ServicePointManager]::ServerCertificateValidationCallback=$savedCallback
            [Net.ServicePointManager]::SecurityProtocol=$savedProtocol
        }
    }
    try{
        if(-not [Environment]::Is64BitProcess){throw 'Use 64-bit Windows PowerShell on the installation target.'}
        $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Target execution requires an elevated administrator token.'}
        if($operation -notmatch '^[a-f0-9]{32}$'){throw 'Invalid operation ID.'}
        if(-not $DatabaseCredential){throw 'HsiCredential is required.'}
        New-Item -ItemType Directory -Path 'C:\Temp' -Force -ErrorAction Stop|Out-Null
        $root=Join-Path $env:ProgramData 'OnBaseProvisioning-AppServerResume';Protect-Directory -Path $root
        $lockPath=Join-Path $root 'installer.lock'
        if(Test-Path -LiteralPath $lockPath){Assert-OrdinaryPath -Path $lockPath}
        try{$lockHandle=[IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
        catch{throw 'Target-side installer lock is held or inaccessible. No installer was started by this run.'}
        $stateDirectory=Join-Path $root $operation;$statePath=Join-Path $stateDirectory 'state.json'
        $fingerprintJson=ConvertTo-Json -InputObject $Options -Depth 8 -Compress
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$fingerprint=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fingerprintJson))).Replace('-','')}
        finally{$sha.Dispose()}
        if($isResume){
            if(-not (Test-Path -LiteralPath $stateDirectory -PathType Container)){throw 'No operation directory exists; refusing resume.'}
            Assert-OrdinaryPath -Path $stateDirectory -Directory;Assert-OrdinaryPath -Path $statePath
            $state=Get-Content -LiteralPath $statePath -Raw|ConvertFrom-Json -ErrorAction Stop
            if($state.Schema -ne 2){throw 'Checkpoint schema differs. Preserve it and use the original matching revision; no automatic migration/replay.'}
            if($state.OperationId -ne $operation -or $state.Computer -ine $env:COMPUTERNAME){throw 'Checkpoint operation/machine mismatch.'}
            if($state.InputFingerprint -ne $fingerprint){throw 'Installer inputs changed since checkpoint; resume refused.'}
                        if($state.Phase -notin @('FeaturePendingReboot','PrerequisitePendingReboot','UninstallPendingReboot','MsiPendingReboot')){throw "Checkpoint '$($state.Phase)' is not a reboot continuation."}
            if([string]$state.BootTicks -eq (Get-BootTicks)){throw 'No changed boot time; resume refused.'}
            $ownsState=$true
            Protect-Directory -Path $stateDirectory
            $msiExit=$state.MsiExitCode;$prereqCode=$state.PrerequisiteExitCode;$prereqLog=$state.PrerequisiteLog
            $backupDirectory=[string]$state.BackupDirectory
            Write-Host "[$env:COMPUTERNAME] Resuming $($state.Phase)." -ForegroundColor Cyan
        }else{
            if(Test-Path -LiteralPath $stateDirectory){throw 'Operation already exists. Inspect its checkpoint; do not replay it.'}
            foreach($directory in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction Stop)){
                Assert-OrdinaryPath -Path $directory.FullName -Directory
                $otherPath=Join-Path $directory.FullName 'state.json'
                if(-not (Test-Path -LiteralPath $otherPath -PathType Leaf)){throw "Unclassified operation directory: $($directory.FullName). Review before new work."}
                Assert-OrdinaryPath -Path $otherPath
                $other=Get-Content -LiteralPath $otherPath -Raw|ConvertFrom-Json -ErrorAction Stop
                if($other.Phase -notin @('PreparationFailed','PrerequisiteFailed','MsiFailed','Completed')){
                    throw "Pending/incomplete operation $($other.OperationId) at $otherPath. Inspect it with its matching revision. No automatic replay."
                }
            }
            Protect-Directory -Path $stateDirectory
            $state=[pscustomobject][ordered]@{
                Schema=2;OperationId=$operation;Computer=$env:COMPUTERNAME;InputFingerprint=$fingerprint
                Phase='Preparing';BootTicks=(Get-BootTicks);MsiHash='';MsiExitCode=$null;RemainingUninstalls=@()
                PrerequisiteExitCode=$null;PrerequisiteLog=$null;BackupDirectory='';IisBackupName='';SiteId=''
                MsiProductCode='';MsiUpgradeCode='';MsiProductName='';MsiProductVersion=''
                ActiveInstallerPid=$null;InstallerStartUtc='';LastInstallerExitCode=$null
                FailurePhase='';LastError='';UpdatedUtc=''
            }
            $ownsState=$true;Save-State
        }
        $phase=[string]$state.Phase;$configureOnly=($phase -eq 'MsiPendingReboot')
        if($configureOnly -and [int]$state.MsiExitCode -ne 3010){throw 'Checkpoint lacks a successful MSI reboot outcome.'}
        $appName=[string]$Options.AppName;$appPoolName=[string]$Options.AppPoolName
        $appPath='/'+$appName;$siteName=[string]$Options.SiteName
        $physicalPath=if($Options.PhysicalPath){[string]$Options.PhysicalPath}else{Join-Path $env:SystemDrive "inetpub\wwwroot\$appName"}
        if(-not [IO.Path]::IsPathRooted($physicalPath) -or $physicalPath.StartsWith('\\')){throw 'physicalPath must be an absolute target-local directory.'}
        $physicalPath=[IO.Path]::GetFullPath($physicalPath).TrimEnd('\')
        if($physicalPath -eq [IO.Path]::GetPathRoot($physicalPath).TrimEnd('\')){throw 'physicalPath cannot be a drive root.'}
        $tempFsPath=Join-Path $env:ProgramData 'Hyland\TempFS'
        $fqdn=[string]$Options.Fqdn
        if($fqdn -notmatch '\.'){
            $system=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
            if($system.PartOfDomain){$fqdn="$($system.DNSHostName).$($system.Domain)"}
        }

        # Enable missing IIS/WCF features first; checkpoint + 3010 if Windows needs a reboot.
        # Runs before VC++, uninstall and MSI, so nothing else has been changed yet.
        if(-not $configureOnly){
            $featureReboot=[bool](Install-RequiredWindowsFeatures|Select-Object -Last 1)
            if($featureReboot){
                $state.BootTicks=Get-BootTicks;Set-Phase 'FeaturePendingReboot'
                return New-StageResult 'FeatureRebootRequired' 3010 'Required Windows features enabled; reboot required. Resume rechecks features, then continues with VC++/MSI. No Application Server uninstall/MSI has run.'
            }
            if($state.Phase -in @('FeatureInProgress','FeaturePendingReboot')){Set-Phase 'Preparing'}
        }
        Assert-Prerequisites

        $sites=@(Get-Website -ErrorAction Stop|Where-Object {$_.Name -ieq $siteName})
        if($sites.Count -ne 1){throw "Expected exactly one website named '$siteName'."}
        if([string]$sites[0].State -ne 'Started'){throw "Website '$siteName' is not Started."}
        $siteId=[string]$sites[0].ID;[long]$numericSiteId=0
        if(-not [long]::TryParse($siteId,[ref]$numericSiteId) -or $numericSiteId -le 0){throw 'Website has no valid numeric ID.'}
        if($state.SiteId -and [string]$state.SiteId -ne $siteId){throw 'Website ID changed since checkpoint.'}
        $state.SiteId=$siteId;Save-State
        # Validate before uninstall, MSI or application configuration writes.
        Test-DatabaseCredential
        # Refuse reconciliation of a shared/custom-identity pool BEFORE MSI.
        $manager=[Microsoft.Web.Administration.ServerManager]::new()
        try{
            $pool=$manager.ApplicationPools[$appPoolName]
            # Record once per operation, before any MSI: -1 = pool absent, otherwise the IdentityType value.
            if(-not $state.PSObject.Properties['PoolIdentityBeforeMsi']){
                $before=if($pool){[int]$pool.ProcessModel.IdentityType}else{-1}
                $state|Add-Member -NotePropertyName PoolIdentityBeforeMsi -NotePropertyValue $before;Save-State
            }
            # The MSI "owns" a non-4 identity only if the pool was absent or ApplicationPoolIdentity before it ran.
            $msiOwnsIdentity=([int]$state.PoolIdentityBeforeMsi -in @(-1,4))
            if($pool -and [int]$pool.ProcessModel.IdentityType -ne 4 -and -not $msiOwnsIdentity){throw 'Existing pool has a custom identity; explicit identity/ACL review required. It will not be overwritten.'}
            foreach($site in $manager.Sites){foreach($application in $site.Applications){
                if($application.ApplicationPoolName -ieq $appPoolName -and -not ($site.Name -ieq $siteName -and $application.Path -eq $appPath)){
                    throw "Pool '$appPoolName' is shared with another application; explicit review required."
                }
            }}
        }finally{$manager.Dispose()}
        $mediaDirectory=Join-Path $stateDirectory 'Media';Protect-Directory -Path $mediaDirectory
        $localMsi=Join-Path $mediaDirectory 'ApplicationServer.msi'
        if($state.MsiHash){
            Assert-OrdinaryPath -Path $localMsi
            if((Get-FileHash -LiteralPath $localMsi -Algorithm SHA256).Hash -ne $state.MsiHash){throw 'Cached MSI changed; resume refused.'}
        }else{
            if($configureOnly){throw 'Missing cached MSI identity for post-MSI continuation.'}
            Write-Host "[$env:COMPUTERNAME] Staging exact configured MSI before servicing." -ForegroundColor Cyan
            $state.MsiHash=Copy-Source -Source $Options.SourceMsiPath -Destination $localMsi;Save-State
        }
        $metadata=Get-MsiMetadata -Path $localMsi
        if($metadata.ProductName -notmatch '(?i)Application Server' -or $metadata.ProductName -notmatch '(?i)x64'){throw 'Configured package does not identify itself as x64 Application Server.'}
        if($metadata.UpgradeCode -notmatch '^\{[a-fA-F0-9-]{36}\}$'){throw 'MSI lacks a valid UpgradeCode for safe uninstall-family selection.'}
        $state.MsiProductCode=$metadata.ProductCode;$state.MsiUpgradeCode=$metadata.UpgradeCode
        $state.MsiProductName=$metadata.ProductName;$state.MsiProductVersion=$metadata.ProductVersion;Save-State
        $extra=[string]$Options.ExtraMsiArgs
        foreach($propertyName in @('APPSERVER64_IIS_WEBSITE_ID','APPSERVER64_APPLICATION_NAME')){
            if(@($metadata.SecureCustomProperties -split ';') -inotcontains $propertyName){throw "MSI does not advertise $propertyName as a secure custom property; review supported arguments."}
        }
        $value=Get-PropertyArgument $extra 'APPSERVER64_IIS_WEBSITE_ID'
        if($null -ne $value -and $value -ne $siteId){throw 'MSI website-ID argument conflicts with the selected website.'}
        if($null -eq $value){$extra+=' APPSERVER64_IIS_WEBSITE_ID='+$siteId}
        $value=Get-PropertyArgument $extra 'APPSERVER64_APPLICATION_NAME'
        if($null -ne $value -and $value -cne $appName){throw 'MSI application name conflicts with appServer.appName.'}
        if($null -eq $value){$extra+=' APPSERVER64_APPLICATION_NAME="'+$appName+'"'}
        $value=Get-PropertyArgument $extra 'TARGETDIR'
        if($null -ne $value){
            if([IO.Path]::GetFullPath($value).TrimEnd('\') -ine $physicalPath){throw 'MSI TARGETDIR conflicts with the directory used for configuration.'}
        }else{$extra+=' TARGETDIR="'+$physicalPath+'"'}
        $value=Get-PropertyArgument $extra 'ALLUSERS'
        if($null -eq $value){$extra+=' ALLUSERS=1'}elseif($value -ne '1'){throw 'This target-wide installer requires ALLUSERS=1.'}
        $value=Get-PropertyArgument $extra 'REBOOT'
        if($null -eq $value){$extra+=' REBOOT=ReallySuppress'}elseif($value -ine 'ReallySuppress'){throw 'Arguments must not request an uncontrolled reboot.'}
        $extra=$extra.Trim()
        Write-Host "[$env:COMPUTERNAME] MSI $($metadata.ProductVersion); website '$siteName' ID $siteId; application $appName." -ForegroundColor Cyan
        $minimum=[version]$Options.VcMinimumVersion
        $vcBefore=Get-VcX64RuntimeVersion;$vcAfter=$vcBefore
        if($vcBefore -and $vcBefore -ge $minimum){Write-Host "[$env:COMPUTERNAME] VC++ x64 $vcBefore meets $minimum; skipped." -ForegroundColor Green}
        elseif($isResume -and $phase -ne 'FeaturePendingReboot'){throw 'VC++ minimum absent after reboot; no repeated prerequisite installation.'}
        else{
            Set-Phase 'PrerequisitePreparing'
            $stageDirectory=Join-Path $stateDirectory 'VcPrerequisite';Protect-Directory -Path $stageDirectory
            $vcExe=Join-Path $stageDirectory 'vc_redist.x64.exe'
            $prereqLog=Join-Path 'C:\Temp' ('vc_redist_x64_{0}.log' -f $operation)
            $state.PrerequisiteLog=$prereqLog;Save-State
            $savedCallback=[Net.ServicePointManager]::ServerCertificateValidationCallback
            $savedProtocol=[Net.ServicePointManager]::SecurityProtocol
            try{
                [Net.ServicePointManager]::ServerCertificateValidationCallback=$null
                [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
                if(-not [string]::IsNullOrWhiteSpace([string]$Options.VcSource)){
                    $null=Copy-Source -Source $Options.VcSource -Destination $vcExe
                }else{
                    if([string]::IsNullOrWhiteSpace([string]$Options.VcDownloadUrl)){throw 'Set appServer.vcRedistDownloadUrl to an HTTPS URL, or configure vcRedistPath.'}
                    Receive-HttpsFile -Url $Options.VcDownloadUrl -Destination $vcExe
                }
                $signature=Get-AuthenticodeSignature -LiteralPath $vcExe -ErrorAction Stop
                if($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or $null -eq $signature.SignerCertificate){throw 'Prerequisite Authenticode signature is not Valid.'}
                $publisher=$signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
                if($publisher -cne 'Microsoft Corporation'){throw 'Prerequisite publisher is not Microsoft Corporation.'}
                New-ProtectedFile -Path $prereqLog
                Set-Phase 'PrerequisiteInProgress';$installerMayBeRunning=$true
                $prereqCode=Invoke-TrackedInstaller -Executable $vcExe -Arguments ('/install /quiet /norestart /log "{0}"' -f $prereqLog) -Kind 'VC++ prerequisite' -Minutes $Options.TimeoutMinutes
                $installerMayBeRunning=$false;$state.PrerequisiteExitCode=$prereqCode;Save-State
                $vcAfter=Get-VcX64RuntimeVersion
                if($prereqCode -eq 3010){
                    $state.BootTicks=Get-BootTicks;Set-Phase 'PrerequisitePendingReboot'
                    return New-StageResult 'PrerequisiteRebootRequired' 3010 'VC++ requests reboot. Resume this operation after verified recovery; no Application Server uninstall/MSI has run.'
                }
                if($prereqCode -eq 1641){
                    Set-Phase 'OutcomeUnknown'
                    return New-StageResult 'Failed' 1641 'Prerequisite reported restart already initiated despite norestart. Do not restart/replay; inspect target and checkpoint.'
                }
                if($prereqCode -notin @(0,1638)){
                    Set-Phase 'PrerequisiteFailed'
                    return New-StageResult 'Failed' $prereqCode 'VC++ failed; inspect prerequisite log before a new operation.'
                }
                if(-not $vcAfter -or $vcAfter -lt $minimum){throw 'VC++ returned but the configured x64 minimum was not verified.'}
            }finally{
                [Net.ServicePointManager]::ServerCertificateValidationCallback=$savedCallback
                [Net.ServicePointManager]::SecurityProtocol=$savedProtocol
                if(-not $installerMayBeRunning -and (Test-Path -LiteralPath $stageDirectory)){
                    Remove-Item -LiteralPath $stageDirectory -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
        if(-not $configureOnly){
            if($phase -ne 'UninstallPendingReboot'){
                $state.RemainingUninstalls=@()
                if([bool]$Options.UninstallExisting){$state.RemainingUninstalls=@(Get-VerifiedUninstallProducts -UpgradeCode $metadata.UpgradeCode)}
                Save-State
            }
            Backup-Installation;$backupDirectory=[string]$state.BackupDirectory
            foreach($productCode in @($state.RemainingUninstalls)){
                if($productCode -notmatch '^\{[a-fA-F0-9-]{36}\}$'){throw 'Invalid uninstall product code in checkpoint.'}
                $uninstallLog=Join-Path 'C:\Temp' ('AppServerUninstall_{0}_{1}.log' -f $operation,$productCode.Trim('{}'))
                New-ProtectedFile -Path $uninstallLog
                Set-Phase 'UninstallInProgress';$installerMayBeRunning=$true
                $uninstallCode=Invoke-TrackedInstaller -Executable 'msiexec.exe' -Arguments ('/x {0} /qn /norestart REBOOT=ReallySuppress /L*v "{1}"' -f $productCode,$uninstallLog) -Kind 'Application Server uninstall' -Minutes $Options.TimeoutMinutes
                $installerMayBeRunning=$false
                if($uninstallCode -notin @(0,1605,3010)){
                    Set-Phase 'UninstallFailed'
                    return New-StageResult 'Failed' $uninstallCode 'Selected uninstall failed. Installation not attempted; review servicing before retry.'
                }
                $state.RemainingUninstalls=@($state.RemainingUninstalls|Where-Object {$_ -ne $productCode})
                if($uninstallCode -eq 3010){
                    $state.BootTicks=Get-BootTicks;Set-Phase 'UninstallPendingReboot'
                    return New-StageResult 'UninstallRebootRequired' 3010 'Uninstall requests reboot; completed removals will not repeat on resume.'
                }
                Save-State
            }
            if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress'){throw 'Windows Installer reports another operation in progress; no MSI launched.'}
            New-ProtectedFile -Path $logFile
            Set-Phase 'MsiInProgress';$installerMayBeRunning=$true
            Write-Host "[$env:COMPUTERNAME] Installing Application Server; timeout $($Options.TimeoutMinutes) minutes; log $logFile" -ForegroundColor Cyan
            $arguments='/i "{0}" /qn /norestart /L*v "{1}" {2}' -f $localMsi,$logFile,$extra
            $msiExit=Invoke-TrackedInstaller -Executable 'msiexec.exe' -Arguments $arguments -Kind 'Application Server MSI' -Minutes $Options.TimeoutMinutes
            $installerMayBeRunning=$false;$state.MsiExitCode=$msiExit;Save-State
            if($msiExit -notin @(0,3010)){
                if($msiExit -eq 1641){Set-Phase 'OutcomeUnknown'}else{Set-Phase 'MsiFailed'}
                return New-StageResult 'MsiFailed' $msiExit 'MSI did not return controlled success/reboot. Post-install writes skipped. Inspect servicing/rollback before another operation.'
            }
            if($msiExit -eq 3010){
                $state.BootTicks=Get-BootTicks;Set-Phase 'MsiPendingReboot'
                return New-StageResult 'MsiRebootRequired' 3010 'MSI succeeded; reboot required. Resume runs configuration only, not the MSI.'
            }
        }else{
            if(-not $backupDirectory -or -not (Test-Path -LiteralPath $backupDirectory -PathType Container)){throw 'Protected pre-install backups are missing; review before configuration-only resume.'}
            Assert-OrdinaryPath -Path $backupDirectory -Directory
            Write-Host "[$env:COMPUTERNAME] POST-INSTALL ONLY; successful MSI/uninstalls will not repeat." -ForegroundColor Green
        }
        Set-Phase 'ConfigurationInProgress'
        foreach($file in @('Web.config','Service.asmx')){
            if(-not (Test-Path -LiteralPath (Join-Path $physicalPath $file) -PathType Leaf)){throw "Required $file missing from configured physicalPath; empty deployment is not accepted."}
        }
        Assert-OrdinaryPath -Path $physicalPath -Directory
        if(-not (Test-Path -LiteralPath "IIS:\AppPools\$appPoolName")){New-Item -Path "IIS:\AppPools\$appPoolName" -ErrorAction Stop|Out-Null}
        $manager=[Microsoft.Web.Administration.ServerManager]::new()
        try{
            $pool=$manager.ApplicationPools[$appPoolName]
            $identity=[int]$pool.ProcessModel.IdentityType
            if($identity -ne 4){
                $before=if($state.PSObject.Properties['PoolIdentityBeforeMsi']){[int]$state.PoolIdentityBeforeMsi}else{$null}
                # 0=LocalSystem, 1=LocalService, 2=NetworkService. 3=SpecificUser is never changed automatically.
                if($before -in @(-1,4) -and $identity -in @(0,1,2)){
                    Write-Warning "[$env:COMPUTERNAME] Pool '$appPoolName' identity set to $($pool.ProcessModel.IdentityType) by the MSI; switching to ApplicationPoolIdentity."
                    $pool.ProcessModel.IdentityType=[Microsoft.Web.Administration.ProcessModelIdentityType]::ApplicationPoolIdentity
                }else{throw 'Pool identity is not ApplicationPoolIdentity; explicit review required.'}
            }
            foreach($site in $manager.Sites){foreach($application in $site.Applications){
                if($application.ApplicationPoolName -ieq $appPoolName -and -not ($site.Name -ieq $siteName -and $application.Path -eq $appPath)){throw 'App pool became shared; refusing reconciliation.'}
            }}
            $pool.ManagedRuntimeVersion='v4.0'
            $pool.ManagedPipelineMode=[Microsoft.Web.Administration.ManagedPipelineMode]::Integrated
            $pool.Enable32BitAppOnWin64=$false;$pool.ProcessModel.IdleTimeout=[TimeSpan]::Zero
            $application=$manager.Sites[$siteName].Applications[$appPath]
            if($application){
                $application.ApplicationPoolName=$appPoolName
                $application.VirtualDirectories['/'].PhysicalPath=$physicalPath
            }else{
                $application=$manager.Sites[$siteName].Applications.Add($appPath,$physicalPath)
                $application.ApplicationPoolName=$appPoolName
            }
            $manager.CommitChanges()
        }finally{$manager.Dispose()}
        Update-ApplicationConfiguration
        Grant-ApplicationPermissions

        # Record worker processes that exist before the restart, so we can wait for them to exit.
        $oldWorkers = @(
            Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -match ('-ap "{0}"' -f [regex]::Escape($appPoolName)) } |
            ForEach-Object ProcessId
        )

        if([string](Get-WebAppPoolState -Name $appPoolName).Value -eq 'Started'){Restart-WebAppPool -Name $appPoolName -ErrorAction Stop}
        else{Start-WebAppPool -Name $appPoolName -ErrorAction Stop}
        Set-Phase 'HealthCheckInProgress'

            # Wait for the recycle to finish, then warm up the app. 503 = still starting; anything else = stop waiting.
            $warmUrl    = 'https://{0}/{1}/Service.asmx' -f $fqdn, $appName
            $warmWatch  = [Diagnostics.Stopwatch]::StartNew()
            $warmStatus = 'not tried'
            while ($warmWatch.Elapsed.TotalSeconds -lt 600) {
                $alive = @($oldWorkers | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
                $poolState = [string](Get-WebAppPoolState -Name $appPoolName).Value

                if ($poolState -eq 'Stopped') { $warmStatus = 'pool stopped (possible rapid-fail)'; break }

                if ($alive.Count -eq 0 -and $poolState -eq 'Started') {
                    try {
                        $warm = Invoke-WebRequest -Uri $warmUrl -UseBasicParsing -TimeoutSec 240 -ErrorAction Stop
                        $warmStatus = "HTTP $($warm.StatusCode)"
                        break
                    }
                    catch {
                        $warmCode = $null
                        if ($_.Exception.Response) { $warmCode = [int]$_.Exception.Response.StatusCode }
                        $warmStatus = if ($warmCode) { "HTTP $warmCode" } else { $_.Exception.Message }
                        $timedOut = ($_.Exception -is [Net.WebException]) -and ($_.Exception.Status -eq [Net.WebExceptionStatus]::Timeout)
                        if ($warmCode -ne 503 -and -not $timedOut) { break } # real fault or TLS error: let the existing probe report it
                    }
                }
                else {
                    $warmStatus = "pool=$poolState; old workers still running=$($alive.Count)"
                }

                Write-Host "[$env:COMPUTERNAME] Waiting for '$appPoolName' ($([int]$warmWatch.Elapsed.TotalSeconds)s): $warmStatus"
                Start-Sleep -Seconds 15
            }
            Write-Host "[$env:COMPUTERNAME] Warm-up finished after $([int]$warmWatch.Elapsed.TotalSeconds)s: $warmStatus"

        $probeUrl=('{0}://{1}/{2}/Service.asmx' -f 'https',$fqdn,$appName)
        $probeStatus=Invoke-HealthProbe -Url $probeUrl -Seconds $Options.HealthTimeoutSeconds -Interval $Options.HealthPollSeconds
        if($probeStatus -notmatch '^2\d\d OK$'){
            Set-Phase 'HealthCheckFailed'
            return New-StageResult 'HealthCheckFailed' 1 'MSI/configuration completed, but trusted HTTPS Service.asmx health was not confirmed. Preserve state/backups; diagnose without rerunning MSI.'
        }
        Set-Phase 'Completed'
        $completed=New-StageResult 'Completed' 0 'MSI/configuration and trusted HTTPS probe completed. Final environment verification remains the coordinator verification stage.'
        try{Remove-Item -LiteralPath $stateDirectory -Recurse -Force -ErrorAction Stop}
        catch{Write-Warning "Completed, but operation cache cleanup failed: $stateDirectory. Inspect before manual cleanup."}
        return $completed
    }catch{
        $message=$_.Exception.Message
        # Never rewrite a rejected legacy/mismatching/unverified checkpoint.
        if($ownsState -and $state -and $lockHandle){
            try{
                $priorPhase=[string]$state.Phase;$state.FailurePhase=$priorPhase
                $state.LastError='Stopped; inspect returned diagnostic and protected logs. No credential/raw argument data recorded here.'
                if($installerMayBeRunning){$state.Phase='OutcomeUnknown'}
                elseif($priorPhase -in @('ConfigurationInProgress','ConfigurationFailed')){$state.Phase='ConfigurationFailed'}
                elseif($priorPhase -in @('HealthCheckInProgress','HealthCheckFailed')){$state.Phase='HealthCheckFailed'}
                elseif($priorPhase -in @('UninstallInProgress','UninstallFailed')){$state.Phase='UninstallFailed'}
                elseif($priorPhase -in @('PrerequisiteInProgress','PrerequisiteFailed')){$state.Phase='PrerequisiteFailed'}
                elseif($priorPhase -eq 'MsiInProgress'){$state.Phase='OutcomeUnknown'}
                elseif($priorPhase -eq 'FeatureInProgress'){$state.Phase='PrerequisiteFailed'}
                elseif($priorPhase -notin @('FeaturePendingReboot','PrerequisitePendingReboot','UninstallPendingReboot','MsiPendingReboot','MsiFailed','Completed','OutcomeUnknown')){$state.Phase='PreparationFailed'}
                Save-State
            }catch{Write-Warning 'Failure-state update failed. Preserve operation directory and inspect it before retry.'}
        }
        return New-StageResult 'Failed' 1 "Application Server stopped: $message Inspect checkpoint/logs before retry; no automatic replay authorized."
    }finally{if($lockHandle){$lockHandle.Dispose()}}
}

try{
    if([string]::IsNullOrWhiteSpace($SettingsPath)){$SettingsPath=Join-Path (Split-Path $PSScriptRoot -Parent) 'Settings.json'}
    $SettingsPath=(Resolve-Path -LiteralPath $SettingsPath -ErrorAction Stop).ProviderPath
    $settings=Get-Content -LiteralPath $SettingsPath -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
    Write-Host "[Settings] Loading configuration from: $SettingsPath" -ForegroundColor Gray
    $DeploymentMode=[string](Resolve-SettingInput 'DeploymentMode' @('deploymentMode') 'Remote')
    if($DeploymentMode -notin @('Local','Remote')){throw 'deploymentMode must be Local or Remote.'}
    $TargetMachine=[string](Resolve-SettingInput 'TargetMachine' @('machineName') '')
    if(-not $TargetMachine -and $DeploymentMode -eq 'Local'){$TargetMachine=$env:COMPUTERNAME}
    if([string]::IsNullOrWhiteSpace($TargetMachine)){throw 'Set machineName or TargetMachine; Remote mode never defaults to the workstation.'}
    if($TargetMachine -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$'){throw 'TargetMachine must be a plain hostname/FQDN or IPv4 address.'}
    if($DeploymentMode -eq 'Local' -and (($TargetMachine -split '\.')[0] -ine $env:COMPUTERNAME) -and $TargetMachine -ne 'localhost'){throw 'Local target must name this computer.'}
    $SourceMsiPath=[string](Resolve-SettingInput 'SourceMsiPath' @('appServer','sourceMsiPath') '')
    if(-not $SourceMsiPath -and -not $boundInputs.ContainsKey('SourceMsiPath')){$SourceMsiPath=[string](Get-ConfigProperty $settings @('Installers','AppServerMsiPath') '')}
    if([string]::IsNullOrWhiteSpace($SourceMsiPath) -or [IO.Path]::GetExtension($SourceMsiPath) -ine '.msi'){throw 'Set appServer.sourceMsiPath to the exact x64 Application Server MSI; generic EXEs are not supported.'}
    $ConfigurationName=[string](Resolve-SettingInput 'ConfigurationName' @('configurationName') 'UnityInstall')
    if($DeploymentMode -eq 'Remote' -and [string]::IsNullOrWhiteSpace($ConfigurationName)){throw 'ConfigurationName is required.'}
    $ExtraMsiArgs=[string](Resolve-SettingInput 'ExtraMsiArgs' @('appServer','extraMsiArgs') 'ALLUSERS=1')
    if($ExtraMsiArgs -match '[\r\n]' -or $ExtraMsiArgs -match '(?i)(?:^|\s)/(?:i|x|a|j|package|uninstall|update|l\S*|forcerestart|promptrestart)(?:\s|$)'){throw 'ExtraMsiArgs must not replace operation/logging/restart-control switches.'}
    if($ExtraMsiArgs -match '(?i)(?:^|\s)[A-Za-z0-9_]*(?:PASSWORD|PASSWD|PWD|CONNECTIONSTRING|SECRET|TOKEN)[A-Za-z0-9_]*\s*='){throw 'Do not pass credentials or connection secrets in ExtraMsiArgs; use HsiCredential.'}
    $TimeoutMinutes=[int](Resolve-SettingInput 'TimeoutMinutes' @('appServer','timeoutMinutes') 15)
    if($TimeoutMinutes -lt 1 -or $TimeoutMinutes -gt 1440){throw 'timeoutMinutes must be 1-1440.'}
    $minimumText=[string](Get-ConfigProperty $settings @('appServer','vcRedistMinimumVersion') '')
    [version]$minimumVersion=$null
    if(-not [version]::TryParse($minimumText,[ref]$minimumVersion) -or $minimumVersion.Build -lt 0){throw 'Set appServer.vcRedistMinimumVersion to an approved major.minor.build[.revision] version; no minimum fallback is used.'}
    $minimumVersion=[version]::new($minimumVersion.Major,$minimumVersion.Minor,$minimumVersion.Build,[Math]::Max(0,$minimumVersion.Revision))
    $SqlInstance=[string](Resolve-SettingInput 'SqlInstance' @('sqlInstance') '')
    if([string]::IsNullOrWhiteSpace($SqlInstance)){throw 'Set sqlInstance or pass SqlInstance.'}
    $databaseDefault=[string](Get-ConfigProperty $settings @('datasourceName') 'OnBase')
    $DatabaseName=[string](Resolve-SettingInput 'DatabaseName' @('databaseName') $databaseDefault)
    $DsnName=[string](Resolve-SettingInput 'DsnName' @('datasourceName') 'OnBase')
    if([string]::IsNullOrWhiteSpace($DatabaseName) -or [string]::IsNullOrWhiteSpace($DsnName)){throw 'DatabaseName and datasource/connection name must not be empty.'}
    $ConnectionStringEntryName=[string](Resolve-SettingInput 'ConnectionStringEntryName' @('appServer','connectionStringEntryName') '')
    $idpApp=[string](Get-ConfigProperty $settings @('idp','appName') 'identityservice')
    $appName=[string](Get-ConfigProperty $settings @('appServer','appName') 'AppServer64')
    $poolName=[string](Get-ConfigProperty $settings @('appServer','appPoolName') $appName)
    foreach($name in @($appName,$poolName,$idpApp)){
        if($name -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'){throw 'Application/pool names must be simple names without separators or quotes.'}
    }
    $siteName=[string](Get-ConfigProperty $settings @('appServer','siteName') 'Default Web Site')
    $physicalPath=[string](Get-ConfigProperty $settings @('appServer','physicalPath') '')
    $sqlEncrypt=Convert-SettingBoolean (Get-ConfigProperty $settings @('appServer','sqlEncrypt') $true) 'appServer.sqlEncrypt'
    $sqlTrust=Convert-SettingBoolean (Get-ConfigProperty $settings @('appServer','sqlTrustServerCertificate') $false) 'appServer.sqlTrustServerCertificate'
    $enableFeatures=Convert-SettingBoolean (Get-ConfigProperty $settings @('appServer','enableWindowsFeatures') $true) 'appServer.enableWindowsFeatures'
    $vcSource=[string](Get-ConfigProperty $settings @('appServer','vcRedistPath') '')
    $vcUrl=[string](Get-ConfigProperty $settings @('appServer','vcRedistDownloadUrl') '')
    $HealthTimeoutSeconds=[int](Resolve-SettingInput 'HealthTimeoutSeconds' @('appServer','healthTimeoutSeconds') 120)
    $HealthPollSeconds=[int](Resolve-SettingInput 'HealthPollSeconds' @('appServer','healthPollSeconds') 10)
    if($HealthTimeoutSeconds -lt 15 -or $HealthTimeoutSeconds -gt 1800 -or $HealthPollSeconds -lt 1 -or $HealthPollSeconds -gt 60){throw 'Health timeout must be 15-1800 seconds; poll interval 1-60 seconds.'}
    if($ResumeAfterReboot -and $OperationId -eq [guid]::Empty){throw 'ResumeAfterReboot requires original OperationId.'}
    if($OperationId -eq [guid]::Empty){$OperationId=[guid]::NewGuid()}
    if($DeploymentMode -eq 'Remote' -and -not $Credential){
        $prompt=@{Message="Existing Windows credentials for $TargetMachine"}
        $remoteUser=[string](Get-ConfigProperty $settings @('remoteUsername') '')
        if($remoteUser){$prompt.UserName=$remoteUser}
        $Credential=Get-Credential @prompt
        if(-not $Credential){throw 'Remote credential prompt cancelled.'}
    }
    if(-not $HsiCredential){
        $hsiUser=[string](Get-ConfigProperty $settings @('hsiUsername') 'hsi')
        $HsiCredential=Get-Credential -UserName $hsiUser -Message 'Existing OnBase SQL credential for configuration; its password will not be changed'
        if(-not $HsiCredential){throw 'SQL credential prompt cancelled.'}
    }
    if([string]::IsNullOrWhiteSpace($HsiCredential.UserName)){throw 'HsiCredential must include SQL login name.'}
    # Stable payload: no credentials, operation ID or resume flag.
    $options=[pscustomobject][ordered]@{
        SourceMsiPath=$SourceMsiPath;ExtraMsiArgs=$ExtraMsiArgs;TimeoutMinutes=$TimeoutMinutes
        UninstallExisting=[bool]$UninstallExisting;Fqdn=$TargetMachine
        SqlInstance=$SqlInstance;DatabaseName=$DatabaseName;DsnName=$DsnName
        SqlUsername=$HsiCredential.UserName;IdpApp=$idpApp
        AppName=$appName;AppPoolName=$poolName;SiteName=$siteName;PhysicalPath=$physicalPath
        ConnectionStringEntryName=$ConnectionStringEntryName
        VcSource=$vcSource;VcDownloadUrl=$vcUrl;VcMinimumVersion=$minimumVersion.ToString()
        SqlEncrypt=$sqlEncrypt;SqlTrustServerCertificate=$sqlTrust;EnableWindowsFeatures=$enableFeatures
        HealthTimeoutSeconds=$HealthTimeoutSeconds;HealthPollSeconds=$HealthPollSeconds
    }
    $transport=[pscustomobject][ordered]@{
        OperationId=$OperationId.ToString('N');ResumeAfterReboot=[bool]$ResumeAfterReboot;Payload=$options
    }
    Write-Host '=================================================================' -ForegroundColor Cyan
    Write-Host ' OnBase Application Server - settings-driven reboot/resume aware' -ForegroundColor Cyan
    Write-Host "Deployment Mode : $DeploymentMode"
    Write-Host "Target Machine : $TargetMachine"
    Write-Host "Source MSI : $SourceMsiPath"
    Write-Host "Database Instance : $SqlInstance ($DatabaseName) | Connection name: $DsnName"
    Write-Host "Remote Endpoint : $ConfigurationName"
    Write-Host "Operation : $OperationId | Resume: $([bool]$ResumeAfterReboot)"
    Write-Host "VC++ x64 minimum : $minimumVersion (Settings.json)"
    Write-Host "SQL Encrypt : $sqlEncrypt | TrustServerCertificate: $sqlTrust"
    Write-Host "Enable Windows features : $enableFeatures (appServer.enableWindowsFeatures)"
    Write-Host 'Credentials: PSCredential; no JSON/embedded password fallback'
    Write-Warning 'Selected IIS application, connection entry and ACLs will be reconciled. Protected backups are retained. Use an approved maintenance window.'
    $scriptArgs=@($transport,$HsiCredential,$ShareCredential)
    if($DeploymentMode -eq 'Local'){$result=& $installScript @scriptArgs}
    else{
        $connection=@{
            ComputerName=$TargetMachine;Credential=$Credential;Authentication='Negotiate'
            ConfigurationName=$ConfigurationName;ScriptBlock=$installScript
            ArgumentList=$scriptArgs;ErrorAction='Stop'
        }
        $result=Invoke-Command @connection
    }
}catch{
    Write-Host ("Application Server step failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
    Write-Warning 'If a target operation was submitted, preserve its checkpoint and inspect servicing before retrying.'
    exit 1
}
$results=@($result|Where-Object {$_ -and $_.PSObject.Properties['ExitCode'] -and $_.PSObject.Properties['OperationId']})
if($results.Count -ne 1){Write-Host 'Expected exactly one result envelope; inspect target state before retrying.' -ForegroundColor Red;exit 1}
$result=$results[0]
Write-Host "`n=================================================================" -ForegroundColor Cyan
Write-Host "[$($result.Computer)] Stage: $($result.Stage) | Overall exit: $($result.ExitCode) | MSI exit: $($result.MsiExitCode)"
Write-Host "VC++ before/after: $($result.VcVersionBefore) / $($result.VcVersionAfter)"
Write-Host $result.Message
Write-Host "Probe: $($result.ProbeUrl) -> $($result.ProbeStatus)"
Write-Host "MSI log: $($result.Log) (exists only if MSI logging initialized)"
if($result.PrerequisiteLog){Write-Host "Prerequisite log: $($result.PrerequisiteLog)"}
if($result.BackupDirectory){Write-Host "Protected configuration backups: $($result.BackupDirectory)"}
if([int]$result.ExitCode -ne 0){Write-Host "Operation: $($result.OperationId) | Checkpoint: $($result.CheckpointPath)"}
# Mandatory envelope and MATCHING process exit for the companion coordinator.
Write-Output $result
exit ([int]$result.ExitCode)
