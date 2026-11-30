#Requires -Version 5.1
<#
.SYNOPSIS
 Eight-stage OnBase coordinator with optional controller-driven DCOM bootstrap.
.DESCRIPTION
 Run from a separate controller workstation. Settings remain on the controller.
 Enabled children run in this order:
  1 Install-SqlServer.ps1
  2 Initialize-OnBaseDatabase.ps1
  3 Install-HylandIdSAndApi.ps1
  4 Install-OnBaseApplicationServer.ps1
  5 Install-Unity.ps1
  6 Install-OnBaseConfiguration.ps1
  7 Install-OnBaseStudio.ps1
  8 Verify-Installation.ps1

 No Create-ODBC.ps1 stage or skip parameter. The SQL child retains its own
 ODBC handling; skipping SQL also skips that work. No service-location stage
 or independent readiness script is added.

 CLI > JSON > defaults. Client children receive the same absolute settings
 path and read their own build-relative MSI settings. Explicit BuildPath is
 forwarded to them; UnityMsiPath is an explicit CLI-only compatibility override.
 No legacy JSON unityMsiPath or hardcoded Unity relative path is used here.

 For DCOM bootstrap, merge into controller Settings.json:
 "remoting": {
   "bootstrapViaDcom": true,
   "allowedRemoteAddresses": ["<approved controller source IP>"],
   "bootstrapTimeoutSeconds": 180
 }
 Individual IP addresses only, no wildcards/CIDR. Use the source IP actually
 seen by the target, allowing for VPN/NAT. Never place passwords in JSON.

 If TCP 5985 is unreachable, authorized DCOM bootstrap launches Windows
 PowerShell through Win32_Process.Create. No .ps1/settings file is copied to
 the VM. Authenticated WMI reads do NOT prove process-launch/admin rights.
 A compressed/encoded inline payload avoids oversized process command lines;
 encoding/compression is NOT encryption. No credentials are in that payload.

 DCOM bootstrap changes standard PowerShell remoting and scopes standard
 local WINRM-HTTP-In-TCP* firewall rules to approved IPs, Domain/Private.
 Enable-PSRemoting may briefly enable default rules before scope is reapplied.
 Existing standard rules are scoped first where present. Custom/GPO rules are
 not removed and may broaden or block effective access. This is not a firewall
 audit. Public profiles/policy restrictions stop bootstrap, not bypass them.

 BootstrapUnityInstall=false disables DCOM preparation AND custom-endpoint
 creation/separate WinRM restart, but not installer-required VM reboot.
 DCOM is NOT used to bypass authentication on an already reachable port.
  Adds the exact target to controller TrustedHosts (no wildcard). No Basic
 authentication, CredSSP, AllowUnencrypted, firewall

 Small HKLM status records retain DCOM diagnostics, not passwords. Pending/
 Running records block replay after an uncertain launch. Failed/Completed
 records block another launch unless RetryRemotingBootstrap is explicitly
 supplied after assessment. The process is not automatically killed/relaunched.
 This is not a concurrent-controller or crash-safe transaction mechanism.

 Existing fixed-RunAs UnityInstall bootstrap is retained: create only a
 confirmed-missing endpoint through Microsoft.PowerShell, then a temporary
 SYSTEM task restarts WinRM. Existing endpoints are reused unchanged. Windows
 stores RunAs credentials as part of endpoint configuration; this coordinator
 does not write plaintext credentials into files/tasks/JSON.

 Reboot defaults: auto on; poll 15s; nominal recovery budget 1200s; max 3 per
 stage, 10 per run. CLI > reboot.* settings > defaults. Waits are synchronous;
 keep this session running. Transport/cleanup may extend nominal budgets.
 Restart forcibly closes workloads after 10s; use a maintenance window.
 Changed boot time, same computer/endpoint SID and two successful probes are
 required. Previously Running watched services must return to Running.
 Service checks do not replace child application/database health checks.
 Lost restart acknowledgement is never followed by a blind repeat request.

 AppServer requires its OperationId/ResumeAfterReboot companion. Other
 children returning 3010 must also emit RebootContinuation='NextStage' before
 advancing after recovery. Without it the pipeline recovers, then STOPS; it
 does not guess or repeat opaque children. The previously pasted Unity,
 Configuration and Studio children do not emit that field; not changed here.

 Local mode never reboots its own host. RestartBeforeInstall is explicit
 remote-only CLI authorization for a prior pending reboot. AppServer can
 resume its reported operation using AppServerResumeOperationId after reboot.

 UninstallExisting remains Unity-only. Configuration, Studio and AppServer
 each have their own explicit CLI uninstall switch. No uninstall setting is
 read from JSON. Calling verification does not add checks to that child.
.NOTES
 Reviewed as text only. NOT parsed/executed in Windows PowerShell here.
 Back up, syntax-check, review security changes and lab-test before use.
#>
[CmdletBinding()]
param(
 [string]$SettingsFilePath,
 [ValidateSet('Local','Remote')][string]$DeploymentMode='Remote',
 [string]$TargetMachine,[pscredential]$Credential,[pscredential]$ShareCredential,
 [string]$ConfigurationName='UnityInstall',[switch]$BootstrapUnityInstall=$true,
 [pscredential]$EndpointRunAsCredential,
 [ValidateRange(30,900)][int]$EndpointBootstrapTimeoutSeconds=180,
 [switch]$BootstrapWinRmViaDcom,[string[]]$AllowedRemotingAddresses,
 [ValidateRange(30,900)][int]$DcomBootstrapTimeoutSeconds=180,
 [switch]$RetryRemotingBootstrap,
 [switch]$AutoReboot=$true,
 [ValidateRange(5,300)][int]$RebootPollIntervalSeconds=15,
 [ValidateRange(60,7200)][int]$RebootTimeoutSeconds=1200,
 [ValidateRange(1,10)][int]$MaxRebootsPerStage=3,
 [ValidateRange(1,30)][int]$MaxRebootsPerRun=10,
 [switch]$RestartBeforeInstall,[guid]$AppServerResumeOperationId=[guid]::Empty,
 [string]$BuildPath,[string]$SqlSetupPath,[string]$DbUtilsSourcePath,
 [string]$UnityMsiPath,[string]$AppServerMsiPath,
 [ValidateSet('2019','2022')][string]$SqlVersion='2022',[string]$SqlInstance,
 [ValidateSet('17','18')][string]$OdbcVersion='18',[string]$OdbcDriverName,
 [ValidateSet('SideBySide','Skip','Fail')][string]$OnSqlVersionMismatch='SideBySide',
 [pscredential]$SaCredential,[pscredential]$SqlAdminCredential,[pscredential]$HsiCredential,
 [string]$DatabaseName='OnBase',[Alias('DataSource')][string]$DsnName,
 [string]$IdSAppName='identityservice',[string]$ApiAppName='apiserver',
 [string]$CertificateThumbprint,[switch]$ForceReinstallIdSAndApi,
 [switch]$UninstallExisting,[string]$ExtraMsiArgs='',
 [switch]$UninstallExistingConfiguration,[switch]$UninstallExistingStudio,
 [switch]$UninstallExistingAppServer,[string]$AppServerExtraMsiArgs,
 [ValidateRange(1,1440)][int]$AppServerTimeoutMinutes=15,
 [switch]${SkipInstall-SqlServer},[switch]$SkipInitializeOnBaseDatabase,
 [switch]${SkipInstall-HylandIdSAndApi},[switch]${SkipInstall-OnBaseApplicationServer},
 [Alias('SkipInstall-Unity')][switch]${SkipInstall-UnityClient},
 [switch]${SkipInstall-OnBaseConfiguration},[switch]${SkipInstall-OnBaseStudio},
 [switch]${SkipVerify-Installation}
)
$ErrorActionPreference='Stop'
# Do not impose StrictMode on legacy children.
$boundInputs=@{};foreach($key in $PSBoundParameters.Keys){$boundInputs[$key]=$PSBoundParameters[$key]}
$scriptsDir=$PSScriptRoot;$settings=$null;$pipelineExitCode=0
$script:TotalReboots=0;$script:StageCount=8

function Get-Setting {
 param([string[]]$Paths)
 foreach($path in $Paths){
  $current=$settings
  foreach($part in ($path -split '\.')){
   if($null -eq $current){break}
   $property=$current.PSObject.Properties[$part]
   if($null -eq $property){$current=$null;break}
   $current=$property.Value
  }
  if($null -ne $current -and -not [string]::IsNullOrWhiteSpace([string]$current)){return $current}
 }
 return $null
}
function Resolve-Input {
 param([string]$Name,[string[]]$Paths,$Default)
 if($boundInputs.ContainsKey($Name)){return $boundInputs[$Name]}
 $value=Get-Setting $Paths;if($null -ne $value){return $value};return $Default
}
function Resolve-BooleanInput {
 param([string]$Name,[string[]]$Paths,[bool]$Default)
 $value=Resolve-Input $Name $Paths $Default
 if($value -is [System.Management.Automation.SwitchParameter]){$value=[bool]$value}
 if($value -isnot [bool]){throw "$Name / $($Paths -join ', ') must be true/false, not a string."}
 return $value
}
function Get-ChildCommand {
 param([string]$FileName)
 return (Get-Command -Name (Join-Path $scriptsDir $FileName) -CommandType ExternalScript -ErrorAction Stop)
}
function Find-ChildParameter {
 param($Command,[string[]]$Names)
 foreach($name in $Names){foreach($parameter in $Command.Parameters.Values){
  if($parameter.Name -ieq $name -or $parameter.Aliases -icontains $name){return $parameter.Name}
 }}
 return $null
}
function Add-ChildArgument {
 param($Command,[hashtable]$Arguments,[string[]]$Names,$Value,[switch]$Required)
 if($null -eq $Value){return}
 $name=Find-ChildParameter $Command $Names
 if($name){$Arguments[$name]=$Value}
 elseif($Required){throw "$($Command.Name) does not declare input: $($Names -join ' / ')."}
}
function New-ChildArguments {
 param($Command)
 $arguments=@{}
 Add-ChildArgument $Command $arguments @('SettingsFilePath','SettingsPath') $SettingsFilePath
 Add-ChildArgument $Command $arguments @('DeploymentMode') $DeploymentMode
 if($TargetMachine){Add-ChildArgument $Command $arguments @('TargetMachine') $TargetMachine}
 if($DeploymentMode -eq 'Remote'){
  Add-ChildArgument $Command $arguments @('Credential') $Credential
  Add-ChildArgument $Command $arguments @('ConfigurationName') $ConfigurationName
 }
 if($ShareCredential){Add-ChildArgument $Command $arguments @('ShareCredential') $ShareCredential}
 return $arguments
}
function New-ClientInstallerArguments {
 param($Command)
 $arguments=New-ChildArguments $Command
 Add-ChildArgument $Command $arguments @('SettingsFilePath','SettingsPath') $SettingsFilePath -Required
 if($boundInputs.ContainsKey('BuildPath')){Add-ChildArgument $Command $arguments @('BuildPath') ([string]$BuildPath) -Required}
 return $arguments
}
function Add-SqlMismatchPolicy {
 param($Command,[hashtable]$Arguments)
 $name=Find-ChildParameter $Command @('OnVersionMismatch','OnSqlVersionMismatch')
 if(-not $name){throw "$($Command.Name) does not declare a SQL mismatch policy input."}
 $value=$OnSqlVersionMismatch
 $allowed=@(foreach($attribute in $Command.Parameters[$name].Attributes){
  if($attribute -is [System.Management.Automation.ValidateSetAttribute]){$attribute.ValidValues}
 })
 if($allowed.Count -gt 0 -and $allowed -inotcontains $value){
  if($value -eq 'Fail' -and $allowed -icontains 'Stop'){$value='Stop'}
  else{throw "$($Command.Name) cannot express policy '$value'. Accepted: $($allowed -join ', '). No substitute applied."}
 }
 $Arguments[$name]=$value
}
function Stop-InstallerPipeline {
 param([string]$Message,[int]$Code=1)
 $exception=New-Object System.Exception -ArgumentList $Message
 $exception.Data['InstallerExitCode']=$Code;throw $exception
}
function Write-SkippedStep {
 param([int]$Step,[string]$Title)
 Write-Host "`n[STEP $Step/$($script:StageCount)] $Title - explicitly skipped." -ForegroundColor Yellow
}

# ============================================================================
# CONTROLLER-DRIVEN BASIC WINRM PREPARATION THROUGH DCOM
# ============================================================================
function Ensure-RemoteWinRmTransport {
 if($DeploymentMode -ne 'Remote'){return}
 Write-Host "`n[REMOTE] Checking TCP 5985 on $TargetMachine..." -ForegroundColor Cyan
 $reachable=Test-NetConnection -ComputerName $TargetMachine -Port 5985 -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop
 if($reachable){
  Write-Host '[REMOTE] TCP 5985 reachable. Existing WinRM configuration left unchanged.' -ForegroundColor Green
  return
 }
 if(-not $BootstrapWinRmViaDcom -or -not $BootstrapUnityInstall){throw 'TCP 5985 unavailable. DCOM bootstrap requires remoting.bootstrapViaDcom=true and BootstrapUnityInstall enabled. No installers started.'}
 if(-not $Credential){throw 'DCOM bootstrap requires remote Windows credentials.'}
 $addresses=@($AllowedRemotingAddresses|ForEach-Object {([string]$_).Trim()}|Where-Object {$_}|Select-Object -Unique)
 if($addresses.Count -eq 0){throw 'Set remoting.allowedRemoteAddresses to approved controller source IP address(es).'}
 foreach($address in $addresses){
  $ip=$null
  if(-not [Net.IPAddress]::TryParse($address,[ref]$ip)){throw "Invalid controller IP '$address'; no wildcards/CIDR allowed."}
  if($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any) -or [Net.IPAddress]::IsLoopback($ip)){throw "Unsupported controller IP: $address"}
 }
 $session=$null;$operation=[guid]::NewGuid().ToString('N')
 $statusKey='SOFTWARE\OnBaseProvisioning\RemotingBootstrap'
 $hklm=[uint32]2147483650;$submissionAttempted=$false;$statusInitialized=$false
 $remotePid=$null;$reg=$null
 try{
  $options=New-CimSessionOption -Protocol Dcom
  $session=New-CimSession -ComputerName $TargetMachine -Credential $Credential -SessionOption $options -OperationTimeoutSec 20 -ErrorAction Stop
  $os=Get-CimInstance -CimSession $session -ClassName Win32_OperatingSystem -OperationTimeoutSec 20 -ErrorAction Stop
  $expected=($TargetMachine -split '\.')[0]
  if($os.CSName -ine $expected){throw "DCOM identity mismatch: expected $expected, received $($os.CSName). No launch."}
  if($os.CSName -ieq $env:COMPUTERNAME){throw 'Remote bootstrap may not target the coordinator host.'}
  $reg=@{CimSession=$session;Namespace='root/default';ClassName='StdRegProv';OperationTimeoutSec=15;ErrorAction='Stop'}
  $old=Invoke-CimMethod @reg -MethodName GetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='State'}
  if($old.ReturnValue -notin @(0,2)){throw "Cannot inspect bootstrap state (registry code $($old.ReturnValue))."}
  if($old.ReturnValue -eq 0){
   $oldState=[string]$old.sValue
   if($oldState -notin @('Failed','Completed')){throw "Previous bootstrap state '$oldState' unresolved at HKLM:\$statusKey. No replay. Assess the recorded process/operation through DCOM."}
   if(-not $RetryRemotingBootstrap){throw "Previous bootstrap state '$oldState', but TCP 5985 unavailable. Inspect HKLM:\$statusKey, source IP/firewall/network. Use -RetryRemotingBootstrap only after assessment."}
  }
  $data=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{Key=$statusKey;Addresses=$addresses;Operation=$operation}|ConvertTo-Json -Compress)))
  # This inline payload runs ON THE TARGET; no script/settings file is copied.
  $payload=@'
$ErrorActionPreference='Stop'
$d=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__DATA__'))|ConvertFrom-Json
$r=[wmiclass]'\\.\root\default:StdRegProv';$h=[uint32]2147483650;$k=[string]$d.Key;$a=@($d.Addresses);$changed=$false
function S($s,$m){
 if(($r.SetStringValue($h,$k,'Message',[string]$m)).ReturnValue -ne 0){throw 'Status message failed'}
 if(($r.SetStringValue($h,$k,'State',[string]$s)).ReturnValue -ne 0){throw 'Status state failed'}
}
function F{
 $q=@(Get-NetFirewallRule -PolicyStore PersistentStore -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue)
 foreach($v in $q){Set-NetFirewallRule -PolicyStore PersistentStore -Name $v.Name -RemoteAddress $a -Profile Domain,Private -ErrorAction Stop|Out-Null}
 return $q.Count
}
try{
 if(-not [Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1){throw 'Need x64 Windows PowerShell 5.1'}
 $p=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'DCOM process is not elevated'}
 $z='HKLM:\'+$k;$c=[Security.AccessControl.RegistrySecurity]::new();$c.SetAccessRuleProtection($true,$false)
 foreach($v in @('S-1-5-32-544','S-1-5-18')){
  $sid=[Security.Principal.SecurityIdentifier]::new($v)
  $rule=[Security.AccessControl.RegistryAccessRule]::new($sid,'FullControl','ContainerInherit','None','Allow');[void]$c.AddAccessRule($rule)
 }
 Set-Acl -LiteralPath $z -AclObject $c
 if((Get-ItemProperty -LiteralPath $z).OperationId -ne $d.Operation){throw 'Operation changed'}
 S 'Running' 'Checking network profile'
 $n=@(Get-NetConnectionProfile -ErrorAction Stop)
 if($n.Count -eq 0 -or @($n|Where-Object {$_.NetworkCategory -eq 'Public'}).Count -gt 0){throw 'Public/missing network profile; no profile change applied'}
 $changed=$true;$null=F
 Set-Service WinRM -StartupType Automatic
 Start-Service WinRM
 Enable-PSRemoting -Force -ErrorAction Stop
 if((F) -eq 0){throw 'No standard WinRM HTTP firewall rules'}
 if(@(Get-NetTCPConnection -LocalPort 5985 -State Listen -ErrorAction SilentlyContinue).Count -eq 0){throw 'No TCP 5985 listener'}
 $null=Test-WSMan localhost -ErrorAction Stop
 S 'Completed' 'Local WinRM ready; standard local rules scoped to approved IPs, Domain/Private'
 exit 0
}catch{
 $m=$_.Exception.Message
 if($changed){try{$null=F}catch{$m+='; scoping failed: '+$_.Exception.Message;try{Get-NetFirewallRule -PolicyStore PersistentStore -Name 'WINRM-HTTP-In-TCP*' -ErrorAction Stop|Disable-NetFirewallRule -ErrorAction Stop|Out-Null}catch{$m+='; rule disable failed'}}}
 try{S 'Failed' $m}catch{}
 exit 1
}
'@
  $payload=$payload.Replace('__DATA__',$data)
  # Compress before -EncodedCommand to avoid WMI process command-line limits.
  $memory=[IO.MemoryStream]::new()
  $gzip=$null
  try{
   $gzip=[IO.Compression.GZipStream]::new($memory,[IO.Compression.CompressionMode]::Compress,$true)
   $bytes=[Text.Encoding]::UTF8.GetBytes($payload)
   $gzip.Write($bytes,0,$bytes.Length)
   $gzip.Dispose();$gzip=$null
   $packed=[Convert]::ToBase64String($memory.ToArray())
  }finally{if($gzip){$gzip.Dispose()};$memory.Dispose()}
  $launcher=@'
$m=[IO.MemoryStream]::new([Convert]::FromBase64String('__PACKED__'))
$g=[IO.Compression.GZipStream]::new($m,[IO.Compression.CompressionMode]::Decompress)
$r=[IO.StreamReader]::new($g,[Text.Encoding]::UTF8)
try{& ([scriptblock]::Create($r.ReadToEnd()))}finally{$r.Dispose();$g.Dispose();$m.Dispose()}
'@
  $launcher=$launcher.Replace('__PACKED__',$packed)
  $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($launcher))
  $windows=[string]$os.WindowsDirectory
  if($windows -notmatch '^[A-Za-z]:\\' -or $windows -match '["\r\n\x00]'){throw 'Unexpected Windows directory.'}
  $exe=Join-Path $windows 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $line='"{0}" -NoLogo -NoProfile -NonInteractive -EncodedCommand {1}' -f $exe,$encoded
  if($line.Length -gt 8000){throw 'Bootstrap process command exceeds 8,000 characters; not submitted. Reduce configured addresses or review payload.'}
  $created=Invoke-CimMethod @reg -MethodName CreateKey -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey}
  if($created.ReturnValue -ne 0){throw "Cannot create bootstrap status key (registry code $($created.ReturnValue))."}
  $statusInitialized=$true
  # HKLM inherits administrative write restrictions. The elevated payload
  # explicitly protects the diagnostic key before changing remoting.
  foreach($entry in @(
   @{Name='OperationId';Value=$operation},
   @{Name='ProcessId';Value='Not acknowledged'},
   @{Name='Message';Value='Awaiting target bootstrap process.'},
   @{Name='State';Value='Pending'}
  )){
   $written=Invoke-CimMethod @reg -MethodName SetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName=$entry.Name;sValue=$entry.Value}
   if($written.ReturnValue -ne 0){throw "Cannot initialize bootstrap $($entry.Name). No launch."}
  }
  Write-Warning "DCOM bootstrap on ${TargetMachine}: configuring standard WinRM; scoping local HTTP rules to $($addresses -join ', ') on Domain/Private. Existing WinRM sessions may be interrupted."
  $submissionAttempted=$true
  $launch=Invoke-CimMethod -CimSession $session -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=$line} -OperationTimeoutSec 20 -ErrorAction Stop
  if($launch.ReturnValue -ne 0){
   $null=Invoke-CimMethod @reg -MethodName SetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='Message';sValue="Process creation rejected: $($launch.ReturnValue)"}
   $null=Invoke-CimMethod @reg -MethodName SetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='State';sValue='Failed'}
   throw "Process creation rejected, code $($launch.ReturnValue). WMI read permission does not imply execution permission."
  }
  $remotePid=$launch.ProcessId
  try{$null=Invoke-CimMethod @reg -MethodName SetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='ProcessId';sValue=[string]$remotePid}}
  catch{Write-Warning 'Process launched; PID recording failed. Do not launch again blindly.'}
  Write-Host "[BOOTSTRAP] DCOM process $remotePid; operation $operation." -ForegroundColor Cyan
  $watch=[Diagnostics.Stopwatch]::StartNew();$state='Pending';$message='';$lastError=''
  while($watch.Elapsed.TotalSeconds -lt $DcomBootstrapTimeoutSeconds){
   try{
    $identity=Invoke-CimMethod @reg -MethodName GetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='OperationId'}
    if($identity.ReturnValue -ne 0 -or $identity.sValue -ne $operation){throw 'Bootstrap operation identity missing/changed.'}
    $read=Invoke-CimMethod @reg -MethodName GetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='State'}
    if($read.ReturnValue -ne 0){throw "Registry state read failed: $($read.ReturnValue)"}
    $state=[string]$read.sValue
    if($state -in @('Completed','Failed')){
     $text=Invoke-CimMethod @reg -MethodName GetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='Message'}
     if($text.ReturnValue -eq 0){$message=[string]$text.sValue};break
    }
   }catch{$lastError=$_.Exception.Message}
   Start-Sleep -Seconds 3
  }
  if($state -eq 'Failed'){throw "Target bootstrap failed: $message"}
  if($state -ne 'Completed'){throw "No completion within nominal ${DcomBootstrapTimeoutSeconds}s. State=$state. Last probe=$lastError. Process NOT killed/relaunched."}
  Write-Host "[BOOTSTRAP] $message" -ForegroundColor Green
  $reachable=Test-NetConnection -ComputerName $TargetMachine -Port 5985 -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop
  if(-not $reachable){throw 'Target reports local WinRM ready but TCP 5985 remains unreachable here. Check source IP/NAT, effective target firewall and VPN/network ACLs. No installers started.'}
  Write-Host '[REMOTE] TCP 5985 now reachable. Checking authenticated endpoint access next.' -ForegroundColor Green
 }catch{
  $detail=$_.Exception.Message
  if($submissionAttempted){throw "$detail Operation=$operation; reported PID=$remotePid; diagnostics=HKLM:\$statusKey. No automatic relaunch. Assess an uncertain launch before retrying."}
  if($statusInitialized -and $session){
   try{
    $null=Invoke-CimMethod @reg -MethodName SetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='Message';sValue=$detail}
    $null=Invoke-CimMethod @reg -MethodName SetStringValue -Arguments @{hDefKey=$hklm;sSubKeyName=$statusKey;sValueName='State';sValue='Failed'}
   }catch{}
  }
  throw $detail
 }finally{if($session){Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue}}
}
# ============================================================================
# WORKSTATION TRUSTEDHOSTS: ADD THE EXACT TARGET VM (NO WILDCARD)
# ============================================================================
function Ensure-ControllerTrustedHost {
 if($DeploymentMode -ne 'Remote'){return}
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run PowerShell as Administrator so the target VM can be added to workstation TrustedHosts.'}
 # The WSMan: drive needs the local WinRM service.
 if((Get-Service -Name WinRM).Status -ne 'Running'){Start-Service -Name WinRM -ErrorAction Stop}
 $path='WSMan:\localhost\Client\TrustedHosts'
 $current=[string](Get-Item -LiteralPath $path -ErrorAction Stop).Value
 $entries=@($current -split ','|ForEach-Object {$_.Trim()}|Where-Object {$_})
 if($entries -icontains $TargetMachine -or $entries -contains '*'){
  Write-Host "[CLIENT] $TargetMachine is already in workstation TrustedHosts." -ForegroundColor Green
  return
 }
 try{
  if([string]::IsNullOrWhiteSpace($current)){Set-Item -LiteralPath $path -Value $TargetMachine -Force -ErrorAction Stop}
  else{Set-Item -LiteralPath $path -Value $TargetMachine -Concatenate -Force -ErrorAction Stop}
 }catch{throw "Could not add $TargetMachine to workstation TrustedHosts (it may be managed by Group Policy). No installers started. $($_.Exception.Message)"}
 Write-Host "[CLIENT] Added $TargetMachine to workstation TrustedHosts; existing entries kept." -ForegroundColor Green
}
# ============================================================================
# AUTHENTICATED ENDPOINT AND REBOOT RECOVERY
# ============================================================================
function New-EndpointConnectionArguments {
 param([string]$EndpointName)
 return @{
  ComputerName=$TargetMachine;Credential=$Credential;Authentication='Negotiate'
  ConfigurationName=$EndpointName;ErrorAction='Stop'
  SessionOption=(New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 15000)
 }
}
function Invoke-EndpointIdentityProbe {
 $connection=New-EndpointConnectionArguments $ConfigurationName
 Invoke-Command @connection -ScriptBlock {
  $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
  [pscustomobject]@{ComputerName=$env:COMPUTERNAME;Identity=$identity.Name;UserSid=$identity.User.Value;PSVersion=$PSVersionTable.PSVersion.ToString()}
 }
}
function Invoke-BoundedEndpointCommand {
 param([scriptblock]$ScriptBlock,[object[]]$ArgumentList=@(),[int]$TimeoutSeconds=30)
 $connection=New-EndpointConnectionArguments $ConfigurationName
 $connection.SessionOption=New-PSSessionOption -OpenTimeout 5000 -OperationTimeout 10000
 $job=$null
 try{
  $job=Invoke-Command @connection -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -AsJob
  $finished=Wait-Job -Job $job -Timeout $TimeoutSeconds
  if($null -eq $finished){throw "Endpoint probe exceeded $TimeoutSeconds seconds."}
  if($job.State -ne 'Completed'){
   $reason=($job.ChildJobs|ForEach-Object {$_.JobStateInfo.Reason.Message}) -join '; '
   throw "Endpoint command did not complete: $reason"
  }
  Receive-Job -Job $job -ErrorAction Stop
 }finally{
  if($job){
   if($job.State -in 'Running','NotStarted','Blocked'){Stop-Job -Job $job -ErrorAction SilentlyContinue}
   Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
  }
 }
}
function Get-RemoteRecoverySnapshot {
 param([int]$TimeoutSeconds=30)
 $names=@('WinRM','W3SVC','WAS')
 if($SqlInstance){
  $sqlHost=($SqlInstance -split '\\')[0]
  if(($sqlHost -split '\.')[0] -ieq ($TargetMachine -split '\.')[0]){
   $name=if($SqlInstance.Contains('\')){($SqlInstance -split '\\')[-1]}else{'MSSQLSERVER'}
   if($name -ieq 'MSSQLSERVER'){$names+='MSSQLSERVER'}else{$names+=('MSSQL$'+$name)}
  }
 }
 Invoke-BoundedEndpointCommand -TimeoutSeconds $TimeoutSeconds -ArgumentList (, $names) -ScriptBlock {
  param([string[]]$Names)
  $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
  $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
  $services=@(foreach($name in $Names){
   $service=Get-Service -Name $name -ErrorAction SilentlyContinue
   if($service){[pscustomobject]@{Name=$service.Name;Status=[string]$service.Status}}
  })
  [pscustomobject]@{
   ComputerName=$env:COMPUTERNAME;Identity=$identity.Name;UserSid=$identity.User.Value
   BootTicks=[string]($os.LastBootUpTime.ToUniversalTime().Ticks)
   PSVersion=$PSVersionTable.PSVersion.ToString();Services=$services
  }
 }
}
function Restart-RemoteTargetAndWait {
 param([string]$Reason)
 if($DeploymentMode -ne 'Remote' -or -not $AutoReboot){Stop-InstallerPipeline 'Automatic remote reboot disabled/unavailable. Reboot and resume explicitly.' 3010}
 if($script:TotalReboots -ge $MaxRebootsPerRun){Stop-InstallerPipeline "Maximum $MaxRebootsPerRun reboots per run reached; no additional restart." 3010}
 $before=Get-RemoteRecoverySnapshot
 $expected=($TargetMachine -split '\.')[0]
 if($before.ComputerName -ine $expected){throw "Expected $expected, got $($before.ComputerName). No reboot issued."}
 if($before.ComputerName -ieq $env:COMPUTERNAME){throw 'Coordinator must run on a different workstation from reboot target.'}
 if(-not $before.BootTicks -or -not $before.UserSid){throw 'Cannot establish boot/endpoint identity baseline; no reboot issued.'}
 $required=@($before.Services|Where-Object {$_.Status -eq 'Running'}|Select-Object -ExpandProperty Name)
 if($required -notcontains 'WinRM'){$required+='WinRM'}
 $script:TotalReboots++
 Write-Warning "Restarting $TargetMachine in 10 seconds: $Reason. Workloads interrupted; unsaved target work may be lost."
 $ack=$null
 try{
  $ack=Invoke-BoundedEndpointCommand -ScriptBlock {
   $exe=Join-Path $env:windir 'System32\shutdown.exe'
   $output=& $exe /r /t 10 /f /d p:4:1 /c 'OnBase provisioning: authorized installer-required restart' 2>&1
   $code=$global:LASTEXITCODE
   [pscustomobject]@{Accepted=($code -eq 0);Code=$code;Message=($output -join ' ')}
  }
 }catch{Write-Warning "Restart acknowledgement unavailable; request will NOT repeat. Waiting for new boot. $($_.Exception.Message)"}
 if($null -ne $ack -and -not $ack.Accepted){throw "Restart rejected (exit $($ack.Code)): $($ack.Message)"}
 $watch=[Diagnostics.Stopwatch]::StartNew();$consecutive=0;$last='Waiting for changed boot time.'
 while($watch.Elapsed.TotalSeconds -lt $RebootTimeoutSeconds){
  $remaining=[int][math]::Ceiling($RebootTimeoutSeconds-$watch.Elapsed.TotalSeconds)
  if($remaining -lt 1){break}
  Start-Sleep -Seconds ([math]::Min($RebootPollIntervalSeconds,$remaining))
  $remaining=[int][math]::Ceiling($RebootTimeoutSeconds-$watch.Elapsed.TotalSeconds)
  if($remaining -lt 1){break}
  $candidate=$null
  try{$candidate=Get-RemoteRecoverySnapshot -TimeoutSeconds ([math]::Min(30,$remaining))}catch{$last=$_.Exception.Message;$consecutive=0}
  if($candidate){
   if($candidate.ComputerName -ine $before.ComputerName -or $candidate.UserSid -ne $before.UserSid){throw 'Computer/endpoint SID changed after reboot. No endpoint reconfiguration attempted.'}
   if([string]$candidate.BootTicks -eq [string]$before.BootTicks){$last='Endpoint reachable, new OS boot not confirmed.';$consecutive=0}
   else{
    $notReady=@(foreach($name in $required){
     $service=@($candidate.Services|Where-Object {$_.Name -ieq $name})
     if($service.Count -ne 1 -or $service[0].Status -ne 'Running'){$name}
    })
    if($notReady.Count -gt 0){$last='Waiting for services: '+($notReady -join ', ');$consecutive=0}
    else{
     $consecutive++;$last="New boot and endpoint/services ready ($consecutive/2 checks)."
     if($consecutive -ge 2){
      Write-Host "[REBOOT] $TargetMachine recovered: new boot, same endpoint SID, watched services Running." -ForegroundColor Green
      return
     }
    }
   }
  }
  Write-Host ('[REBOOT] {0:N0}s; next attempt in {1}s. {2}' -f $watch.Elapsed.TotalSeconds,$RebootPollIntervalSeconds,$last) -ForegroundColor Yellow
 }
 Stop-InstallerPipeline "Recovery timed out (nominal budget ${RebootTimeoutSeconds}s). No next installer started. Last check: $last" 3010
}
function Invoke-Installer {
 param([int]$Step,[string]$Title,$Command,[hashtable]$Parameters)
 Write-Host "`n========================================================" -ForegroundColor Cyan
 Write-Host "[STEP $Step/$($script:StageCount)] $Title" -ForegroundColor Yellow
 Write-Host "Calling $($Command.Name)" -ForegroundColor Cyan
 Write-Host '========================================================' -ForegroundColor Cyan
 $arguments=$Parameters.Clone();$stageReboots=0
 $isApp=($Command.Name -ieq 'Install-OnBaseApplicationServer.ps1')
 $operation=[guid]::NewGuid();$resumeName=$null
 if($isApp){
  Add-ChildArgument $Command $arguments @('OperationId') $operation -Required
  $resumeName=Find-ChildParameter $Command @('ResumeAfterReboot')
  if(-not $resumeName){throw 'AppServer requires the companion reboot/resume-aware child.'}
  if($AppServerResumeOperationId -ne [guid]::Empty){
   $operation=$AppServerResumeOperationId
   Add-ChildArgument $Command $arguments @('OperationId') $operation -Required
   $arguments[$resumeName]=$true
  }
 }
 while($true){
  $global:LASTEXITCODE=0
  $output=@(& $Command.Path @arguments)
  $code=[int]$global:LASTEXITCODE
  $envelope=$output|Where-Object {$_ -and $_.PSObject.Properties['ExitCode']}|Select-Object -Last 1
  foreach($item in $output){if(-not ($isApp -and $item -and $item.PSObject.Properties['ResumeSupported'])){Write-Output $item}}
  if($isApp){
   if(-not $envelope -or -not $envelope.ResumeSupported){throw 'AppServer required result missing. No automatic retry.'}
   if(([guid]$envelope.OperationId) -ne $operation){throw 'AppServer operation ID mismatch. No retry.'}
  }
  if($envelope){
   $reported=[int]$envelope.ExitCode
   $match=(($code -eq 0 -and $reported -eq 0) -or
    ($code -eq 3010 -and $reported -eq 3010) -or
    ($code -notin @(0,3010) -and $reported -notin @(0,3010)))
   if(-not $match){throw "$($Command.Name) process/result outcomes disagree (process=$code, result=$reported). No restart/retry."}
  }
  if($code -eq 0){Write-Host "[STEP $Step/$($script:StageCount)] Completed." -ForegroundColor Green;return}
  if($code -ne 3010){Stop-InstallerPipeline "$($Command.Name) failed with process exit $code; inspect child log/result." $code}
  if($stageReboots -ge $MaxRebootsPerStage){Stop-InstallerPipeline "Stage $Step reboot limit reached. No further restart." 3010}
  if($isApp -and -not $envelope.ResumeAvailable){Stop-InstallerPipeline 'AppServer supplied no safe reboot checkpoint. No restart/retry.' 3010}
  $stageReboots++
  Restart-RemoteTargetAndWait "$($Command.Name) reported reboot required (3010)"
  if($isApp){
   $arguments[$resumeName]=$true
   Write-Host "[STEP $Step/$($script:StageCount)] Resuming operation $operation after $($envelope.Stage)..." -ForegroundColor Cyan
   continue
  }
  if($envelope -and $envelope.PSObject.Properties['RebootContinuation'] -and $envelope.RebootContinuation -eq 'NextStage'){
   Write-Host "[STEP $Step/$($script:StageCount)] Child marked complete; reboot recovered. Next stage." -ForegroundColor Green
   return
  }
  Stop-InstallerPipeline "$($Command.Name): reboot recovered, but child supplied no explicit completion/resume contract. Child NOT rerun; no later stage started." 3010
 }
}

# Recovers when endpoint registration restarts WinRM and drops the session.
function Resume-EndpointBootstrapAfterDisconnect {
 param([string]$OperationId,[string]$RunAsUserName,[string]$Reason)
 Write-Warning "Connection dropped during endpoint registration (expected if WinRM restarted). Recovering operation $OperationId. $Reason"
 $defaultConnection=New-EndpointConnectionArguments 'Microsoft.PowerShell'
 $watch=[Diagnostics.Stopwatch]::StartNew();$state=$null;$last='Waiting for WinRM.'
 while($watch.Elapsed.TotalSeconds -lt $EndpointBootstrapTimeoutSeconds){
  Start-Sleep -Seconds 5
  try{
   $state=Invoke-Command @defaultConnection -ArgumentList $ConfigurationName,$OperationId,$RunAsUserName -ScriptBlock {
    param($EndpointName,$OperationId,$RunAsUserName)
    $task=Get-ScheduledTask -TaskName "OnBase-WinRM-Bootstrap-$OperationId" -ErrorAction SilentlyContinue
    $file=Join-Path $env:ProgramData "OnBaseProvisioning-Bootstrap-$OperationId\status.json"
    $status=if(Test-Path -LiteralPath $file){[string](Get-Content -LiteralPath $file -Raw|ConvertFrom-Json).State}else{'Missing'}
    [pscustomobject]@{
     EndpointExists=(@(Get-PSSessionConfiguration|Where-Object {$_.Name -ieq $EndpointName}).Count -gt 0)
     TaskState=if($task){[string]$task.State}else{'None'}
     Status=$status
     ExpectedSid=[Security.Principal.NTAccount]::new($RunAsUserName).Translate([Security.Principal.SecurityIdentifier]).Value
    }
   }
   if($state.TaskState -eq 'Running'){$last='Restart task still running.';$state=$null;continue}
   break
  }catch{$last=$_.Exception.Message;$state=$null}
 }
 if(-not $state){throw "Recovery timed out: VM not reachable through Microsoft.PowerShell. Last: $last. No installers started."}
 if(-not $state.EndpointExists){throw "Connection dropped and '$ConfigurationName' was NOT registered (task=$($state.TaskState), status=$($state.Status)). No installers started."}
 if($state.Status -eq 'Failed'){throw "WinRM restart task reported Failed for operation $OperationId. No installers started."}
 # Proof the restart took effect: the new endpoint accepts a session as the RunAs account.
 $watch.Restart();$verified=$null
 while(-not $verified -and $watch.Elapsed.TotalSeconds -lt $EndpointBootstrapTimeoutSeconds){
  try{$verified=Invoke-EndpointIdentityProbe}catch{$last=$_.Exception.Message;Start-Sleep -Seconds 5}
 }
 if(-not $verified){throw "'$ConfigurationName' exists but is not accepting sessions. Last: $last. No installers started."}
 if($verified.ComputerName -ine ($TargetMachine -split '\.')[0] -or $verified.UserSid -ne $state.ExpectedSid){throw 'Recovered endpoint computer/RunAs identity mismatch. No installers started.'}
 Write-Host "[REMOTE] Verified after recovery: $($verified.ComputerName) | $($verified.Identity)" -ForegroundColor Green
 try{
  Invoke-Command @defaultConnection -ArgumentList $OperationId -ScriptBlock {
   param($OperationId)
   Unregister-ScheduledTask -TaskName "OnBase-WinRM-Bootstrap-$OperationId" -Confirm:$false -ErrorAction SilentlyContinue
   Remove-Item -LiteralPath (Join-Path $env:ProgramData "OnBaseProvisioning-Bootstrap-$OperationId") -Recurse -Force -ErrorAction SilentlyContinue
  }
 }catch{Write-Warning "Endpoint verified; leftover cleanup failed: $($_.Exception.Message)"}
}
# ============================================================================
# EXISTING FIXED-RUNAS ENDPOINT BOOTSTRAP
# ============================================================================
function Ensure-RemoteInstallerEndpoint {
 Write-Host "`n[REMOTE] Verifying '$ConfigurationName' on $TargetMachine..." -ForegroundColor Cyan
 $probe=$null;$initialFailure=$null
 try{$probe=Invoke-EndpointIdentityProbe}catch{$initialFailure=$_.Exception.Message}
 if($probe){
  if($probe.ComputerName -ine ($TargetMachine -split '\.')[0]){throw 'Endpoint computer identity mismatch.'}
  Write-Host "[REMOTE] Verified: $($probe.ComputerName) | $($probe.Identity) | PowerShell $($probe.PSVersion)" -ForegroundColor Green
  if($BootstrapUnityInstall){Write-Host '[BOOTSTRAP] Reachable endpoint reused unchanged; no registration or separate WinRM restart.'}
  if($EndpointRunAsCredential){Write-Warning 'EndpointRunAsCredential not applied: existing endpoint unchanged.'}
  return
 }
 if(-not $BootstrapUnityInstall){throw "Cannot verify endpoint; bootstrap disabled. No installers started. $initialFailure"}
 $defaultConnection=New-EndpointConnectionArguments 'Microsoft.PowerShell'
 try{
  $inspection=Invoke-Command @defaultConnection -ArgumentList $ConfigurationName -ScriptBlock {
   param($EndpointName)
   $ErrorActionPreference='Stop'
   $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
   if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevated admin access through Microsoft.PowerShell required.'}
   $existing=@(Get-PSSessionConfiguration -ErrorAction Stop|Where-Object {$_.Name -ieq $EndpointName})
   [pscustomobject]@{Exists=($existing.Count -gt 0);ComputerName=$env:COMPUTERNAME}
  }
 }catch{throw "Cannot inspect bootstrap target. No installers started. TCP connectivity does not establish authentication; verify credentials/server trust. $($_.Exception.Message)"}
 if($inspection.ComputerName -ine ($TargetMachine -split '\.')[0]){throw 'Default endpoint computer identity mismatch.'}
 if($inspection.Exists){throw "Endpoint exists but is inaccessible; NOT overwritten/restarted. $initialFailure"}
 $runAs=$EndpointRunAsCredential
 if(-not $runAs){$runAs=Get-Credential -UserName $Credential.UserName -Message "Approved FIXED RunAs account for '$ConfigurationName' on $TargetMachine; existing password. Account name may be changed."}
 if(-not $runAs){throw 'Endpoint RunAs credential prompt cancelled.'}
 Write-Warning "Creating persistent fixed-RunAs endpoint '$ConfigurationName' as '$($runAs.UserName)', Administrators/SYSTEM only. Windows stores its RunAs configuration; WinRM will restart."
 $operationId=[guid]::NewGuid().ToString('N')
  $runAsUserName=$runAs.UserName
 try{
  $bootstrap=Invoke-Command @defaultConnection -ArgumentList $ConfigurationName,$runAs,$operationId -ScriptBlock {
   param($EndpointName,[pscredential]$RunAsCredential,[string]$OperationId)
   $ErrorActionPreference='Stop'
   if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1){throw 'Windows PowerShell 5.1 required.'}
   if(@(Get-PSSessionConfiguration|Where-Object {$_.Name -ieq $EndpointName}).Count -gt 0){throw 'Endpoint appeared during bootstrap; unchanged.'}
   if($OperationId -notmatch '^[a-f0-9]{32}$'){throw 'Invalid operation ID.'}
   foreach($name in @('New-ScheduledTaskAction','New-ScheduledTaskPrincipal','New-ScheduledTaskSettingsSet','Register-ScheduledTask','Start-ScheduledTask','Unregister-ScheduledTask')){$null=Get-Command $name -ErrorAction Stop}
   $account=[Security.Principal.NTAccount]::new($RunAsCredential.UserName)
   $expectedSid=$account.Translate([Security.Principal.SecurityIdentifier]).Value
   $taskName="OnBase-WinRM-Bootstrap-$OperationId"
   $statusDirectory=Join-Path $env:ProgramData "OnBaseProvisioning-Bootstrap-$OperationId"
   $statusFile=Join-Path $statusDirectory 'status.json';$registered=$false;$submitted=$false
   try{
    $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
    $admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544');$acl.SetOwner($admin)
    foreach($sidText in @('S-1-5-32-544','S-1-5-18')){
     $sid=[Security.Principal.SecurityIdentifier]::new($sidText)
     $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit, ObjectInherit','None','Allow');[void]$acl.AddAccessRule($rule)
    }
    if(Test-Path -LiteralPath $statusDirectory){throw 'Unexpected existing bootstrap operation directory.'}
    [void][IO.Directory]::CreateDirectory($statusDirectory,$acl)
    @{State='Pending';OperationId=$OperationId}|ConvertTo-Json|Set-Content -LiteralPath $statusFile -Encoding UTF8
    $restartScript=@'
$ErrorActionPreference='Stop'
$statusFile='__STATUS_FILE__'
$taskName='__TASK_NAME__'
try {
 Start-Sleep -Seconds 10
 Restart-Service -Name WinRM -Force -ErrorAction Stop
 (Get-Service WinRM).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(45))
 $status=@{State='Restarted';CompletedUtc=[DateTime]::UtcNow.ToString('o')}
 [IO.File]::WriteAllText($statusFile,($status|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
} catch {
 try {
  $status=@{State='Failed';Message=$_.Exception.Message;CompletedUtc=[DateTime]::UtcNow.ToString('o')}
  [IO.File]::WriteAllText($statusFile,($status|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
 } catch {}
 exit 1
} finally {
 Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
}
'@
    $restartScript=$restartScript.Replace('__STATUS_FILE__',$statusFile.Replace("'","''")).Replace('__TASK_NAME__',$taskName.Replace("'","''"))
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($restartScript))
    $exe=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if(-not (Test-Path -LiteralPath $exe)){throw 'Windows PowerShell executable not found.'}
    $action=New-ScheduledTaskAction -Execute $exe -Argument "-NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
    $principal=New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
    $taskSettings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $taskSettings -Description 'One-time OnBase endpoint bootstrap; no password in task.'|Out-Null
    Register-PSSessionConfiguration -Name $EndpointName -RunAsCredential $RunAsCredential -SecurityDescriptorSddl 'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)' -NoServiceRestart -Force|Out-Null
    $registered=$true;Start-ScheduledTask -TaskName $taskName;$submitted=$true
    [pscustomobject]@{TaskName=$taskName;StatusDirectory=$statusDirectory;StatusFile=$statusFile;ExpectedRunAsSid=$expectedSid;ExpectedRunAsUser=$RunAsCredential.UserName}
   }catch{
    if(-not $submitted){Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue}
    throw "Bootstrap incomplete; registration attempted=$registered; task=$taskName; status=$statusDirectory. $($_.Exception.Message)"
   }
  }
 }catch{
  $err=$_.Exception
  $dropped=($err -is [System.Management.Automation.Remoting.PSRemotingTransportException]) -or
   ($err.Message -match 'Processing data from remote server|I/O operation has been aborted')
  if($dropped){Resume-EndpointBootstrapAfterDisconnect $operationId $runAsUserName $err.Message;return}
  throw "Endpoint bootstrap acknowledgement incomplete; state may have changed. No installers started. Inspect operation $operationId before retry. $($err.Message)"
 }
 finally{$runAs=$null}
 $watch=[Diagnostics.Stopwatch]::StartNew();$confirmed=$false;$verified=$null;$last='Waiting for restart task.'
 while($watch.Elapsed.TotalSeconds -lt $EndpointBootstrapTimeoutSeconds){
  if(-not $confirmed){
   $status=$null
   try{
    $status=Invoke-Command @defaultConnection -ArgumentList $bootstrap.StatusFile -ScriptBlock {
     param($StatusFile)
     if(Test-Path -LiteralPath $StatusFile){Get-Content -LiteralPath $StatusFile -Raw|ConvertFrom-Json}else{[pscustomobject]@{State='Missing'}}
    }
   }catch{$last=$_.Exception.Message}
   if($status){
    if($status.State -eq 'Failed'){throw "WinRM restart task failed: $($status.Message). Status: $($bootstrap.StatusFile)"}
    if($status.State -eq 'Restarted'){$confirmed=$true}else{$last="Restart status: $($status.State)"}
   }
  }
  if($confirmed){
   $candidate=$null;try{$candidate=Invoke-EndpointIdentityProbe}catch{$last=$_.Exception.Message}
   if($candidate){
    if($candidate.UserSid -ne $bootstrap.ExpectedRunAsSid -or $candidate.ComputerName -ine ($TargetMachine -split '\.')[0]){throw 'Bootstrap computer/RunAs identity mismatch. No installers started.'}
    $verified=$candidate;break
   }
  }
  Start-Sleep -Seconds 3
 }
 if(-not $verified){throw "Endpoint verification timed out. Inspect $($bootstrap.TaskName), $($bootstrap.StatusFile). Last: $last"}
 Write-Host "[REMOTE] Verified after bootstrap: $($verified.ComputerName) | $($verified.Identity)" -ForegroundColor Green
 try{
  Invoke-Command @defaultConnection -ArgumentList $bootstrap.StatusDirectory -ScriptBlock {
   param($StatusDirectory)
   $expected=[IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
   $actual=[IO.Path]::GetFullPath((Split-Path $StatusDirectory -Parent)).TrimEnd('\')
   if($actual -ine $expected -or (Split-Path $StatusDirectory -Leaf) -notmatch '^OnBaseProvisioning-Bootstrap-[a-f0-9]{32}$'){throw 'Unexpected cleanup path.'}
   Remove-Item -LiteralPath (Join-Path $StatusDirectory 'status.json') -Force
   Remove-Item -LiteralPath $StatusDirectory -Force
  }
 }catch{Write-Warning "Endpoint verified; diagnostic cleanup failed: $($_.Exception.Message)"}
}

# ============================================================================
# MAIN: RESOLVE SETTINGS, BOOTSTRAP, EXECUTE EIGHT CHILDREN
# ============================================================================
try{
 if($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1){throw 'Run in 64-bit Windows PowerShell 5.1 on the controller.'}
 if([string]::IsNullOrWhiteSpace($SettingsFilePath)){$SettingsFilePath=Join-Path (Split-Path $scriptsDir -Parent) 'Settings.json'}
 $SettingsFilePath=(Resolve-Path -LiteralPath $SettingsFilePath -ErrorAction Stop).ProviderPath
 try{$settings=Get-Content -LiteralPath $SettingsFilePath -Raw|ConvertFrom-Json -ErrorAction Stop}
 catch{throw 'Settings.json could not be read/parsed. Check syntax/access; raw parser output suppressed to avoid exposing secrets.'}
 if($settings -isnot [pscustomobject]){throw 'Settings.json must contain one JSON object.'}
 $DeploymentMode=Resolve-Input 'DeploymentMode' @('deploymentMode') $DeploymentMode
 $TargetMachine=Resolve-Input 'TargetMachine' @('machineName') $TargetMachine
 $ConfigurationName=Resolve-Input 'ConfigurationName' @('configurationName') $ConfigurationName
 $BuildPath=Resolve-Input 'BuildPath' @('buildPath') $BuildPath
 $SqlSetupPath=Resolve-Input 'SqlSetupPath' @('sqlSetupPath') $SqlSetupPath
 $SqlVersion=Resolve-Input 'SqlVersion' @('sqlVersion') $SqlVersion
 $SqlInstance=Resolve-Input 'SqlInstance' @('sqlInstance') $SqlInstance
 $OdbcVersion=Resolve-Input 'OdbcVersion' @('odbcVersion') $OdbcVersion
 $OnSqlVersionMismatch=Resolve-Input 'OnSqlVersionMismatch' @('onSqlVersionMismatch') $OnSqlVersionMismatch
 $DatabaseName=Resolve-Input 'DatabaseName' @('databaseName') $DatabaseName
 $DsnName=Resolve-Input 'DsnName' @('datasourceName') $DatabaseName
 $IdSAppName=Resolve-Input 'IdSAppName' @('idp.appName') $IdSAppName
 $ApiAppName=Resolve-Input 'ApiAppName' @('apiServer.appName') $ApiAppName
 $CertificateThumbprint=Resolve-Input 'CertificateThumbprint' @('thumbprint') $CertificateThumbprint
 $DbUtilsSourcePath=Resolve-Input 'DbUtilsSourcePath' @('dbUtilsSourcePath') $DbUtilsSourcePath
 $AppServerMsiPath=Resolve-Input 'AppServerMsiPath' @('appServer.sourceMsiPath','Installers.AppServerMsiPath') $AppServerMsiPath
 $AppServerExtraMsiArgs=Resolve-Input 'AppServerExtraMsiArgs' @('appServer.extraMsiArgs') $AppServerExtraMsiArgs
 $AppServerTimeoutMinutes=Resolve-Input 'AppServerTimeoutMinutes' @('appServer.timeoutMinutes') $AppServerTimeoutMinutes
 $BootstrapWinRmViaDcom=Resolve-BooleanInput 'BootstrapWinRmViaDcom' @('remoting.bootstrapViaDcom') ([bool]$BootstrapWinRmViaDcom)
 $AllowedRemotingAddresses=Resolve-Input 'AllowedRemotingAddresses' @('remoting.allowedRemoteAddresses') $AllowedRemotingAddresses
 $DcomBootstrapTimeoutSeconds=Resolve-Input 'DcomBootstrapTimeoutSeconds' @('remoting.bootstrapTimeoutSeconds') $DcomBootstrapTimeoutSeconds
 $AutoReboot=Resolve-BooleanInput 'AutoReboot' @('reboot.autoRestart') ([bool]$AutoReboot)
 $RebootPollIntervalSeconds=Resolve-Input 'RebootPollIntervalSeconds' @('reboot.pollIntervalSeconds') $RebootPollIntervalSeconds
 $RebootTimeoutSeconds=Resolve-Input 'RebootTimeoutSeconds' @('reboot.timeoutSeconds') $RebootTimeoutSeconds
 $MaxRebootsPerStage=Resolve-Input 'MaxRebootsPerStage' @('reboot.maxPerStage') $MaxRebootsPerStage
 $MaxRebootsPerRun=Resolve-Input 'MaxRebootsPerRun' @('reboot.maxPerRun') $MaxRebootsPerRun
 if($DeploymentMode -notin 'Local','Remote'){throw 'Invalid deploymentMode.'}
 if($SqlVersion -notin '2019','2022'){throw 'Supported sqlVersion values: 2019, 2022.'}
 if($OdbcVersion -notin '17','18'){throw 'Supported odbcVersion values: 17, 18.'}
 if($OnSqlVersionMismatch -notin 'SideBySide','Skip','Fail'){throw 'Use onSqlVersionMismatch SideBySide, Skip or Fail.'}
 if($RebootPollIntervalSeconds -lt 5 -or $RebootPollIntervalSeconds -gt 300 -or $RebootTimeoutSeconds -lt 60 -or $RebootTimeoutSeconds -gt 7200 -or $MaxRebootsPerStage -lt 1 -or $MaxRebootsPerStage -gt 10 -or $MaxRebootsPerRun -lt 1 -or $MaxRebootsPerRun -gt 30){throw 'Reboot settings outside documented ranges.'}
 if($DcomBootstrapTimeoutSeconds -lt 30 -or $DcomBootstrapTimeoutSeconds -gt 900){throw 'DCOM bootstrap timeout must be 30..900 seconds.'}
 if($AppServerTimeoutMinutes -lt 1 -or $AppServerTimeoutMinutes -gt 1440){throw 'AppServer timeout must be 1..1440 minutes.'}
 if($DeploymentMode -eq 'Remote'){
  if([string]::IsNullOrWhiteSpace($TargetMachine) -or $TargetMachine -match '[\s\[\]()/\\:]'){throw 'Remote mode requires a plain target hostname/FQDN.'}
  if($ConfigurationName -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'){throw 'Remote mode requires a valid named endpoint.'}
 }else{
  if($boundInputs.ContainsKey('BootstrapUnityInstall') -and $BootstrapUnityInstall){throw 'Endpoint bootstrap is Remote-only.'}
  if($RestartBeforeInstall){throw 'RestartBeforeInstall is Remote-only.'}
  $BootstrapUnityInstall=$false
 }
 if(-not $SqlInstance){
  $server=if($DeploymentMode -eq 'Remote'){($TargetMachine -split '\.')[0]}else{$env:COMPUTERNAME}
  $instance=if($SqlVersion -eq '2022'){'SQL2K22'}else{'SQL2K19'};$SqlInstance="$server\$instance"
 }
 $instanceShort=if($SqlInstance.Contains('\')){($SqlInstance -split '\\')[-1]}else{'MSSQLSERVER'}
 $majorVersion=if($SqlVersion -eq '2022'){16}else{15}
 $OdbcDriverName=Resolve-Input 'OdbcDriverName' @('odbcDriverName') "ODBC Driver $OdbcVersion for SQL Server"
 if(-not $DbUtilsSourcePath -and $BuildPath -and -not $boundInputs.ContainsKey('DbUtilsSourcePath')){$DbUtilsSourcePath=$BuildPath.TrimEnd('\')+'\utilities\FoundationDBUtils'}
 if($AppServerResumeOperationId -ne [guid]::Empty -and ${SkipInstall-OnBaseApplicationServer}){throw 'Cannot resume AppServer while skipping it.'}
 $stages=@(
  @{File='Install-SqlServer.ps1';Skip=[bool]${SkipInstall-SqlServer}},
  @{File='Initialize-OnBaseDatabase.ps1';Skip=[bool]$SkipInitializeOnBaseDatabase},
  @{File='Install-HylandIdSAndApi.ps1';Skip=[bool]${SkipInstall-HylandIdSAndApi}},
  @{File='Install-OnBaseApplicationServer.ps1';Skip=[bool]${SkipInstall-OnBaseApplicationServer}},
  @{File='Install-Unity.ps1';Skip=[bool]${SkipInstall-UnityClient}},
  @{File='Install-OnBaseConfiguration.ps1';Skip=[bool]${SkipInstall-OnBaseConfiguration}},
  @{File='Install-OnBaseStudio.ps1';Skip=[bool]${SkipInstall-OnBaseStudio}},
  @{File='Verify-Installation.ps1';Skip=[bool]${SkipVerify-Installation}}
 )
 $anyEnabled=@($stages|Where-Object {-not $_.Skip}).Count -gt 0
 # Discover enabled children before remote changes; skipped children need not exist.
 $commands=@{}
 foreach($stage in $stages){if(-not $stage.Skip){$commands[$stage.File]=Get-ChildCommand $stage.File}}
 if(-not ${SkipInstall-OnBaseApplicationServer}){
  $app=$commands['Install-OnBaseApplicationServer.ps1']
  if(-not (Find-ChildParameter $app @('OperationId')) -or -not (Find-ChildParameter $app @('ResumeAfterReboot'))){throw 'AppServer companion must declare OperationId and ResumeAfterReboot.'}
 }
 foreach($file in @('Install-Unity.ps1','Install-OnBaseConfiguration.ps1','Install-OnBaseStudio.ps1')){
  if($commands.ContainsKey($file) -and -not (Find-ChildParameter $commands[$file] @('SettingsFilePath','SettingsPath'))){throw "$file must support the shared Settings.json input."}
 }
 if($anyEnabled -and $DeploymentMode -eq 'Remote' -and -not $Credential){
  $prompt=@{Message="Remote provisioning credentials for $TargetMachine"};$user=Get-Setting @('remoteUsername')
  if($user){$prompt.UserName=[string]$user};$Credential=Get-Credential @prompt
  if(-not $Credential){throw 'Windows credential prompt cancelled.'}
 }
 Write-Host "`nOnBase provisioning - eight stages, DCOM bootstrap and reboot-aware" -ForegroundColor Green
 Write-Host "Settings: $SettingsFilePath | Mode: $DeploymentMode | Target: $TargetMachine | SQL: $SqlInstance"
 Write-Host "Bootstrap: endpoint=$([bool]$BootstrapUnityInstall); DCOM=$([bool]$BootstrapWinRmViaDcom)"
 Write-Host "Reboots: auto=$([bool]$AutoReboot); interval=${RebootPollIntervalSeconds}s; budget=${RebootTimeoutSeconds}s"
 if($anyEnabled -and $DeploymentMode -eq 'Remote'){
  if(($AutoReboot -or $BootstrapWinRmViaDcom) -and (($TargetMachine -split '\.')[0] -ieq $env:COMPUTERNAME)){throw 'Run remote bootstrap/reboot coordination from a separate workstation.'}
  Ensure-ControllerTrustedHost
  Ensure-RemoteWinRmTransport
  Ensure-RemoteInstallerEndpoint
  if($RestartBeforeInstall){Restart-RemoteTargetAndWait 'Explicit RestartBeforeInstall: satisfy prior run reboot requirement'}
 }elseif(-not $anyEnabled){Write-Host 'All stages skipped; no connections/restarts attempted.' -ForegroundColor Yellow}

 # 1. SQL Server and the SQL child's own ODBC handling.
 if(${SkipInstall-SqlServer}){Write-SkippedStep 1 'SQL Server installation / validation'}else{
  $child=$commands['Install-SqlServer.ps1'];$p=New-ChildArguments $child
  if($SqlSetupPath){Add-ChildArgument $child $p @('SqlSetupPath') ([string]$SqlSetupPath)}
  if(Find-ChildParameter $child @('InstanceName')){Add-ChildArgument $child $p @('InstanceName') $instanceShort}else{Add-ChildArgument $child $p @('SqlInstance') $SqlInstance}
  if(Find-ChildParameter $child @('TargetMajorVersion')){Add-ChildArgument $child $p @('TargetMajorVersion') $majorVersion}else{Add-ChildArgument $child $p @('SqlVersion') $SqlVersion}
  Add-SqlMismatchPolicy $child $p
  if($SaCredential){Add-ChildArgument $child $p @('SaCredential') $SaCredential -Required}
  Add-ChildArgument $child $p @('OdbcDriverName') $OdbcDriverName
  # No SkipOdbc or legacy ODBC media override; SQL child reads its own settings.
  Invoke-Installer 1 'SQL Server installation / validation' $child $p
 }
 if(-not $HsiCredential -and (-not $SkipInitializeOnBaseDatabase -or -not ${SkipInstall-HylandIdSAndApi} -or -not ${SkipVerify-Installation})){
  $user=Get-Setting @('hsiUsername');if(-not $user){$user='hsi'}
  $HsiCredential=Get-Credential -UserName $user -Message 'OnBase hsi SQL password (existing password if login exists)'
  if(-not $HsiCredential){throw 'HSI credential prompt cancelled.'}
 }
 # 2. Database and DSN.
 if($SkipInitializeOnBaseDatabase){Write-SkippedStep 2 'OnBase database initialization'}else{
  $child=$commands['Initialize-OnBaseDatabase.ps1'];$p=New-ChildArguments $child
  Add-ChildArgument $child $p @('SqlInstance') $SqlInstance
  Add-ChildArgument $child $p @('DatabaseName') $DatabaseName
  Add-ChildArgument $child $p @('DsnName') $DsnName
  Add-ChildArgument $child $p @('OdbcDriver','OdbcDriverName') $OdbcDriverName
  if($DbUtilsSourcePath){Add-ChildArgument $child $p @('DbUtilsSourcePath') $DbUtilsSourcePath}
  if($HsiCredential){Add-ChildArgument $child $p @('HsiCredential') $HsiCredential}
  if($SqlAdminCredential){Add-ChildArgument $child $p @('SqlAdminCredential') $SqlAdminCredential -Required}
  Invoke-Installer 2 'OnBase database initialization' $child $p
 }
 # 3. Identity Service and API Server.
 if(${SkipInstall-HylandIdSAndApi}){Write-SkippedStep 3 'Hyland Identity Service and API Server'}else{
  $child=$commands['Install-HylandIdSAndApi.ps1'];$p=New-ChildArguments $child
  Add-ChildArgument $child $p @('SqlInstance') $SqlInstance
  Add-ChildArgument $child $p @('DatabaseName') $DatabaseName
  Add-ChildArgument $child $p @('IdSAppName','IdSApp') $IdSAppName
  Add-ChildArgument $child $p @('ApiAppName','ApiApp') $ApiAppName
  if($HsiCredential){Add-ChildArgument $child $p @('HsiCredential') $HsiCredential}
  if($CertificateThumbprint){Add-ChildArgument $child $p @('CertificateThumbprint','CertThumb') $CertificateThumbprint -Required}
  if($ForceReinstallIdSAndApi){Add-ChildArgument $child $p @('ForceReinstall') $true -Required}
  Invoke-Installer 3 'Hyland Identity Service and API Server' $child $p
 }
 # 4. Resume-aware Application Server.
 if(${SkipInstall-OnBaseApplicationServer}){Write-SkippedStep 4 'OnBase Application Server'}else{
  $child=$commands['Install-OnBaseApplicationServer.ps1'];$p=New-ChildArguments $child
  if($AppServerMsiPath){Add-ChildArgument $child $p @('SourceMsiPath') $AppServerMsiPath}
  if($AppServerExtraMsiArgs){Add-ChildArgument $child $p @('ExtraMsiArgs') $AppServerExtraMsiArgs}
  Add-ChildArgument $child $p @('TimeoutMinutes') $AppServerTimeoutMinutes
  Add-ChildArgument $child $p @('SqlInstance') $SqlInstance
  Add-ChildArgument $child $p @('DatabaseName') $DatabaseName
  if($HsiCredential){Add-ChildArgument $child $p @('HsiCredential') $HsiCredential}
  if($UninstallExistingAppServer){Add-ChildArgument $child $p @('UninstallExisting') $true -Required}
  Invoke-Installer 4 'OnBase Application Server' $child $p
 }
 # 5. Unity. Child resolves buildPath + unityMsiRelativePath.
 if(${SkipInstall-UnityClient}){Write-SkippedStep 5 'Unity Client'}else{
  $child=$commands['Install-Unity.ps1'];$p=New-ClientInstallerArguments $child
  if($boundInputs.ContainsKey('UnityMsiPath')){Add-ChildArgument $child $p @('SourceMsiPath') ([string]$UnityMsiPath) -Required}
  if($boundInputs.ContainsKey('ExtraMsiArgs')){Add-ChildArgument $child $p @('ExtraMsiArgs') ([string]$ExtraMsiArgs) -Required}
  if($UninstallExisting){Add-ChildArgument $child $p @('UninstallExisting') $true -Required}
  Invoke-Installer 5 'Unity Client' $child $p
 }
 # 6. Configuration. Child reads onBaseConfiguration* settings.
 if(${SkipInstall-OnBaseConfiguration}){Write-SkippedStep 6 'OnBase Configuration'}else{
  $child=$commands['Install-OnBaseConfiguration.ps1'];$p=New-ClientInstallerArguments $child
  if($UninstallExistingConfiguration){Add-ChildArgument $child $p @('UninstallExisting') $true -Required}
  Invoke-Installer 6 'OnBase Configuration' $child $p
 }
 # 7. Studio. Child reads onBaseStudio* settings.
 if(${SkipInstall-OnBaseStudio}){Write-SkippedStep 7 'OnBase Studio'}else{
  $child=$commands['Install-OnBaseStudio.ps1'];$p=New-ClientInstallerArguments $child
  if($UninstallExistingStudio){Add-ChildArgument $child $p @('UninstallExisting') $true -Required}
  Invoke-Installer 7 'OnBase Studio' $child $p
 }
 # 8. Existing verification coverage, unchanged.
 if(${SkipVerify-Installation}){Write-SkippedStep 8 'End-to-end verification'}else{
  $child=$commands['Verify-Installation.ps1'];$p=New-ChildArguments $child
  Add-ChildArgument $child $p @('SqlInstance') $SqlInstance
  Add-ChildArgument $child $p @('DatabaseName') $DatabaseName
  Add-ChildArgument $child $p @('DsnName','DataSource') $DsnName
  Add-ChildArgument $child $p @('OdbcDriver','OdbcDriverName') $OdbcDriverName
  if($HsiCredential){Add-ChildArgument $child $p @('HsiCredential') $HsiCredential}
  Invoke-Installer 8 'End-to-end verification' $child $p
 }
 Write-Host "`nAll enabled stages completed without reported failure; handled restarts: $script:TotalReboots." -ForegroundColor Green
 if(${SkipVerify-Installation}){Write-Host 'Final verification skipped; not independent proof of environment health.' -ForegroundColor Yellow}
}catch{
 if($_.Exception.Data.Contains('InstallerExitCode')){$pipelineExitCode=[int]$_.Exception.Data['InstallerExitCode']}else{$pipelineExitCode=1}
 Write-Host "`nOnBase provisioning stopped: $($_.Exception.Message)" -ForegroundColor Red
}
exit $pipelineExitCode