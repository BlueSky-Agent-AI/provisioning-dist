<#
.SYNOPSIS
    Provisions a standalone Windows box for headless SSH access over Tailscale.

.DESCRIPTION
    Idempotent - safe to re-run. Designed for machines deployed into client
    offices: no domain join, no LAN routes advertised, no hardcoded subnets.

    Run from an ELEVATED PowerShell.

.EXAMPLE
    .\Provision-HeadlessBox.ps1 `
        -NodeHostname 'acme-01' `
        -TailscaleAuthKey 'tskey-auth-xxxxx' `
        -SshPublicKey 'ssh-ed25519 AAAA... marco@laptop' `
        -AutoLogonUser 'agentrunner'
#>
[CmdletBinding()]
param(
    # The only thing that genuinely changes per machine.
    # Anything not supplied here, in fleet.config.psd1 or on the command line is
    # asked for interactively. Pass -NonInteractive to disable all prompts.
    # Tailscale node name. Defaults to the PC's current name; the script never
    # renames the computer itself.
    [string] $NodeHostname = $env:COMPUTERNAME,
    [switch] $NonInteractive,
    # No OpenSSH, no key auth, no sshd hardening, no PowerShell 7.
    [switch] $SkipSsh,
    # Do not install/enrol Tailscale. (Its ACL only opens port 22, so it is of
    # little use without SSH.)
    [switch] $SkipTailscale,
    # Do not install the BlueSky local-harness daemon (CLI, as a scheduled task).
    [switch] $SkipBlueSky,
    # Non-expiring API key from the web app (API keys page). Saved with
    # `bluesky login --token`. Without it the daemon is installed but stays in
    # no_auth until someone runs `bluesky login`.
    [string] $BlueSkyApiKey,
    # Do not install the Action1 agent (already enrolled, or recovery is handled
    # another way). Without this, a box that has neither the service nor an
    # MSI/URL only gets a warning.
    [switch] $SkipAction1,

    # Everything below falls back to fleet.config.psd1 beside this script.
    # Pass one explicitly only to override the fleet default for one box.

    # One public key per person who should be able to SSH in. Never a shared
    # key: the auth log records a fingerprint, so a shared key destroys
    # attribution and makes revocation an all-boxes rotation.
    [string[]] $SshPublicKeys,
    [string]   $TailscaleAuthKey, # omit once the box is already on the tailnet
    [string] $Action1MsiUrl,      # console -> Install Agents -> Other Options

    [string]       $TailscaleTag  = 'tag:client-node',
    [string]       $AdminUser     = 'bsadmin',   # SSH admin; keeps personal accounts off client sites
    # Account the box auto-logs-in as, i.e. the one the GUI agents run under.
    # Defaults to $AdminUser - ONE account for everything. A separate non-admin
    # account was the original design, but it bought almost nothing: any account
    # that can talk to Docker is root-equivalent anyway, and the split cost a
    # scheduled-task shim for every per-user install (Claude Code, npm globals,
    # multica, Playwright caches) which was fragile and frequently broken.
    # The real mitigation for a misbehaving agent is that this box is
    # reprovisionable in one command, not account hygiene.
    # Set this to something else to get the two-account split back.
    [string]       $AutoLogonUser,
    [SecureString] $AdminPassword,                # generated if omitted
    [SecureString] $AutoLogonPassword,            # generated if omitted, never shown

    [string]   $PwshVersion     = '7.6.6',
    [switch]   $SkipAutoLogon,
    [switch]   $SkipToolchain,
    [switch]   $KeepPasswordAuth,

    # Name of the OOBE/bootstrap admin account to disable. Deliberately opt-in
    # and deliberately a second run: on the first pass this account is the one
    # executing the script. Only pass it once you have verified SSH as
    # $AdminUser from another machine.
    [string]   $DisableBootstrapAccount
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Built-in SIDs, not names - group names are localised (this fleet includes
# Italian Windows) and name-based ACL rules will throw on a non-English box.
$SID_SYSTEM = [System.Security.Principal.SecurityIdentifier]'S-1-5-18'
$SID_ADMINS = [System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
$SID_USERS  = [System.Security.Principal.SecurityIdentifier]'S-1-5-32-545'

# Run a native command and return @{ Code; Out }. Under $ErrorActionPreference='Stop',
# Windows PowerShell 5.1 turns ANY stderr line of a native command into a terminating
# error when it is redirected with 2>&1 - e.g. npm's harmless `npm warn ...` lines killed
# the whole run. Run it under 'Continue' and judge success by the exit code instead.
function Invoke-Native {
    param([Parameter(Mandatory)][scriptblock]$Command)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Command 2>&1 | ForEach-Object { "$_" } | Out-String
        [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out }
    } finally { $ErrorActionPreference = $prev }
}

function Write-Step { param([string]$m) Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function Write-Ok   { param([string]$m) Write-Host "  [ok] $m" -ForegroundColor Green }
function Write-Skip { param([string]$m) Write-Host "  [--] $m" -ForegroundColor DarkGray }

# Fleet-wide defaults live beside the script so the per-box call is just
# -NodeHostname. An explicitly passed parameter always wins over the file.
$cfgPath = Join-Path $PSScriptRoot 'fleet.config.psd1'
if (Test-Path $cfgPath) {
    $cfg = Import-PowerShellDataFile -Path $cfgPath
    $known = $MyInvocation.MyCommand.Parameters.Keys
    foreach ($k in $cfg.Keys) {
        if ($k -notin $known) { Write-Warning "fleet.config.psd1: unknown key '$k' ignored"; continue }
        if (-not $PSBoundParameters.ContainsKey($k)) { Set-Variable -Name $k -Value $cfg[$k] }
    }
    Write-Host "  [cfg] loaded fleet defaults from $cfgPath" -ForegroundColor DarkGray
}

# ------------------------------------------------------------- interactive prompts
# Run over `ssh -t` (a pty) so Read-Host works. Every prompt shows its default;
# Enter accepts it. Skipped entirely with -NonInteractive.
$script:Interactive = -not $NonInteractive

function Read-Default {
    param([string]$Prompt, [string]$Default)
    $suffix = if ($Default) { " [$Default]" } else { '' }
    $v = Read-Host "$Prompt$suffix"
    if ([string]::IsNullOrWhiteSpace($v)) { $Default } else { $v.Trim() }
}
function Read-YesNo {
    param([string]$Prompt, [bool]$Default = $true)
    $hint = if ($Default) { 'Y/n' } else { 'y/N' }
    $v = Read-Host "$Prompt [$hint]"
    if ([string]::IsNullOrWhiteSpace($v)) { $Default } else { $v.Trim() -match '^(y|yes|s|si)$' }
}
function ConvertFrom-Secure {
    param([SecureString]$S)
    [Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($S))
}
# Account names: `name` or `COMPUTER\name` = local, `DOMAIN\name` = domain account.
# `user@domain` is rejected: Autologon and Task Scheduler want the DOMAIN\name form.
function Get-AccountParts {
    param([string]$Account)
    if ($Account -like '*@*') { throw "Use DOMAIN\name, not '$Account' (UPN form is not supported)." }
    if ($Account -match '^([^\\]+)\\(.+)$') {
        $dom = $Matches[1]; $nm = $Matches[2]
        $isDomain = ($dom -ne $env:COMPUTERNAME -and $dom -ne '.')
        [pscustomobject]@{ Domain = $(if ($dom -eq '.') { $env:COMPUTERNAME } else { $dom }); Name = $nm; IsDomain = $isDomain }
    } else {
        [pscustomobject]@{ Domain = $env:COMPUTERNAME; Name = $Account; IsDomain = $false }
    }
}
# $true / $false, or $null if validation is not possible on this host.
function Test-LocalCredential {
    param([string]$User, [SecureString]$Password)
    try {
        Add-Type -AssemblyName System.DirectoryServices.AccountManagement
        $acct = Get-AccountParts $User
        $ctx = if ($acct.IsDomain) {
            New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain', $acct.Domain)
        } else {
            New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine', $env:COMPUTERNAME)
        }
        $ctx.ValidateCredentials($acct.Name, (ConvertFrom-Secure $Password))
    } catch { $null }
}

if ($script:Interactive) {
    Write-Host "`nInteractive setup - Enter accepts the [default]. Ctrl+C to abort.`n" -ForegroundColor Cyan

    # What to set up
    if (-not $SkipSsh.IsPresent -and
        -not (Read-YesNo 'Set up SSH key access (OpenSSH, key-only, reachable over Tailscale)?')) {
        $SkipSsh = [switch]$true
    }
    if (-not $SkipTailscale.IsPresent -and
        -not (Read-YesNo 'Join the Tailscale tailnet?' (-not $SkipSsh))) {
        $SkipTailscale = [switch]$true
    }
    if (-not $SkipTailscale) {
        $NodeHostname = Read-Default 'Tailscale node name (Enter = keep this PC''s name)' $NodeHostname
        if ($NodeHostname -notmatch '^bsa-[a-z0-9]+-\d{2}$') {
            Write-Warning "'$NodeHostname' does not match bsa-<client>-<nn>; the 'Host bsa-*' ssh config block will not apply to it."
        }
    }

    # Admin account. If the configured default does not exist but the account
    # running this script does, offer that one - the "box already has an
    # account" case.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name -replace '.*\\'
    $adminDefault = $AdminUser
    if (-not (Get-LocalUser -Name $AdminUser -ErrorAction SilentlyContinue) -and
        (Get-LocalUser -Name $me -ErrorAction SilentlyContinue)) { $adminDefault = $me }
    $AdminUser = Read-Default 'Admin account that SSHes in and runs the agents' $adminDefault

    $acctParts = Get-AccountParts $AdminUser
    if ($acctParts.IsDomain) {
        Write-Host "  '$AdminUser' is a DOMAIN account - it is used as is, never created or changed." -ForegroundColor DarkGray
    }
    if ($acctParts.IsDomain -or (Get-LocalUser -Name $AdminUser -ErrorAction SilentlyContinue)) {
        Write-Host "  account '$AdminUser' exists - its password is needed for auto-logon and the scheduled task." -ForegroundColor DarkGray
        while (-not $AdminPassword) {
            $pw = Read-Host "Password for $AdminUser (blank = skip auto-logon)" -AsSecureString
            if ($pw.Length -eq 0) { Write-Warning 'No password: auto-logon will be skipped.'; break }
            $ok = Test-LocalCredential -User $AdminUser -Password $pw
            if ($ok -eq $false) { Write-Warning 'Password rejected by Windows - try again.'; continue }
            if ($null -eq $ok)  { Write-Warning 'Could not validate the password on this host; using it unchecked.' }
            $AdminPassword = $pw
        }
        if (-not $AdminPassword) { $SkipAutoLogon = [switch]$true }
    } else {
        Write-Host "  account '$AdminUser' does not exist - it will be created with a generated password." -ForegroundColor DarkGray
    }

    # SSH keys
    if (-not $SkipSsh -and -not $SshPublicKeys) {
        Write-Host 'No SSH public keys configured. Paste one per line, blank line to finish.'
        $keys = @()
        while ($true) {
            $k = Read-Host '  public key'
            if ([string]::IsNullOrWhiteSpace($k)) { break }
            if ($k.Trim() -notmatch '^(ssh-(ed25519|rsa)|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]{20,}') {
                Write-Warning 'Does not look like an SSH public key - ignored.'; continue
            }
            $keys += $k.Trim()
        }
        $SshPublicKeys = $keys
    }

    # Tailscale: only ask when the box is not already on the tailnet.
    $tsExe = 'C:\Program Files\Tailscale\tailscale.exe'
    $tsUp  = (Test-Path $tsExe) -and ((Invoke-Native { & $tsExe ip -4 }).Out -match '(?m)^100\.')
    if (-not $SkipTailscale -and -not $TailscaleAuthKey -and -not $tsUp) {
        $sk = Read-Host 'Tailscale auth key (tskey-auth-...)' -AsSecureString
        if ($sk.Length) { $TailscaleAuthKey = ConvertFrom-Secure $sk }
    }

    # Optional steps
    if (-not $SkipToolchain.IsPresent -and -not (Read-YesNo 'Install agent toolchain (Python, uv, Chrome, Node, Docker, Claude Code, opencode, codex)?')) {
        $SkipToolchain = [switch]$true
    }

    # Action1: two modes only - install from URL (default) or set nothing up.
    if (-not $SkipAction1.IsPresent) {
        if (Get-Service A1Agent -ErrorAction SilentlyContinue) {
            Write-Host '  Action1 agent already installed - leaving it alone.' -ForegroundColor DarkGray
            $SkipAction1 = [switch]$true
        } elseif (-not (Read-YesNo 'Install the Action1 agent from its download URL? (n = do not set it up)')) {
            $SkipAction1 = [switch]$true
        } else {
            while (-not $Action1MsiUrl) {
                $Action1MsiUrl = Read-Default 'Action1 agent download URL (console -> Install Agents -> Other Options)' ''
            }
        }
    }
    if (-not $SkipBlueSky.IsPresent -and
        -not (Read-YesNo 'Install the BlueSky local-harness daemon (CLI + scheduled task)?')) {
        $SkipBlueSky = [switch]$true
    }
    if (-not $SkipBlueSky -and -not $BlueSkyApiKey) {
        $bk = Read-Host 'BlueSky API key (non-expiring, web app -> API keys; blank = log in later)' -AsSecureString
        if ($bk.Length) { $BlueSkyApiKey = ConvertFrom-Secure $bk }
    }

    # Confirm
    $a1 = if ($SkipAction1) { 'skipped' } elseif (Get-Service A1Agent -ErrorAction SilentlyContinue) { 'already installed' } else { 'will install' }
    Write-Host "`nAbout to provision:" -ForegroundColor Cyan
    Write-Host ("  hostname     {0}`n  admin        {1} ({2})`n  auto-logon   {3}`n  ssh keys     {4}`n  tailscale    {5}`n  toolchain    {6}`n  action1      {7}`n  bluesky      {8}" -f
        $NodeHostname, $AdminUser,
        $(if ((Get-AccountParts $AdminUser).IsDomain) { 'domain' } elseif (Get-LocalUser -Name $AdminUser -ErrorAction SilentlyContinue) { 'existing' } else { 'new' }),
        $(if ($SkipAutoLogon) { 'skipped' } else { 'on' }),
        $(if ($SkipSsh) { 'skipped (no SSH)' } else { @($SshPublicKeys).Count }),
        $(if ($SkipTailscale) { 'skipped' } elseif ($tsUp) { 'already up' } elseif ($TailscaleAuthKey) { 'will enrol' } else { 'NO KEY' }),
        $(if ($SkipToolchain) { 'skipped' } else { 'yes' }), $a1,
        $(if ($SkipBlueSky) { 'skipped' } elseif ($BlueSkyApiKey) { 'daemon + login' } else { 'daemon (login later)' }))
    if (-not (Read-YesNo 'Proceed?')) { throw 'Aborted by user.' }
}

if (-not $SkipSsh -and -not $SshPublicKeys) {
    throw 'No -SshPublicKeys given and none in fleet.config.psd1 - the box would end up with no way in. Pass -SkipSsh if SSH is not wanted.'
}

# Resolved here rather than as a param default, because the config file is read
# after the param block and may itself set $AdminUser.
if (-not $AutoLogonUser) { $AutoLogonUser = $AdminUser }
$script:SingleAccount = ($AutoLogonUser -eq $AdminUser)
$script:Admin     = Get-AccountParts $AdminUser          # .Domain .Name .IsDomain
$script:AutoLogon = Get-AccountParts $AutoLogonUser

function Assert-Elevated {
    $p = New-Object Security.Principal.WindowsPrincipal(
            [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Must run elevated. Win+X -> Terminal (Admin).'
    }
}

# UTF-8 WITHOUT a BOM. Windows PowerShell 5.1's `Set-Content -Encoding utf8`
# writes a BOM, which breaks the first line of sshd_config and the first key in
# administrators_authorized_keys (and managed-settings.json).
function Write-Utf8NoBom {
    param([string]$Path, [string[]]$Lines)
    [IO.File]::WriteAllLines($Path, [string[]]$Lines, (New-Object Text.UTF8Encoding($false)))
}

# Idempotently set a directive in an OpenSSH-style config file.
function Set-SshdDirective {
    param([string]$Path, [string]$Key, [string]$Value)

    $lines = Get-Content $Path
    $out   = New-Object System.Collections.Generic.List[string]
    $done  = $false

    foreach ($line in $lines) {
        # Stop rewriting once we hit a Match block - directives there are scoped.
        if ($line -match '^\s*Match\s') { $done = $true }
        if (-not $done -and $line -match "^\s*#?\s*$Key\s+") {
            if ($out -notcontains "$Key $Value") { $out.Add("$Key $Value") }
        } else {
            $out.Add($line)
        }
    }
    if ($out -notcontains "$Key $Value") { $out.Insert(0, "$Key $Value") }
    Write-Utf8NoBom -Path $Path -Lines $out
}

# Crypto-random, one char of each class guaranteed, ambiguous glyphs (I l O 0 1)
# excluded so it survives being read aloud or retyped off a screen.
# RNGCryptoServiceProvider rather than RandomNumberGenerator::GetInt32, because
# this script may be launched by Windows PowerShell 5.1 before pwsh exists.
function New-StrongPassword {
    param([int]$Length = 24)

    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower = 'abcdefghijkmnopqrstuvwxyz'
    $digit = '23456789'
    $sym   = '!#%&*+-=?@'
    $all   = $upper + $lower + $digit + $sym

    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $buf = New-Object byte[] 4
    $pick = {
        param($set)
        $rng.GetBytes($buf)
        $set[[Math]::Abs([BitConverter]::ToInt32($buf, 0)) % $set.Length]
    }

    $chars = @((& $pick $upper), (& $pick $lower), (& $pick $digit), (& $pick $sym))
    for ($i = $chars.Count; $i -lt $Length; $i++) { $chars += (& $pick $all) }

    -join ($chars | Sort-Object { $rng.GetBytes($buf); [BitConverter]::ToInt32($buf, 0) })
}

# Run a command as another local account. Needed because some state is bound to
# whoever ran the command - Tailscale's server mode owner, and any per-user
# install path - so "run it as the account that will still exist" is a real
# requirement, not a convenience. A one-shot scheduled task is the least-bad
# way to do this without an interactive logon.
function Invoke-AsUser {
    param(
        [Parameter(Mandatory)][string] $User,
        [Parameter(Mandatory)][SecureString] $Password,
        [Parameter(Mandatory)][string] $Command,
        [int] $TimeoutMinutes = 5,
        # Default Limited on purpose: $AutoLogonUser is a standard user and
        # cannot elevate, so asking for Highest makes the task fail to run at
        # all. Only pass Highest for an account that is actually an admin.
        [ValidateSet('Limited', 'Highest')][string] $RunLevel = 'Limited'
    )

    $task  = 'provision-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
                [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password))
    try {
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' `
                 -Argument "-NoProfile -WindowStyle Hidden -Command `"$Command`""
        Register-ScheduledTask -TaskName $task -Action $act `
            -User $User -Password $plain -RunLevel $RunLevel | Out-Null
        Start-ScheduledTask -TaskName $task

        # Waiting only while State is 'Running' is wrong: there is a startup
        # delay before the task reaches that state, so the first poll sees
        # 'Ready' and the loop exits before the task has run at all - then the
        # finally block unregisters it. Wait for it to actually have run,
        # signalled by LastTaskResult leaving SCHED_S_TASK_HAS_NOT_RUN.
        $NOT_RUN  = 267011      # 0x00041303
        $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
        do {
            Start-Sleep -Seconds 3
            $state  = (Get-ScheduledTask -TaskName $task).State
            $result = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
        } while ((($result -eq $NOT_RUN) -or ($state -eq 'Running')) -and (Get-Date) -lt $deadline)

        return $result
    } finally {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        $plain = $null
    }
}

Assert-Elevated

# --------------------------------------------------------------- 0. Action1
# Deliberately first. Action1 is the out-of-band recovery channel: if any
# later step leaves the box unreachable over SSH, this is how you get back in
# without driving to the client's office. Install it before anything can break.
Write-Step '0. Action1 agent (out-of-band recovery)'
# Exactly two modes: install from -Action1MsiUrl (default), or -SkipAction1 to
# set nothing up. The organisation is baked into the MSI, so the per-org URL
# (console -> Install Agents -> Other Options) is a credential. Already
# installed -> nothing to do either way.
if ($SkipAction1) {
    Write-Skip 'skipped (-SkipAction1)'
} elseif (Get-Service A1Agent -ErrorAction SilentlyContinue) {
    Write-Skip 'agent already installed'
} elseif (-not $Action1MsiUrl) {
    throw 'Action1 is set to install from URL but no -Action1MsiUrl was given (flag or fleet.config.psd1). Pass -SkipAction1 to not set it up.'
} else {
    $a1Local = Join-Path $env:TEMP 'action1_agent.msi'
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $Action1MsiUrl -OutFile $a1Local -UseBasicParsing
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i', "`"$a1Local`"", '/quiet', '/qn'
    Remove-Item $a1Local -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0) { throw "Action1 install failed: $($p.ExitCode)" }
    Write-Ok 'agent installed'
}

if ($SkipSsh) {
    Write-Step '1-3. SSH / PowerShell 7 / firewall'
    Write-Skip 'skipped (-SkipSsh)'
} else {
# ---------------------------------------------------------------- 1. OpenSSH
Write-Step '1. OpenSSH Server'
$cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*'
if ($cap.State -ne 'Installed') {
    Add-WindowsCapability -Online -Name $cap.Name | Out-Null
    Write-Ok "installed $($cap.Name)"
} else { Write-Skip 'already installed' }

foreach ($svc in 'sshd','ssh-agent') {
    Set-Service -Name $svc -StartupType Automatic
    if ((Get-Service $svc).Status -ne 'Running') { Start-Service $svc }
    Write-Ok "$svc automatic + running"
}

# ------------------------------------------------------------ 2. PowerShell 7
Write-Step '2. PowerShell 7'
$pwshPath = 'C:\Program Files\PowerShell\7\pwsh.exe'
if (Test-Path $pwshPath) {
    Write-Skip 'already present'
} else {
    # NB: do NOT use winget here. --scope machine fails 0x80070005 when
    # elevated, and the default source installs the MSIX/Store build into a
    # per-user WindowsApps alias, which sshd (running as SYSTEM) cannot launch.
    $msi = Join-Path $env:TEMP "PowerShell-$PwshVersion-win-x64.msi"
    $url = "https://github.com/PowerShell/PowerShell/releases/download/v$PwshVersion/PowerShell-$PwshVersion-win-x64.msi"
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList `
            '/i', "`"$msi`"", '/qn', '/norestart', 'ENABLE_PSREMOTING=0'
    if ($p.ExitCode -ne 0) { throw "msiexec failed: $($p.ExitCode)" }
    Remove-Item $msi -Force -ErrorAction SilentlyContinue
    Write-Ok "installed $PwshVersion"
}

New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell `
    -Value $pwshPath -PropertyType String -Force | Out-Null
Write-Ok 'DefaultShell -> pwsh'

# --------------------------------------------------------------- 3. Firewall
Write-Step '3. Firewall'
# Profile Any on purpose: the source-IP scope is the real restriction, and it
# survives however Windows classifies the Tailscale adapter. LocalSubnet
# resolves per-machine, so this works on any client network.
# Network profile is deliberately left as-is (usually Public) - more
# conservative on a network we do not control, and the rule works regardless.
Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Profile Any -Enabled True `
    -RemoteAddress @('LocalSubnet','100.64.0.0/10')
Write-Ok 'SSH limited to LocalSubnet + Tailscale CGNAT'

}

# ------------------------------------------------------------------ 4. Power
Write-Step '4. Power / headless survival'
powercfg /change standby-timeout-ac 0
powercfg /change hibernate-timeout-ac 0
powercfg /change disk-timeout-ac 0
powercfg /change monitor-timeout-ac 0
powercfg /hibernate off
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' `
    -Name HiberbootEnabled -Value 0 -Type DWord
Write-Ok 'sleep/hibernate/fast-startup disabled'

foreach ($a in (Get-NetAdapter -Physical)) {
    try {
        $pm = Get-NetAdapterPowerManagement -Name $a.Name
        $pm.AllowComputerToTurnOffDevice = 'Disabled'
        Set-NetAdapterPowerManagement -InputObject $pm
        Write-Ok "$($a.Name): power-down disabled"
    } catch { Write-Warning "$($a.Name): $($_.Exception.Message)" }
}

# The one setting that cannot be fixed remotely: if the box is off, SSH can't
# turn it on. Lenovo exposes BIOS via WMI, so on ThinkCentre hardware this is
# scriptable instead of a trip to the client's office.
# NB: these are INSTANCE methods - Invoke-CimMethod against the class name
# fails with "invalid method parameter".
$lenovoSet = Get-CimInstance -Namespace root\wmi -ClassName Lenovo_SetBiosSetting -ErrorAction SilentlyContinue
if (-not $lenovoSet) {
    Write-Warning 'No Lenovo WMI BIOS interface: set "After Power Loss / Restore on AC Power Loss" to Power On in BIOS by hand.'
} else {
    $pwState = (Get-CimInstance -Namespace root\wmi -ClassName Lenovo_BiosPasswordSettings).PasswordState
    if ($pwState -ne 0) {
        Write-Warning "BIOS password is set (state $pwState) - set 'After Power Loss' to Power On by hand."
    } else {
        # After Power Loss  -> the box comes back by itself after a power cut.
        # Virtualization    -> WSL2, and therefore Docker, refuse to start
        #                      without it; Lenovo ships it Disabled.
        # Both only take effect after a reboot, so they are set together here
        # and one reboot at the end of provisioning covers both.
        $biosWanted = @(
            'After Power Loss,Power On'
            'Intel(R) Virtualization Technology,Enabled'
        )
        $changed = $false
        foreach ($setting in $biosWanted) {
            $name = $setting.Split(',')[0]
            $r = Invoke-CimMethod -InputObject $lenovoSet -MethodName SetBiosSetting `
                    -Arguments @{ parameter = $setting }
            if ($r.return -eq 'Success') { $changed = $true }
            else { Write-Warning "BIOS '$name' failed ($($r.return)) - set it by hand." }
        }
        if ($changed) {
            $save = Get-CimInstance -Namespace root\wmi -ClassName Lenovo_SaveBiosSettings
            $null = Invoke-CimMethod -InputObject $save -MethodName SaveBiosSettings -Arguments @{ parameter = '' }
            foreach ($setting in $biosWanted) {
                $name = $setting.Split(',')[0]
                $now  = (Get-CimInstance -Namespace root\wmi -ClassName Lenovo_BiosSetting |
                            Where-Object { $_.CurrentSetting -like "$name*" }).CurrentSetting
                if ($now) { Write-Ok "BIOS: $($now.Split(';')[0])  (active after reboot)" }
            }
        }
    }
}

# WSL2 features, enabled here rather than in step 11 so that the single reboot
# at the end of provisioning activates VT-x and these together. Enabling them
# during the Docker install would need a second reboot before Docker works.
if (-not $SkipToolchain) {
    foreach ($feat in 'Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform') {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $feat -ErrorAction SilentlyContinue
        if (-not $f) { Write-Warning "feature $feat not available"; continue }
        if ($f.State -eq 'Enabled') { Write-Skip "$feat already enabled"; continue }
        Enable-WindowsOptionalFeature -Online -FeatureName $feat -NoRestart -WarningAction SilentlyContinue | Out-Null
        Write-Ok "$feat enabled (active after reboot)"
    }
}

# ------------------------------------------------------------- 5. Screen lock
Write-Step '5. Screen lock (agents need a live desktop)'
foreach ($kv in @{ ScreenSaveActive='0'; ScreenSaverIsSecure='0'; ScreenSaveTimeOut='0' }.GetEnumerator()) {
    Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name $kv.Key -Value $kv.Value -Type String
}
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name InactivityTimeoutSecs -Value 0 -Type DWord
Write-Ok 'screensaver + inactivity lock off'

# ------------------------------------------------------------- 6. Windows Update
Write-Step '6. Windows Update (Action1 owns the schedule)'
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
New-Item -Path $au -Force | Out-Null
Set-ItemProperty $au -Name NoAutoRebootWithLoggedOnUsers -Value 1 -Type DWord
Set-ItemProperty $au -Name AUOptions -Value 3 -Type DWord
Write-Ok 'no surprise reboots; download + notify only'

# ----------------------------------------------------------- 7. Local accounts
Write-Step '7. Local accounts'
# Group membership by SID - "Administrators"/"Users" are localised and
# Add-LocalGroupMember -Group 'Administrators' throws on a non-English box.
$adminGroup = (Get-LocalGroup | Where-Object { $_.SID -eq $SID_ADMINS }).Name
$usersGroup = (Get-LocalGroup | Where-Object { $_.SID -eq $SID_USERS  }).Name

function New-ServiceAccount {
    param([string]$Name, [SecureString]$Password, [string]$Group, [string]$Desc)

    if (-not (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue)) {
        if (-not $Password) { throw "Account '$Name' does not exist and no password was supplied." }
        New-LocalUser -Name $Name -Password $Password -Description $Desc `
                      -PasswordNeverExpires -AccountNeverExpires | Out-Null
        Write-Ok "created $Name"
    } else {
        Write-Skip "$Name already exists"
    }
    if (-not (Get-LocalGroupMember -Group $Group -Member $Name -ErrorAction SilentlyContinue)) {
        Add-LocalGroupMember -Group $Group -Member $Name
        Write-Ok "$Name -> $Group"
    } else {
        Write-Skip "$Name already in $Group"
    }
}

# Neither password needs to come from a human. bsadmin's is shown once at the
# end for the password manager; bsagent's is consumed by the auto-logon LSA
# secret and then discarded - nobody ever types it, and an admin can reset it.
$script:ShowAdminPassword = $null
if (-not $AdminPassword -and -not $script:Admin.IsDomain -and -not (Get-LocalUser -Name $AdminUser -ErrorAction SilentlyContinue)) {
    $script:ShowAdminPassword = New-StrongPassword
    $AdminPassword = ConvertTo-SecureString $script:ShowAdminPassword -AsPlainText -Force
    # Shown here as well as in the DONE banner: step 9 restarts sshd, which can
    # drop the very SSH session running this script, and the password exists
    # nowhere else.
    Write-Host "`n  >>> $AdminUser password (SAVE NOW): $($script:ShowAdminPassword)`n" -ForegroundColor Yellow
}
if (-not $SkipAutoLogon) {
    if ($script:SingleAccount) {
        # One account for everything: the auto-logon account IS $AdminUser, so
        # its password is yours and lives in your password manager. Never rotate
        # it - that would invalidate the copy you hold. Auto-logon needs the
        # plaintext, so on a box where $AdminUser already exists (named at OOBE)
        # you have to supply it with -AdminPassword.
        $AutoLogonPassword = $AdminPassword
    } elseif (-not $AutoLogonPassword) {
        # Separate agent account: nobody ever types this password, it only feeds
        # the auto-logon LSA secret, so rotating it every run costs nothing and
        # makes re-runs idempotent. Without this a second run finds the account
        # present, leaves $AutoLogonPassword null, and step 10 dies on it.
        $AutoLogonPassword = ConvertTo-SecureString (New-StrongPassword) -AsPlainText -Force
        if (Get-LocalUser -Name $AutoLogonUser -ErrorAction SilentlyContinue) {
            Set-LocalUser -Name $AutoLogonUser -Password $AutoLogonPassword
            Write-Ok "$AutoLogonUser password rotated"
        }
    }
}

if ($script:Admin.IsDomain) {
    # Never create or modify a directory account; just confirm it can administer this PC.
    $want  = "$($script:Admin.Domain)\$($script:Admin.Name)"
    $isAdm = Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -ieq $want }
    if ($isAdm) { Write-Skip "$AdminUser is a domain account and a local administrator" }
    else { Write-Warning "$AdminUser is a domain account but not in the local Administrators group - several steps need admin rights." }
} else {
    New-ServiceAccount -Name $AdminUser -Password $AdminPassword -Group $adminGroup `
                       -Desc 'Bluesky remote admin (SSH)'
}

# Guest was found enabled on the prototype - not the Windows default, and not
# something that belongs on a box in someone else's office. Matched by RID,
# since the account name is localised.
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
if ($guest -and $guest.Enabled) {
    Disable-LocalUser -SID $guest.SID
    Write-Ok "disabled built-in guest account ($($guest.Name))"
} else {
    Write-Skip 'guest account already disabled'
}

if ($script:SingleAccount) {
    Write-Skip "single-account mode: agents run as $AdminUser, no separate agent account"
} elseif (-not $SkipAutoLogon) {
    # Two-account mode only. Deliberately NOT an admin - this account has a
    # stored credential on a machine sitting in someone else's office.
    New-ServiceAccount -Name $AutoLogonUser -Password $AutoLogonPassword -Group $usersGroup `
                       -Desc 'GUI agent runner (auto-logon, non-admin)'
}

# --- bootstrap account ------------------------------------------------------
# On a fresh box the account running this script is whatever OOBE created. It
# is the bootstrap, and it should go once $AdminUser is proven to work. This
# only ever REPORTS: removing an admin account automatically, before anyone has
# confirmed the replacement, is how you brick a machine in a client's office.
$builtinRids = @('-500', '-501', '-503', '-504')   # Administrator, Guest, DefaultAccount, WDAG
$extraAdmins = Get-LocalGroupMember -Group $adminGroup |
    Where-Object { $_.ObjectClass -eq 'User' } |
    Where-Object { ($_.Name -split '\\')[-1] -ne $script:Admin.Name } |
    Where-Object { $sid = $_.SID.Value; -not ($builtinRids | Where-Object { $sid.EndsWith($_) }) }

foreach ($a in $extraAdmins) {
    Write-Host "  [!] extra admin account: $($a.Name)" -ForegroundColor Yellow
}
if ($extraAdmins) {
    Write-Warning ("Verify 'ssh {0}@{1}' works from another machine, then re-run with " +
                   "-DisableBootstrapAccount <name> to disable these." -f $AdminUser, $NodeHostname)
}

if ($DisableBootstrapAccount) {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name -replace '.*\\'
    if ($DisableBootstrapAccount -eq $me) {
        Write-Warning "Refusing to disable '$DisableBootstrapAccount' - it is the account running this script. Run this over SSH as $AdminUser instead."
    } elseif ($DisableBootstrapAccount -eq $AdminUser) {
        Write-Warning "Refusing to disable '$AdminUser' - that is the admin account you SSH in with."
    } else {
        $u = Get-LocalUser -Name $DisableBootstrapAccount -ErrorAction SilentlyContinue
        if (-not $u) { Write-Skip "$DisableBootstrapAccount does not exist" }
        elseif (-not $u.Enabled) { Write-Skip "$DisableBootstrapAccount already disabled" }
        else {
            Disable-LocalUser -Name $DisableBootstrapAccount
            Write-Ok "disabled bootstrap account $DisableBootstrapAccount (not deleted - profile kept)"
        }
    }
}

if ($SkipTailscale) {
    Write-Step '7b. Tailscale'
    Write-Skip 'skipped (-SkipTailscale)'
} else {
# -------------------------------------------------------------- 7b. Tailscale
Write-Step '7b. Tailscale'
$ts = 'C:\Program Files\Tailscale\tailscale.exe'
if (-not (Test-Path $ts)) {
    winget install --id tailscale.tailscale --source winget --silent `
        --accept-package-agreements --accept-source-agreements | Out-Null
    Write-Ok 'installed'
} else { Write-Skip 'already installed' }

# Layered, because `tailscale status --json` is not reliably readable by every
# account: the LocalAPI is access-controlled, and a tag-owned node has no owning
# user. `tailscale ip -4` is the cheapest honest signal. Never swallow the error
# silently - an empty catch here previously turned "cannot read state" into
# "not connected", which aborted the whole run on a box that was perfectly fine.
$alreadyUp = $false
$tsDiag    = ''

try {
    $ip = (Invoke-Native { & $ts ip -4 }).Out.Trim()
    if ($ip -match '(?m)^100\.') { $alreadyUp = $true } else { $tsDiag = $ip }
} catch { $tsDiag = $_.Exception.Message }

if (-not $alreadyUp) {
    try {
        $st = (Invoke-Native { & $ts status --json }).Out | ConvertFrom-Json
        $alreadyUp = ($st.BackendState -eq 'Running')
        if (-not $alreadyUp) { $tsDiag = "BackendState=$($st.BackendState)" }
    } catch { $tsDiag = ("$tsDiag | $($_.Exception.Message)").Trim(' |') }
}

$tsSvcUp = (Get-Service Tailscale -ErrorAction SilentlyContinue).Status -eq 'Running'

if ($alreadyUp -and -not $TailscaleAuthKey) {
    Write-Skip "already on the tailnet - leaving alone"
} elseif (-not $TailscaleAuthKey -and $tsSvcUp) {
    # Service is up but we could not read state. Re-running `tailscale up`
    # without an auth key would only break a working connection, so don't.
    Write-Warning "Tailscale service is running but state was unreadable from this account ($tsDiag). Leaving the connection alone."
} elseif (-not $TailscaleAuthKey) {
    throw "Tailscale is not connected and no -TailscaleAuthKey was supplied. ($tsDiag)"
} else {
    # --unattended is essential: without it the tunnel drops when no user is
    # logged on, which is exactly this machine's normal state.
    # No --advertise-routes: never expose the client's LAN to our tailnet.
    #
    # CRITICAL: --unattended binds Tailscale's LocalAPI to WHICHEVER ACCOUNT RUNS
    # IT. Every other account then gets
    #   401 Unauthorized: Tailscale running in server mode ("<owner>")
    # On a fresh box the account running this script is the OOBE/bootstrap one,
    # which gets disabled later - and if the server-mode owner is deleted,
    # Tailscale's own workaround is wiping ProgramData\Tailscale and re-enrolling
    # the node. So bind it to $AdminUser, the account that persists.
    $tsArgs = "up --unattended --authkey=$TailscaleAuthKey " +
              "--advertise-tags=$TailscaleTag --hostname=$NodeHostname"
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name -replace '.*\\'

    if ($me -eq $script:Admin.Name) {
        $tsUpRun = Invoke-Native { & $ts up --unattended --authkey=$TailscaleAuthKey `
                        --advertise-tags=$TailscaleTag --hostname=$NodeHostname }
        $out = $tsUpRun.Out
        if ($tsUpRun.Code -ne 0) {
            if ($out -match 'server mode \("([^"]+)"\)') {
                # `up` does not transfer server mode, it is refused outright.
                throw ("Tailscale server mode is owned by '$($Matches[1])', not $AdminUser, " +
                       "and 'up' cannot take it over. Clear the state and re-enrol as ${AdminUser}: " +
                       "Stop-Service Tailscale; " +
                       "Remove-Item 'C:\ProgramData\Tailscale\server-state.conf'; " +
                       "Start-Service Tailscale; then re-run this script as $AdminUser. " +
                       "Do it over the LAN, not over Tailscale - the tunnel drops.")
            }
            throw "tailscale up failed ($($tsUpRun.Code)): $out"
        }
        Write-Ok "up as $NodeHostname ($TailscaleTag), server mode owned by $AdminUser"
    } elseif ($AdminPassword) {
        $rc = Invoke-AsUser -User $AdminUser -Password $AdminPassword `
                            -Command "& '$ts' $tsArgs" -RunLevel Highest
        Start-Sleep -Seconds 5
        $ip = (Invoke-Native { & $ts ip -4 }).Out.Trim()
        if ($ip -match '(?m)^100\.' -or $rc -eq 0) {
            Write-Ok "up as $NodeHostname ($TailscaleTag), server mode owned by $AdminUser"
        } else {
            throw "tailscale up as $AdminUser failed (task result $rc): $ip"
        }
    } else {
        # No password for $AdminUser (it already existed, so none was generated).
        # Bringing Tailscale up as the current account would bind server mode to
        # the wrong user, so refuse rather than create that trap silently.
        throw ("Cannot bring Tailscale up as $AdminUser - no password available " +
               "(the account already exists). Run 'tailscale up --unattended' " +
               "from a $AdminUser session, or pass -AdminPassword.")
    }
}

}

if ($SkipSsh) {
    Write-Step '8-9. SSH key auth / sshd_config'
    Write-Skip 'skipped (-SkipSsh)'
} else {
# ----------------------------------------------------------- 8. SSH key auth
Write-Step '8. SSH key auth'
# Admin accounts do NOT read ~/.ssh/authorized_keys. sshd reads this file
# instead, and silently refuses it if anyone but SYSTEM/Administrators can
# write it - the symptom is a bare "Permission denied (publickey)".
$akf = 'C:\ProgramData\ssh\administrators_authorized_keys'

# Authoritative rewrite, not append: removing someone from the config must
# actually revoke them on the next run, otherwise a departed colleague's key
# lingers on every box forever.
$desired = $SshPublicKeys | ForEach-Object { $_.Trim() } | Where-Object { $_ }
$existing = if (Test-Path $akf) { @(Get-Content $akf | Where-Object { $_.Trim() }) } else { @() }

$removed = @($existing | Where-Object { $_ -notin $desired })
Write-Utf8NoBom -Path $akf -Lines $desired

foreach ($k in $desired) { Write-Ok "authorised: $(($k -split ' ')[-1])" }
foreach ($k in $removed) { Write-Host "  [!] REVOKED: $(($k -split ' ')[-1])" -ForegroundColor Yellow }

$acl = Get-Acl $akf
$acl.SetAccessRuleProtection($true, $false)     # break inheritance, drop inherited
foreach ($r in @($acl.Access)) { $acl.RemoveAccessRule($r) | Out-Null }
foreach ($sid in @($SID_SYSTEM, $SID_ADMINS)) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $sid, 'FullControl', 'None', 'None', 'Allow')))
}
$acl.SetOwner($SID_ADMINS)
Set-Acl -Path $akf -AclObject $acl
Write-Ok 'ACL locked to SYSTEM + Administrators'

# ------------------------------------------------------------ 9. Harden sshd
Write-Step '9. sshd_config'
$cfg = 'C:\ProgramData\ssh\sshd_config'
Copy-Item $cfg "$cfg.bak" -Force
Set-SshdDirective -Path $cfg -Key 'PubkeyAuthentication' -Value 'yes'
if (-not $KeepPasswordAuth) {
    Set-SshdDirective -Path $cfg -Key 'PasswordAuthentication' -Value 'no'
    # Not optional: with only PasswordAuthentication=no, Windows OpenSSH still
    # advertises keyboard-interactive, which can carry a password. Verified -
    # the refusal string goes from "(publickey,keyboard-interactive)" to
    # "(publickey)" only once this is also set.
    Set-SshdDirective -Path $cfg -Key 'KbdInteractiveAuthentication' -Value 'no'
    Write-Ok 'password + keyboard-interactive auth disabled'
} else {
    Write-Skip 'password auth left enabled (-KeepPasswordAuth)'
}
& "$env:SystemRoot\System32\OpenSSH\sshd.exe" -t
if ($LASTEXITCODE -ne 0) {
    Copy-Item "$cfg.bak" $cfg -Force
    throw 'sshd_config failed validation - reverted'
}
Restart-Service sshd
Write-Ok 'config valid, sshd restarted'

}

# ------------------------------------------------------------- 10. Auto-logon
Write-Step '10. Auto-logon'
if ($SkipAutoLogon -or -not $AutoLogonUser) {
    Write-Skip 'skipped'
} elseif (-not $AutoLogonPassword) {
    if ($script:SingleAccount) {
        Write-Warning ("Auto-logon not configured: it needs $AdminUser's plaintext password and " +
                       "the account already exists, so none was generated. Re-run with " +
                       "-AdminPassword (Read-Host -AsSecureString) to set it up.")
    } else {
        Write-Warning "No password for $AutoLogonUser - auto-logon not configured."
    }
} else {
    # Sysinternals Autologon stores the password as an LSA secret. The raw
    # registry method (DefaultPassword) writes it in CLEARTEXT, readable by
    # any local user - unacceptable on a box sitting in a client's office.
    $al = Join-Path $env:TEMP 'Autologon64.exe'
    if (-not (Test-Path $al)) {
        Invoke-WebRequest -Uri 'https://live.sysinternals.com/Autologon64.exe' `
            -OutFile $al -UseBasicParsing
    }
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($AutoLogonPassword))
    & $al /accepteula $script:AutoLogon.Name $script:AutoLogon.Domain $plain | Out-Null
    $plain = $null
    Write-Ok "auto-logon as $AutoLogonUser (LSA secret)"
}

# ----------------------------------------------------------- 11. Toolchain
Write-Step '11. Agent toolchain'
if ($SkipToolchain) {
    Write-Skip 'skipped'
} else {

    function Install-WingetPkg {
        param([string]$Id, [string]$Label)
        # winget is a per-user App Installer alias: it can be missing for an account
        # that has never logged on, or in a stripped session. Skip, do not abort.
        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
            Write-Warning "winget not available for $env:USERNAME - $Label not installed."
            return $false
        }
        if (winget list --id $Id --exact --accept-source-agreements 2>$null | Select-String -SimpleMatch $Id) {
            Write-Skip "$Label already installed"; return $true
        }
        winget install --id $Id --source winget --silent --scope machine `
            --accept-package-agreements --accept-source-agreements | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Ok "$Label installed"; return $true }
        # Not every package supports --scope machine; retry without it.
        winget install --id $Id --source winget --silent `
            --accept-package-agreements --accept-source-agreements | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Ok "$Label installed (user scope)"; return $true }
        Write-Warning "$Label install failed (exit $LASTEXITCODE)"; return $false
    }

    # --- shared npm prefix -------------------------------------------------
    # npm -g defaults to %APPDATA%\npm, which is PER USER. Globals installed as
    # $AdminUser would be invisible to $AutoLogonUser, which is the account that
    # actually runs the agents. Point npm at a machine-wide prefix on the system
    # PATH so both accounts see the same binaries.
    $npmPrefix = 'C:\npm-global'
    New-Item -ItemType Directory -Path $npmPrefix -Force | Out-Null
    [Environment]::SetEnvironmentVariable('NPM_CONFIG_PREFIX', $npmPrefix, 'Machine')
    $env:NPM_CONFIG_PREFIX = $npmPrefix

    $sysPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ($sysPath -notlike "*$npmPrefix*") {
        [Environment]::SetEnvironmentVariable('Path', "$sysPath;$npmPrefix", 'Machine')
    }
    $env:Path = "$env:Path;$npmPrefix"
    Write-Ok "npm global prefix -> $npmPrefix (machine-wide)"

    # --- python + uv -------------------------------------------------------
    Install-WingetPkg -Id 'Python.Python.3.13' -Label 'Python 3.13' | Out-Null
    Install-WingetPkg -Id 'astral-sh.uv'       -Label 'uv'          | Out-Null

    # --- browser -----------------------------------------------------------
    # For GUI/browser agents (e.g. Claude in Chrome). Machine-wide so the
    # auto-logon account finds it.
    Install-WingetPkg -Id 'Google.Chrome' -Label 'Google Chrome' | Out-Null

    # --- node --------------------------------------------------------------
    # Machine-wide Node, NOT nvm-windows. nvm is a per-user tool and this box's
    # whole point is that a *different* account ($AutoLogonUser) runs the code.
    # Observed across two machines: it installs to %LOCALAPPDATA%\nvm or to
    # "%LOCALAPPDATA%\Author Software\nvm", sets NVM_HOME at Machine scope or at
    # User scope, and puts the active-version symlink somewhere that may or may
    # not be outside a user profile. Even when it works, $AutoLogonUser only
    # sees Node through that symlink. Not worth the fragility for a box running
    # one fixed agent stack.
    # If you ever genuinely need version switching, install nvm by hand for the
    # account that needs it - it will shadow this install for that user only.
    Install-WingetPkg -Id 'OpenJS.NodeJS.LTS' -Label 'Node.js LTS' | Out-Null

    $nodeDir = "$env:ProgramFiles\nodejs"
    if (Test-Path (Join-Path $nodeDir 'node.exe')) {
        $sysPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        if ($sysPath -notlike "*$nodeDir*") {
            [Environment]::SetEnvironmentVariable('Path', "$sysPath;$nodeDir", 'Machine')
            Write-Ok "added $nodeDir to system PATH"
        }
        $env:Path = "$nodeDir;$env:Path"
        Write-Ok "node $((& (Join-Path $nodeDir 'node.exe') --version).Trim()) at $nodeDir"
    } else {
        Write-Warning "Node not found at $nodeDir after install - opencode/codex will be skipped."
    }

    # --- docker ------------------------------------------------------------
    # Needs VT-x in firmware (set in step 4 on Lenovo) plus the WSL2 features,
    # and does not actually run until after a reboot.
    # NB: Win32_Processor.VirtualizationFirmwareEnabled reports the GUEST view and
    # goes False once Windows is running under its own hypervisor - i.e. exactly
    # when virtualization IS working. HypervisorPresent is the honest signal.
    $virtOk = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent -or
              (Get-CimInstance Win32_Processor).VirtualizationFirmwareEnabled
    if (-not $virtOk) {
        Write-Warning 'Virtualization not active (reboot pending?) - Docker will not start until it is.'
    }
    $null = Invoke-Native { wsl --install --no-distribution }
    Install-WingetPkg -Id 'Docker.DockerDesktop' -Label 'Docker Desktop' | Out-Null

    # Lets a non-admin talk to the daemon. NB: this is effectively host admin -
    # `docker run -v C:\:/host --privileged` owns the box. Accepted knowingly:
    # the security boundary here is the machine, not the account.
    $dockerGroup = Get-LocalGroup -Name 'docker-users' -ErrorAction SilentlyContinue
    if ($script:SingleAccount) {
        Write-Skip "$AdminUser is an admin - docker-users membership not needed"
    } elseif ($dockerGroup -and $AutoLogonUser) {
        if (-not (Get-LocalGroupMember -Group $dockerGroup.Name -Member $AutoLogonUser -ErrorAction SilentlyContinue)) {
            Add-LocalGroupMember -Group $dockerGroup.Name -Member $AutoLogonUser
            Write-Ok "$AutoLogonUser -> docker-users"
        } else { Write-Skip "$AutoLogonUser already in docker-users" }
    }

    # --- agent CLIs --------------------------------------------------------
    # Claude Code via the NATIVE installer, per account, not winget.
    # The native install lives in %USERPROFILE%\.local and auto-updates in the
    # background precisely because that account owns the directory. winget would
    # be machine-wide but never auto-updates, and `winget upgrade` needs admin -
    # which $AutoLogonUser deliberately does not have.
    # So: install it once per account, in that account's own context.
    $claudeInstall = 'irm https://claude.ai/install.ps1 | iex'

    # ...for the account running this script
    $claudeBin = "$env:USERPROFILE\.local\bin"
    $claudeExe = Join-Path $claudeBin 'claude.exe'
    if (Test-Path $claudeExe) {
        Write-Skip "Claude Code already present for $env:USERNAME"
    } else {
        powershell.exe -NoProfile -Command $claudeInstall | Out-Null
        Write-Ok "Claude Code installed for $env:USERNAME (auto-updating)"
    }

    # The native installer only adds itself to the current account's USER PATH.
    # Windows OpenSSH sessions do not reliably inherit User PATH (it is read at
    # logon, and an ssh session is not always a full logon in the way the
    # installer expects) - symptom is "'claude' is not recognized" right after a
    # run that reported success. Register it on the MACHINE PATH too so every
    # new session, SSH included, sees it regardless of that quirk.
    if (Test-Path $claudeExe) {
        $sysPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        if ($sysPath -notlike "*$claudeBin*") {
            [Environment]::SetEnvironmentVariable('Path', "$sysPath;$claudeBin", 'Machine')
            Write-Ok "added $claudeBin to system PATH"
        }
        $env:Path = "$claudeBin;$env:Path"
    }

    # ...and for the agent account, via a one-shot scheduled task, since a
    # per-user install has to run as that user to land in the right profile.
    # In single-account mode there is nothing more to do - the install above was
    # for the same account the agents run as. The scheduled-task shim below only
    # exists for the two-account split, and is the main reason that split was not
    # worth keeping: it is fiddly and fails in ways that are hard to diagnose.
    if ($script:SingleAccount) {
        Write-Skip "agents run as $AdminUser - no second install needed"
    } elseif ($AutoLogonUser -and $AutoLogonPassword -and -not $SkipAutoLogon) {
        try {
            $rc = Invoke-AsUser -User $AutoLogonUser -Password $AutoLogonPassword `
                                -Command $claudeInstall
            $agentClaude = "C:\Users\$AutoLogonUser\.local\bin\claude.exe"
            if (Test-Path $agentClaude) { Write-Ok "Claude Code installed for $AutoLogonUser (auto-updating)" }
            else { Write-Warning "Claude Code install for $AutoLogonUser did not complete (task result $rc) - run it from that session." }
        } catch {
            Write-Warning "Could not install Claude Code as ${AutoLogonUser}: $($_.Exception.Message)"
        }
    }

    # Fleet boxes track the stable channel: roughly a week behind, skipping
    # releases with major regressions. On twenty machines in client offices you
    # do not want a bad release landing everywhere the day it ships.
    # NB: C:\Program Files\ClaudeCode, NOT C:\ProgramData\ClaudeCode - the
    # ProgramData path is legacy and Claude Code does not read it.
    $managedDir = "$env:ProgramFiles\ClaudeCode"
    New-Item -ItemType Directory -Path $managedDir -Force | Out-Null
    Write-Utf8NoBom -Path (Join-Path $managedDir 'managed-settings.json') `
        -Lines (@{ autoUpdatesChannel = 'stable' } | ConvertTo-Json)
    Write-Ok 'Claude Code pinned to the stable release channel'

    # Under Set-StrictMode, (Get-Command ...).Source on a null result throws
    # "cannot find property 'Source'" rather than returning $null - which is
    # what aborted the first run of this step.
    $npm = $null
    foreach ($cand in @("$env:ProgramFiles\nodejs\npm.cmd")) {
        if ($cand -and (Test-Path $cand)) { $npm = $cand; break }
    }
    if (-not $npm) {
        $cmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
        if ($cmd) { $npm = $cmd.Source }
    }
    if (-not $npm) {
        Write-Warning 'npm not found - skipping opencode and codex.'
    } else {
        foreach ($pkg in @(
            @{ Id = 'opencode-ai';    Label = 'opencode' },
            @{ Id = '@openai/codex';  Label = 'codex'    }
        )) {
            $r = Invoke-Native { & $npm install -g $pkg.Id }
            if ($r.Code -eq 0) { Write-Ok "$($pkg.Label) installed" }
            else { Write-Warning "$($pkg.Label) install failed (exit $($r.Code)): $(($r.Out -split "`n" | Select-Object -Last 3) -join ' | ')" }
        }
    }
}

# ---------------------------------------------------- 12. BlueSky daemon (CLI)
Write-Step '12. BlueSky local-harness daemon'
# The standalone CLI daemon is supported on Windows (daemon/README.md in the
# front repo): bluesky-daemon.cjs run by node, kept alive by a Task Scheduler
# task `BlueSkyDaemon` that runs at boot as the user. `bluesky service install`
# would do the same but asks for the password at a hidden prompt, so this step
# registers the identical task itself with the password it already has.
if ($SkipBlueSky) {
    Write-Skip 'skipped (-SkipBlueSky)'
} else {
    $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
    if (-not (Test-Path $node)) {
        $nc = Get-Command node.exe -ErrorAction SilentlyContinue
        $node = if ($nc) { $nc.Source } else { $null }
    }
    if (-not $node) {
        Write-Warning 'Node.js not found (toolchain skipped?). The BlueSky daemon needs Node >= 20 - skipping.'
    } else {
        $bsDir = Join-Path $env:USERPROFILE 'bluesky'
        $bsJs  = Join-Path $bsDir 'bluesky-daemon.cjs'
        New-Item -ItemType Directory -Path $bsDir -Force | Out-Null

        # --- download + verify ----------------------------------------------
        if (Test-Path $bsJs) {
            Write-Skip 'bluesky-daemon.cjs already present (the daemon updates itself)'
        } else {
            $rel = 'https://github.com/BlueSky-Agent-AI/blueskyagent-releases/releases/latest/download'
            $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -Uri "$rel/bluesky-daemon.cjs" -OutFile "$bsJs.part" -UseBasicParsing
            Invoke-WebRequest -Uri "$rel/bluesky-daemon.cjs.sha256" -OutFile "$bsJs.sha256" -UseBasicParsing
            $want = ((Get-Content "$bsJs.sha256" -Raw).Trim() -split '\s+')[0]
            Remove-Item "$bsJs.sha256" -Force
            if ((Get-FileHash "$bsJs.part" -Algorithm SHA256).Hash -ne $want) {
                Remove-Item "$bsJs.part" -Force
                throw 'bluesky-daemon.cjs checksum mismatch - not installed.'
            }
            Move-Item "$bsJs.part" $bsJs -Force
            Write-Ok 'bluesky-daemon.cjs downloaded (checksum verified)'
        }

        # `bluesky` on PATH in every session: a .cmd shim in the same folder.
        Set-Content -Path (Join-Path $bsDir 'bluesky.cmd') -Encoding ASCII `
            -Value ('@echo off', ('"{0}" "%~dp0bluesky-daemon.cjs" %*' -f $node))
        $sysPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        if ($sysPath -notlike "*$bsDir*") {
            [Environment]::SetEnvironmentVariable('Path', "$sysPath;$bsDir", 'Machine')
            Write-Ok "added $bsDir to system PATH (command: bluesky)"
        }

        # --- login + what to expose -----------------------------------------
        if ($BlueSkyApiKey) {
            $r = Invoke-Native { & $node $bsJs login --token $BlueSkyApiKey }
            if ($r.Code -ne 0) { Write-Warning "bluesky login --token failed (exit $($r.Code)): $($r.Out.Trim()) - check the key." }
            else { Write-Ok 'logged in with the API key' }
        } else {
            Write-Warning 'No -BlueSkyApiKey: the daemon will wait in no_auth until you run: bluesky login'
        }
        $r = Invoke-Native { & $node $bsJs harness expose --all }
        if ($r.Code -eq 0) { Write-Ok 'harness expose --all' }
        else { Write-Warning "bluesky harness expose --all failed (exit $($r.Code)): $($r.Out.Trim())" }

        # --- the BlueSkyDaemon task (mirrors windowsTaskXml in daemon/cli/service.ts)
        if (-not $AdminPassword) {
            Write-Warning ("No password for $AdminUser, so the BlueSkyDaemon task was not registered. " +
                           "From an Administrator PowerShell run: bluesky service install")
        } else {
            $esc = { param($v) [Security.SecurityElement]::Escape($v) }
            $xml = @(
                '<?xml version="1.0"?>'
                '<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
                '  <RegistrationInfo><Description>BlueSky local-harness daemon</Description></RegistrationInfo>'
                '  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>'
                '  <Principals><Principal id="Author"><LogonType>Password</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>'
                '  <Settings>'
                '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>'
                '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>'
                '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>'
                '    <AllowHardTerminate>true</AllowHardTerminate>'
                '    <StartWhenAvailable>true</StartWhenAvailable>'
                '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>'
                '    <AllowStartOnDemand>true</AllowStartOnDemand>'
                '    <Enabled>true</Enabled>'
                '    <Hidden>true</Hidden>'
                '    <RunOnlyIfIdle>false</RunOnlyIfIdle>'
                '    <WakeToRun>false</WakeToRun>'
                '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>'
                '    <Priority>7</Priority>'
                '    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>'
                '  </Settings>'
                '  <Actions Context="Author"><Exec>'
                ('    <Command>{0}</Command>' -f (& $esc $node))
                ('    <Arguments>"{0}" start</Arguments>' -f (& $esc $bsJs))
                ('    <WorkingDirectory>{0}</WorkingDirectory>' -f (& $esc $bsDir))
                '  </Exec></Actions>'
                '</Task>'
            ) -join "`n"
            $null = [xml]$xml   # well-formed or throw here, before touching Task Scheduler
            Register-ScheduledTask -TaskName 'BlueSkyDaemon' -Xml $xml -User $AdminUser `
                -Password (ConvertFrom-Secure $AdminPassword) -Force | Out-Null
            Start-ScheduledTask -TaskName 'BlueSkyDaemon'
            Write-Ok "BlueSkyDaemon task registered (runs at boot as $AdminUser) and started"
            Start-Sleep -Seconds 15
            (Invoke-Native { & $node $bsJs status }).Out.Trim() -split "`n" |
                ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }
        }
    }
}

Write-Step 'DONE'

if ($script:ShowAdminPassword) {
    Write-Host "`n  +--------------------------------------------------------------+" -ForegroundColor Yellow
    Write-Host "  |  SAVE THIS NOW - it is not stored anywhere and not shown again |" -ForegroundColor Yellow
    Write-Host "  +--------------------------------------------------------------+" -ForegroundColor Yellow
    Write-Host "     $AdminUser @ $NodeHostname" -ForegroundColor Yellow
    Write-Host "     $($script:ShowAdminPassword)`n" -ForegroundColor White
    Write-Host "  Needed only to log in via Action1 remote desktop when SSH is" -ForegroundColor DarkGray
    Write-Host "  unreachable. SSH itself is key-only.`n" -ForegroundColor DarkGray
}

if (-not $SkipBlueSky) {
    Write-Host "`nBlueSky daemon: run 'bluesky status' / 'bluesky doctor' in a new shell. In the web app," -ForegroundColor Yellow
    Write-Host "make the computer and its harnesses public to use them with company agents.`n" -ForegroundColor Yellow
}

if (-not $SkipSsh) { Write-Host @"

Verify from your laptop:
    ssh $AdminUser@$NodeHostname

Still manual:
  * Tailscale admin: confirm key expiry is disabled for $TailscaleTag
  * Action1 console: confirm this endpoint checks in
"@ -ForegroundColor Yellow }
