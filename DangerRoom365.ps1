#Requires -Version 7.0
<#
.SYNOPSIS
    DangerRoom365 :: Tactical Threat Simulator for Microsoft 365 / Entra ID

.DESCRIPTION
    A native PowerShell 7 + WPF adversary-emulation console that executes five
    realistic, MITRE ATT&CK-mapped attack scenarios against an ISOLATED,
    admin-owned Microsoft 365 test tenant in order to generate authentic
    Defender XDR / Unified Audit Log / Microsoft Graph telemetry for
    detection-engineering and incident-response training.

    Every object this script creates is tagged with $Global:LabPrefix
    ("DANGERROOM_") so it can be identified and fully removed with the
    built-in Purge routine. Nothing here downloads external binaries,
    touches the host OS/kernel, or compiles inline C#: it is 100%
    PowerShell + Microsoft Graph REST calls (Invoke-MgGraphRequest) +
    ExchangeOnlineManagement cmdlets.

    *** LAB / TRAINING TOOL ONLY ***
    Run this exclusively against a tenant you own and are explicitly
    authorized to test - e.g. a Microsoft 365 E5 developer/test tenant.
    Do not point this at a production tenant or any tenant you do not
    administer. The in-app "isolation acknowledgement" checkbox must be
    checked before any mission can run.

.NOTES
    Author        : DangerRoom365 project
    Version       : 1.0.2 (see README changelog for what changed since 1.0.0)
    Requires      : Windows 10/11, PowerShell 7.4+, .NET Windows Desktop
                    Runtime (ships with PS7 on Windows), modules
                    Microsoft.Graph.Authentication + ExchangeOnlineManagement
    Required role : Global Administrator (or an equivalent custom role
                    covering Application, Directory, User, OAuth-grant,
                    Conditional Access read, and SharePoint/OneDrive admin)
                    in the TEST tenant only
    Audio         : No audio files are bundled. Drop your own legally
                    obtained .\Assets\xmen97_theme.wav (or .mp3) and
                    .\Assets\sfx_scan.wav / sfx_complete.wav / sfx_hazard.wav
                    to enable custom sound. Everything gracefully falls back
                    to native Windows system sounds if assets are missing.

.LINK
    Inspired by the spirit of Microsoft/OTRF's SimuLand adversary-emulation
    lab (https://simulandlabs.com) - reimplemented here as a self-contained,
    GUI-driven PowerShell framework focused on Microsoft 365 / Entra ID.
#>

#region ============================== 0. STA BOOTSTRAP ==============================
# This script locates itself (and its Assets folder) via $PSCommandPath, so it
# must be run as a saved .ps1 file rather than pasted or piped into the host.
if (-not $PSCommandPath) {
    Write-Host "[DangerRoom365] This script must be run as a saved .ps1 file, not pasted or piped in." -ForegroundColor Red
    Write-Host "Save it as DangerRoom365.ps1 and run: pwsh -File .\DangerRoom365.ps1" -ForegroundColor Yellow
    exit 1
}

# WPF requires a Single-Threaded Apartment. Rather than assume the host's
# default apartment state (it has varied across PowerShell releases), check
# and, if necessary, transparently relaunch this same script under -STA.
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    Write-Host "[DangerRoom365] Relaunching under -STA for WPF..." -ForegroundColor Cyan
    try {
        $hostExe = (Get-Process -Id $PID).Path
        if (-not $hostExe) { $hostExe = (Get-Command pwsh -ErrorAction SilentlyContinue).Source }
        if (-not $hostExe) { $hostExe = 'pwsh' }
        Start-Process -FilePath $hostExe -ArgumentList @('-NoLogo', '-NoProfile', '-STA', '-File', "`"$PSCommandPath`"")
    } catch {
        Write-Host "[DangerRoom365] Could not auto-relaunch in STA mode: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Please run: pwsh -STA -File `"$PSCommandPath`"" -ForegroundColor Yellow
    }
    exit
}
#endregion

#region ============================== 1. ASSEMBLIES ==============================
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, Microsoft.VisualBasic -ErrorAction Stop
# Optional / best-effort (only used for audio fallback niceties) - never fatal if missing.
foreach ($optionalAsm in 'System.Windows.Extensions', 'System.Windows.Forms', 'System.Drawing') {
    try { Add-Type -AssemblyName $optionalAsm -ErrorAction Stop } catch { }
}
#endregion

#region ============================== 2. GLOBAL STATE ==============================
$Global:LabPrefix       = "DANGERROOM_"
$Global:DRUsageLocation = "US"   # ISO 3166-1 alpha-2. Change this if your test tenant operates outside the US - license assignment fails if it doesn't match a country the SKU is available in.
$Global:DRVersion    = "1.0.2"
$Global:DRRoot        = Split-Path -Parent $PSCommandPath
$Global:DRAssetsPath  = Join-Path $Global:DRRoot "Assets"
$Global:DRLogPath     = Join-Path $env:TEMP "DangerRoom365_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Global:DRMediaPlayer = $null   # System.Windows.Media.MediaPlayer - used for .mp3 theme
$Global:DRWavPlayer   = $null   # System.Media.SoundPlayer - used for .wav theme (must be global so Stop-DRThemeMusic can reach it)
$Global:DRUI          = $null

$Global:DRState = [PSCustomObject]@{
    Connected             = $false
    TenantId              = $null
    AdminUPN              = $null
    AudioMuted            = $false
    DryRun                = $false
    IsRunning             = $false
    LabUser               = $null   # DANGERROOM_User UPN once provisioned
    LabDriveId            = $null   # OneDrive drive id used for the sharing spree
    ExternalTestRecipient = $null   # user-supplied external test mailbox for Scenario 2
}

# Mission / scenario catalogue - single source of truth for the GUI cards,
# the executor dispatch table, and the KQL Inspector panel.
$Global:DRScenarios = @(
    [PSCustomObject]@{
        Id        = 1
        Key       = "SPBACKDOOR"
        Name      = "Service Principal Backdoor"
        Tags      = @("ENTRA", "GRAPH")
        Mitre     = "T1098.001"
        MitreName = "Account Manipulation: Additional Cloud Credentials"
        Summary   = "Registers a throwaway Entra app + service principal, then appends a SECOND client secret - the classic post-compromise persistence move that survives password and MFA resets."
        Telemetry = "Entra Audit Logs -> AuditLogs (Update application - Certificates and secrets management)"
        Kql       = @'
AuditLogs
| where LoggedByService == "Core Directory"
| where OperationName in ("Update application – Certificates and secrets management", "Add service principal credentials")
| extend TargetApp = tostring(TargetResources[0].displayName)
| extend InitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, OperationName, TargetApp, InitiatedBy, Result
'@
    },
    [PSCustomObject]@{
        Id        = 2
        Key       = "BECFORWARD"
        Name      = "BEC Inbox Forwarding"
        Tags      = @("EXCHANGE", "UAL")
        Mitre     = "T1114.003"
        MitreName = "Email Collection: Email Forwarding Rule"
        Summary   = "Seeds a lab mailbox and plants an external forwarding rule keyed on 'wire', 'invoice' and 'payment' - textbook Business Email Compromise financial-fraud staging."
        Telemetry = "Unified Audit Log / Defender for Cloud Apps (CloudAppEvents -> New-InboxRule / Set-InboxRule)"
        Kql       = @'
CloudAppEvents
| where ActionType in ("New-InboxRule", "Set-InboxRule")
| extend Parameters = parse_json(RawEventData.Parameters)
| mv-expand Parameters
| where Parameters.Name in ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo")
| project TimeGenerated, AccountUpn, IPAddress, ActionType, Parameters.Value
'@
    },
    [PSCustomObject]@{
        Id        = 3
        Key       = "OAUTHCONSENT"
        Name      = "Illicit OAuth Consent Grant"
        Tags      = @("ENTRA", "GRAPH")
        Mitre     = "T1528"
        MitreName = "Steal Application Access Token"
        Summary   = "Grants a multi-tenant app broad delegated Graph scopes (Mail.Read, Files.ReadWrite.All, User.Read.All) - reproducing what a successful consent-phishing lure hands an attacker: a long-lived token that skips MFA entirely."
        Telemetry = "Entra Audit Logs (AuditLogs -> Consent to application / Add OAuth2PermissionGrant)"
        Kql       = @'
AuditLogs
| where OperationName in ("Consent to application", "Add OAuth2PermissionGrant")
| extend TargetResource = tostring(TargetResources[0].displayName)
| extend ModifiedProperties = TargetResources[0].modifiedProperties
| project TimeGenerated, OperationName, InitiatedBy, TargetResource, ModifiedProperties
'@
    },
    [PSCustomObject]@{
        Id        = 4
        Key       = "GRAPHRECON"
        Name      = "Graph API Tenant Recon"
        Tags      = @("GRAPH")
        Mitre     = "T1087.004 / T1069.003"
        MitreName = "Account / Permission Group Discovery: Cloud Account"
        Summary   = "Fires rapid, sequential Graph reads across /users, /directoryRoles, /conditionalAccess/policies and group membership - the exact fingerprint AzureHound/MicroBurst-style collection leaves while mapping a tenant before privilege escalation."
        Telemetry = "Graph Diagnostic Logs (MicrosoftGraphActivityLogs) and Entra Sign-in Logs"
        Kql       = @'
MicrosoftGraphActivityLogs
| where RequestUri has_any ("/users", "/directoryRoles", "/conditionalAccess/policies", "/roleManagement", "/groups")
| summarize RequestCount = count(), UniqueEndpoints = dcount(RequestUri) by UserAgent, UserId, IPAddress, bin(TimeGenerated, 5m)
| where RequestCount > 25
'@
    },
    [PSCustomObject]@{
        Id        = 5
        Key       = "SHARESPREE"
        Name      = "Mass External Sharing Spree"
        Tags      = @("GRAPH", "UAL")
        Mitre     = "T1567.002"
        MitreName = "Exfiltration to Cloud Storage"
        Summary   = "Batch-creates anonymous view/edit links across a set of lab files - turning private documents into public URLs so data can leave the tenant without ever touching a monitored endpoint."
        Telemetry = "Unified Audit Log (OfficeActivity -> AnonymousLinkCreated / SharingSet)"
        Kql       = @'
OfficeActivity
| where Operation in ("AnonymousLinkCreated", "SharingSet")
| extend SharedItem = TargetFileName
| extend SharedBy = UserId
| summarize LinkCount = count() by SharedBy, ClientIP, bin(TimeGenerated, 10m)
| where LinkCount >= 10
'@
    }
)

function Get-DRScenario {
    param([Parameter(Mandatory)][string]$Key)
    $Global:DRScenarios | Where-Object { $_.Key -eq $Key }
}
#endregion

#region ============================== 3. UI HELPERS ==============================
function Update-DRUIRender {
    # WPF equivalent of DoEvents(): pumps pending dispatcher operations so the
    # console/log stays responsive while a scenario runs synchronously on the
    # UI thread. (Scenario execution is intentionally kept single-threaded -
    # see README "Why no background runspaces?" for the reasoning.)
    $frame = New-Object System.Windows.Threading.DispatcherFrame
    $null = [System.Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke(
        [System.Windows.Threading.DispatcherPriority]::Background,
        [System.Windows.Threading.DispatcherOperationCallback]{ param($f) $f.Continue = $false; return $null },
        $frame
    )
    [System.Windows.Threading.Dispatcher]::PushFrame($frame)
}

function Write-DRConsole {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'SUCCESS', 'WARN', 'ERROR', 'NARRATIVE', 'KQL', 'SYSTEM')]
        [string]$Level = 'INFO'
    )

    $colorMap = @{
        INFO      = '#67E8F9'
        SUCCESS   = '#A3E635'
        WARN      = '#FACC15'
        ERROR     = '#FB7185'
        NARRATIVE = '#E2E8F0'
        KQL       = '#C084FC'
        SYSTEM    = '#94A3B8'
    }
    $timestamp = Get-Date -Format 'HH:mm:ss'
    $prefix = "[$timestamp] [$Level] "

    if ($Global:DRUI -and $Global:DRUI.Console) {
        $converter = [System.Windows.Media.BrushConverter]::new()
        $para = New-Object System.Windows.Documents.Paragraph
        $para.Margin = New-Object System.Windows.Thickness(0, 0, 0, 2)

        $runPrefix = New-Object System.Windows.Documents.Run($prefix)
        $runPrefix.Foreground = $converter.ConvertFromString('#64748B')
        $runPrefix.FontWeight = 'Bold'

        $runMsg = New-Object System.Windows.Documents.Run($Message)
        $runMsg.Foreground = $converter.ConvertFromString($colorMap[$Level])

        [void]$para.Inlines.Add($runPrefix)
        [void]$para.Inlines.Add($runMsg)
        $Global:DRUI.Console.Document.Blocks.Add($para)
        $Global:DRUI.Console.ScrollToEnd()
        Update-DRUIRender
    }

    try { Add-Content -Path $Global:DRLogPath -Value ($prefix + $Message) -ErrorAction SilentlyContinue } catch { }
}

function Write-DRNarrative {
    param(
        [Parameter(Mandatory)][string]$What,
        [Parameter(Mandatory)][string]$Why,
        [Parameter(Mandatory)][string]$Where,
        [Parameter(Mandatory)][string]$Kql
    )
    Write-DRConsole -Level NARRATIVE -Message "  WHAT  -> $What"
    Write-DRConsole -Level NARRATIVE -Message "  WHY   -> $Why"
    Write-DRConsole -Level NARRATIVE -Message "  WHERE -> $Where"
    Write-DRConsole -Level KQL -Message "  KQL VALIDATION QUERY (also pinned in the KQL Inspector panel):"
    foreach ($line in ($Kql.Trim() -split "`r?`n")) {
        Write-DRConsole -Level KQL -Message "    $line"
    }
}

function Set-DRKqlInspector {
    param([Parameter(Mandatory)]$Scenario)
    if ($Global:DRUI -and $Global:DRUI.KqlBox) {
        $header = "// Mission $($Scenario.Id): $($Scenario.Name)  |  $($Scenario.Mitre) - $($Scenario.MitreName)"
        $Global:DRUI.KqlBox.Text = $header + "`r`n`r`n" + $Scenario.Kql.Trim()
    }
}

function Set-DRStatus {
    param([ValidateSet('OFFLINE', 'ONLINE', 'BUSY')][string]$Status)
    if (-not $Global:DRUI) { return }
    $map = @{
        OFFLINE = @{ Text = 'SYSTEM STATUS: OFFLINE';    Color = '#64748B' }
        ONLINE  = @{ Text = 'SYSTEM STATUS: ONLINE';     Color = '#4ADE80' }
        BUSY    = @{ Text = 'SYSTEM STATUS: EXECUTING';  Color = '#FACC15' }
    }
    $converter = [System.Windows.Media.BrushConverter]::new()
    $brush = $converter.ConvertFromString($map[$Status].Color)
    $Global:DRUI.StatusText.Text = $map[$Status].Text
    $Global:DRUI.StatusDot.Fill = $brush
    if ($Global:DRUI.StatusDot.Effect) { $Global:DRUI.StatusDot.Effect.Color = $brush.Color }
}

function Update-DRControlState {
    if (-not $Global:DRUI) { return }
    $ready = $Global:DRState.Connected -and $Global:DRUI.ChkAcknowledge.IsChecked -and -not $Global:DRState.IsRunning
    $Global:DRUI.BtnInitiate.IsEnabled  = [bool]$ready
    $Global:DRUI.BtnEngageAll.IsEnabled = [bool]$ready
    $Global:DRUI.BtnPurge.IsEnabled     = [bool]($Global:DRState.Connected -and -not $Global:DRState.IsRunning)
}
#endregion

#region ============================== 4. PREREQS / CONNECT ==============================
function Test-DRPrerequisites {
    $missing = @()
    foreach ($mod in 'Microsoft.Graph.Authentication', 'ExchangeOnlineManagement') {
        if (-not (Get-Module -ListAvailable -Name $mod)) { $missing += $mod }
    }
    if ($missing.Count -eq 0) { return $true }

    $msg = "Missing required module(s): $($missing -join ', ')`r`n`r`nInstall now for the current user (Install-Module -Scope CurrentUser)?"
    $result = [System.Windows.MessageBox]::Show($Global:DRUI.Window, $msg, "DangerRoom365 :: Prerequisites", 'YesNo', 'Warning')
    if ($result -ne 'Yes') { return $false }

    # Fresh machines commonly hang here waiting on an invisible console prompt
    # (untrusted PSGallery / missing NuGet provider) - bootstrap both explicitly
    # so Install-Module below can never silently block.
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
        if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
            Write-DRConsole -Level SYSTEM -Message "Bootstrapping NuGet provider..."
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser -ErrorAction Stop | Out-Null
        }
        if ((Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue).InstallationPolicy -ne 'Trusted') {
            Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
        }
    } catch {
        Write-DRConsole -Level WARN -Message "Package provider bootstrap warning: $($_.Exception.Message)"
    }

    foreach ($mod in $missing) {
        try {
            Write-DRConsole -Level SYSTEM -Message "Installing module $mod ..."
            Install-Module -Name $mod -Scope CurrentUser -Force -AllowClobber -Repository PSGallery -ErrorAction Stop
        } catch {
            Write-DRConsole -Level ERROR -Message "Failed to install $mod : $($_.Exception.Message)"
            return $false
        }
    }
    return $true
}

function Get-DRVerifiedDomain {
    $org = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$select=verifiedDomains'
    $default = $org.value[0].verifiedDomains | Where-Object { $_.isDefault } | Select-Object -First 1
    if (-not $default) { $default = $org.value[0].verifiedDomains | Select-Object -First 1 }
    return $default.name
}

function Get-DRAvailableE5Sku {
    # SkuPartNumber values are Microsoft's real, documented licensing product
    # names (see the Microsoft 365 licensing service-plan reference). Order
    # matters only for the tie-break below - broadest/likeliest-in-a-test-
    # tenant first. DEVELOPERPACK_E5 covers Microsoft 365 Developer Program
    # tenants specifically, which is a very common way to get a free "M365 E5"
    # lab tenant, so it's included alongside the paid SPE_E5 SKU.
    $skus = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/subscribedSkus"
    $candidate = $skus.value | Where-Object {
        $_.skuPartNumber -match 'SPE_E5|DEVELOPERPACK_E5|ENTERPRISEPREMIUM|SPE_E3|ENTERPRISEPACK' -and
        ([int]$_.prepaidUnits.enabled - [int]$_.consumedUnits) -gt 0
    } | Sort-Object { $_.skuPartNumber -notmatch 'E5' } | Select-Object -First 1
    return $candidate
}

function Get-DRExternalTestRecipient {
    if (-not $Global:DRState.ExternalTestRecipient) {
        $prompt = "Enter an external mailbox address YOU control (a secondary test tenant or personal test mailbox).`r`n`r`nThis is where the simulated BEC forwarding rule will redirect mail. Never point this at a real third party's address."
        $addr = [Microsoft.VisualBasic.Interaction]::InputBox($prompt, "DangerRoom365 :: External Test Recipient", "")
        if ([string]::IsNullOrWhiteSpace($addr)) { throw "An external test recipient is required for the BEC scenario." }
        $Global:DRState.ExternalTestRecipient = $addr.Trim()
    }
    return $Global:DRState.ExternalTestRecipient
}

function Connect-DRTenant {
    if (-not (Test-DRPrerequisites)) {
        Write-DRConsole -Level ERROR -Message "Prerequisites not satisfied. Aborting connect."
        return
    }

    try {
        Set-DRStatus -Status BUSY
        Write-DRConsole -Level SYSTEM -Message "You'll see two separate sign-in prompts - Graph first, then Exchange Online. That's expected; they're separate auth sessions."
        Write-DRConsole -Level SYSTEM -Message "Requesting Microsoft Graph delegated consent..."
        $scopes = @(
            'Application.ReadWrite.All', 'Directory.ReadWrite.All', 'User.ReadWrite.All',
            'DelegatedPermissionGrant.ReadWrite.All', 'Policy.Read.All', 'RoleManagement.Read.Directory',
            'Group.Read.All', 'Files.ReadWrite.All', 'AuditLog.Read.All', 'Organization.Read.All'
        )
        Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
        Connect-MgGraph -Scopes $scopes -NoWelcome -ErrorAction Stop
        $ctx = Get-MgContext
        if (-not $ctx) { throw "Graph connection did not return a context." }
        $Global:DRState.TenantId = $ctx.TenantId
        $Global:DRState.AdminUPN = $ctx.Account

        Write-DRConsole -Level SYSTEM -Message "Requesting Exchange Online session for $($ctx.Account)..."
        Import-Module ExchangeOnlineManagement -ErrorAction Stop
        Connect-ExchangeOnline -UserPrincipalName $ctx.Account -ShowBanner:$false -ErrorAction Stop

        $Global:DRState.Connected = $true
        $Global:DRUI.TenantPill.Text = "TENANT: $($Global:DRState.TenantId)"
        $Global:DRUI.AdminPill.Text  = "ADMIN: $($Global:DRState.AdminUPN)"
        $Global:DRUI.BtnConnect.Content = "CONNECTED"
        $Global:DRUI.BtnConnect.IsEnabled = $false
        $Global:DRUI.ChkAcknowledge.IsEnabled = $true
        Set-DRStatus -Status ONLINE
        Write-DRConsole -Level SUCCESS -Message "Connected. Graph + Exchange Online sessions established for tenant $($Global:DRState.TenantId)."
        Write-DRConsole -Level WARN    -Message "Check the isolation acknowledgement box to unlock mission controls."
    } catch {
        Set-DRStatus -Status OFFLINE
        Write-DRConsole -Level ERROR -Message "Connect failed: $($_.Exception.Message)"
        try {
            if (Get-MgContext) {
                Write-DRConsole -Level SYSTEM -Message "Rolling back partial Graph connection..."
                Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
            }
        } catch { }
    } finally {
        Update-DRControlState
    }
}
#endregion

#region ============================== 5. SCENARIO FUNCTIONS ==============================

function Invoke-DRScenario-SPBackdoor {
    $sc = Get-DRScenario 'SPBACKDOOR'
    $appName = "${Global:LabPrefix}AppBackdoor"
    Write-DRConsole -Level INFO -Message "=== MISSION $($sc.Id): $($sc.Name.ToUpper()) ==="

    if ($Global:DRState.DryRun) {
        Write-DRConsole -Level WARN -Message "[DRY RUN] Would create app '$appName' + service principal, then append a secondary client secret."
    } else {
        try {
            Write-DRConsole -Level INFO -Message "Registering application '$appName' via Graph..."
            $appBody = @{ displayName = $appName; signInAudience = "AzureADMyOrg" } | ConvertTo-Json
            $app = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/applications" -Body $appBody -ContentType "application/json"
            Write-DRConsole -Level SUCCESS -Message "Application created. appId=$($app.appId)"

            Write-DRConsole -Level INFO -Message "Creating matching service principal..."
            $spBody = @{ appId = $app.appId } | ConvertTo-Json
            $sp = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/servicePrincipals" -Body $spBody -ContentType "application/json"
            Write-DRConsole -Level SUCCESS -Message "Service principal created. objectId=$($sp.id)"

            Write-DRConsole -Level INFO -Message "Appending SECONDARY client secret (simulated backdoor credential)..."
            $secretBody = @{
                passwordCredential = @{
                    displayName = "${Global:LabPrefix}SecondarySecret"
                    endDateTime = (Get-Date).AddDays(30).ToString("o")
                }
            } | ConvertTo-Json -Depth 5
            $secret = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/applications/$($app.id)/addPassword" -Body $secretBody -ContentType "application/json"
            Write-DRConsole -Level SUCCESS -Message "Secondary secret added (keyId=$($secret.keyId)). This is the persistence artifact."
        } catch {
            Write-DRConsole -Level ERROR -Message "Scenario failed: $($_.Exception.Message)"
        }
    }

    Write-DRNarrative -What "Registered an app + service principal, then attached a SECOND client secret without touching the original credential." `
        -Why "Post-compromise, attackers add a new secret to an existing (or newly-planted) app instead of stealing the original one. It survives password resets and MFA re-enrollment because app secrets aren't tied to a user identity at all." `
        -Where "Entra admin center -> App registrations -> Audit logs, or Log Analytics: AuditLogs where OperationName involves 'Certificates and secrets management'." `
        -Kql $sc.Kql
    Set-DRKqlInspector -Scenario $sc
}

function Invoke-DRScenario-BECForward {
    $sc = Get-DRScenario 'BECFORWARD'
    $ruleName = "${Global:LabPrefix}ForwardingRule"
    $userName = "${Global:LabPrefix}User"
    Write-DRConsole -Level INFO -Message "=== MISSION $($sc.Id): $($sc.Name.ToUpper()) ==="

    try {
        $target = Get-DRExternalTestRecipient
    } catch {
        Write-DRConsole -Level ERROR -Message $_.Exception.Message
        return
    }

    if ($Global:DRState.DryRun) {
        Write-DRConsole -Level WARN -Message "[DRY RUN] Would provision '$userName' and create rule '$ruleName' forwarding wire/invoice/payment mail to $target."
    } else {
        try {
            if (-not $Global:DRState.LabUser) {
                Write-DRConsole -Level INFO -Message "Provisioning lab mailbox user '$userName'..."
                $domain = Get-DRVerifiedDomain
                $upn = "$userName@$domain"
                $sku = Get-DRAvailableE5Sku
                if (-not $sku) { throw "No available license SKU with a free seat was found in this tenant. Assign one manually and retry." }

                $tempPassword = -join ((48..57) + (65..90) + (97..122) + (33, 35, 64) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
                $userBody = @{
                    accountEnabled    = $true
                    displayName       = $userName
                    mailNickname      = $userName
                    userPrincipalName = $upn
                    usageLocation     = $Global:DRUsageLocation
                    passwordProfile   = @{ forceChangePasswordNextSignIn = $true; password = $tempPassword }
                } | ConvertTo-Json -Depth 5
                $user = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/users" -Body $userBody -ContentType "application/json"
                Write-DRConsole -Level SUCCESS -Message "User created: $upn"

                Write-DRConsole -Level INFO -Message "Assigning license ($($sku.skuPartNumber))..."
                $licBody = @{ addLicenses = @(@{ skuId = $sku.skuId }); removeLicenses = @() } | ConvertTo-Json -Depth 5
                Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/users/$($user.id)/assignLicense" -Body $licBody -ContentType "application/json" | Out-Null
                $Global:DRState.LabUser = $upn

                Write-DRConsole -Level INFO -Message "Waiting for mailbox provisioning (this can take a minute or two in a fresh tenant)..."
                $maxWait = 120; $waited = 0; $mbxReady = $false
                while ($waited -lt $maxWait) {
                    try {
                        if (Get-EXOMailbox -Identity $Global:DRState.LabUser -ErrorAction Stop) { $mbxReady = $true; break }
                    } catch { }
                    Start-Sleep -Seconds 10
                    $waited += 10
                    Write-DRConsole -Level SYSTEM -Message "  ...still waiting (${waited}s)"
                }
                if (-not $mbxReady) {
                    Write-DRConsole -Level WARN -Message "Mailbox not confirmed after ${maxWait}s - attempting rule creation anyway. Re-run this mission if it fails."
                }
            }

            Write-DRConsole -Level INFO -Message "Creating inbox rule '$ruleName' on $($Global:DRState.LabUser) via ExchangeOnlineManagement..."
            New-InboxRule -Mailbox $Global:DRState.LabUser -Name $ruleName `
                -SubjectOrBodyContainsWords "wire", "invoice", "payment" `
                -ForwardTo $target -StopProcessingRules $false -Enabled $true -ErrorAction Stop
            Write-DRConsole -Level SUCCESS -Message "Rule created. Sensitive-keyword mail will silently copy to $target."
            Write-DRConsole -Level WARN    -Message "Note: Microsoft blocks tenant-wide automatic external forwarding by default (Defender -> Policies -> Anti-spam -> Outbound filter policy). If the rule doesn't actually forward, that control is working as intended - and is itself worth documenting in your training notes."
            Write-DRConsole -Level WARN    -Message "Real BEC actors often pair this with -RedirectTo (no Sent Items copy) plus a hidden folder move - both are documented New-InboxRule/Set-InboxRule parameters worth alerting on too."
        } catch {
            Write-DRConsole -Level ERROR -Message "Scenario failed: $($_.Exception.Message)"
        }
    }

    Write-DRNarrative -What "Provisioned a lab mailbox and planted an inbox rule that forwards any mail containing 'wire', 'invoice' or 'payment' to an external address." `
        -Why "This is the monetization step of Business Email Compromise: once a mailbox is compromised, attackers auto-exfiltrate finance-relevant threads, often also moving them to RSS Subscriptions or Deleted Items so the real owner never notices." `
        -Where "Exchange admin center -> mail flow -> rules for the mailbox, or Microsoft Defender for Cloud Apps -> Activity log filtered to New-InboxRule/Set-InboxRule." `
        -Kql $sc.Kql
    Set-DRKqlInspector -Scenario $sc
}

function Invoke-DRScenario-OAuthConsent {
    $sc = Get-DRScenario 'OAUTHCONSENT'
    $appName = "${Global:LabPrefix}ConsentApp"
    $scopesRequested = "Mail.Read Files.ReadWrite.All User.Read.All"
    Write-DRConsole -Level INFO -Message "=== MISSION $($sc.Id): $($sc.Name.ToUpper()) ==="

    if ($Global:DRState.DryRun) {
        Write-DRConsole -Level WARN -Message "[DRY RUN] Would register '$appName' and grant delegated scopes: $scopesRequested"
    } else {
        try {
            Write-DRConsole -Level INFO -Message "Registering multi-tenant application '$appName'..."
            $appBody = @{ displayName = $appName; signInAudience = "AzureADMultipleOrgs" } | ConvertTo-Json
            $app = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/applications" -Body $appBody -ContentType "application/json"

            $spBody = @{ appId = $app.appId } | ConvertTo-Json
            $sp = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/servicePrincipals" -Body $spBody -ContentType "application/json"
            Write-DRConsole -Level SUCCESS -Message "Consent app + service principal created (appId=$($app.appId))."

            Write-DRConsole -Level INFO -Message "Resolving Microsoft Graph's resource service principal..."
            $graphSp = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'").value[0]

            Write-DRConsole -Level INFO -Message "Granting delegated scopes: $scopesRequested"
            $grantBody = @{ clientId = $sp.id; consentType = "AllPrincipals"; resourceId = $graphSp.id; scope = $scopesRequested } | ConvertTo-Json
            $grant = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants" -Body $grantBody -ContentType "application/json"
            Write-DRConsole -Level SUCCESS -Message "Tenant-wide delegated grant created (grantId=$($grant.id)). Token issuance for this app now bypasses interactive MFA prompts."
        } catch {
            Write-DRConsole -Level ERROR -Message "Scenario failed: $($_.Exception.Message)"
        }
    }

    Write-DRNarrative -What "Created a multi-tenant app and directly issued it a tenant-wide (AllPrincipals) delegated grant for Mail.Read, Files.ReadWrite.All and User.Read.All." `
        -Why "This reproduces the END STATE of a successful consent-phishing attack: once a user (or an admin, for tenant-wide grants) clicks Accept on a malicious app's consent screen, the attacker holds a refresh token that keeps working through password changes and doesn't care about FIDO2/MFA at all." `
        -Where "Entra admin center -> Enterprise applications -> Permissions, or AuditLogs where OperationName is 'Consent to application' / 'Add OAuth2PermissionGrant'." `
        -Kql $sc.Kql
    Set-DRKqlInspector -Scenario $sc
}

function Invoke-DRScenario-GraphRecon {
    $sc = Get-DRScenario 'GRAPHRECON'
    Write-DRConsole -Level INFO -Message "=== MISSION $($sc.Id): $($sc.Name.ToUpper()) ==="
    $endpoints = @(
        '/users?$top=999',
        '/directoryRoles',
        '/roleManagement/directory/roleAssignments?$top=999',
        '/identity/conditionalAccess/policies',
        '/groups?$top=999&$select=id,displayName',
        '/groups?$top=50&$expand=members'
    )

    $count = 0
    if ($Global:DRState.DryRun) {
        Write-DRConsole -Level WARN -Message "[DRY RUN] Would fire ~$(6 * $endpoints.Count) rapid GET requests across: $($endpoints -join ', ')"
    } else {
        Write-DRConsole -Level INFO -Message "Simulating AzureHound/MicroBurst-style burst enumeration..."
        try {
            foreach ($pass in 1..6) {
                foreach ($ep in $endpoints) {
                    try {
                        Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0$ep" -ErrorAction Stop | Out-Null
                        $count++
                        Write-DRConsole -Level INFO -Message "  GET $ep [pass $pass] OK (request #$count)"
                    } catch {
                        Write-DRConsole -Level WARN -Message "  GET $ep [pass $pass] failed: $($_.Exception.Message)"
                    }
                    Start-Sleep -Milliseconds 250
                }
            }
        } catch {
            Write-DRConsole -Level ERROR -Message "Scenario failed: $($_.Exception.Message)"
        }
        Write-DRConsole -Level SUCCESS -Message "Recon burst complete: $count requests across $($endpoints.Count) sensitive endpoints in under two minutes."
    }

    $countPhrase = if ($Global:DRState.DryRun) { "up to $(6 * $endpoints.Count)" } else { "$count" }
    Write-DRNarrative -What "Fired $countPhrase sequential reads against /users, /directoryRoles, /roleManagement (role assignments), /conditionalAccess/policies, and /groups - including expanded group membership - from a single identity in a tight time window." `
        -Why "Attackers map a tenant's users, admin roles, role assignments, Conditional Access posture and group nesting before attempting privilege escalation - this is what AzureHound/MicroBurst-style collection looks like on the wire." `
        -Where "Microsoft Graph Activity Logs (Diagnostic settings -> Log Analytics) or Entra Sign-in Logs correlated by the same UserId/IPAddress in a short window." `
        -Kql $sc.Kql
    Set-DRKqlInspector -Scenario $sc
}

function Invoke-DRScenario-ShareSpree {
    $sc = Get-DRScenario 'SHARESPREE'
    Write-DRConsole -Level INFO -Message "=== MISSION $($sc.Id): $($sc.Name.ToUpper()) ==="
    $fileCount = 12

    if ($Global:DRState.DryRun) {
        Write-DRConsole -Level WARN -Message "[DRY RUN] Would create $fileCount DANGERROOM_File_*.docx placeholders and anonymous-link every one of them."
    } else {
        try {
            Write-DRConsole -Level INFO -Message "Resolving admin OneDrive..."
            $drive = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/me/drive"
            $Global:DRState.LabDriveId = $drive.id

            $created = @()
            $fileFailures = 0
            for ($i = 1; $i -le $fileCount; $i++) {
                $fname = "${Global:LabPrefix}File_$i.docx"
                $content = "DangerRoom365 lab placeholder file #$i - safe to delete. Not a real Word document; created only to attach a sharing link to for telemetry purposes."
                try {
                    $item = Invoke-MgGraphRequest -Method PUT -Uri "https://graph.microsoft.com/v1.0/drives/$($drive.id)/root:/${fname}:/content" -Body $content -ContentType "text/plain" -ErrorAction Stop
                    $created += $item
                    Write-DRConsole -Level INFO -Message "  Created placeholder $fname"
                } catch {
                    $fileFailures++
                    Write-DRConsole -Level ERROR -Message "  Failed to create $fname : $($_.Exception.Message)"
                }
                Start-Sleep -Milliseconds 150
            }
            if ($created.Count -eq 0) { throw "No lab files could be created - aborting before the link phase." }
            $failureNote = if ($fileFailures -gt 0) { " ($fileFailures failed)" } else { "" }
            Write-DRConsole -Level SUCCESS -Message "$($created.Count) of $fileCount lab files staged$failureNote."

            $linkCount = 0
            for ($j = 0; $j -lt $created.Count; $j++) {
                $item = $created[$j]
                $linkType = if (($j % 4) -eq 0) { "edit" } else { "view" }
                $linkBody = @{ type = $linkType; scope = "anonymous" } | ConvertTo-Json
                try {
                    Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/drives/$($drive.id)/items/$($item.id)/createLink" -Body $linkBody -ContentType "application/json" | Out-Null
                    $linkCount++
                    Write-DRConsole -Level SUCCESS -Message "  Anonymous $linkType link created for $($item.name)"
                } catch {
                    Write-DRConsole -Level ERROR -Message "  Link creation failed for $($item.name): $($_.Exception.Message)"
                }
                Start-Sleep -Milliseconds 300
            }
            Write-DRConsole -Level SUCCESS -Message "$linkCount anonymous sharing links generated in one burst."
        } catch {
            Write-DRConsole -Level ERROR -Message "Scenario failed: $($_.Exception.Message)"
        }
    }

    Write-DRNarrative -What "Batch-created $fileCount lab files, then generated anonymous view/edit links against them in rapid succession." `
        -Why "Turning files into publicly-reachable URLs lets data leave the tenant over plain HTTPS with no host-based DLP or EDR ever seeing a copy operation. Volume and burst timing are the tell - a handful of shares a day is normal, a dozen in ten minutes is not." `
        -Where "Unified Audit Log (OfficeActivity: AnonymousLinkCreated / SharingSet) or SharePoint admin center -> Sharing reports." `
        -Kql $sc.Kql
    Set-DRKqlInspector -Scenario $sc
}
#endregion

#region ============================== 6. PURGE / TEARDOWN ==============================
function Invoke-DRPurge {
    Write-DRConsole -Level WARN -Message "=== HAZARD PURGE INITIATED :: removing every object tagged '$($Global:LabPrefix)' ==="
    $Global:DRState.IsRunning = $true
    Update-DRControlState
    Set-DRStatus -Status BUSY

    try {
        $apps = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/applications?`$filter=startswith(displayName,'$($Global:LabPrefix)')").value
        foreach ($a in $apps) {
            try {
                Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/applications/$($a.id)" -ErrorAction Stop
                Write-DRConsole -Level SUCCESS -Message "Deleted application: $($a.displayName)"
            } catch { Write-DRConsole -Level ERROR -Message "Could not delete app $($a.displayName): $($_.Exception.Message)" }
        }
    } catch { Write-DRConsole -Level ERROR -Message "App enumeration error: $($_.Exception.Message)" }

    try {
        $sps = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=startswith(displayName,'$($Global:LabPrefix)')").value
        foreach ($s in $sps) {
            try {
                Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($s.id)" -ErrorAction Stop
                Write-DRConsole -Level SUCCESS -Message "Deleted service principal: $($s.displayName)"
            } catch { Write-DRConsole -Level ERROR -Message "Could not delete SP $($s.displayName): $($_.Exception.Message)" }
        }
    } catch { Write-DRConsole -Level ERROR -Message "Service principal enumeration error: $($_.Exception.Message)" }

    if ($Global:DRState.LabUser) {
        try {
            Get-InboxRule -Mailbox $Global:DRState.LabUser -ErrorAction Stop |
                Where-Object { $_.Name -like "$($Global:LabPrefix)*" } |
                ForEach-Object {
                    Remove-InboxRule -Mailbox $Global:DRState.LabUser -Identity $_.Identity -Confirm:$false
                    Write-DRConsole -Level SUCCESS -Message "Removed inbox rule: $($_.Name)"
                }
        } catch { Write-DRConsole -Level ERROR -Message "Inbox rule cleanup error: $($_.Exception.Message)" }

        try {
            $labUserObj = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$($Global:DRState.LabUser)"
            Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/users/$($labUserObj.id)" -ErrorAction Stop
            Write-DRConsole -Level SUCCESS -Message "Deleted lab user: $($Global:DRState.LabUser)"
            $Global:DRState.LabUser = $null
        } catch { Write-DRConsole -Level ERROR -Message "Lab user cleanup error: $($_.Exception.Message)" }
    }

    if ($Global:DRState.LabDriveId) {
        try {
            $root = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/drives/$($Global:DRState.LabDriveId)/root/children"
            $labFiles = $root.value | Where-Object { $_.name -like "$($Global:LabPrefix)*" }
            foreach ($f in $labFiles) {
                try {
                    Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/drives/$($Global:DRState.LabDriveId)/items/$($f.id)" -ErrorAction Stop
                    Write-DRConsole -Level SUCCESS -Message "Deleted lab file (and its links): $($f.name)"
                } catch { Write-DRConsole -Level ERROR -Message "Could not delete file $($f.name): $($_.Exception.Message)" }
            }
        } catch { Write-DRConsole -Level ERROR -Message "Lab file enumeration error: $($_.Exception.Message)" }
    }

    Write-DRConsole -Level SUCCESS -Message "=== PURGE COMPLETE. Re-run any mission at any time to regenerate telemetry. ==="
    $Global:DRState.IsRunning = $false
    Set-DRStatus -Status ONLINE
    Update-DRControlState
    Play-DRSfx -Type Hazard
}
#endregion

#region ============================== 7. AUDIO ENGINE ==============================
function Get-DRAssetPath { param([string]$FileName) Join-Path $Global:DRAssetsPath $FileName }

function Start-DRThemeMusic {
    if ($Global:DRState.AudioMuted) { return }
    $mp3 = Get-DRAssetPath "xmen97_theme.mp3"
    $wav = Get-DRAssetPath "xmen97_theme.wav"

    try {
        if (Test-Path $mp3) {
            $Global:DRMediaPlayer = New-Object System.Windows.Media.MediaPlayer
            $Global:DRMediaPlayer.Open([Uri]::new($mp3))
            $Global:DRMediaPlayer.Add_MediaEnded({ $Global:DRMediaPlayer.Position = [TimeSpan]::Zero; $Global:DRMediaPlayer.Play() })
            $Global:DRMediaPlayer.Play()
            Write-DRConsole -Level SYSTEM -Message "Theme loaded: xmen97_theme.mp3"
        } elseif (Test-Path $wav) {
            # Must live in $Global: scope (not a local $player) or Stop-DRThemeMusic / Mute
            # would have no reference to it and could never actually stop the loop.
            $Global:DRWavPlayer = New-Object System.Media.SoundPlayer($wav)
            $Global:DRWavPlayer.PlayLooping()
            Write-DRConsole -Level SYSTEM -Message "Theme loaded: xmen97_theme.wav (looping)"
        } else {
            Write-DRConsole -Level SYSTEM -Message "No local theme asset found in .\Assets - drop your own legally obtained xmen97_theme.wav/.mp3 there. Falling back to a system chime."
            [System.Media.SystemSounds]::Asterisk.Play()
        }
    } catch {
        Write-DRConsole -Level WARN -Message "Audio init failed ($($_.Exception.Message)); falling back to system sounds."
        try { [System.Media.SystemSounds]::Asterisk.Play() } catch { }
    }
}

function Stop-DRThemeMusic {
    try { if ($Global:DRMediaPlayer) { $Global:DRMediaPlayer.Stop(); $Global:DRMediaPlayer.Close(); $Global:DRMediaPlayer = $null } } catch { }
    try { if ($Global:DRWavPlayer) { $Global:DRWavPlayer.Stop(); $Global:DRWavPlayer.Dispose(); $Global:DRWavPlayer = $null } } catch { }
}

function Set-DRAudioMuteToggle {
    $Global:DRState.AudioMuted = -not $Global:DRState.AudioMuted
    if ($Global:DRState.AudioMuted) {
        Stop-DRThemeMusic
        $Global:DRUI.BtnAudio.Content = "AUDIO: MUTED"
    } else {
        $Global:DRUI.BtnAudio.Content = "AUDIO: ON"
        Start-DRThemeMusic
    }
}

function Play-DRSfx {
    param([ValidateSet('Scan', 'Complete', 'Hazard')][string]$Type)
    if ($Global:DRState.AudioMuted) { return }

    $fileName = switch ($Type) {
        'Scan'     { 'sfx_scan.wav' }
        'Complete' { 'sfx_complete.wav' }
        'Hazard'   { 'sfx_hazard.wav' }
    }
    $path = Get-DRAssetPath $fileName

    try {
        if (Test-Path $path) {
            (New-Object System.Media.SoundPlayer($path)).Play()
            return
        }
    } catch { }

    try {
        switch ($Type) {
            'Scan'     { [System.Media.SystemSounds]::Asterisk.Play() }
            'Complete' { [System.Media.SystemSounds]::Exclamation.Play() }
            'Hazard'   { [System.Media.SystemSounds]::Hand.Play() }
        }
    } catch { }
}
#endregion

#region ============================== 8. MISSION EXECUTION ==============================
$Global:DRScenarioDispatch = @{
    'SPBACKDOOR'   = 'Invoke-DRScenario-SPBackdoor'
    'BECFORWARD'   = 'Invoke-DRScenario-BECForward'
    'OAUTHCONSENT' = 'Invoke-DRScenario-OAuthConsent'
    'GRAPHRECON'   = 'Invoke-DRScenario-GraphRecon'
    'SHARESPREE'   = 'Invoke-DRScenario-ShareSpree'
}

function Get-DRSelectedScenarioKeys {
    $Global:DRUI.MissionPanel.Children | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag }
}

function Invoke-DRRun {
    param([string[]]$Keys)

    if ($Global:DRState.IsRunning) { Write-DRConsole -Level WARN -Message "A mission is already running - please wait."; return }
    if (-not $Keys -or $Keys.Count -eq 0) { Write-DRConsole -Level WARN -Message "No mission selected. Toggle a card, or use Engage All Modules."; return }

    $Global:DRState.IsRunning = $true
    Update-DRControlState
    Set-DRStatus -Status BUSY
    Play-DRSfx -Type Scan

    try {
        foreach ($key in $Keys) {
            $fnName = $Global:DRScenarioDispatch[$key]
            if ($fnName) { & $fnName }
        }
        Write-DRConsole -Level SUCCESS -Message "=== MISSION SEQUENCE COMPLETE ($($Keys.Count) module(s)) ==="
        Play-DRSfx -Type Complete
    } catch {
        Write-DRConsole -Level ERROR -Message "Mission sequence aborted: $($_.Exception.Message)"
    } finally {
        $Global:DRState.IsRunning = $false
        Set-DRStatus -Status ONLINE
        Update-DRControlState
    }
}

function Show-DRHazardModal {
    $Global:DRUI.TxtConfirmPurge.Text = ""
    $Global:DRUI.BtnPurgeConfirm.IsEnabled = $false
    $Global:DRUI.HazardOverlay.Visibility = 'Visible'
    Play-DRSfx -Type Hazard
}
function Hide-DRHazardModal { $Global:DRUI.HazardOverlay.Visibility = 'Collapsed' }
#endregion

#region ============================== 9. XAML ==============================
$Global:DRXaml = @'
<Window
    xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
    Title="DangerRoom365 :: Tactical Threat Simulator"
    Height="940" Width="1500"
    MinHeight="700" MinWidth="1100"
    WindowStartupLocation="CenterScreen"
    WindowStyle="None"
    ResizeMode="CanResizeWithGrip"
    Background="#07090E"
    FontFamily="Segoe UI">

    <Window.Resources>

        <Style x:Key="DRPill" TargetType="Border">
            <Setter Property="Background" Value="#1A1F2E"/>
            <Setter Property="BorderBrush" Value="#26374151"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="14"/>
            <Setter Property="Padding" Value="10,4"/>
        </Style>

        <Style x:Key="DRGlassCard" TargetType="Border">
            <Setter Property="Background" Value="#CC0D111A"/>
            <Setter Property="BorderThickness" Value="1.4"/>
            <Setter Property="CornerRadius" Value="12"/>
            <Setter Property="Padding" Value="16"/>
            <Setter Property="BorderBrush">
                <Setter.Value>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
                        <GradientStop Color="#A3E635" Offset="0"/>
                        <GradientStop Color="#06B6D4" Offset="0.5"/>
                        <GradientStop Color="#FACC15" Offset="1"/>
                    </LinearGradientBrush>
                </Setter.Value>
            </Setter>
            <Setter Property="Effect">
                <Setter.Value>
                    <DropShadowEffect Color="#06B6D4" BlurRadius="18" ShadowDepth="0" Opacity="0.22"/>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DRTagBadge" TargetType="Border">
            <Setter Property="Background" Value="#1A06B6D4"/>
            <Setter Property="BorderBrush" Value="#4506B6D4"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="4"/>
            <Setter Property="Padding" Value="6,2"/>
            <Setter Property="Margin" Value="0,0,4,0"/>
        </Style>

        <Style x:Key="DRHeaderIconButton" TargetType="Button">
            <Setter Property="Background" Value="#1A1F2E"/>
            <Setter Property="Foreground" Value="#E2E8F0"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="BorderBrush" Value="#26374151"/>
            <Setter Property="Padding" Value="10,6"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bg" CornerRadius="8" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}">
                            <ContentPresenter Margin="{TemplateBinding Padding}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bg" Property="Background" Value="#26374151"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DRActionButtonBase" TargetType="Button">
            <Setter Property="Foreground" Value="#0B0F14"/>
            <Setter Property="FontWeight" Value="Bold"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Padding" Value="18,10"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bg" CornerRadius="10" Background="{TemplateBinding Background}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bg" Property="Opacity" Value="0.85"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bg" Property="Opacity" Value="0.7"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bg" Property="Opacity" Value="0.3"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DRButtonBlue" TargetType="Button" BasedOn="{StaticResource DRActionButtonBase}">
            <Setter Property="Background">
                <Setter.Value>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                        <GradientStop Color="#06B6D4" Offset="0"/>
                        <GradientStop Color="#3B82F6" Offset="1"/>
                    </LinearGradientBrush>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DRButtonGold" TargetType="Button" BasedOn="{StaticResource DRActionButtonBase}">
            <Setter Property="Background">
                <Setter.Value>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                        <GradientStop Color="#FACC15" Offset="0"/>
                        <GradientStop Color="#A3E635" Offset="1"/>
                    </LinearGradientBrush>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DRButtonRed" TargetType="Button" BasedOn="{StaticResource DRActionButtonBase}">
            <Setter Property="Foreground" Value="#FEE2E2"/>
            <Setter Property="Background" Value="#1A0B0E"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bg" CornerRadius="10" Background="{TemplateBinding Background}" BorderThickness="1.5">
                            <Border.BorderBrush>
                                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                    <GradientStop Color="#F43F5E" Offset="0"/>
                                    <GradientStop Color="#7F1D1D" Offset="1"/>
                                </LinearGradientBrush>
                            </Border.BorderBrush>
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bg" Property="Background" Value="#2A0B10"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bg" Property="Opacity" Value="0.3"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DRMissionCard" TargetType="ToggleButton">
            <Setter Property="Background" Value="#CC0D111A"/>
            <Setter Property="Foreground" Value="#E2E8F0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Padding" Value="14"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ToggleButton">
                        <Border x:Name="card" Background="{TemplateBinding Background}"
                                BorderBrush="#26374151" BorderThickness="1.4"
                                CornerRadius="12" Padding="{TemplateBinding Padding}">
                            <Border.Effect>
                                <DropShadowEffect x:Name="glow" Color="#06B6D4" BlurRadius="0" ShadowDepth="0" Opacity="0"/>
                            </Border.Effect>
                            <ContentPresenter/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="card" Property="BorderBrush" Value="#5506B6D4"/>
                            </Trigger>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="card" Property="BorderBrush">
                                    <Setter.Value>
                                        <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
                                            <GradientStop Color="#A3E635" Offset="0"/>
                                            <GradientStop Color="#06B6D4" Offset="0.5"/>
                                            <GradientStop Color="#FACC15" Offset="1"/>
                                        </LinearGradientBrush>
                                    </Setter.Value>
                                </Setter>
                                <Setter TargetName="glow" Property="BlurRadius" Value="22"/>
                                <Setter TargetName="glow" Property="Opacity" Value="0.55"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="DRCheckBox" TargetType="CheckBox">
            <Setter Property="Foreground" Value="#CBD5E1"/>
            <Setter Property="FontSize" Value="11"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="CheckBox">
                        <StackPanel Orientation="Horizontal">
                            <Border x:Name="box" Width="16" Height="16" CornerRadius="4" Background="#05080E"
                                    BorderBrush="#475569" BorderThickness="1.3" VerticalAlignment="Center">
                                <Path x:Name="check" Data="M 3,8 L 7,12 L 13,4" Stroke="#0B0F14" StrokeThickness="2"
                                      StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round" Visibility="Collapsed"/>
                            </Border>
                            <ContentPresenter Margin="8,0,0,0" VerticalAlignment="Center"/>
                        </StackPanel>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="box" Property="Background" Value="#A3E635"/>
                                <Setter TargetName="box" Property="BorderBrush" Value="#A3E635"/>
                                <Setter TargetName="check" Property="Visibility" Value="Visible"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter Property="Opacity" Value="0.4"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

    </Window.Resources>

    <Grid>
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- HEADER -->
        <Border x:Name="HeaderBar" Grid.Row="0" Background="#0D111A" BorderBrush="#1A1F2E" BorderThickness="0,0,0,1" Padding="20,14">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center">
                    <StackPanel Orientation="Vertical">
                        <TextBlock Text="DANGERROOM365" FontSize="28" FontWeight="Black" FontFamily="Consolas">
                            <TextBlock.Foreground>
                                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                                    <GradientStop Color="#A3E635" Offset="0"/>
                                    <GradientStop Color="#06B6D4" Offset="0.5"/>
                                    <GradientStop Color="#FACC15" Offset="1"/>
                                </LinearGradientBrush>
                            </TextBlock.Foreground>
                        </TextBlock>
                        <TextBlock Text=":: TACTICAL THREAT SIMULATOR ::" FontSize="11" Foreground="#64748B" FontWeight="SemiBold" Margin="2,0,0,0"/>
                    </StackPanel>

                    <Border Style="{StaticResource DRPill}" Margin="24,0,0,0">
                        <StackPanel Orientation="Horizontal">
                            <Ellipse x:Name="StatusDot" Width="9" Height="9" Fill="#64748B" VerticalAlignment="Center">
                                <Ellipse.Effect>
                                    <DropShadowEffect Color="#64748B" BlurRadius="10" ShadowDepth="0" Opacity="0.9"/>
                                </Ellipse.Effect>
                                <Ellipse.Triggers>
                                    <EventTrigger RoutedEvent="Ellipse.Loaded">
                                        <BeginStoryboard>
                                            <Storyboard>
                                                <DoubleAnimation Storyboard.TargetProperty="Opacity" From="1.0" To="0.35" Duration="0:0:1" AutoReverse="True" RepeatBehavior="Forever"/>
                                            </Storyboard>
                                        </BeginStoryboard>
                                    </EventTrigger>
                                </Ellipse.Triggers>
                            </Ellipse>
                            <TextBlock x:Name="StatusText" Text="SYSTEM STATUS: OFFLINE" Foreground="#CBD5E1" FontSize="11" FontWeight="Bold" Margin="8,0,0,0" VerticalAlignment="Center"/>
                        </StackPanel>
                    </Border>

                    <Border Style="{StaticResource DRPill}" Margin="10,0,0,0">
                        <TextBlock x:Name="TenantPill" Text="TENANT: --" Foreground="#67E8F9" FontSize="11" FontFamily="Consolas"/>
                    </Border>

                    <Border Style="{StaticResource DRPill}" Margin="10,0,0,0">
                        <TextBlock x:Name="AdminPill" Text="ADMIN: --" Foreground="#A3E635" FontSize="11" FontFamily="Consolas"/>
                    </Border>
                </StackPanel>

                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <Button x:Name="BtnConnect" Content="CONNECT TENANT" Style="{StaticResource DRButtonBlue}" Margin="0,0,8,0"/>
                    <Button x:Name="BtnAudio" Content="AUDIO: ON" Style="{StaticResource DRHeaderIconButton}" Margin="0,0,8,0"/>
                    <Button x:Name="BtnMinimize" Content="&#8212;" Style="{StaticResource DRHeaderIconButton}" Width="34" Margin="0,0,4,0"/>
                    <Button x:Name="BtnClose" Content="&#10005;" Style="{StaticResource DRHeaderIconButton}" Width="34"/>
                </StackPanel>
            </Grid>
        </Border>

        <!-- BODY -->
        <Grid Grid.Row="1" Margin="20">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="1.6*"/>
                <ColumnDefinition Width="16"/>
                <ColumnDefinition Width="*"/>
            </Grid.ColumnDefinitions>

            <Grid Grid.Column="0">
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                    <RowDefinition Height="Auto"/>
                </Grid.RowDefinitions>

                <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,10">
                    <TextBlock Text="MISSION SELECTOR" Foreground="#E2E8F0" FontWeight="Bold" FontSize="14"/>
                    <TextBlock Text="  //  select one or more, then Initiate — or skip selection and Engage All" Foreground="#64748B" FontSize="11" VerticalAlignment="Bottom" Margin="6,0,0,2"/>
                </StackPanel>

                <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto">
                    <WrapPanel x:Name="MissionPanel" Orientation="Horizontal"/>
                </ScrollViewer>

                <Border Grid.Row="2" Style="{StaticResource DRGlassCard}" Margin="0,14,0,0">
                    <StackPanel>
                        <StackPanel Orientation="Horizontal" HorizontalAlignment="Center">
                            <CheckBox x:Name="ChkAcknowledge" Style="{StaticResource DRCheckBox}" Content="I confirm this is an isolated, non-production lab tenant I own and am authorized to test" IsEnabled="False" VerticalAlignment="Center" Margin="0,0,20,0"/>
                            <CheckBox x:Name="ChkDryRun" Style="{StaticResource DRCheckBox}" Content="Dry Run" Foreground="#FACC15" VerticalAlignment="Center"/>
                        </StackPanel>
                        <StackPanel Orientation="Horizontal" HorizontalAlignment="Center" Margin="0,14,0,0">
                            <Button x:Name="BtnInitiate" Content="INITIATE MISSION" Style="{StaticResource DRButtonBlue}" IsEnabled="False" Margin="0,0,10,0"/>
                            <Button x:Name="BtnEngageAll" Content="ENGAGE ALL MODULES" Style="{StaticResource DRButtonGold}" IsEnabled="False" Margin="0,0,10,0"/>
                            <Button x:Name="BtnPurge" Content="PURGE LAB DATA" Style="{StaticResource DRButtonRed}" IsEnabled="False"/>
                        </StackPanel>
                    </StackPanel>
                </Border>
            </Grid>

            <Grid Grid.Column="2">
                <Grid.RowDefinitions>
                    <RowDefinition Height="2*"/>
                    <RowDefinition Height="10"/>
                    <RowDefinition Height="1.1*"/>
                </Grid.RowDefinitions>

                <Border Grid.Row="0" Style="{StaticResource DRGlassCard}">
                    <Grid>
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <TextBlock Grid.Row="0" Text="TACTICAL CONSOLE" Foreground="#A3E635" FontWeight="Bold" FontSize="12" FontFamily="Consolas" Margin="0,0,0,8"/>
                        <RichTextBox Grid.Row="1" x:Name="Console" Background="#05080E" Foreground="#A3E635" BorderThickness="0"
                                     FontFamily="Consolas" FontSize="12" IsReadOnly="True"
                                     VerticalScrollBarVisibility="Auto" Padding="10"/>
                    </Grid>
                </Border>

                <Border Grid.Row="2" Style="{StaticResource DRGlassCard}">
                    <Grid>
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <Grid Grid.Row="0" Margin="0,0,0,8">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Grid.Column="0" Text="KQL INSPECTOR" Foreground="#67E8F9" FontWeight="Bold" FontSize="12" FontFamily="Consolas" VerticalAlignment="Center"/>
                            <Button Grid.Column="1" x:Name="BtnCopyKql" Content="COPY" Style="{StaticResource DRHeaderIconButton}" Padding="8,3" FontSize="10"/>
                        </Grid>
                        <TextBox Grid.Row="1" x:Name="KqlBox" Background="#05080E" Foreground="#C084FC" BorderThickness="0"
                                 FontFamily="Consolas" FontSize="11.5" IsReadOnly="True" TextWrapping="NoWrap"
                                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" AcceptsReturn="True" Padding="10"
                                 Text="// Select or run a mission to pin its KQL validation query here."/>
                    </Grid>
                </Border>
            </Grid>
        </Grid>

        <!-- FOOTER -->
        <Border Grid.Row="2" Background="#0D111A" BorderBrush="#1A1F2E" BorderThickness="0,1,0,0" Padding="20,6">
            <TextBlock x:Name="FooterText" Text="DangerRoom365" Foreground="#475569" FontSize="10" FontFamily="Consolas"/>
        </Border>

        <!-- HAZARD PURGE MODAL -->
        <Grid x:Name="HazardOverlay" Grid.RowSpan="3" Background="#B2000000" Visibility="Collapsed">
            <Border Width="480" HorizontalAlignment="Center" VerticalAlignment="Center"
                    Background="#0D111A" CornerRadius="14" Padding="26" BorderThickness="2">
                <Border.BorderBrush>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
                        <GradientStop Color="#F43F5E" Offset="0"/>
                        <GradientStop Color="#7F1D1D" Offset="1"/>
                    </LinearGradientBrush>
                </Border.BorderBrush>
                <StackPanel>
                    <TextBlock Text="⚠ HAZARD :: PURGE CONFIRMATION" Foreground="#FB7185" FontWeight="Black" FontSize="18" HorizontalAlignment="Center" TextAlignment="Center"/>
                    <TextBlock TextWrapping="Wrap" Foreground="#CBD5E1" FontSize="12.5" Margin="0,14,0,0" TextAlignment="Center"
                               Text="This permanently deletes every app registration, service principal, lab mailbox user, inbox rule and file tagged DANGERROOM_ in the connected tenant. This cannot be undone."/>
                    <TextBlock Text="Type PURGE to confirm:" Foreground="#94A3B8" FontSize="11" Margin="0,18,0,4"/>
                    <TextBox x:Name="TxtConfirmPurge" Background="#05080E" Foreground="#FB7185" BorderBrush="#7F1D1D" BorderThickness="1" Padding="8" FontFamily="Consolas"/>
                    <StackPanel Orientation="Horizontal" HorizontalAlignment="Center" Margin="0,20,0,0">
                        <Button x:Name="BtnPurgeCancel" Content="CANCEL" Style="{StaticResource DRHeaderIconButton}" Padding="16,8" Margin="0,0,10,0"/>
                        <Button x:Name="BtnPurgeConfirm" Content="CONFIRM PURGE" Style="{StaticResource DRButtonRed}" IsEnabled="False"/>
                    </StackPanel>
                </StackPanel>
            </Border>
        </Grid>
    </Grid>
</Window>
'@
#endregion

#region ============================== 10. LOAD XAML, WIRE EVENTS, LAUNCH ==============================
[xml]$xamlDoc = $Global:DRXaml
$reader = New-Object System.Xml.XmlNodeReader $xamlDoc
$window = [System.Windows.Markup.XamlReader]::Load($reader)

$Global:DRUI = @{
    Window          = $window
    HeaderBar       = $window.FindName('HeaderBar')
    StatusDot       = $window.FindName('StatusDot')
    StatusText      = $window.FindName('StatusText')
    TenantPill      = $window.FindName('TenantPill')
    AdminPill       = $window.FindName('AdminPill')
    BtnConnect      = $window.FindName('BtnConnect')
    BtnAudio        = $window.FindName('BtnAudio')
    BtnMinimize     = $window.FindName('BtnMinimize')
    BtnClose        = $window.FindName('BtnClose')
    MissionPanel    = $window.FindName('MissionPanel')
    ChkAcknowledge  = $window.FindName('ChkAcknowledge')
    ChkDryRun       = $window.FindName('ChkDryRun')
    BtnInitiate     = $window.FindName('BtnInitiate')
    BtnEngageAll    = $window.FindName('BtnEngageAll')
    BtnPurge        = $window.FindName('BtnPurge')
    Console         = $window.FindName('Console')
    KqlBox          = $window.FindName('KqlBox')
    BtnCopyKql      = $window.FindName('BtnCopyKql')
    FooterText      = $window.FindName('FooterText')
    HazardOverlay   = $window.FindName('HazardOverlay')
    TxtConfirmPurge = $window.FindName('TxtConfirmPurge')
    BtnPurgeConfirm = $window.FindName('BtnPurgeConfirm')
    BtnPurgeCancel  = $window.FindName('BtnPurgeCancel')
}

function Initialize-DRMissionCards {
    $converter = [System.Windows.Media.BrushConverter]::new()
    $Global:DRUI.MissionPanel.Children.Clear()

    foreach ($scItem in $Global:DRScenarios) {
        $card = New-Object System.Windows.Controls.Primitives.ToggleButton
        $card.Style = $Global:DRUI.Window.FindResource("DRMissionCard")
        $card.Width = 300
        $card.Margin = New-Object System.Windows.Thickness(0, 0, 14, 14)
        $card.Tag = $scItem.Key
        $card.HorizontalContentAlignment = 'Stretch'

        $panel = New-Object System.Windows.Controls.StackPanel

        $titleRow = New-Object System.Windows.Controls.StackPanel
        $titleRow.Orientation = 'Horizontal'

        $idBadge = New-Object System.Windows.Controls.TextBlock
        $idBadge.Text = "0$($scItem.Id)"
        $idBadge.Foreground = $converter.ConvertFromString('#475569')
        $idBadge.FontWeight = 'Black'
        $idBadge.FontSize = 22
        $idBadge.FontFamily = 'Consolas'
        $idBadge.Margin = New-Object System.Windows.Thickness(0, 0, 10, 0)
        $idBadge.VerticalAlignment = 'Center'

        $nameBlock = New-Object System.Windows.Controls.TextBlock
        $nameBlock.Text = $scItem.Name
        $nameBlock.Foreground = $converter.ConvertFromString('#F1F5F9')
        $nameBlock.FontWeight = 'Bold'
        $nameBlock.FontSize = 14
        $nameBlock.TextWrapping = 'Wrap'
        $nameBlock.MaxWidth = 220
        $nameBlock.VerticalAlignment = 'Center'

        [void]$titleRow.Children.Add($idBadge)
        [void]$titleRow.Children.Add($nameBlock)

        $summary = New-Object System.Windows.Controls.TextBlock
        $summary.Text = $scItem.Summary
        $summary.Foreground = $converter.ConvertFromString('#94A3B8')
        $summary.FontSize = 11.5
        $summary.TextWrapping = 'Wrap'
        $summary.Margin = New-Object System.Windows.Thickness(0, 10, 0, 10)

        $tagPanel = New-Object System.Windows.Controls.StackPanel
        $tagPanel.Orientation = 'Horizontal'
        foreach ($tag in $scItem.Tags) {
            $badge = New-Object System.Windows.Controls.Border
            $badge.Style = $Global:DRUI.Window.FindResource("DRTagBadge")
            $tagText = New-Object System.Windows.Controls.TextBlock
            $tagText.Text = "[$tag]"
            $tagText.Foreground = $converter.ConvertFromString('#67E8F9')
            $tagText.FontSize = 10
            $tagText.FontFamily = 'Consolas'
            $tagText.FontWeight = 'Bold'
            $badge.Child = $tagText
            [void]$tagPanel.Children.Add($badge)
        }

        $mitreText = New-Object System.Windows.Controls.TextBlock
        $mitreText.Text = "MITRE $($scItem.Mitre)"
        $mitreText.Foreground = $converter.ConvertFromString('#FACC15')
        $mitreText.FontSize = 10
        $mitreText.FontFamily = 'Consolas'
        $mitreText.Margin = New-Object System.Windows.Thickness(0, 8, 0, 0)

        [void]$panel.Children.Add($titleRow)
        [void]$panel.Children.Add($summary)
        [void]$panel.Children.Add($tagPanel)
        [void]$panel.Children.Add($mitreText)

        $card.Content = $panel
        $card.Add_Checked({ Set-DRKqlInspector -Scenario (Get-DRScenario $this.Tag) })
        $card.Add_Unchecked({
            if (-not (Get-DRSelectedScenarioKeys)) {
                $Global:DRUI.KqlBox.Text = "// Select or run a mission to pin its KQL validation query here."
            }
        })

        [void]$Global:DRUI.MissionPanel.Children.Add($card)
    }
}

Initialize-DRMissionCards
$Global:DRUI.FooterText.Text = "DangerRoom365 v$($Global:DRVersion)  //  Prefix scope: $($Global:LabPrefix)*  //  Log: $($Global:DRLogPath)"

# --- Event wiring (every handler below only touches $Global: scope + automatic variables,
#     which is deliberate: PowerShell's variable resolution inside WPF event-handler
#     scriptblocks is most reliable when it doesn't depend on capturing local/script scope). ---
$Global:DRUI.HeaderBar.Add_MouseLeftButtonDown({ if ($_.LeftButton -eq 'Pressed') { $Global:DRUI.Window.DragMove() } })
$Global:DRUI.BtnMinimize.Add_Click({ $Global:DRUI.Window.WindowState = 'Minimized' })
$Global:DRUI.BtnClose.Add_Click({ $Global:DRUI.Window.Close() })
$Global:DRUI.BtnConnect.Add_Click({ Connect-DRTenant })
$Global:DRUI.BtnAudio.Add_Click({ Set-DRAudioMuteToggle })
$Global:DRUI.ChkAcknowledge.Add_Click({ Update-DRControlState })
$Global:DRUI.ChkDryRun.Add_Click({
    $Global:DRState.DryRun = [bool]$Global:DRUI.ChkDryRun.IsChecked
    Write-DRConsole -Level SYSTEM -Message "Dry run mode: $($Global:DRState.DryRun)"
})
$Global:DRUI.BtnInitiate.Add_Click({ Invoke-DRRun -Keys @(Get-DRSelectedScenarioKeys) })
$Global:DRUI.BtnEngageAll.Add_Click({
    foreach ($card in $Global:DRUI.MissionPanel.Children) { $card.IsChecked = $true }
    Invoke-DRRun -Keys @($Global:DRScenarios.Key)
})
$Global:DRUI.BtnPurge.Add_Click({ Show-DRHazardModal })
$Global:DRUI.BtnPurgeCancel.Add_Click({ Hide-DRHazardModal })
$Global:DRUI.TxtConfirmPurge.Add_TextChanged({ $Global:DRUI.BtnPurgeConfirm.IsEnabled = ($Global:DRUI.TxtConfirmPurge.Text -eq 'PURGE') })
$Global:DRUI.BtnPurgeConfirm.Add_Click({ Hide-DRHazardModal; Invoke-DRPurge })
$Global:DRUI.BtnCopyKql.Add_Click({
    try { [System.Windows.Clipboard]::SetText($Global:DRUI.KqlBox.Text); Write-DRConsole -Level SYSTEM -Message "KQL copied to clipboard." } catch { }
})

$Global:DRUI.Window.Add_Closing({
    Stop-DRThemeMusic
    try {
        if ($Global:DRState.Connected) {
            Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
            Disconnect-MgGraph -ErrorAction SilentlyContinue
        }
    } catch { }
})

Write-DRConsole -Level SYSTEM -Message "DangerRoom365 v$($Global:DRVersion) initialized. Prefix scope: $($Global:LabPrefix)*"
Write-DRConsole -Level SYSTEM -Message "Log file: $($Global:DRLogPath)"
Write-DRConsole -Level WARN    -Message "Click CONNECT TENANT, then check the isolation acknowledgement to unlock mission controls."

Start-DRThemeMusic
try {
    [void]$Global:DRUI.Window.ShowDialog()
} finally {
    Stop-DRThemeMusic
}
#endregion
