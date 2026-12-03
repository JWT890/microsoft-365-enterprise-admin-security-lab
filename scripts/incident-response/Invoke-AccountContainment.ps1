#Requires -Version 7.0
<#
.SYNOPSIS
    Phased containment and investigation of a compromised Microsoft 365 account.

.DESCRIPTION
    Phases (always run in this order, whichever you select):
      Contain      Block sign-in, revoke sessions, reset password, optionally reset MFA methods
                   and mark the user "confirmed compromised" in Identity Protection.
      Investigate  Snapshot persistence ("before"), export sign-in logs, unified audit log, and risk state.
      Eradicate    Remove forwarding/deleting inbox rules, mailbox forwarding, optionally OAuth grants;
                   snapshot persistence ("after"). Delegates are reported, not removed.
      Recover      Re-enable the account with a new one-time password. Never runs by default.

    Evidence is written to evidence/incidents/<IncidentId>-<alias>/.
    Use -WhatIf first. Read-only evidence collection still runs during -WhatIf; nothing is changed.

.EXAMPLE
    ./Invoke-AccountContainment.ps1 -UserPrincipalName ava@contoso.com -WhatIf
.EXAMPLE
    ./Invoke-AccountContainment.ps1 -UserPrincipalName ava@contoso.com -ResetMfa -ConfirmCompromised
.EXAMPLE
    ./Invoke-AccountContainment.ps1 -UserPrincipalName ava@contoso.com -Phase Recover -IncidentId 20261108-1030
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')][string]$UserPrincipalName,
    [ValidateSet('Contain', 'Investigate', 'Eradicate', 'Recover')][string[]]$Phase = @('Contain', 'Investigate', 'Eradicate'),
    [string]$IncidentId = (Get-Date -Format 'yyyyMMdd-HHmm'),
    [string]$EvidenceRoot = (Join-Path $PSScriptRoot '..' '..' 'evidence' 'incidents'),
    [ValidateRange(1, 90)][int]$LookbackDays = 7,
    [switch]$ResetMfa,
    [switch]$ConfirmCompromised,
    [switch]$RemoveOAuthGrants,
    [string[]]$ProtectedAccounts = @()   # e.g. break-glass UPNs. The script refuses to touch these.
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'common' 'LabCommon.psm1') -Force

$upn = $UserPrincipalName
if ($upn -in $ProtectedAccounts) { throw "$upn is in -ProtectedAccounts. Refusing to run." }
$dryRun = [bool]$WhatIfPreference

$evidenceDir = Join-Path $EvidenceRoot "$IncidentId-$($upn.Split('@')[0])"
New-Item -ItemType Directory -Path $evidenceDir -Force -WhatIf:$false | Out-Null
Initialize-LabLog -Path (Join-Path $evidenceDir 'containment.log')
Assert-LabConnection -Graph -Exchange

$user = Get-MgUser -UserId $upn -Property Id, DisplayName, UserPrincipalName, AccountEnabled
Write-LabLog "Incident $IncidentId target=$($user.UserPrincipalName) id=$($user.Id) enabled=$($user.AccountEnabled) phases=$($Phase -join ',') dryRun=$dryRun"

if (-not $dryRun -and -not $PSCmdlet.ShouldProcess($upn, "Run incident phases: $($Phase -join ', ')")) {
    Write-LabLog 'Operator declined. No changes made.' WARN
    return
}

# ---------------------------------------------------------------- Contain
if ('Contain' -in $Phase) {
    Write-LabLog '--- Phase: Contain ---'
    Disable-LabAccount -UserPrincipalName $upn -WhatIf:$dryRun
    Revoke-LabSessions -UserPrincipalName $upn -WhatIf:$dryRun
    $null = Reset-LabPassword -UserPrincipalName $upn -WhatIf:$dryRun
    if ($ResetMfa) { Reset-LabMfaMethods -UserPrincipalName $upn -WhatIf:$dryRun }
    if ($ConfirmCompromised) {
        if ($dryRun) { Write-LabLog "Would mark $upn as confirmed compromised in Identity Protection" WHATIF }
        else {
            try { Confirm-MgRiskyUserCompromised -UserIds @($user.Id); Write-LabLog "Marked $upn confirmed compromised (risk -> High)" ACTION }
            catch { Write-LabLog "Confirm compromised failed (needs Entra ID P2 and IdentityRiskyUser.ReadWrite.All): $($_.Exception.Message)" WARN }
        }
    }
}

# ---------------------------------------------------------------- Investigate
if ('Investigate' -in $Phase) {
    Write-LabLog '--- Phase: Investigate (read-only) ---'
    $end   = (Get-Date).ToUniversalTime()
    $start = $end.AddDays(-$LookbackDays)

    $before = Get-LabPersistence -UserPrincipalName $upn
    $before | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $evidenceDir 'persistence-before.json') -WhatIf:$false
    $suspicious = @($before.InboxRules | Where-Object { $_.Suspicious }).Count
    $fwdSet = [bool]($before.Forwarding -and ($before.Forwarding.ForwardingAddress -or $before.Forwarding.ForwardingSmtpAddress))
    Write-LabLog "Persistence snapshot saved. Suspicious inbox rules: $suspicious; forwarding set: $fwdSet; OAuth grants: $($before.OAuthGrants.Count)"

    try {
        $iso = $start.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        $signIns = @(Get-MgAuditLogSignIn -Filter "userPrincipalName eq '$upn' and createdDateTime ge $iso" -Top 500 -All)
        $signIns | Select-Object CreatedDateTime, AppDisplayName, IPAddress, ClientAppUsed, RiskLevelDuringSignIn, RiskState, ConditionalAccessStatus,
            @{ n = 'City'; e = { $_.Location.City } }, @{ n = 'Country'; e = { $_.Location.CountryOrRegion } },
            @{ n = 'ErrorCode'; e = { $_.Status.ErrorCode } } |
            Export-Csv -Path (Join-Path $evidenceDir 'signins.csv') -NoTypeInformation -WhatIf:$false
        Write-LabLog "Exported $($signIns.Count) sign-in events (last $LookbackDays days)"
    } catch { Write-LabLog "Sign-in log export failed: $($_.Exception.Message)" WARN }

    try {
        # 1) Everything the account itself did
        $byActor = @(Search-UnifiedAuditLog -UserIds $upn -StartDate $start -EndDate $end -ResultSize 5000 -ErrorAction Stop)
        # 2) Mailbox changes where the account is the TARGET (made by another session or an operator). The actor is not the
        #    victim in these events, and MailboxOwnerUPN is empty, so match the raw record on the user's object ID or UPN.
        $mailboxOps = 'New-InboxRule', 'Set-InboxRule', 'UpdateInboxRules', 'Remove-InboxRule', 'Set-Mailbox', 'Add-MailboxPermission', 'Add-RecipientPermission'
        $byTarget = @(Search-UnifiedAuditLog -StartDate $start -EndDate $end -Operations $mailboxOps -ResultSize 5000 -ErrorAction Stop |
            Where-Object { $_.AuditData -like "*$($user.Id)*" -or $_.AuditData -like "*$upn*" })
        # The search can return the same event more than once, so de-duplicate on the record Id
        $audit = @(@($byActor) + @($byTarget) | Group-Object { try { ($_.AuditData | ConvertFrom-Json).Id } catch { "$($_.Identity)" } } | ForEach-Object { $_.Group[0] })
        $audit | Select-Object CreationDate, UserIds, RecordType, Operations,
            @{ n = 'ObjectId'; e = { try { ($_.AuditData | ConvertFrom-Json).ObjectId } catch { '' } } }, AuditData |
            Sort-Object CreationDate |
            Export-Csv -Path (Join-Path $evidenceDir 'unified-audit-log.csv') -NoTypeInformation -WhatIf:$false
        Write-LabLog "Exported $($audit.Count) unique unified audit log records (actor + targeted mailbox changes). Top operations:"
        $audit | Group-Object Operations | Sort-Object Count -Descending | Select-Object -First 10 |
            ForEach-Object { Write-LabLog ('   {0,5}  {1}' -f $_.Count, $_.Name) }
    } catch { Write-LabLog "Unified audit log search failed (check audit is enabled and your role): $($_.Exception.Message)" WARN }

    try {
        $risk = Get-MgRiskyUser -Filter "userPrincipalName eq '$upn'"
        if ($risk) { Write-LabLog "Identity Protection: RiskLevel=$($risk.RiskLevel) RiskState=$($risk.RiskState) Detail=$($risk.RiskDetail)" }
        else { Write-LabLog 'Identity Protection: no risky-user record.' }
    } catch { Write-LabLog "Risky user query failed (needs Entra ID P2): $($_.Exception.Message)" WARN }

    try {
        $det = @(Get-MgRiskDetection -Filter "userPrincipalName eq '$upn'" -All)
        $det | Select-Object DetectedDateTime, RiskEventType, RiskLevel, RiskState, IPAddress, DetectionTimingType, @{ n = 'Country'; e = { $_.Location.CountryOrRegion } } |
            Export-Csv -Path (Join-Path $evidenceDir 'risk-detections.csv') -NoTypeInformation -WhatIf:$false
        Write-LabLog "Exported $($det.Count) risk detection(s) to risk-detections.csv"
    } catch { Write-LabLog "Risk detection query failed (needs Entra ID P2 and IdentityRiskEvent.Read.All): $($_.Exception.Message)" WARN }
}

# ---------------------------------------------------------------- Eradicate
if ('Eradicate' -in $Phase) {
    Write-LabLog '--- Phase: Eradicate ---'
    Remove-LabPersistence -UserPrincipalName $upn -RemoveOAuthGrants:$RemoveOAuthGrants -WhatIf:$dryRun
    Get-LabPersistence -UserPrincipalName $upn | ConvertTo-Json -Depth 6 |
        Set-Content -Path (Join-Path $evidenceDir 'persistence-after.json') -WhatIf:$false
    Write-LabLog 'Post-eradication snapshot saved (persistence-after.json). Diff it against persistence-before.json.'
}

# ---------------------------------------------------------------- Recover
if ('Recover' -in $Phase) {
    Write-LabLog '--- Phase: Recover ---'
    $newPw = Reset-LabPassword -UserPrincipalName $upn -ForceChange -WhatIf:$dryRun
    Enable-LabAccount -UserPrincipalName $upn -WhatIf:$dryRun
    if ($newPw) {
        Write-Host "`nOne-time password for ${upn} (shown once, not logged): $newPw" -ForegroundColor Cyan
        Write-Host 'Deliver it out-of-band. The user must change it and re-register MFA at https://aka.ms/mysecurityinfo.' -ForegroundColor Cyan
    }
    Write-LabLog 'Recovery complete. Monitor sign-ins for 7 days. Consider a Temporary Access Pass for MFA re-registration.'
}

Write-LabLog "Done. Evidence folder: $evidenceDir"
