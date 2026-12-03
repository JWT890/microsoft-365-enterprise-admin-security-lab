#Requires -Version 7.0
<#
.SYNOPSIS
    Exports who has Full Access, Send As, Send on Behalf, and forwarding on mailboxes. Read-only.
.EXAMPLE
    ./Export-MailboxPermissionAudit.ps1 -Scope Shared
    ./Export-MailboxPermissionAudit.ps1 -Scope All -OutputPath ./output/audit.csv
#>
[CmdletBinding()]
param(
    [ValidateSet('Shared', 'All')][string]$Scope = 'Shared',
    [string]$OutputPath = (Join-Path $PSScriptRoot '..' '..' 'output' ("mailbox-permission-audit-{0:yyyyMMdd}.csv" -f (Get-Date)))
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'common' 'LabCommon.psm1') -Force
Assert-LabConnection -Exchange

$types = if ($Scope -eq 'Shared') { @('SharedMailbox') } else { @('SharedMailbox', 'UserMailbox') }
$mailboxes = @(Get-Mailbox -ResultSize Unlimited -RecipientTypeDetails $types)
$rows = [System.Collections.Generic.List[object]]::new()

foreach ($m in $mailboxes) {
    $id = $m.PrimarySmtpAddress.ToString()
    $add = { param($perm, $who, $detail) $rows.Add([pscustomobject]@{ Mailbox = $id; Type = $m.RecipientTypeDetails; Permission = $perm; Trustee = $who; Detail = $detail }) }

    Get-MailboxPermission -Identity $id |
        Where-Object { "$($_.User)" -ne 'NT AUTHORITY\SELF' -and -not $_.IsInherited -and -not $_.Deny } |
        ForEach-Object { & $add 'FullAccess' "$($_.User)" "$($_.AccessRights -join ', ')" }

    Get-RecipientPermission -Identity $id |
        Where-Object { "$($_.Trustee)" -ne 'NT AUTHORITY\SELF' } |
        ForEach-Object { & $add 'SendAs' "$($_.Trustee)" "$($_.AccessRights -join ', ')" }

    foreach ($g in @($m.GrantSendOnBehalfTo)) { & $add 'SendOnBehalf' "$g" '' }

    if ($m.ForwardingAddress -or $m.ForwardingSmtpAddress) {
        & $add 'Forwarding' "$($m.ForwardingAddress)$($m.ForwardingSmtpAddress)" "DeliverToMailboxAndForward=$($m.DeliverToMailboxAndForward)"
    }
}

New-Item -ItemType Directory -Path (Split-Path $OutputPath -Parent) -Force | Out-Null
$rows | Export-Csv -Path $OutputPath -NoTypeInformation
Write-Host "Audited $($mailboxes.Count) mailbox(es), $($rows.Count) permission entries -> $OutputPath"
$rows | Group-Object Permission | Select-Object Name, Count | Format-Table -AutoSize
