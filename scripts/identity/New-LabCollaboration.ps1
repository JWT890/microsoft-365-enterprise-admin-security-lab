#Requires -Version 7.0
<#
.SYNOPSIS
    Creates department Teams (each with its channels and its SharePoint team site) from data/collaboration.json.

.DESCRIPTION
    Each Team is backed by a Microsoft 365 group, and Teams automatically creates a connected SharePoint
    team site for it. The site's permissions are the group's: owners = site owners, members = site members.
    So access to the HR, IT and Finance sites is controlled by who is in each group.

    For every team the script:
      1. Creates the Team (owner from the config) if no Microsoft 365 group with that name exists.
      2. Waits for the group to appear (provisioning is asynchronous, usually 1-5 minutes).
      3. Adds every user whose Department attribute matches (re-run it to sync new joiners).
      4. Creates any missing channels (retrying, because a new team can take a few minutes to accept them).
      5. Looks up the SharePoint site URL.
    A report CSV is written to output/.

    Membership is assigned (synced by this script), not dynamic. Run it again after joiners/leavers, or
    switch the groups to dynamic membership in Entra if you prefer. Leavers: Invoke-Leaver.ps1 removes the
    user from Microsoft 365 groups. A team's last owner cannot be removed, so reassign ownership first.

    Prerequisites: users created and licensed (Teams service plan) via New-LabUsers.ps1; Connect-Lab with
    the Team.Create / Channel.Create scopes (see below).

.EXAMPLE
    Connect-MgGraph -Scopes Group.ReadWrite.All,User.Read.All,Team.Create,Channel.Create,ChannelSettings.ReadWrite.All,Sites.Read.All
    ./New-LabCollaboration.ps1 -Domain contoso.com -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Domain,
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..' '..' 'data' 'collaboration.json'),
    [int]$ProvisionTimeoutSeconds = 600,
    [string]$ReportPath = (Join-Path $PSScriptRoot '..' '..' 'output' 'collaboration-report.csv'),
    [string]$LogPath = (Join-Path $PSScriptRoot '..' '..' 'output' 'collaboration.log')
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'common' 'LabCommon.psm1') -Force
Initialize-LabLog -Path $LogPath
Assert-LabConnection -Graph

$config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
$report = [System.Collections.Generic.List[object]]::new()

function Invoke-Retry {
    param([scriptblock]$Action, [string]$What, [int]$Attempts = 8, [int]$DelaySeconds = 20)
    for ($i = 1; $i -le $Attempts; $i++) {
        try { return (& $Action) }
        catch {
            if ($i -eq $Attempts) { throw }
            Write-LabLog "$What failed (attempt $i/$Attempts): $($_.Exception.Message). Retrying in ${DelaySeconds}s" WARN
            Start-Sleep -Seconds $DelaySeconds
        }
    }
}

function Find-TeamGroup {
    param([string]$Name)
    Get-MgGroup -Filter "displayName eq '$Name'" -ConsistencyLevel eventual |
        Where-Object { $_.GroupTypes -contains 'Unified' } | Select-Object -First 1
}

foreach ($t in $config.teams) {
    $name = $t.name
    Write-LabLog "--- Team: $name ---"

    $owner = Get-MgUser -Filter "userPrincipalName eq '$($t.owner)@$Domain'" -ErrorAction SilentlyContinue
    if (-not $owner) { Write-LabLog "Owner $($t.owner)@$Domain not found. Run New-LabUsers.ps1 first. Skipping $name." ERROR; continue }

    $group = Find-TeamGroup -Name $name
    if (-not $group) {
        if (-not $PSCmdlet.ShouldProcess($name, "Create team (owner $($t.owner)) with Microsoft 365 group and SharePoint site")) {
            Write-LabLog "Would create team $name" WHATIF; continue
        }
        $body = @{
            'template@odata.bind' = "https://graph.microsoft.com/v1.0/teamsTemplates('standard')"
            displayName           = $name
            description           = $t.description
            visibility            = $t.visibility
            members               = @(@{
                '@odata.type'     = '#microsoft.graph.aadUserConversationMember'
                roles             = @('owner')
                'user@odata.bind' = "https://graph.microsoft.com/v1.0/users('$($owner.Id)')"
            })
        }
        New-MgTeam -BodyParameter $body | Out-Null
        Write-LabLog "Team creation requested for $name. Waiting for provisioning..." ACTION
        $deadline = (Get-Date).AddSeconds($ProvisionTimeoutSeconds)
        do { Start-Sleep -Seconds 15; $group = Find-TeamGroup -Name $name } until ($group -or (Get-Date) -gt $deadline)
        if (-not $group) { Write-LabLog "Timed out waiting for $name. Re-run the script later; it will pick up where it left off." ERROR; continue }
    } else { Write-LabLog "Team/group already exists: $name ($($group.Id))" }

    # Members from the Department attribute
    $deptUsers = @(Get-MgUser -Filter "department eq '$($t.department)'" -All -ConsistencyLevel eventual)
    $current   = @(Get-MgGroupMember -GroupId $group.Id -All | ForEach-Object { $_.Id })
    foreach ($u in $deptUsers) {
        if ($current -contains $u.Id) { continue }
        if ($PSCmdlet.ShouldProcess($u.UserPrincipalName, "Add to $name")) {
            try {
                Invoke-Retry -What "Add $($u.UserPrincipalName) to $name" -Action { New-MgGroupMember -GroupId $group.Id -DirectoryObjectId $u.Id } | Out-Null
                Write-LabLog "Added $($u.UserPrincipalName) to $name" ACTION
            } catch { Write-LabLog "Could not add $($u.UserPrincipalName) to ${name}: $($_.Exception.Message)" WARN }
        } else { Write-LabLog "Would add $($u.UserPrincipalName) to $name" WHATIF }
    }

    # Channels
    $existingChannels = @(Invoke-Retry -What "List channels for $name" -Action { Get-MgTeamChannel -TeamId $group.Id -All } | ForEach-Object { $_.DisplayName })
    foreach ($c in $t.channels) {
        if ($existingChannels -contains $c.name) { continue }
        if ($PSCmdlet.ShouldProcess("$name/$($c.name)", 'Create channel')) {
            try {
                Invoke-Retry -What "Create channel $($c.name)" -Action { New-MgTeamChannel -TeamId $group.Id -DisplayName $c.name -Description $c.description } | Out-Null
                Write-LabLog "Created channel $name/$($c.name)" ACTION
            } catch { Write-LabLog "Channel $name/$($c.name) failed: $($_.Exception.Message)" WARN }
        } else { Write-LabLog "Would create channel $name/$($c.name)" WHATIF }
    }

    # SharePoint site URL
    $siteUrl = ''
    try {
        $site = Invoke-Retry -What "Look up SharePoint site for $name" -Attempts 6 -Action {
            Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/groups/$($group.Id)/sites/root?`$select=webUrl"
        }
        $siteUrl = $site.webUrl
        Write-LabLog "SharePoint site for ${name}: $siteUrl"
    } catch { Write-LabLog "Site lookup failed for ${name}: $($_.Exception.Message)" WARN }

    $report.Add([pscustomobject]@{
        Team = $name; GroupId = $group.Id; Owner = "$($t.owner)@$Domain"; Department = $t.department
        Members = (@(Get-MgGroupMember -GroupId $group.Id -All)).Count; Channels = ($t.channels.name -join '; '); SiteUrl = $siteUrl
    })
}

if ($report.Count -gt 0) {
    New-Item -ItemType Directory -Path (Split-Path $ReportPath -Parent) -Force -WhatIf:$false | Out-Null
    $report | Export-Csv -Path $ReportPath -NoTypeInformation -WhatIf:$false
    Write-LabLog "Report written to $ReportPath"
    $report | Format-Table Team, Owner, Members, SiteUrl -AutoSize
}
