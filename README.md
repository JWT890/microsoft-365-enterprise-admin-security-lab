# microsoft-365-enterprise-admin-lab

Being able to administer Microsoft 365 environments is important since companies utilize Microsoft 365 for administrative and business purposes.

# Setup
Go to billing and go your products and start a free trial for the Microsoft E5 trial, then on the host computer run:    
Install-Module Microsoft.Graph, ExchangeOnlineManagement -Scope CurrentUser 
Connect-MgGraph -Scopes "User.ReadWrite.All","Group.ReadWrite.All","Directory.ReadWrite.All","RoleManagement.ReadWrite.Directory","Policy.ReadWrite.ConditionalAccess","IdentityRiskyUser.Read.All","AuditLog.Read.All"
Connect-ExchangeOnline -UserPrincipalName jontaylor@patchlab26.onmicrosoft.com  
Connect-ExchangeOnline -UserPrincipalName adm-yourname@yourdomain.com   


# Identity and Foundation

After getting connected, turn on logging:   
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true and if this pops up: 
![Error](./images/error.png)    
Then start by checking to see if a change is needed by running Get-AdminAuditLogConfig | Select UnifiedAuditLogIngestionEnabled and if it returns false run Enable-OrganizationCustimzation which will pop up with: 
![Error1](./images/error1.png)  
Open up a new PowerShell and run:   
Disconnect-ExchangeOnline -Confirm:$false   
Connect-ExchangeOnline -UserPrincipalName adm-yourname@yourdomain.com   
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true  
And the last command can take up to 60 minutes to complete or fast in this situation:   
![Status](./images/status.png)  
Then run to get the license: Get-MgSubscribedSku | Select SkuPartNumber, ConsumedUnits, @{n='Total';e={$_.PrepaidUnits.Enabled}}    
And see this:   
![Error3](./images/error3.png)      
Saying that the cause is PowerShell 5.1 since the current version is PowerShell 7.0. Update by running winget install --id Microsoft.PowerShell -e. Then verify with pwsh -v and switch to the latest with pwsh and to check the version with $PSVersionTable.PSVersion:    
![Version](./images/version.png)    
Then re-install with Install-Module Microsoft.Graph, ExchangeOnlineManagement -Scope CurrentUser -Force 
And when this happens:  
![Yellow](./images/yellow.png)
Check the PowerShell version by running $PSVersionTable.PSVersion.Major and run Get-InstalledModule Microsoft.Graph, ExchangeOnlineManagement | Select Name, Version. If it prints the current version number then its fine. For PowerShell if its 7, also good.    
Then cd into the folder on host computer and to allow downloaded scripts to run, type: Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned. Then run Get-ChildItem C:\Users\user\github name -Recurse -File | Unblock-File.    
Be good to add a few folders in the repo so run:    
mkdir scripts\common, scripts\identity, scripts\conditional-access, scripts\security, scripts\exchange, scripts\incident-response, data -Force
Then type Move-Item C:\Users\user\Downloads\LabCommon.psm1 scripts\common\  
*These scripts was made by Claude*    
Then run Import-Module .\scripts\common\LabCommon.psm1 -Force and import the script and if this occurs: 
![Error4](./images/error4.png)  
The solution is to unblock the file by running: 
Unblock-File .\scripts\common\LabCommon.psm1 and checking the policy by running Get-ExecutionPolicy-List and see if CurrentUser says RemoteSigned or not. If not run Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force.   
This time it will work so run: Connect-Lab -AdminUpn adm-yourname@yourdomain.com with the admin domain and wait a couple times for sign in prompts. 
Then check how many licenses are left with: Get-MgSubscribedSku | Select SkuPartNumber, ConsumedUnits, @{n='Total';e={$_.PrepaidUnits.Enabled}} and unlock the rest of the files with Get-ChildItem . - Recurse File | Unblock-File which should show.  
Then find the domain with for user addresses by typing Get-MgDomain | Select Id, IsDefault, IsVerified. 
Then run: .\scripts\identity\New-LabUsers.ps1 -Domain jon-maillab.org -CreateDepartmentGroups -WhatIf and watch the dry run go. 
Then run it live without -WhatIf:   
![Run](./images/run.png)    
The users and department groups have been created.  
And check Microsoft 365:    
![Users](./images/users.png)    
And to fully verify run these from the screenshot:  
![Test](./images/test.png)  
Now since the users are created its time to do a leaver test on two users for a test run by running .\scripts\identity\Invoke-Leaver.ps1 -UserPrincipalName kdube@jon-maillab.org -WhatIf:  
![One](./images/one.png)    
![Two](./images/two.png)    
This shows both the manager links for both users and the steps taken such as password reset, mailbox conversion, and more. Then run a live version next without -WhatIf.    
![Error5](./images/error5.png)  
Note the red means the password reset failed but everything else worked.    
*Downloaded a new LabCommon.psm1 from Claude*
Then delete the old one and put the new LabCommon.psm1 in there instead, then run Get-ChildItem . -Recurse -File | Unblock-File. Then close and open a new PowerShell script.   
In the new PowerShell script run:   
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Bypass -Force   
Import-Module .\scripts\common\LabCommon.psm1 -Force    
$null = Reset-LabPassword -UserPrincipalName kdube@jon-maillab.org and should show  
![Action](./images/action.png)  
Then verify by running these commands:  
![Script](./images/script.png)  
Then check with ecross by running:  
.\scripts\identity\Invoke-Leaser.ps1 -UserPrincipalName eross@jon-maillab.org with no errors this time: 
![Ran](./images/ran.png)    

# Access, Enforcement, and Lockout
First after adding Claude generated New-LabAccessModel.ps1 do a test run with .\scripts\groups\New-LabAccessModel.ps1 -Domain jon-maillab.org -CreateBreakGlass -BreakGlassDomain patchlab26.onmicrosoft.com -WhatIf to see if a test run works.    
And make sure to run: Connect-MgGraph -NoWelcome -Scopes User.ReadWrite.All,Group.ReadWrite.All,Directory.ReadWrite.All,RoleManagement.ReadWrite.Directory,Policy.ReadWrite.ConditionalAccess,Policy.Read.All,Application.Read.All,UserAuthenticationMethod.ReadWrite.All,IdentityRiskyUser.ReadWrite.All,AuditLog.Read.All,DelegatedPermissionGrant.ReadWrite.All,User-PasswordProfile.ReadWrite.All,AdministrativeUnit.ReadWrite.All,RoleEligibilitySchedule.ReadWrite.Directory just in case PowerShell was signed out of.   
After running:  
![Test1](./images/test1.png)    
Since it worked, run without -WhatIf.   
![Test2](./images/test2.png)    
Since 2 break glass accounts were created, sign in as one of them to confirm they work. 
After sigining as one:  
![Sign](./images/sign.png)  
Then run this command to assign licenses:   
![Command](./images/command.png)    
After verifying that the script worked, verify it with: 
'adm-helpdesk','adm-useradmin','adm-exchange','adm-secops','adm-soc' | ForEach-Object {
  Get-MgUserLicenseDetail -UserId "$_@jon-maillab.org" | Select-Object @{n='User';e={$_}}, SkuPartNumber
}   
Its time to move on to Conditional access with a What-if Test run with: 
.\scripts\conditional-access\Deploy-ConditionalAccess.ps1 -BreakGlassUpn bg-admin1@patchlab26.onmicrosoft.com,bg-admin2@patchlab26.onmicrosoft.com -IncludeRiskPolicies -WhatIf:    
![Access](./images/access.png)  
Then live without -WhatIf.  
![Live](./images/live.png)  
Since its read only go to the Entra admin center -> Conditional Access -> Policies and they should be there:    
![Policy](./images/policy.png)  
Then click on CA001, click on edit or view and get here:    
![Edit](./images/edit.png)  
Then click on users and set to specific and exclude SG-CA-Exclusions and save it.   
Then go check security defaults by going to Overview -> Properties -> scroll down and click on manage security defaults and change it to disabled from enabled with the reason being my organization is using conditional access.   
Then go to Authentication Methods and make sure that Microsoft Authenticator and Temporary Access Pass is enabled. With TAP enabled, temporary access pass codes can be sent out and used for different users run:  
foreach ($u in 'dpatel','mlee','pshah','anguyen','adm-secops','adm-helpdesk') {
  $tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId "$u@jon-maillab.org" -BodyParameter @{ lifetimeInMinutes = 60; isUsableOnce = $false }
  [pscustomobject]@{ User = $u; TAP = $tap.TemporaryAccessPass }
}
Then sign as one of the users in a private window with their email and sign in with the TAP code to sign in and get here:   
![SIgned](./images/signed.png)  
Then go to outlook.office.com and teams.microsoft.com to verify:    
![Outlook](./images/outlook.png)    
![Teams](./images/teams.png)    
And through checking sign in logs through Monitoring & Health:  
![Events](./images/events.png)  
And through read only view: 
![Read](./images/read.png)  
And from checking the admin sign in from earlier:   
![Admin](./images/admin.png)    
Which shows not applicable since its a break glass account. 
And when checking the second admin account: 
![Admin1](./images/admin1.png)  
Then sign in with TAP as one of the adm accounts and reach here:    
![Error](./images/error6.png)   
Then sign as another adm account, such as adm-secops since last was adm-helpdesk and reach the same error message as before since the script created them without licenses. Then go check the logs: 
![Sec](./images/sec.png)    
With CA001 it shows not applied for all users since its a regular member, lets check one of adm-helpdesk's logs:    
![Scope](./images/scope.png)    
From looking over this, adm-helpdesk is not covered by CA002 with the cause being the role doesn't pick up admin assignments, so run this:  
Group of all admin accounts
$g = New-MgGroup -DisplayName 'SG-Admin-Accounts' -Description 'All admin accounts (CA002 targets this in addition to roles)' -MailEnabled:$false -MailNickname 'sgadminaccounts' -SecurityEnabled:$true -GroupTypes @()
foreach ($a in 'adm-helpdesk','adm-useradmin','adm-exchange','adm-secops','adm-soc') {
  $u = Get-MgUser -Filter "userPrincipalName eq '$a@jon-maillab.org'"
  New-MgGroupMember -GroupId $g.Id -DirectoryObjectId $u.Id
}

Add the group to CA002, keeping the roles and the exclusion
$p = Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq 'CA002-Require-MFA-Admins'
$users = @{
  includeRoles  = @($p.Conditions.Users.IncludeRoles)
  includeGroups = @($g.Id)
  excludeGroups = @($p.Conditions.Users.ExcludeGroups)
}
Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $p.Id -BodyParameter @{ conditions = @{ users = $users } }  
Then issue a new TAP for adm-helpdesk by running: 
foreach ($u in 'dpatel','mlee','pshah','anguyen','adm-secops','adm-helpdesk') {
  $tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId "$u@jon-maillab.org" -BodyParameter @{ lifetimeInMinutes = 60; isUsableOnce = $false }
  [pscustomobject]@{ User = $u; TAP = $tap.TemporaryAccessPass }
} 
And sign in on entra.microsoft.com and then go check the logs:  
![More](./images/more.png)  
Since it still isn't working check the policy stuff by running: 
![Status1](./images/status1.png) 
The dump shows the IncludeUsers as empty, fix CA001 by running: 
$p = Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq 'CA001-Require-MFA-AllUsers'
Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $p.Id -BodyParameter @{
  conditions = @{ users = @{ includeUsers = @('All'); includeGroups = @(); excludeGroups = @('b2df6909-276d-417d-b7b9-ddfbf26b7f00') } }
} 
And check the other policies too: 
![Status2](./images/status2.png)  
Fix it by running:  
$excl = (Get-MgGroup -Filter "displayName eq 'SG-CA-Exclusions'").Id
$p = Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq 'CA001-Require-MFA-AllUsers'
Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $p.Id -BodyParameter @{
  conditions = @{ users = @{ includeUsers = @('All'); includeGroups = @(); excludeGroups = @($excl) } }
} 
And verifying from here:  
![Status3](./images/status3.png)  
With that all are now correct time to rerun conditional access with this script with -WhatIf: 
.\scripts\conditional-access\Deploy-ConditionalAccess.ps1 -BreakGlassUpn bg-admin1@patchlab26.onmicrosoft.com,bg-admin2@patchlab26.onmicrosoft.com -AdminAccountUpn adm-helpdesk@jon-maillab.org,adm-useradmin@jon-maillab.org,adm-exchange@jon-maillab.org,adm-secops@jon-maillab.org,adm-soc@jon-maillab.org -IncludeRiskPolicies -WhatIf. Should result: 
![Scope1](./images/scope1.png)  
Then run without what if but see a mismatch or some dups:  
![Mismatch](./images/mismatch.png)  
Since its complaining about duplicates run: 
Get-MgGroup -Filter "displayName eq 'SG-Admin-Accounts'" | ForEach-Object {
  [pscustomobject]@{ Id = $_.Id; Created = $_.CreatedDateTime; Members = @(Get-MgGroupMember -GroupId $_.Id -All).Count }
} 
Which should show the dups: 
![Dup](./images/dup.png)  
To delete, run this in sequence:

```powershell
$keep = '3c7f8bc7-bf0a-49be-b591-a75ca616b422'
$extras = Get-MgGroup -Filter "displayName eq 'SG-Admin-Accounts'" | Where-Object Id -ne $keep
$policies = Get-MgIdentityConditionalAccessPolicy -All

foreach ($g in $extras) {
    $used = $policies | Where-Object {
        $_.Conditions.Users.IncludeGroups -contains $g.Id -or
        $_.Conditions.Users.ExcludeGroups -contains $g.Id
    }

    if ($used) {
        Write-Warning "SKIPPING $($g.Id): used by $($used.DisplayName -join ', ')"
        continue
    }

    Remove-MgGroup -GroupId $g.Id
    Write-Host "Deleted duplicate $($g.Id)"
}
```
Get-MgGroup -Filter "displayName eq 'SG-Admin-Accounts'" | Select-Object Id, DisplayName  
Which should keep the specific id, filters to see whether the SG group has more dups and checks the policies for extras and deletes the dups and run the commands from this:  
![Commmand1](./images/command1.png) 
Which should show only one version and verifies the users within the group and then rerun the Deploy-ConditionalAccess.ps1 script once again: 
![Script1](./images/script1.png)  
Which should verify now with the green indicator, then go verify with bg-admin1, dpatel and adm-helpdesk. After getting the new TAPs by running:  
foreach ($u in 'dpatel','adm-helpdesk') {
  $tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId "$u@jon-maillab.org" -BodyParameter @{ lifetimeInMinutes = 60; isUsableOnce = $false }
  [pscustomobject]@{ User = $u; TAP = $tap.TemporaryAccessPass }
} 
For bg-admin1:  
![Test3](./images/test3.png)  
For Dev Patel:  
![Dev](./images/dev.png)  
With it showing CA001 as a success. 
For adm-helpdesk: 
![Adm](./images/adm.png)  
Since adm is success for CA001 and not for 2, check the group and policy by running:  
$keep = '3c7f8bc7-bf0a-49be-b591-a75ca616b422'
Get-MgGroupMember -GroupId $keep | ForEach-Object { $_.AdditionalProperties['userPrincipalName'] }
(Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq 'CA002-Require-MFA-Admins').Conditions.Users | Select-Object IncludeGroups, ExcludeGroups  
ANd result: 
![Info](./images/info.png)  
Then wait a couple minutes and should see it update:  
![Update](./images/update.png)  
The enforcement is now complate or at least on track. 

Then its time to move on to configuring DNS and DKIM. 
Start by getting the Microsoft records by running:  
Get-MgDomainServiceConfigurationRecord -DomainId jon-maillab.org |
  Select-Object RecordType, Label, Text, MailExchange, CanonicalName, Ttl | Format-List 
And since it will likely error message about privileges go to -> Settings -> Domains -> jon-maillab.org -> DNS records and verify it has the correct configurations.  
Then go to Cloudflare and go to the domain's DNS records and turn off email routing if its there or on. 
Then its time to create a shared mailbox by running:  
New-Mailbox -Shared -Name "SecOps Alerts" -PrimarySmtpAddress secops-alerts@jon-maillab.org
Add-MailboxPermission -Identity secops-alerts@jon-maillab.org -User <your admin UPN> -AccessRights FullAccess -AutoMapping $true  
And the result: 
![Mail](./images/mail.png)  
Then run the following from this screenshot to create DKIM config and check its status: 
![Ran1](./images/ran1.png)  
What the error means is that it already exists, now its time to check the permissions with: 
Get-MailboxPermission secops-alerts@jon-maillab.org | Where-Object { $_.User -ne 'NT AUTHORITY\SELF' } | Select-Object User, AccessRights 
![Permissions](./images/permissions.png)  
And get the DKIM records by running: Get-DkimSigningConfig -Identity jon-maillab.org | Format-List Domain, Enabled, Selector1CNAME, Selector2CNAME  
![Record](./images/record.png)  
Then check the DNS names to see if they resolve:  
Resolve-DnsName selector1._domainkey.jon-maillab.org -Type CNAME  
Resolve-DnsName selector2._domainkey.jon-maillab.org -Type CNAME  
Which they should and enable signing afterwards with Set-DkimSigningConfig -Identity jon-maillab.org -Enabled $true, then run a WhatIf for mail protection: 
.\scripts\security\Deploy-MailProtection.ps1 -Domain jon-maillab.org -SecurityAdminEmail secops-alerts@jon-maillab.org -ProtectedUsers 'Casey Morgan;cmorgan@jon-maillab.org','Jordan Hartley;jhartley@jon-maillab.org' -WhatIf 
![What](./images/what.png)  
Without WhatIf: 
![V](./images/v.png)  
And verify with the commands from the screenshot: 
![V1](./images/v1.png)  
The important ones from the above is threshold of 3, the two C suite protected, autoforwardingmode is off, filefilter and ZAP are on, AllowClickThrough is false and Action: DynamicDelivery is set and all should print enabled. 
Then check the rule scope from this picture:  
![Phish](./images/phish.png)  
And then verify SPF, DMARC, and DKIM like so: 
![Mail1](./images/mail1.png)
Then I signed in as Dev Patel and sent an email to myself:  
![Outbound](./images/outbound-spf-dkim-dmarc-pass-blurred.png)  
Then run a trace in Exchange and through the command line:  
![Trace](./images/trace.png)  
![V2](./images/v2.png)  
Then do a inbound test to Dev and check in mail and command line: 
![I](./images/i.png)  
and in mail:  
![Result](./images/result.png)  
From this image it shows as arc=pass which shows intactness.  
Then its time to do protection tests by sending emails to Dev by doing GTUBE spam, safe links.  
For GTUBE, i sent:  
![Tube](./images/tube.png)  
For Safe Links i sent an email with a link attached which when hovering over it changes to include safelinks. 
When looking at details for GTUBE spam test:  
![S](./images/s.png)  
Shows with SFV:SPM and CAT:SPM which means spam. Then its time to test out auto-forward block by running: 
Set-Mailbox dpatel@jon-maillab.org -ForwardingSmtpAddress you@gmail.com 
And send an email internally to Dev and wait a few moments to receive the block:  
![Block](./images/block.png)  
This comes up with running Get-HostedOutboundSpamFilterPolicy | Select-Object Name, AutoForwardingMode  
![Off](./images/off.png)  
With the custom set to off it doesn't have to depend on Microsoft's one staying similar. Then turn it off by running: 
Set-Mailbox dpatel@jon-maillab.org -ForwardingSmtpAddress $null -ForwardingAddress $null  
Get-InboxRule -Mailbox dpatel@jon-maillab.org | Select-Object Name, ForwardTo, RedirectTo, Enabled  
Then to check for authenticator for admin account run:  
Get-MgUserAuthenticationMethod -UserId jontaylor@patchlab26.onmicrosoft.com | ForEach-Object { $_.AdditionalProperties['@odata.type'] } 
Which should show:  
![Result1](./images/result1.png)  
And run to check for legacy authentication: 
$since = (Get-Date).AddDays(-7).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")  
Get-MgAuditLogSignIn -Filter "createdDateTime ge $since" -All | 
  Where-Object { $_.ClientAppUsed -in 'Exchange ActiveSync','Other clients','IMAP4','POP3','Authenticated SMTP' } | 
  Select-Object CreatedDateTime, UserPrincipalName, ClientAppUsed, AppDisplayName 

Now its time to enforce policies like CA003 so run: 
$p = Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq 'CA003-Block-Legacy-Auth'  
Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $p.Id -State enabled  
Then wait around 10 minutes and run:  
Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -like 'CA00*' | Sort-Object DisplayName | Select-Object DisplayName, State | Format-Table -AutoSize 
![3](./images/3.png)  
Since this is testing CA003, it is good. Then sign in as Dev Patel through myaccount.microsoft.com for account and Outlook, then head to Entra -> Monitoring -> Sign in logs and check Conditional Access on the dev patel log: 
![Log](./images/log.png)  
With that it shows the correct result, noe time for CA002.  
Run:  
$p = Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq 'CA002-Require-MFA-Admins' 
Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $p.Id -State enabled  
Then wait around 10 minutes.  
Then open adm-secops in security.microsoft.com, adm-helpdesk in entra.microsoft.com, and bg-admin1 in myaccount.microsoft.com.  
ADM-Secops log: 
![Sec1](./images/sec1.png)  
ADM-Helpdesk log: 
![Help](./images/help.png)  
And BG-Admin1:  
![Bg](./images/bg.png)  
Unlike the other two since BG is a admin account and has the expected result of No MFA. 
Results can also be pulled in as text by running this command with result:  
![Result2](./images/result2.png) 
And confirm the policies by running:  
![Confirm](./images/confirm.png)  

Now its time time to enforce CA001 start by running:  
Get-Content .\output\role-matrix.csv | ConvertFrom-Csv | Format-Table -AutoSize. Check whether adm-helpdesk is scoped to just All-Finance or not: 
![Scope2](./images/scope2.png)  
Then issue the TAPs for sign in like so:  
foreach ($a in 'adm-helpdesk','adm-useradmin','adm-exchange','adm-secops','adm-soc') {  
  $tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId "$a@jon-maillab.org" -BodyParameter @{ lifetimeInMinutes = 60; isUsableOnce = $false } 
  [pscustomobject]@{ Account = $a; TAP = $tap.TemporaryAccessPass } 
} 
Then sign in as adm-helpdesk at entra.microsoft.com and go to Users -> dpatel and click on reset password and should go through:  
![Reset](./images/reset.png)  
Then go to Ben Foster and try to reset his password 
![Foster](./images/foster.png)  
And try to create a new user: 
![User](./images/user.png)  
Next sign in as adm-useradmin and create a user and see this: 
![User1](./images/user1.png)  
And editing a group:  
![Group](./images/group.png)  
Then go to Protection -> Conditional Access and see no access:  
[Con](./images/connect.png) 
Then sign in as admin-exchange at admin.exchange.microsoft.com and go to Recipients -> Mailboxes and see the mailboxes: 
![Box](./images/box.png)  
And resetting a user password as well:  
![Reset1](./images/reset1.png)  
Next sign in as adm-secops at security.microsoft.com and open the incidents and alerts section and see about changing a status of an alert: 
![Alert](./images/alert.png)  
Since there are no alerts to edit, move on to entra.microsoft.com and try to create an user:  
![Create](./images/create.png)  
Next sign in as adm-soc in security.microsoft.com and look at both incidents and alerts:  
![Incident](./images/incident.png)  
![Alert1](./images/alert1.png)  
Since there are no incidents and alerts, there is nothing to look at, along with changing a setting or classification since there are none. 

Now its time to add the eligible assignments with What if run first, then run the live one with:  
.\scripts\groups\New-LabAccessModel.ps1 -Domain jon-maillab.org -AssignmentType Eligible  
![Eligible](./images/eligible.png)  
Then run to confirm existence:  
$ids = $before.PrincipalId | Select-Object -Unique  
Get-MgRoleManagementDirectoryRoleEligibilitySchedule -All | Where-Object { $_.PrincipalId -in $ids } |  
  Select-Object @{n='Role';e={$defs[$_.RoleDefinitionId]}}, DirectoryScopeId, PrincipalId | Format-Table -AutoSize  
![Id](./images/id.png)  
Then remove:  
![Remove](./images/remove.png)  
Which is a What if run to run it again without it and verify from this picture: 
![Removed](./images/removed.png)  
And confirm the eligible assignments are there: 
![Perm](./images/perm.png)  

Next go to Entra ID -> ID Governance -> Privileged Identity Management -> Microsoft Entra roles and go to Settings  
[IDGov](./images/idgov.png) 
And edit Security Admin, User Admin, Exchange Admin and Helpdesk Admin and add: 
Activation maximum duration: 2 hours  
On activation, require: Azure MFA and justification 
Require approvalL off. Then afterwards to see for times:  
[Modify](./images/modify.png) 
Then test with a TAP with adm-secops at entra.microsoft.com, then go check Conditional Access in the sign in logs:  
![Denied](./images/denied.png)  
This means that it doesn't have an active role anymore. Then go to Id Governance to PIM and click on my roles and get here: 
![PIM](./images/pim.png)  
Then click on activate, give the reason and click on activate which should grant access to Defender but there aren't any logs or incidents to check.  
Then click on Audity History within PIM and notice the recent audits: 
![Audit](./images/audit.png)  
![Audit1](./images/audit1.png)  
Then go deactivate it and get the result while no role is held by running in the picture: 
![Role](./images/role.png)  

Now time to do a lockout drill start by running Test-Path .\scripts\conditional-access\Invoke-LockoutDrill.ps1 to check to see if its there.  
Then do a what if run first with: 
.\scripts\conditional-access\Invoke-LockoutDrill.ps1 -Phase Start -Domain jon-maillab.org -WhatIf 
![Drill](./images/drill.png)  
Then without what if: 
![Drill1](./images/drill1.png)
Running this creates the drill user account with a password and since it expects to say locked out, go to myaccount.microsoft.com and sign in and see the lockout:  
![Lock](./images/lock.png)  
Then lets run:  
.\scripts\conditional-access\Invoke-LockoutDrill.ps1 -Phase Verify -Domain jon-maillab.org and wait a few minutes, then sign in bg-admin1 at entra.microsoft.com and go Sign in logs in Conditional access and look at the log with drill account and disable the CA-DRILL-Block-DrillGroup, but first notice the failure:  
![Failure](./images/lockout-drill-policy-failure-blurred.png) 
Then go to Conditional Access -> Policies and click on CA-DRILL and change the status of on to off, then open up myaccount.microsoft.com and get signed in as drill-user: 
![Drill2](./images/drill2.png)  
Then run .\scripts\conditional-access\Invoke-LockoutDrill.ps1 -Phase Cleanup -Domain jon-maillab.org to delete the user and policy, then enforce CA0001.  
Start by issusing TAPs to a few users by running: 
$tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId dpatel@jon-maillab.org -BodyParameter @{ lifetimeInMinutes = 60; isUsableOnce = $false } 
$tap.TemporaryAccessPass  
Then run: 
$p = Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq 'CA001-Require-MFA-AllUsers' 
And: Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $p.Id -State enabled 
To enforce CA001 and then wait around 10 minutes or so, and with enforcing MFA, dont use TAPs since MFA will not pop up.  
Lets use tbrooks since they haven't been used yet so use his password by running: 
Import-Csv .\output\initial-passwords.csv | Where-Object UserPrincipalName -like 'tbrooks*' and sign in and see the MFA screen: 
![MFA](./images/mfa.png)  
Which shows that MFA works so get it set up in the Authenticator app and get signed in and check the logs in Sign in Logs:  
![MFA1](./images/mfa1.png)    
With CA001 enforced, time to move on to the phishing part.

# Phishing
To begin, lets start by creating a shared mailbox by running: 
New-Mailbox -Shared -Name "Support" -PrimarySmtpAddress support@jon-maillab.org 
Add-MailboxPermission -Identity support@jon-maillab.org -User dpatel@jon-maillab.org -AccessRights FullAccess -AutoMapping $true  
Which will create the shared mailbox called support and give dpatel read access only: 
![Mail2](./images/mail2.png)  
Then send an email to dpatel and a couple other accounts with a subject or Need help and in the message say: Quick favor, are you at your desk? I need you to handle a payment today? and send it to them.  
![Email](./images/email.png)  
Something to note here is that the email didn't get quarantined, probably because my gmail display name didn't change over but the antiphish worked so lets redo the first email by changing my name to Casey Morgan and send the email again.  
After sending it again, it doesn't pop up again in the Dev Patel outlook, which means likely quarantine so go to Exchange and go to Message Trace and trace emails from the sender and see the results: 
![Trace1](./images/trace1.png)  
This shows the message was successfully quarantined and prevented the email from being fully sent.  
Now I sent a another message to Dev Patel for a password phishing email:  
![Reset](./images/reset2.png) 
Hovering over the link presents a link with safelinks.protection.outlook.com with it and after clicking on it:  
![Link](./images/link.png)  
![Safe](./images/safe.png)  
Now go to Defender -> Email & Collaboration -> Explorer and notice different things from there like the emails sent:  
![Sent](./images/sent.png)  
With different classifications as well: 
Email threat class: 
![Class](./images/class.png)  
With this split between class and task. 
URL clicks: 
![Click](./images/click.png)  
![Click1](./images/click1.png)  
Sender domain:  
![Domain](./images/domain.png)  
Delivery action:  
![Action1](./images/action1.png)  
![Action2](./images/action2.png)  
Sender most of the time was my own gmail, outlook test emails, and a marketing email from SMTP GO once, November 27th emails were blocked since I did a few emails that seemed risky. I also checked incidents and alerts too and found no detections for any alerts or detections so in production will require fine tuning and creation.  
In Advanced hunting enter in the KQL: 
Email Events
| where Timestamp > ago(1d) and SenderFromAddress has "gmail.com" 
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes 
Then hit enter: 
![Query](./images/query.png)  
From this KQL, notice the emails that were detected along with deliveryaction, subject, sender and recipient, the timestamp and threat types of phish and spam. 
Then run anaother KQL to get the URL click on from the password reset one:  
EmailUrlInfo  
| where Timestamp > ago(3h) 
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, Workload
| order by Timestamp desc 
![Click2](./images/click2.png)  
Notice from this image the details of the timestamp, account affected, the url, actiontype, and worklaod and shows the link was rewritten.  
Run a third and final KQL with: 
EmailUrlInfo  
| where Timestamp > ago(6h) and Url has "example.com"
| project Timestamp, NetworkMessageId, Url, UrlDomain 
![Query1](./images/query1.png)  
From this KQL, it shows that the click was allowed and went through. In production, links need to properly verified and checked to ensure that no malicious or risky actors or threats can get in.  

# Identity Protection
Start by issuing a TAP sequence here by running:  
$tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId dpatel@jon-maillab.org -BodyParameter @{ lifetimeInMinutes = 60; isUsableOnce = $false }
$tap.TemporaryAccessPass  
Then go to myaccount.microsoft.com and fail the sign in at least 3 times before signing in with the TAP.  
Do make the mailbox peristant run:  
New-InboxRule -Mailbox dpatel@jon-maillab.org -Name "Invoice forward" -SubjectContainsWords "invoice","payment" -ForwardTo "your.address@gmail.com" 
New-InboxRule -Mailbox dpatel@jon-maillab.org -Name "Hide alerts" -SubjectContainsWords "security alert","password" -DeleteMessage $true  
![Rule](./images/rule.png)  
And to confirm they work run: 
Import-Module .\scripts\common\LabCommon.psm1 -Force  
Get-InboxRule -Mailbox dpatel@jon-maillab.org | Select-Object Name, Enabled, ForwardTo, DeleteMessage 
(Get-LabPersistence -UserPrincipalName dpatel@jon-maillab.org).InboxRules | Format-Table Name, Suspicious, ForwardTo, DeleteMessage -AutoSize 
![Run1](./images/run1.png)  
From this, it shows that Invoice Forward and Hide Alerts are enabled and Suspicious: True is on.  
Then search through the log and set to 24 hrs by running: 
Search-UnifiedAuditLog -StartDate (Get-Date).AddHours(-24) -EndDate (Get-Date) -Operations New-InboxRule -ResultSize 50 | Select-Object CreationDate, UserIds, Operations 
![Dates](./images/dates.png)  
This shows 3 events that occurred from yesterday of a time period from 4:48:00 PM to 4:48:37 AM with the operations saying New-InboxRule. Since this was done by my admin account this was done to simulate attacker persistance. 
Also something to notice from what I did is that there are duplicate events and five rows there when I did it 3 times.  
Run:  
![Command2](./images/command2.png)  
Something that I learned from this is that the unified audit log can return the same event twice or multiple times, so in production I would deduplicate by event ID before counting. 
To check more, run the commands from this screenshot to get the shape of the duplicate record:  
![Look](./images/look.png)  
And the foreach command along with Get-InboxRule, shows which one was the placeholder.  
to get rid of the placeholder rule run: 
$bad = Get-InboxRule -Mailbox dpatel@jon-maillab.org | Where-Object { "$($_.ForwardTo)" -like '*your.address@gmail.com*' }  
$bad | Select-Object Name, Identity 
But I ran into an error:  
![Error7](./images/error7.png)
It seems that the command from Claude, as part of the first test of the cleanup commands against real rule objects failed on a parameter conflict.  
Correct commands are, with whatif:  
![Placeholder](./images/placeholder.png)  
Since it went without an error run as:  
$bad | ForEach-Object { Remove-InboxRule -Identity $_.Identity -Confirm:$false }  
Then run Get-InboxRule -MailBox dpatel@jon-maillab.org | Select-Object Name, Enabled for the result:  
![Rule1](./images/rule1.png)  
And shows that the mailbox now only has and holds two planted rules of Hide Alerts and Invoice Forward. 

# Containment 
Start by running (Get-MgContent).Scopes -contains 'IdentityRiskEvent.Read.All' to verify its status as true:  
![True](./images/true.png)  
Then download the Tor browser from torproject.org, install and click connect in it  
![Tor](./images/tor.png)  
Then enter in https://login.microsoftonline.com and login as Dev Patel. At the TAP screen, click on use the password instead and type in the wrong password several times.  
After doing it 3 times, enter in the TAP and then open up https://outlook.office.com and notice the outlook icon still trying to open:  
![Open](./images/open.png)  
And eventually opens up:  
![Mail3](./images/mail3.png)  
Then wait around 10 minutes or so and run:  
$since = (Get-Date).AddHours(-3).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") 
Get-MgAuditLogSignIn -Filter "userPrincipalName eq 'dpatel@jon-maillab.org' and createdDateTime ge $since" -Top 10 |  
  Select-Object CreatedDateTime, IPAddress, @{n='Country';e={$_.Location.CountryOrRegion}}, @ {n='ErrorCode';e={$_.Status.ErrorCode}}, RiskLevelDuringSignIn, RiskState |  
  Sort-Object CreatedDateTime | Format-Table -AutoSize  
![Signin](./images/signin.png)  
Something interesting to note with the Tor browser is the country code, AT, which is that of Austria and over the course of the time listed, it shows as increasing from medium to high and an error code of 0. 
Then run: 
Get-MgRiskDetection -Filter "userPrincipalName eq 'dpatel@jon-maillab.org'" | Select-Object DetectedDateTime, RiskEventType, RiskLevel, IPAddress 
Get-MgRiskyUser -Filter "userPrincipalName eq 'dpatel@jon-maillab.org'" | Select-Object RiskLevel, RiskState  
![Risk](./images/risk.png)  
From this image it shows 15 detections with quite a few of them as anonymizedIPAddress ranging from medium to high with one anonalous token and dpatel classified as a medium risk user.  
Then to cast a wider net run: 
Get-MgAuditLogSignIn -Filter "userPrincipalName eq 'dpatel@jon-maillab.org' and createdDateTime ge $since" -Top 60 |  
  Select-Object CreatedDateTime, IPAddress, @{n='Country';e={$_.Location.CountryOrRegion}}, @ {n='ErrorCode';e={$_.Status.ErrorCode}}, AppDisplayName, RiskLevelDuringSignIn | 
  Sort-Object CreatedDateTime | Format-Table -AutoSize  
![More1](./images/more1.png)  
With the top error codes, 51026, mean they are the login failure codes that have been needed with the country codes interestingly changing from Austria to Germany. 
To view it from report only policies run: 
Get-MgAuditLogSignIn -Filter "userPrincipalName eq 'dpatel@jon-maillab.org' and createdDateTime ge $since" -Top 60 | ForEach-Object { 
  $s = $_ 
  $s.AppliedConditionalAccessPolicies | Where-Object DisplayName -match '^CA00[456]' |  
    Select-Object @{n='Time';e={$s.CreatedDateTime}}, @{n='Country';e={$s.Location.CountryOrRegion}}, @ {n='Policy';e={$_.DisplayName.Substring(0,5)}}, Result 
} | Sort-Object Time, Policy | Format-Table -AutoSize 
![Report](./images/report.png)  
From looking over this result, the CA004s show for outside Austria for Germany as reportonlyfailure which means this should have been blocked, CA005s show reportOnlySuccess for sign ins that were medium or high risk. The CA006s show reportOnlyNotApplied since the risk for Dev Patel is only medium and not high. 
Then go to Entra Admin -> ID Protection and check Risky Users, Sign Ins and Detections: 
Risky User  
![Users1](./images/users1.png)  
![Risky](./images/risky.png)
Risky Sign In   
![Risky1](./images/risky1.png)  
![Risky2](./images/risky2.png)  
![Risky3](./images/risky3.png)  
![Risky4](./images/risky4.png)  
Risky Detection 
![Detection](./images/detection.png)  
![Detection1](./images/detection1.png)  
![Detection2](./images/detection2.png)  
Then run this command to export the detections, after creating a evidence folder, from this picture and confirm the connection: 
![Command3](./images/command3.png)  
Which should create the csv file for further investigation. 
Then get a snapshot of the data by running: 
![Before](./images/before.png)  
With $before meaning to do something different by running from the picture: 
![Log1](./images/log1.png)  
What the log shows from the 5:11:20 to 5:11:37 timeframe that the event add eligible member to role was requested and done which means assignments were created.  
From 5:26:56 to 5:26:58, the event Remove scoped member from role for the adms in which the permanent roles were removed. 
From 5:35:08 to 5:36:14, the event Update role setting in PIM ran 4 times where was the activation rules being set up.  
From 5:50:15 to 5:50:21, the event adm-secops was added to a role and group.  
At 5:54:51, the event Process role removal request failed for adm.secops. 
From 5:58:24 to 5:58:31, the deactivation request for secops was requested and completed. 
The likely reason as to why for the 4.5 minute delay between 50 and 54 is likely because of this from this pictures command:  
![Reason](./images/reason.png)  
The duration was too short. 
To get more evidence, lets run this command from this picture:  
![Evidence](./images/evidence.png)  
To get more evidence for checking the window with no role at around 5:39:09 run from the picture: 
![Evidence1](./images/evidence1.png)  
Since it says Result: success it means the adm-secops signed into Azure Portal and CA002 returned a success message.  
Something to also check as well is to see if there still a permanent Security Reader role by running: 
![Role1](./images/role1.png)  
Something to do here is to delete the role since privleged write roles are eligible only and read only ones is permanenet because it grants no change ability and needs visibility. 
Delete by going to Entra -> ID Governance -> PIM -> Entra Roles -> Assignments -> Eligible and delete or run: 
![Remove1](./images/remove1.png)  
Then issue a TAP for adm-soc and get signed in to security.microsoft.com and see if alerts and incidents can be seen: 
Alerts  
![Alert2](./images/alert2.png)  
There are several of them, so lets click on the first one:  
![Alert3](./images/alert3.png)  
This shows some pretty good information about the attack or attempted sign ins from the Tor Browswer. 
And from Incidents: 
![Incident1](./images/incident1.png)  
Since there are several of them, lets see more about the first one listed:  
![Incident2](./images/incident2.png)  
![Incident3](./images/incident3.png)  
This evidence helps with collaborating more about what occurred when trying to sign in with the Tor Browser.  
Now after that info has been gathered, lets run a containment script with What-If first by running: 
.\scripts\incident-response\Invoke-AccountContainment.ps1 -UserPrincipalName dpatel@jon-maillab.org -ResetMfa -ConfirmCompromised -ProtectedAccounts bg-admin1@patchlab26.onmicrosoft.com,bg-admin2@patchlab26.onmicrosoft.com -WhatIf  
![Whatif](./images/whatif.png)  
Then run without it:  
![Whatif1](./images/whatif1.png)  
Since it failed on the Remove-InboxRule run this as well: 
Get-InboxRule -Mailbox dpatel@jon-maillab.org | Where-Object { $_.ForwardTo -or $_.DeleteMessage } |  
  ForEach-Object { Remove-InboxRule -Identity $_.Identity -Confirm:$false } 
![Inbox](./images/inbox.png)  
The result is good but -Mailbox remained
So how i fixed it was by redownloading the scripts from Claude and re-importing them, then running Get-ChildItem ./scripts -Recurse -File | Unblock-File and running Select-String -Path .\scripts\common\LabCommon.psm1 -Pattern 'Remove-InboxRule'  
![Removed1](./images/removed1.png)  
This is after running Get-ChildItem .\scripts -Recurse -File | Unblock-File.  
Then run Select-String -Path .\scripts\common\LabCommon.psm1 -Pattern 'concurrent requests' 
![Ran2](./images/ran2.png)  
To compare rule states run this from the picture below: 
![Compare](./images/compare.png)  
With before it shows Hide Alerts and Invoice Forward as suspicious and after only shows the Junk rule.  
Then reset and cleanup MFA by running:  
Reset-LabMfaMethods -UserPrincipalName dpatel@jon-maillab.org 
![Reset3](./images/reset3.png)  
Then run the following to confirm account enabled status is false and that the risk level is still high:  
![Check](./images/check.png)  
From this screenshot, it shows that status is false and risk is high. 
To recover run: 
.\scripts\incident-response\Invoke-AccountContainment.ps1 -UserPrincipalName dpatel@jon-maillab.org -Phase Recover -IncidentId 20261129-1428  
Which will recover the Dev Patel account and print out a OTP code and a link to register: 
![Ran3](./images/ran3.png)  
Then sign in with the OTP and get the screen of set up MFA: 
![MFA2](./images/mfa2.png)  
Then get it set up and set a new password for Dev Patel and get logged in:  
![Login](./images/login.png)  
And the recovery worked. And go check sign in logs to see the result: 
![Logs](./images/logs.png)  
Now its time to run the end state, run from this picture: 
![Check](./images/check1.png) 
What was expected out of this image was AccountEnabled to be true, no TAPs, Suspicious rules set to 0, and interestingly risk is none and remediated instead of being there.  
To get the recovery in a log run: 
![Log2](./images/log2.png)  
Error was from me trying to reset the password but didn't have the correct length.  

# Shared Mailboxes
Start by issuing a TAP for one of the users with: 
$tap = New-MgUserAuthenticationTemporaryAccessPassMethod -UserId anguyen@jon-maillab.org -BodyParameter @{ lifetimeInMinutes = 60; isUsableOnce = $false }
$tap.TemporaryAccessPass. 
And checking to see if the support email is still active: 
![Active](./images/active.png)  
Then set up permissions for it with the user by running:  
Add-MailboxPermission -Identity support@jon-maillab.org -User anguyen@jon-maillab.org -AccessRights FullAccess -AutoMapping $true 
Add-RecipientPermission -Identity support@jon-maillab.org -Trustee anguyen@jon-maillab.org -AccessRights SendAs -Confirm:$false 
Set-Mailbox support@jon-maillab.org -GrantSendOnBehalfTo @{Add="lchen@jon-maillab.org"} 
Set-Mailbox support@jon-maillab.org -MessageCopyForSentAsEnabled $true -MessageCopyForSendOnBehalfEnabled $true 
![Perm1](./images/perm1.png) 
Note that dpatel has access even though his account was compromised. To check if me, the attacker, touched it:  
$r = Search-UnifiedAuditLog -UserIds dpatel@jon-maillab.org -StartDate (Get-Date).AddDays(-4) -EndDate (Get-Date) -ResultSize 5000  
@($r | Where-Object { $_.AuditData -like '*support@jon-maillab.org*' }) | Select-Object CreationDate, Operations | Sort-Object CreationDate | Format-Table -AutoSize
"Total records searched: $(@($r).Count)"  
![Record1](./images/record1.png)  
This shows that no access was done by the attacker on the support email from dev patel then remove Dev Patel's access by running: 
Remove-MailboxPermission -Identity support@jon-maillab.org -User dpatel@jon-maillab.org -AccessRights FullAccess -Confirm:$false  
Now time to create distribution lists in PowerShell instead of doing it in website so its faster. To run in PowerShell run: 
New-DistributionGroup -Name "DL-AllStaff" -PrimarySmtpAddress allstaff@jon-maillab.org -Type Distribution 
Or go to the admin center and go to Teams & Groups -> Active Teams and groups and select on distribution list and create a distribution list, then select it and add members with the domain name in it and hit save. 
![List](./images/list.png) 
![Set](./images/set.png)  
Above was for static, now for dynamic in PowerShell which will follow based on department:  
![Dept](./images/dept.png)  
And to create a mail enabled security group which is email plus permissions can be done in both PowerShell and admin center.  
In admin center click on add a mail enabled security group and name it SG-Finance-Mail, give the owner role to either admin of head of department, assign members, and set up a group email address to something like sg-finance-mail@jon-maillab.org and hit create afterwards.  
And to only allow HR sending email to everyone run: 
Set-DistributionGroup -Identity DL-AllStaff -RequireSenderAuthenticationEnabled $true -AcceptMessagesOnlyFromSendersOrMembers ngarcia@jon-maillab.org 
Then set up Calender delegations for three users with one as the reviewer, one as the editor: 
![Ca](./images/ca.png)  
Then wait about 15 minutes or so and sign in at outlook.office.com as anguyen.  
After signing in click on the profile icon: 
![Mailbox](./images/mailbox.png)  
And click on open another mailbox and type in the address of support and get signed in. 
To test sending an email to allstaf@jon-maillab.org, have them as the recipient and will be message like this:  
![Access1](./images/access1.png)  
Warning that support doesn't have permission to email the email, then send a test email and get this back:  
![Fail](./images/fail.png)  
![Fail1](./images/fail1.png)  
And also send one to gmail address: 
![Mail4](./images/mail4.png)  
And to get some evidence from it: 
![Trace2](./images/trace2.png)  
The trace confirms that the message failed to send because of the setting in place. 

# SharePoint and Teams  
To automate the creation of several SharePoint sites start by running:  
Connect-MgGraph -NoWelcome -Scopes Group.ReadWrite.All,User.Read.All,Team.Create,Channel.Create,ChannelSettings.ReadWrite.All,Sites.Read.All
.\scripts\identity\New-LabCollaboration.ps1 -Domain jon-maillab.org -WhatIf.  
![Share](./images/share.png)  
Then run without whatif and wait a few minutes  
![Share1](./images/share1.png)  
And on the SharePoint side: 
![Point](./images/point.png)  
Click on one of them and access the SharePoint link and be greeted by:  
![Point1](./images/point1.png)  
Will try later to sign in, then check Teams:  
![Teams1](./images/teams1.png)  
Click on one of the Teams groups to view some:  
![Member](./images/member.png)  
And see that each Team has channels to talk in with Finance for example:  
![Channel](./images/channel.png)  
With each one set to private. 
For at test isssue a TAP and sign in as anguyen and open up the SharePoint site for Finance:  
![Finance](./images/finance.png)  
Then try and get access to another SharePoint site, such as HR, with the same user and the you need access screen will pop up so sign in as a HR user and get in: 
![HR](./images/hr.png)  