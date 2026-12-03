# Runbook: compromised account

**Trigger:** confirmed or strongly suspected credential theft: risky-user alert, anonymized or impossible-travel sign-in, a user who entered credentials on a phishing page, or a rule the user didn't create. **Default severity:** Medium (standard user); High if the account is privileged or has delegated access to shared data.

## Before you start
- Never run this against break-glass or your own admin account (`-ProtectedAccounts`).
- Confirm the scripts in your working folder are current (`Select-String -Path .\scripts\common\LabCommon.psm1 -Pattern 'concurrent requests'` should match).
- Run a dry run first: dry runs prove the logic and the evidence collection, **not** commands they skip.

## 1. Contain, investigate, eradicate
```powershell
.\scripts\incident-response\Invoke-AccountContainment.ps1 -UserPrincipalName <user> -ResetMfa -ConfirmCompromised -ProtectedAccounts <break-glass UPNs> -WhatIf
.\scripts\incident-response\Invoke-AccountContainment.ps1 -UserPrincipalName <user> -ResetMfa -ConfirmCompromised -ProtectedAccounts <break-glass UPNs>
```
It blocks sign-in, revokes sessions, resets the password, removes MFA methods, marks the user compromised, then collects sign-ins, audit records (actor and targeted-mailbox events), risk detections and a persistence snapshot, and removes forwarding or deleting inbox rules. Evidence goes to `evidence/incidents/<id>-<user>/`.

## 2. Check what the script reported
- Any `WARN` or error (a transient Graph conflict on MFA removal is retried; a failed eradication step means finish by hand: `Remove-InboxRule -Identity <rule identity>`, with **no** `-Mailbox`).
- Save a manual "after" snapshot if the script stopped early: `Get-LabPersistence`.
- Review delegations on the user and shared mailboxes they could reach (`Get-MailboxPermission`, `Get-RecipientPermission`).

## 3. Recover
```powershell
.\scripts\incident-response\Invoke-AccountContainment.ps1 -UserPrincipalName <user> -Phase Recover -IncidentId <id>
```
Give the one-time password out of band. The user changes it and re-registers MFA (issue a short Temporary Access Pass if Conditional Access requires registration). After recovery, remove **only** the TAP; do not run a full MFA reset or it deletes the new registration.

## 4. Verify
```powershell
Get-MgUserAuthenticationMethod -UserId <user> | ForEach-Object { $_.AdditionalProperties['@odata.type'] }
Get-MgRiskyUser -Filter "userPrincipalName eq '<user>'" | Select-Object RiskLevel, RiskState, RiskDetail
Get-LabPersistence -UserPrincipalName <user> | Select-Object InboxRules, Forwarding
```
Expect no suspicious rules or forwarding, no leftover TAP, and risk cleared (a secured password change remediates it automatically).

## 5. Communicate and close
Tell the user what happened and what to watch for. Run the post-incident review (`docs/post-incident-review-template.md`).
