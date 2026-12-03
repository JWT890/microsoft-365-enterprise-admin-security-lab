# Incident record: compromised account (exercise)

**Status:** closed. **Type:** simulated, operator-driven exercise in a lab tenant. No real credential theft occurred; the scenario assumes a user who clicked a phishing link is compromised, and the "attacker" sign-ins were made by the operator through the Tor network.
**Severity (my rating):** Medium. One standard user, no admin rights, no confirmed data loss. See the severity matrix.
**Time zones:** all times are UTC unless marked local. PowerShell output from the Graph cmdlets, the unified audit log and the containment script are UTC; the portal and Outlook on the web show local time (UTC-6). Cross-check: a PIM assignment shown as 11:11:37 PM on 26 Nov in the portal appears as 05:11:37 on 27 Nov in the audit log.

## Summary
A Finance user (`dpatel`) was treated as compromised after interacting with a phishing message. Sign-ins from anonymizing networks were detected by Identity Protection within seconds. The account was contained, two attacker-style inbox rules (one forwarding, one deleting) were removed, and the account was recovered with a password change and re-enrolled MFA. Risk cleared automatically.

## Timeline
| When | Event | Source |
|---|---|---|
| Fri 27 Nov, 4:12 PM local | "Need help" message delivered to three inboxes. Sender display name was not a protected name, so no impersonation block was expected. | OWA screenshot |
| Fri 27 Nov, 4:18 PM local | "Password expires today" message with a link delivered; the link was clicked. It opened a harmless documentation page. | OWA, browser screenshot |
| Sat 28 Nov, 04:48 UTC | Persistence planted by the operator from the admin account: two forwarding rules (one with a placeholder address pasted by mistake, later removed) and one delete rule | Unified audit log, 3 `New-InboxRule` events |
| Sun 29 Nov, 02:35-02:55 UTC (Sat 8:35-8:55 PM local) | Sign-ins via Tor: first exit in Germany, then Austria. Wrong-password attempts logged as `UserLoginFailed`. | Sign-in log, audit log |
| Same minutes | Identity Protection: 14 `anonymizedIPAddress` detections (medium and high) and 1 `anomalousToken` (medium). Detection times match the sign-ins to within seconds. Sign-in risk rose from medium to high; user risk medium, `atRisk`. | Risk detections |
| Same sign-ins | Report-only Conditional Access: CA004 `reportOnlyFailure` (would block), CA005 `reportOnlySuccess` (MFA would be required), CA006 `reportOnlyNotApplied` (user risk not yet high) | Sign-in log |
| 20:25 UTC | Containment script dry run (`-WhatIf`): evidence collected, no changes | Script log |
| 20:28 UTC | Containment run: sign-in blocked, sessions revoked, password reset, confirmed compromised. **TAP removal failed** (Graph "concurrent requests" conflict). **Eradication failed** (see Problems). | Script log |
| After | Inbox rules removed manually; manual "after" snapshot saved | Mailbox query, `persistence-after-manual.json` |
| Sun 29 Nov, 21:55-22:06 UTC (3:55-4:06 PM local) | Recovery: one failed sign-in (50126), then success, MFA re-registered (Microsoft Authenticator) | Sign-in log, security info page |
| After recovery | Risk state **none / remediated** (`userPerformedSecuredPasswordChange`) | `Get-MgRiskyUser` |

## Indicators and evidence
- Anonymizing exit IPs in Germany and Austria; `anonymizedIPAddress` and `anomalousToken` detections
- Inbox rules: "Invoice forward" (forwards to an external address), "Hide alerts" (deletes mail on keywords)
- Evidence folders: `evidence/incidents/20261129-1425-dpatel` (pre-check) and `20261129-1428-dpatel` (containment): persistence before/after, sign-ins (44), audit records (96 unique), risk detections (16)

## What worked
- Identity Protection flagged the anonymized sign-ins as they happened.
- Report-only Conditional Access showed that CA004 and CA005 would have intervened, and that CA006 would not have applied at medium user risk.
- The containment script collected evidence, blocked sign-in, revoked sessions and reset the password. The outbound forwarding policy would have stopped any message leaving through the forward rule.
- The recovery path (password change, MFA enrolment) cleared the user risk without manual dismissal.

## Problems found in my own response tooling
1. **Stale module in the working folder.** The inbox rule removal used `-Mailbox` together with an Identity that already contains the mailbox, and failed. The fix existed but wasn't in the folder I ran from. A dry run cannot catch this because it skips the removal command.
2. **TAP removal conflict.** Graph rejected one change because several were in flight. The script now retries.
3. **The audit search missed events where the victim wasn't the actor.** The planted rules were created from an admin account, so searching by the user missed them. The script now also searches mailbox changes by the user's object ID, and de-duplicates (the search returned some events twice).
4. **A recovery step I'd normally use (`Reset-LabMfaMethods`) removes all MFA methods and would delete the newly registered Authenticator.** After recovery, remove only the TAP.

## Improvements
- Enforce CA005 (sign-in risk) and CA006 (user risk) in production so a risky user is challenged and must change the password automatically. Enforce CA004 only after allowing for travel and VPN users.
- Alert on break-glass use and on new external-forwarding inbox rules.
- Run containment against a disposable account first, with the manual fallback commands ready.
