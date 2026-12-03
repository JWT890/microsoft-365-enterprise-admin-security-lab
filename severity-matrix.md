# Severity matrix

Pick the highest row that fits. Re-rate when facts change.

| Severity | Criteria | Examples | First response | Escalate to |
|---|---|---|---|---|
| **Low** | No account or data affected; control worked as designed | Spam or phish quarantined; a user reports a message that was blocked | Review and close within 1 working day | None |
| **Medium** | One standard user affected or a message reached inboxes; no admin rights, no confirmed data loss | A phish delivered to a few users; one compromised standard account (the Day 8 exercise) | Contain within 1 hour of confirmation | Security lead |
| **High** | Admin or privileged account affected, several users compromised, confirmed data access or exfiltration, or external forwarding in place | A compromised helpdesk or exchange admin; mass mail sent from a compromised account | Contain immediately, start evidence collection | Security lead and management |
| **Critical** | Global admin or break-glass account compromised, or tenant-wide impact | Break-glass sign-in that wasn't a drill; malicious Conditional Access change | Break-glass procedure, all hands | Management, legal and compliance as needed |

Roles in this lab: one operator plays incident lead, analyst, and approver. In production these are separate people.
