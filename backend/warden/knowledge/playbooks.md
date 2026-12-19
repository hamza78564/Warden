# Incident response guides (starter knowledge base)

These guides are retrieved by Warden's RAG pipeline and passed to the model as
context. Add your own company policies and past incident write-ups to the same
folder (Markdown or text) and they will be indexed too.

## Compromised cloud user (brute force or leaked password)

1. Block the source address at the network edge (network ACL deny rule or WAF IP set). Safe and reversible.
2. Suspend console access for the user by removing the login profile, and deactivate the user's access keys. This also locks out the real owner, so tell them.
3. Revoke active sessions: attach a policy that denies all actions for tokens issued before now.
4. Review everything the identity did after the suspicious sign-in: discovery calls, data access, new keys, new users, permission changes.
5. Reset the password, enable MFA, and only then restore access.
6. If data was read successfully, follow your breach-notification policy.

## Turning on MFA for everyone

Require multi-factor authentication for every human user. In AWS, use an IAM
policy that denies all actions unless aws:MultiFactorAuthPresent is true, or
move people to IAM Identity Center with MFA enforced. Most account takeovers
of small teams start from a password without MFA.

## Exposed instance or suspected malware on a server

Isolate the instance by swapping its security groups for a quarantine group
with no inbound or outbound rules. Take a snapshot of the disk for
investigation before changing anything else. Do not terminate the instance:
deletion is a manual decision.

## Logging was disabled

Turn the trail or sink back on immediately, then treat the identity that
disabled it as compromised until proven otherwise.

## Routine internet scanning

Search engines (Googlebot, Bingbot) and research scanners probe every public
address constantly. Rejected probes from these networks need no action. Make
sure only intended ports are open.

## Sign-in from a new location

If the sign-in used MFA and the person's usual device and browser, it is most
likely travel or a new network. Confirm with the person if in doubt. Without
MFA, or from an anonymizing network, treat it as a possible account takeover.

## Infrastructure change by a deployment pipeline

Changes made by your CI/CD role that match a recent deploy are expected.
Opening ports 80 or 443 on a web tier is normal; opening SSH, RDP or database
ports to 0.0.0.0/0 is not.
