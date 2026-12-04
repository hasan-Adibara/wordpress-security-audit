# WordPress Security Audit Methodology

How I audit WordPress at scale: version fingerprinting, plugin and theme
analysis, code review where it matters, and hardening verification. WordPress
powers enough of the internet that treating it as a joke target is its own
security failure; the platform's security is an ecosystem-management problem,
and the audit reflects that.

## Audit workflow

Fingerprinting is passive-first: core version, themes, and plugins gathered
from asset paths, feeds, and generator tags before any active probe, then
targeted active checks only where passive signals are inconclusive. Attack
surface mapping comes second and matters more than version collection: exposed
endpoints (xmlrpc, the REST users route, admin-ajax), file editors, debug
logs, and the plugin endpoints that are reachable without authentication,
because the reachable surface is the auditable surface. Plugin risk ranking
comes third, and the method is the point: not by CVE count, but by exposure,
which plugins are reachable unauthenticated and what they do when reached. A
plugin with thirty CVEs behind authentication ranks below a silent
file-manager plugin on the login page. Code review comes fourth, targeted at
the plugins that matter: nonce verification, capability checks, and
sanitization on the data flows that are actually reachable. Hardening
verification comes last: what is actually enforced versus what a hardening
plugin claims, because a settings page is not an enforcement mechanism.

## The findings that repeat

The same five findings account for most WordPress reports. xmlrpc.php enabled
with no use case, which is a credential spray amplification service. REST user
enumeration via the users route, the classic that survives because a plugin
needed it in 2019. debug.log web-readable after a failed update, which hands
over paths and sometimes queries. Backup artifacts in the webroot: .sql and
.zip files with wp-config inside, and the credentials in them outlive the
backup's purpose. Plugin editors writable with file modifications enabled,
which converts admin compromise into host compromise and is the difference
between a CMS incident and a server incident. Each is boring; together they
are the majority of WordPress risk, and the audit checks for all five before
anything clever.

## Hardening checklist that survives

Keys and salts rotation discipline, DISALLOW_FILE_EDIT, xmlrpc disabled where
unused, REST enumeration mitigation that does not break legitimate
integrations, and update discipline with staging verification. The WAF is
framed honestly: a speed bump, not a boundary, and the audit treats WAF
presence as a control to verify rather than a box to tick. The checklist is
ordered so that the first three items eliminate the majority of automated
attack success, because hardening programs die of ambition, not of moderation.

## Reporting notes

WordPress findings get dismissed as "plugin problems" more than any other
class I report, and the counter is framing in terms of the path: which
finding, chained with which other, leads where. xmlrpc plus weak lockout
policy plus a reused password is an account takeover; the file editor plus
that takeover is a webshell; the webshell plus a writable wp-config is a
database compromise. Reporting the chain instead of the plugin listing is what
moves WordPress findings from "backlog" to "this sprint," and the audit is
written to produce chains, not lists.

## Scope and authorization

Audits run against sites you own or are authorized to test, with active
probing bounded by the engagement's change windows, and any credential testing
limited to designated accounts. Remediation changes belong to the site owner's
deployment process, and the hardening checklist is sequenced for that reality.
