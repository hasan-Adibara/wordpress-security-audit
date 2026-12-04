# WordPress Security Audit Methodology

How I audit WordPress at scale â€” from version fingerprinting to plugin code review to hardening verification.

## Audit workflow
1. **Fingerprint**: core version, themes, plugins â€” passively first, then targeted active probes
2. **Attack surface mapping**: exposed endpoints (xmlrpc, REST users endpoint, admin-ajax), file editors, debug logs
3. **Plugin risk ranking**: not by CVE count â€” by exposure (which plugins are reachable unauthenticated?)
4. **Code review**: targeted at the plugins that matter â€” nonce verification, capability checks, sanitization on the data flow that matters
5. **Hardening verification**: what's actually enforced vs what a hardening plugin claims

## The findings that repeat
- xmlrpc.php enabled with no use case (credential spray amplification)
- REST user enumeration (the `?rest_route=/wp/v2/users` classic)
- Debug.log web-readable after a failed update
- Backup artifacts in webroot (.sql, .zip with wp-config inside)
- Plugin editors writable + file_mods enabled = RCE via admin compromise, so admin compromise becomes host compromise

## Hardening checklist that survives
Keys/salts rotation discipline, DISALLOW_FILE_EDIT, disable xmlrpc where unused, REST user enumeration mitigation, WAF as a speed bump not a boundary, and update discipline with staging verification.

## Reporting notes
WordPress findings often get dismissed as "plugin problems". Frame impact in terms of the path: which finding, chained with which other, leads where.

