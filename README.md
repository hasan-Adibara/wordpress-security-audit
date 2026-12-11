# WordPress security audit: the plugin tree is the attack surface, and the census comes before everything

WordPress runs roughly forty percent of the web, and the security industry treats it as a punchline -- then gets breached by it. My position is not affection for the platform; it is arithmetic. WordPress core is a hardened, fast-patched codebase with a competent security team. The risk lives in the plugin ecosystem: tens of thousands of components written to wildly varying standards, deployed by site owners who install a slider plugin the way they install a mobile game.

A WordPress audit that starts by scanning core has misread the threat model. The plugin tree is the attack surface, and this methodology is built for it: enumerate components, classify them by vulnerability shape, audit the authentication surface, and only then argue about hardening.

## Enumerate the components before you test anything

Every audit begins with a component census: what plugins and themes are installed, which are abandoned, which are closed-source freemium with a vulnerable free tier, which versions are current. The passive routes read HTML source (`wp-content/plugins/<slug>/` asset URLs, the generator meta tag, theme `style.css` header comments); the active routes probe `readme.txt`, `changelog.txt`, and static asset paths under plugin directories to fingerprint versions. The census is not reconnaissance decoration; it is the audit's work plan, because a single abandoned plugin with a known unauthenticated vulnerability outranks every hardening misconfiguration on the site combined:

```
# passive census from rendered HTML
curl -s https://target.tld/ | grep -oE 'wp-content/(plugins|themes)/[a-z0-9_-]+'
# active version confirmation per plugin
curl -s https://target.tld/wp-content/plugins/contact-form-7/readme.txt | head -20
```

The census reframes responsibility. Site owners hear "WordPress" when a vendor says their site was breached, patch core, and consider it closed -- while the vulnerable component from 2019 is still installed and still reachable. The audit's most valuable output is often the components inventory with abandonment status, because that inventory predicts next year's incident, not just this quarter's.

## The abandonment clock

The model that organizes the census work is what I call the abandonment clock: every installed component is running down a clock that starts when its maintainer loses interest, and the site's risk is the number of clocks running and how far each has wound. The clock's mechanics: a plugin abandoned in the repository keeps working, keeps being installed, and stops receiving fixes, while the public vulnerability databases track plugin and theme vulnerability counts in the five figures. Reading the clock is cheap: the WordPress.org directory exposes `last_updated` per slug, a `readme.txt` stable tag years behind the current release is a winding clock, and a premium plugin whose vendor's domain lapsed has struck: the component's next CVE has no fix coming at all. Remediation for a wound-down clock is replace or remove -- there is nothing to update to -- a procurement conversation the CVE scanner never starts.

## The plugin vulnerability taxonomy is learned, not intuited

Plugin vulnerabilities cluster into a small set of recurring shapes, and knowing the shapes turns a census into targeted testing. AJAX actions registered with `wp_ajax_` that check `is_user_logged_in()` but not capability -- the missing `current_user_can('manage_options')` -- are the classic authenticated privilege gap. Admin pages whose `admin_init` handlers trust `$_REQUEST` parameters. Shortcode and template-include paths that pass user input into SQL without `$wpdb->prepare()`. Upload handlers that validate MIME type but not extension, or extension but not content. REST routes under `wp-json/<plugin>/v1/` registered with `permission_callback => '__return_true'` -- an outright unauthenticated endpoint in otherwise commercial code. Each shape has a known discovery pattern and a known evidence standard, which is why the audit tests by shape across all components rather than by CVE lookup against version numbers: version data lies, because "fixed in 2.1.3" changelogs are aspirational documents.

## Why the shapes repeat

Framework inheritance, not developer stupidity. WordPress's plugin API makes insecure registration paths easier than secure ones -- `__return_true` is a legal permission callback, AJAX actions default to authenticated-any-role, and nonces protect against CSRF but not against authorization. A plugin author who learned PHP from tutorials will produce insecure code forever, and the platform will run it without complaint.

## The wp-admin and authentication surface deserves its own pass

Login-surface decisions map directly to attacker economics: whether `wp-login.php` is rate-limited, whether XML-RPC (`xmlrpc.php`) is enabled -- `system.multicall` historically amplified credential attempts into single requests -- whether application passwords and two-factor are enforced for admin roles.

Once an admin account is guessed, the platform's own features complete the compromise: the theme editor and the plugin upload path both provide arbitrary PHP execution to `manage_options` holders by design. The blunt version: an authenticated administrator in WordPress *is* code execution -- the platform treats it as a feature. That collapses the usual distinction between web compromise and server compromise and makes admin-account protection the single most valuable control: enforce two-factor for privileged roles, disable the file editors (`DISALLOW_FILE_EDIT` in `wp-config.php`), restrict plugin installation, and audit which users hold `manage_options`.

## The operator decision path through a WordPress audit

The audit has forks, and two of them go wrong the same way every time. Fork one: brute-force the login or census the components first? The tempting option is the credential attack -- it feels like testing, produces a clean log, and WPScan automates it. Wrong turn: against a site with sane rate limiting it produces nothing, against one without it can lock out the client's editors mid-business-day, and even success buys a low finding when the component census has not run yet -- because the unauthenticated plugin exploit sitting in the census outranks a guessed password every time. The right order is census, then shapes, then the login surface last and gently. Fork two: the census finds an abandoned plugin with a public exploit. Run the PoC now? The tempting option is yes -- it is public, it is "just a proof." Wrong turn: public WordPress PoCs frequently mutate state (create admin users, drop files) and the "exploit" against production is indistinguishable from the real compromise it predicts. The right move is to read the PoC, reduce it to the minimal harmless request that demonstrates the missing check -- the 200 that should have been a 403 -- and reserve the full chain for a staging copy, where the client can watch it land. Fork three: version numbers show everything current -- audit done? The tempting option is to close. Wrong turn: version data lies in both directions -- changelogs that claim fixes they never shipped, freemium plugins whose free tier is years behind, and the shapes-based testing exists precisely because the census cannot certify code the census cannot see. Every fork in this audit resolves by the same rule: the census is the map, the shapes are the tests, and the CVE feed is neither.

## Hardening is a perimeter argument, and most of it is theater

The hardening market sells security through obscurity at industrial scale -- rename `wp-login.php`, move `wp-content`, block WPScan user agents, add a login captcha. Hardening that does matter is structural: file permissions that keep the webroot non-writable by the PHP user (eliminating the plugin-editor and theme-upload code-execution paths), a database user without FILE privilege (killing `SELECT ... INTO OUTFILE` paths), WAF rules that genuinely virtual-patch known plugin vulnerabilities, and offsite backups with tested restore.

Follow the money instead: spend the budget where attacker economics concentrate. The adversary does not defeat your renamed login page; they exploit the contact-form plugin's unauthenticated upload, land as `www-data`, and read `wp-config.php` -- which is why `wp-config.php` hardening (unique salts, secret-key hygiene, and the knowledge that its database credential is game over for the entire content store) is the crown-jewel control. Obscurity controls raise the cost of the cheapest attack; structural controls raise the cost of the successful one. Only the second category has ever saved a client of mine.

## Quantitative reality: the census in numbers

The audit's headline numbers are worth stating plainly because they set expectations for clients who arrive with scanner output. Core: WordPress core issues security releases on a roughly 4-8 week cadence, and `wp core verify-checksums` settles file-level integrity in seconds -- a control most compromised sites never ran. Components: the census on a typical business site returns 20 to 40 plugins; on neglected estates, 40 to 80, with a fifth to two-fifths carrying an available update at any moment. Credential math: an XML-RPC `system.multicall` batches on the order of hundreds of credential attempts into one HTTP request, so a rate limit counted in requests-per-minute permits hundreds of thousands of password guesses per day where the limit was meant to allow dozens. User enumeration: `/wp-json/wp/v2/users` returns the full author list in one request on default installs, and `?author=N` walks it in N requests; neither requires any attack tooling at all.

## Detection surface: what remains observable after compromise

When a WordPress site is compromised, the exploitation request may be gone in seconds, but the artifacts are stubborn. What I actually build detections on: webserver access logs filtered for POSTs to plugin PHP files that normally never receive POSTs -- the unauthenticated plugin exploit's signature is an anomalous verb against a component path, not a signature match; new files under `wp-content/uploads/` with PHP extensions or `.htaccess` content -- uploads should be a PHP-less zone, and any executable there is incident-grade by itself; the `wp_users` and `usermeta` tables -- a new administrator row (capability `administrator` in `wp_usermeta.meta_key = 'wp_capabilities'`) created outside change control is the persistence mechanism in roughly half the compromises I respond to; and scheduled task drift in the `wp_options` `cron` entry, because malware loves `wp_cron` as a re-infection timer. WP-CLI makes the checks scriptable:

```
wp user list --role=administrator --format=csv
wp plugin list --update=inactive --fields=name,version
find wp-content/uploads -name '*.php' -o -name '.htaccess'
```

| Signal | Artifact | Meaning | Noise |
|---|---|---|---|
| POST to dormant plugin path | access log verb anomaly | plugin exploit attempt | low |
| PHP file in uploads/ | filesystem | achieved code execution | none |
| New admin row in usermeta | DB audit | persistence via user creation | low |
| modified core checksums | `wp core verify-checksums` | file-level compromise | low |
| XML-RPC multicall bursts | access log | credential attack in progress | low |
| cron drift in wp_options | DB audit | re-infection timer | medium |

## Cost accounting: which audit step spends what

The WordPress audit's noise ledger is unusually favorable, and the ordering should exploit it. The passive census -- HTML source, asset URLs, directory metadata -- costs the target nothing and identifies the majority of the attack surface. The active census probes (`readme.txt`, static assets) are GETs to public files that every crawler on earth also requests, and a full census of 40 plugins is under a hundred requests. The shapes-based testing is quiet by construction: one authenticated POST per missing-capability check, one crafted request per SQLi shape, one uploaded file that the audit deletes immediately. The loud tiers are credential testing (XML-RPC multicall bursts are visible in any access log) and any PoC that mutates state -- file drops, user creation -- which are indistinguishable from the real compromise and belong on staging only. The professional pattern inverts the usual order: spend the first day on the free census and quiet shapes, which on most estates finds the critical finding before anything loud has run.

## Failure modes and how they announce themselves

Failure one: the census reports a plugin version that the vulnerability database says is safe, and the shapes pass -- yet the site is running vulnerable code. Cause: page caches serve stale asset URLs, or a must-use plugin under `wp-content/mu-plugins/` shadows the versioned one. Wrong recovery: trust the census. Right recovery: enumerate mu-plugins explicitly (`wp plugin list --status=must-use`), purge or bypass cache during verification, and treat any mismatch between served behavior and declared version as its own finding. Failure two: the staging environment validates an exploit that production does not reproduce -- because production runs a WAF virtual patch, a hardened `uploads` mount, or a different plugin build. Wrong recovery: report the staging result as the estate's risk. Right recovery: diff the configurations (`wp config get`, WAF rule exports, mount flags) and price the finding at production's actual enforcement. Failure three: the login-rate test locks the client's editors out mid-morning. The tell arrives as an urgent message, not a log line. Right recovery: the pre-agreed unlock procedure and an immediate stop to credential testing -- which is why the engagement plan names an operations contact before the first login attempt. Failure four, the insidious one: `wp core verify-checksums` passes on a site that is definitely backdoored, because the malware lives in the database (the `wp_options` cron entry, an injected shortcode stored in post content) and no file checksum will ever see it. The wrong recovery is declaring file integrity "clean, case closed." The right one is pairing the file check with the database checks -- cron drift, admin rows, post content diffs -- because in WordPress the compromise and the filesystem have an optional relationship.

## Audit rhythm beats audit depth

A once-per-year WordPress audit is a compatibility artifact from a threat model that no longer exists. What did the site install in April? Components auto-update or do not; new plugin vulnerabilities publish daily; a site audited clean in March can install a vulnerable component in April and be exploited in May. The mature posture is continuous component-inventory discipline -- know what is installed, know what is abandoned, patch within the disclosure window -- with the deep audit reserved for architectural questions: who holds admin, what can the PHP user write, where does the database credential lead.

One admission from the incident side: the biggest compromises I have responded to on WordPress estates were not sophisticated -- they were an abandoned component plus an unrotated admin password, aging quietly for a year between audits. The audit calendar was the vulnerability.

WordPress core is not your problem -- your problem is the forty plugins you forgot you installed, and the audit that does not start with their inventory has already skipped the part that matters.


## Dialectic

WordPress security audits oscillate between two failed poles: the checkbox scan that runs wpscan and calls the result an audit, and the exhaustive code review that costs more than the site generates revenue. The useful position treats the plugin estate as an attack-surface ledger with a decay rate -- every installed component is a liability that compounds daily while its maintainer stays funded, and flips to a time bomb the day they stop. The scan pole misses the ledger; the review pole cannot keep pace with the decay. An audit earns its fee when it produces a ranked inventory with abandonment dates and exploit windows, not a screenshot of a clean scanner run.

## End-to-End Trace

1. **Inventory.** Enumerate every plugin, theme, and core version -- active and inactive -- from the REST API, directory listing, and the filesystem itself. Transition: inactive plugins are not safer, they are just unpatched invisibly.
2. **Exposure map.** For each component, what is reachable unauthenticated: ajax handlers, REST routes, shortcodes, uploaded-file paths. Transition: a vulnerable endpoint nobody can reach is a finding with a severity of "inventory hygiene"; a reachable one is an incident.
3. **Known-vuln correlation.** Match versions against the wpvulndb-style datasets, but read the advisory rather than trusting the banner -- "fixed in 4.2" means nothing if the hosting auto-updater silently rolled back.
4. **Auth-path testing.** Admin surface: who holds admin, is the login rate-limited, does the password-reset flow leak enumeration, can a subscriber reach contributor-capability endpoints. Transition: most real WordPress breaches arrive through a valid account, not an RCE.
5. **Persistence review.** On estates with known compromise, audit mu-plugins, the uploads directory for PHP, scheduled tasks in wp_options, and theme-editor history. Transition: what you find here rewrites the remediation plan from "update plugins" to "rebuild host".

## Actor-Tier Analysis

- **Tier 1 (mass-scanning).** Works public advisory exploits against every reachable WordPress site at scale. Defeated by patching velocity alone; against this tier your only real control is the hours between disclosure and update.
- **Tier 2 (targeted ecommerce/publishing).** Chases Woo-commerce checkout flows, subscriber-to-admin escalation via broken ajax capability checks, and abandoned niche plugins with zero-day quality bugs. The plugin ledger and capability testing exist for this tier.
- **Tier 3 (webshell farmers).** Do not exploit WordPress at all -- they buy access from Tier 1/2 and their work is persistence and lateral movement from wp-content to the database credential and beyond. Detection of this tier is filesystem and database integrity monitoring, which no plugin scanner performs.

## Detection Engineering Artifact

Sigma rule for the classic WordPress persistence tell -- PHP written into the uploads tree:

```yaml
title: PHP File Created in WordPress Uploads Directory
id: wp-uploads-php-drops
status: stable
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|contains|all:
            - '\wp-content\uploads\'
            - '.php'
    condition: selection
falsepositives:
    - Sites that legitimately execute PHP from uploads via misconfigured must-use loaders (fix them, do not allowlist them)
level: high
```

On a busy multi-site server expect a handful of hits a month from sloppy dev workflows; that residual budget is acceptable precisely because the true-positive case is rare and catastrophic. Pair the rule with a nightly diff of the mu-plugins directory and the wp_options `active_plugins` and `_transient_*` blobs, where 90% of durable WordPress persistence hides after the shell is cleaned.

## What I Would Hunt Next

(1) Every ajax and REST action registered with `wp_ajax_nopriv_` or `register_rest_route` without a `permission_callback` -- that grep takes minutes and reliably finds subscriber-level privilege issues on real estates. (2) Components whose last update predates their last published vulnerability: abandonment is the leading indicator that predicts next quarter's breach. (3) The reset-password and user-enumeration flows on any site with paid accounts, because credential-layer weakness outperforms plugin exploitation for an attacker who has picked a target.

## Proof of concept

`v5-poc/wordpress-security-audit-poc.py` is the component-plus-auth-surface analyzer: version-stamped components diffed against the abandonment clock, then a grep of every `wp_ajax_nopriv_` action and REST route without a `permission_callback`:

```python
unprot = [l for l in lines if "register_rest_route" in l
          and "permission_callback" not in l]
```

On the embedded fixture it reports `legacy-slider` 2.1 abandoned since 2019 with a known RCE chain, two nopriv actions and one unprotected REST route, and the mu-plugin persistence check. Live mode sweeps a wp-content tree you exported from a site you own.

## The lab

`v5-lab/wordpress-security-audit-lab.yml` runs WordPress 6 on :8088 with a deliberately abandoned lab plugin -- an unauthenticated export action and an unprotected REST route -- so the fix is one line to flip and re-run against.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
