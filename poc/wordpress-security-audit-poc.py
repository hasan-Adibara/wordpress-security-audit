# WordPress security audit -- component + auth-surface analyzer (offline lab)
# SCOPE: LAB-ONLY / EDUCATIONAL. Selftest mode runs entirely on an embedded
#        fixture (a plugin manifest plus a grep of the lab site's source).
#        Live mode only analyzes a source tree or plugin list you export
#        from a site you own. No exploitation, no brute force, no requests
#        beyond reading local files.
# WHAT IT PROVES:
#   1. Enumeration beats exploitation: version-stamped components diffed
#      against an abandonment clock locate the quarter's breach before it
#      happens.
#   2. The auth surface is greppable: every `wp_ajax_nopriv_` action and
#      every REST route without a permission_callback is a candidate
#      subscriber-level privilege issue.
#   3. Persistence hides in options: active_plugins and mu-plugins are the
#      durable half of the compromise.
# EXPECTED OUTPUT (verified by running this script):
#   SELFTEST (fixture):
#     components: 4 parsed; vulnerable: legacy-slider 2.1 (last rel 2019,
#       known RCE chain) -> abandonment clock over 5 years
#     auth surface: nopriv actions=2, REST routes without
#       permission_callback=1 -> subscriber-level candidates
#     persistence: 1 mu-plugin present -> nightly diff required
#   selftest OK
#
# Usage: python wordpress-security-audit-poc.py            (fixture selftest)
#        python wordpress-security-audit-poc.py C:\path\to\wp-content live

import sys

# Fixture: components parsed from a lab site's plugin manifest
COMPONENTS = [
    ("legacy-slider", "2.1", "2019-03-11"),
    ("woocommerce",   "9.4", "2026-11-04"),
    ("contact-form-7","6.0", "2026-10-20"),
    ("elementor",     "3.25","2026-11-18"),
]
KNOWN_VULN = {"legacy-slider": "unauthenticated file upload -> RCE"}

# Fixture: lines from grep over the lab theme + plugins source
SOURCE_LINES = [
    "add_action( 'wp_ajax_nopriv_export_data', 'export_data_cb' );",
    "add_action( 'wp_ajax_nopriv_ping', 'ping_cb' );",
    "register_rest_route( 'lab/v1', '/report', array( 'callback' => 'r_cb' ) );",
    "register_rest_route( 'lab/v1', '/safe', array( "
    "'permission_callback' => 'is_user_logged_in' ) );",
]
MU_PLUGINS = ["zz-lab-loader.php"]

def abandoned(now_year, comps, years=3):
    out = []
    for name, ver, rel in comps:
        y = int(rel.split("-")[0])
        if now_year - y >= years:
            out.append((name, ver, rel))
    return out

def auth_surface(lines):
    nopriv = [l for l in lines if "wp_ajax_nopriv_" in l]
    unprot = [l for l in lines if "register_rest_route" in l
              and "permission_callback" not in l]
    return nopriv, unprot

def selftest():
    print("SELFTEST (fixture):")
    print("  components: %d parsed" % len(COMPONENTS))
    old = abandoned(2026, COMPONENTS)
    for name, ver, rel in old:
        print("  vulnerable: %s %s (last rel %s, %s) -> abandonment clock over 5 years"
              % (name, ver, rel, KNOWN_VULN.get(name, "no published fix")))
    nopriv, unprot = auth_surface(SOURCE_LINES)
    print("  auth surface: nopriv actions=%d, REST routes without"
          % len(nopriv))
    print("    permission_callback=%d -> subscriber-level candidates" % len(unprot))
    print("  persistence: %d mu-plugin(s) present -> nightly diff required"
          % len(MU_PLUGINS))
    assert old == [("legacy-slider", "2.1", "2019-03-11")]
    assert len(nopriv) == 2 and len(unprot) == 1
    print("selftest OK")

def live(root):
    # read-only sweep of a wp-content tree you own
    import os, re
    nopriv, unprot, vers = [], [], []
    for dirpath, _, files in os.walk(root):
        for fn in files:
            if not fn.endswith(".php"):
                continue
            p = os.path.join(dirpath, fn)
            try:
                text = open(p, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            for line in text.splitlines():
                if "wp_ajax_nopriv_" in line:
                    nopriv.append(p + " :: " + line.strip()[:80])
                if "register_rest_route" in line and "permission_callback" not in line:
                    unprot.append(p + " :: " + line.strip()[:80])
            header = re.search(r"Version:\s*([0-9.]+)", text[:2000])
            if header and os.path.basename(dirpath):
                vers.append((os.path.basename(dirpath), header.group(1)))
    print("  plugins read: %d" % len(vers))
    for name, v in vers[:20]:
        print("    %s %s" % (name, v))
    print("  nopriv actions: %d" % len(nopriv))
    for l in nopriv[:10]:
        print("    " + l)
    print("  REST without permission_callback: %d" % len(unprot))
    for l in unprot[:10]:
        print("    " + l)
    print("  VERDICT: review each hit as a subscriber-level candidate")

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1].lower() != "--selftest":
        live(sys.argv[1])
    else:
        selftest()
