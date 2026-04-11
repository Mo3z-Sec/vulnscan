
import os                    # used to read environment variables and build file paths
from dotenv import load_dotenv   # reads your .env file and loads keys into the environment

# This must be called before any os.getenv() calls below.
# It finds the .env file in your project root and loads it automatically.
load_dotenv()

# ─── API Keys ─────────────────────────────────────────────────────────────────
# os.getenv("KEY", "") means: read KEY from environment, default to empty string if missing.
# An empty string means the feature that needs this key will simply be skipped.

NVD_API_KEY       = os.getenv("NVD_API_KEY", "")       # for CVE lookups
SHODAN_API_KEY    = os.getenv("SHODAN_API_KEY", "")     # for passive mode
GREYNOISE_API_KEY = os.getenv("GREYNOISE_API_KEY", "")  # for threat intel

# ─── Scan profiles ────────────────────────────────────────────────────────────
# The user picks a profile with --scan quick / full / stealth / passive.
# main.py reads the profile name and pulls all settings from here in one shot.

SCAN_PROFILES = {

    "quick": {
        # Only scan the 1024 "well-known" ports (assigned by IANA).
        # These are the ports almost every server uses: 80 (HTTP), 443 (HTTPS), 22 (SSH), etc.
        "ports":          list(range(1, 1025)),

        # How many threads run simultaneously. 100 threads means 100 ports
        # are being probed at exactly the same time.
        "threads":        100,

        # How long to wait for a port to respond before giving up (seconds).
        # 0.5s is aggressive — good for local networks, may miss slow hosts.
        "timeout":        0.5,

        # Separate timeout for banner grabbing — we give it more time because
        # the port is already confirmed open and we're waiting for the service
        # to send us its greeting message.
        "banner_timeout": 2.0,
    },

    "full": {
        # All 65,535 ports. This takes much longer but finds non-standard services
        # like a web server running on port 8888 or SSH moved to port 2222.
        "ports":          list(range(1, 65536)),
        "threads":        200,
        "timeout":        0.5,
        "banner_timeout": 3.0,
    },

    "stealth": {
        # A hand-picked list of the most commonly exploited ports.
        # Fewer ports + slower threads + longer timeout = harder to detect in logs.
        "ports":          [21, 22, 23, 25, 53, 80, 110, 139, 143,
                           443, 445, 993, 995, 3306, 3389, 5900, 8080, 8443],
        "threads":        50,
        "timeout":        1.0,    # slower = less noisy on the network
        "banner_timeout": 3.0,
    },

    "passive": {
        # No packets sent to the target at all.
        # We query Shodan/Censys instead — they already have scan data on most IPs.
        "ports":          [],     # empty list = nothing to scan
        "threads":        0,
        "timeout":        0,
        "banner_timeout": 0,
    },
}

# ─── Paths ────────────────────────────────────────────────────────────────────

# __file__ is a Python built-in that refers to the current file (config.py).
# os.path.dirname(__file__) gives us the folder it lives in — the project root.
# We build all other paths relative to this so the tool works on any machine.
BASE_DIR = os.path.dirname(__file__)

CACHE_DIR   = os.path.join(BASE_DIR, "data", "cache")    # CVE cache files
SCANS_DIR   = os.path.join(BASE_DIR, "data", "scans")    # saved JSON scan results
REPORTS_DIR = os.path.join(BASE_DIR, "data", "reports")  # generated HTML reports

# ─── CVE / NVD settings ───────────────────────────────────────────────────────

# The NVD (National Vulnerability Database) is the official US government CVE database.
# This is the API endpoint we send requests to in Phase 2.
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# How many hours a cached CVE result stays valid before we re-fetch it.
# 24 hours means we won't hammer the API on repeated scans of the same target.
CACHE_TTL_HOURS = 24

# If True, the tool never makes any outbound API calls.
# It reads from locally downloaded NVD JSON feeds instead.
# Can be set via --offline flag OR by adding VULNSCAN_OFFLINE=true to .env
OFFLINE_MODE = os.getenv("VULNSCAN_OFFLINE", "false").lower() == "true"

# ─── MITRE ATT&CK ─────────────────────────────────────────────────────────────

# We'll download the ATT&CK dataset once and cache it locally as a JSON file.
# Phase 4 reads this file to map CVEs to attack techniques.
ATTACK_CACHE_FILE = os.path.join(CACHE_DIR, "attack_stix.json")


# ─── Exploit Ready Score weights ──────────────────────────────────────────────
# The ERS is a weighted sum across four factors, all contributing to a 0–10 score.
#
# Example: a CVE with CVSS 9.8 + public exploit + Metasploit module + actively exploited
# scores: (9.8 * 0.40) + (10 * 0.25) + (10 * 0.20) + (10 * 0.15) = 3.92+2.5+2.0+1.5 = 9.92
#
# The weights must add up to exactly 1.0.
ERS_WEIGHTS = {
    "cvss":               0.40,   # base severity — biggest single factor
    "exploit_public":     0.25,   # does a working exploit exist anywhere?
    "metasploit_module":  0.20,   # can any script kiddie run it in one command?
    "actively_exploited": 0.15,   # is it being used in real attacks right now?
}