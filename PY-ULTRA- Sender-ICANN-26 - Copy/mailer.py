#!/usr/bin/env python3
"""
Multi-SMTP Bulk Newsletter / Marketing Mailer (Python 3)

FEATURES:
- Unlimited SMTP accounts, fully configurable via smtps.txt
- Supports single SMTP mode or rotating bulk SMTP mode
- Per-SMTP send limits to avoid session or daily restrictions
- Configurable send delay between emails
- Full token support for dynamic personalization (Gammadyne-style):
    - [[_email]], [[_user]], [[_domain]], [[_company]], [[_company_full]]
    - [[_masked_email]] for privacy-friendly display
    - [[random_digits(n)]], [[random_string(n)]] for unique tokens
    - WHOIS-based company full name retrieval
    - Date/time formatting tokens (multiple formats)
    - Recursive token resolution for links and attachments
- Supports HTML and PDF attachments:
    - Token replacement inside attachment body and filename
    - Converts HTML attachments to PDF (requires pdfkit + wkhtmltopdf)
- DKIM signing (on/off) with selector and private key support
- List-Unsubscribe header support (on/off) with dynamic tokenized URLs
- Supports custom From/Reply-To modes:
    - smtp (default), custom, tokenized, spoof recipient, spoof domain
- Ignore keywords feature:
    - Skips recipients whose email or MX records match ignore.txt entries
- Email validation:
    - Skips emails with invalid syntax
    - Skips emails with **no MX records**
    - Invalid emails are logged to invalid.txt
- Logging:
    - Logs console output to log.txt with detailed per-send messages
    - Failed emails logged to failed.txt
    - Invalid/dead emails logged to invalid.txt (with reason)
    - Running and final summary printed and logged
- SMTP error handling:
    - Retries on session-limit or transient errors
    - Skips SMTP on permanent login/auth errors
    - Handles sender rejected, mailbox unavailable, or invalid recipient errors gracefully
    - Skips recipient-specific errors without blocking SMTP
- MX record caching for speed
- Color-coded terminal output for easy monitoring:
    - Green = sent, Red = failed, Yellow = invalid, Magenta = ignored
- Safe exit handling:
    - Writes final summary on Ctrl+C or script termination
- Fully modular:
    - Easy to add new SMTPs, ignore keywords, subjects, links, or attachments
    - Configurable via top toggles only

LATEST UPDATES (as of current version):
- MX lookup check: skips recipients with no MX records
- Invalid emails (syntax or no MX) are appended to invalid.txt
- Ignore keywords now check both email and MX hostnames
- Enhanced token engine for dynamic content in attachments and links
- Consistent logging and console formatting for all events
"""

import base64
import datetime
import pathlib
import random
import re
import smtplib
import ssl
import string
import sys
import time
from colorama import init, Fore, Style
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
from typing import Dict, List, Optional
import atexit
import signal
import dns.resolver
import os

# ==================================================
#   FAKER INITIALIZATION (CORRECT AND CLEAN)
# ==================================================
try:
    from faker import Faker
    faker_us = Faker("en_US")
    faker_gb = Faker("en_GB")
    faker_ca = Faker("en_CA")
    faker_au = Faker("en_AU")
    faker_de = Faker("de_DE")
except Exception:
    faker_us = None
    faker_gb = None
    faker_ca = None
    faker_au = None
    faker_de = None


# --- Logging setup ---
LOG_FILE = "log.txt"
# Overwrite log.txt at the start of each run
with open(LOG_FILE, "w", encoding="utf-8") as f:
    f.write(f"=== New run started: {datetime.datetime.now()} ===\n")


# Counters
sent_count = 0
fail_count = 0
invalid_count = 0
ignored_count = 0
skipped_count = 0

start_time = datetime.datetime.now()


# optional imports
try:
    import whois
except ImportError:
    whois = None
try:
    import pdfkit
except ImportError:
    pdfkit = None



init(autoreset=True)
ssl._create_default_context = ssl._create_unverified_context

# =============================================================================
# MANUAL TOGGLES – EDIT HERE ONLY
# =============================================================================
ENABLE_APT = True   # set to False if you don't want apt/suite
USE_SINGLE_SMTP       = False
PER_SMTP_LIMIT        = 60000      # how many sends per SMTP before rotating (your configured limit)
SEND_DELAY            = 0      # seconds between each send
HIGH_PRIORITY         = 1        # 1 = high priority headers, 0 = normal

SMTP_NICK_SINGLE      = 'smtp1'
# When USE_SINGLE_SMTP False, smtp_names will default to list(smtp_cfgs.keys()) automatically
SMTP_GROUP_BULK       = ['smtp1', 'smtp2', 'smtp3']

# SUBJECTS: a fallback template if no subject.txt is found
SUBJECT_TEMPLATE      = "null"
FROM_DISP_TEMPLATE    = "[[_company]] Registrar"      # From Name can be personalized
FROM_EMAIL_TEMPLATE   = None     # if you want a fixed from template (not used by default)

# -------------------------------------------------------------------------------
# From/Reply-To modes (choose one)
# FROM_MODE options:
#   'smtp'            = use the logged-in SMTP address (default)
#   'custom'          = use FROM_CUSTOM address (static)
#   'token'           = use FROM_TOKEN_TEMPLATE (will be personalized)
#   'spoof_recipient' = use recipient's full email address as From (dangerous/for testing)
#   'spoof_domain'    = use "info@<recipient-domain>" as From (dangerous/for testing)
# -------------------------------------------------------------------------------
FROM_MODE             = 'smtp'
FROM_CUSTOM           = "noreply@example.com"
FROM_TOKEN_TEMPLATE   = "postmaster@[[_domain]]"  # example tokenized from

# Reply-To mode: 'off' (no header), 'smtp', 'custom', 'token'
REPLYTO_MODE          = 'off'
REPLYTO_CUSTOM        = "PT Kahatex Textile Indonesia <info@ptkahatextile.com>"
REPLYTO_TOKEN_TEMPLATE= "[[_email]]"
# -------------------------------------------------------------------------------

# Read Receipt mode: 'True' (False), smtp | custom | token | spoof_recipient | spoof_domain
READ_RECEIPT_ENABLED = False   # toggle ON/OFF
READ_RECEIPT_MODE    = "spoof_recipient" # smtp | custom | token | spoof_recipient | spoof_domain
READ_RECEIPT_CUSTOM  = "info@ptkahatextile.com"   # only used if mode = custom
READ_RECEIPT_TOKEN   = "[[_email]]"  # only if mode = token

# -------------------------------------------------------------------------------

USE_DKIM              = False
DKIM_SELECTOR         = "default"
DKIM_DOMAIN           = "mycompany.com"
DKIM_PRIVATE_KEY      = pathlib.Path(__file__).with_suffix('').parent / "dkim_private.pem"

USE_LIST_UNSUB        = False
LIST_UNSUB_URL        = "https://example.com/unsub?e=[[convert_to_base64(_email,FALSE)]]"

# --------------------------
# ATTACHMENT CONFIGURATION
# --------------------------
USE_ATTACHMENT        = False    # True = send attachment
ATTACHMENT_PATH       = "att/index.html"   # actual file on disk (template for content)
# If you want the attachment filename header to be tokenized/dynamic, set ATTACHMENT_FILENAME_TEMPLATE
# Example: "[[_user]]-[[_company]]-[[random_digits(2)]]-[[random_string(3)]].html"
ATTACHMENT_FILENAME_TEMPLATE = "[[_COMPANY_NAME]]_Payment[[random_digits(5)]].pdf"  # None -> use the disk filename (but tokens allowed if you set it)
CONVERT_HTML_TO_PDF   = True   # True = convert HTML to PDF (requires pdfkit + wkhtmltopdf)
USE_TOKENS_IN_ATTACH  = True    # True = replace tokens inside the HTML attachment body
ATTACHMENT_USE_TOKENS_IN_FILENAME = True  # True => apply tokens to the attachment filename template

# -------------------------------------------------------------------------------
# IGNORE / FILTER / PATHS
# -------------------------------------------------------------------------------
CONFIG_DIR            = pathlib.Path(__file__).with_suffix('').name
FAILED_PATH           = pathlib.Path(CONFIG_DIR) / 'failed.txt'
INVALID_PATH          = pathlib.Path(CONFIG_DIR) / 'invalid.txt'
LOG_PATH              = pathlib.Path(CONFIG_DIR) / 'log.txt'

# -------------------------------------------------------------------------------
# End of toggles
# -------------------------------------------------------------------------------


# ------------------------------------------------
# CONFIGURATION LOADERS
# ------------------------------------------------
def load_txt(filename: str) -> List[str]:
    path = pathlib.Path(CONFIG_DIR) / filename
    return [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith('#')]

def load_smtps() -> Dict[str, Dict]:
    smtps = {}
    for idx, line in enumerate(load_txt("smtps.txt"), 1):
        host, port, user, pwd, limit = line.split('|')
        smtps[f'smtp{idx}'] = dict(
            host=host, port=int(port),
            user=user, password=pwd,
            limit=int(limit), sent=0,
            conn=None, blocked=False
        )
        print(f"Loaded SMTP {idx}: {smtps[f'smtp{idx}']}")
    return smtps

def load_links() -> Dict[str, str]:
    return dict(line.split('|', 1) for line in load_txt("links.txt"))
    
def load_links2() -> Dict[str, str]:
    return dict(line.split('|', 1) for line in load_txt("link2.txt"))

def load_ignore_keywords() -> List[str]:
    try:
        return load_txt("ignore.txt")
    except Exception:
        return []


def load_recipients() -> list[str]:
    recipients = []
    seen = set()

    # base dirs
    script_dir = pathlib.Path(__file__).resolve().parent
    mailer_dir = script_dir        # where mailer.py lives
    extra_dir = script_dir / "extra"

    # --- load default /mailer/lists.txt ---
    default_list = pathlib.Path("mailer") / "lists.txt"   # explicitly point to /mailer/lists.txt
    if default_list.exists():
        for ln in default_list.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if not ln or "@" not in ln:
                continue
            key = ln.lower()
            if key not in seen:
                seen.add(key)
                recipients.append(ln)

    # --- load all .txt files from /extra/ ---
    if extra_dir.is_dir():
        for p in sorted(extra_dir.glob("*.txt")):
            for ln in p.read_text(encoding="utf-8").splitlines():
                ln = ln.strip()
                if not ln or "@" not in ln:
                    continue
                key = ln.lower()
                if key not in seen:
                    seen.add(key)
                    recipients.append(ln)

    return recipients

# ============================
#  Add Read Receipt Header
# ============================
def get_read_receipt_address(recipient: str, smtp_user: str) -> str | None:
    if not READ_RECEIPT_ENABLED:
        return None

    local_part, domain = recipient.split("@", 1)

    if READ_RECEIPT_MODE == "smtp":
        return smtp_user
    elif READ_RECEIPT_MODE == "custom":
        return READ_RECEIPT_CUSTOM
    elif READ_RECEIPT_MODE == "token":
        return READ_RECEIPT_TOKEN.format(
            first=local_part.split(".")[0],
            last=local_part.split(".")[-1],
            user=local_part,
            domain=domain,
        )
    elif READ_RECEIPT_MODE == "spoof_recipient":
        return recipient
    elif READ_RECEIPT_MODE == "spoof_domain":
        return f"info@{domain}"
    else:
        return None




# ------------------------------------------------
# SUBJECT HANDLER
# ------------------------------------------------
def load_subjects() -> List[str]:
    """Load subjects from subjects.txt if it exists, else fallback to SUBJECT_TEMPLATE"""
    path = pathlib.Path("subjects.txt")
    if path.exists():
        subjects = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if subjects:
            return subjects
    return [SUBJECT_TEMPLATE]

SUBJECTS = load_subjects()


# ------------------------------------------------
# TOKEN ENGINE
# ------------------------------------------------
TOKEN_RE = re.compile(r'\[\[([^\]]+)]]')

# WHOIS cache
whois_cache = {}

def base64_url_nopad(s: str) -> str:
    return base64.b64encode(s.encode()).decode()

def title_case(s: str) -> str:
    return s.title()

def random_digits(n: int) -> str:
    return ''.join(random.choices('0123456789', k=n))

def random_string(n: int) -> str:
    return ''.join(random.choices(string.ascii_letters + string.digits, k=n))

def mask_email(email: str) -> str:
    user, domain = email.split('@',1)
    if len(user) < 4:
        keep = 2
    else:
        keep = 3
    masked = user[:keep] + '*'*(len(user)-keep)
    return masked + '@' + domain

def get_company_full(domain: str) -> str:
    if domain in whois_cache:
        return whois_cache[domain]
    if whois:
        try:
            w = whois.whois(domain)
            org = getattr(w, 'org', None) or getattr(w, 'registrant_name', None)
            if org:
                whois_cache[domain] = org
                return org
        except Exception:
            pass
    # fallback to short domain
    short = domain.split('.')[0]
    whois_cache[domain] = short
    return short

def _random_apartment():
    """Returns 'Apt 203', 'Suite 12B', or '' if disabled."""
    if not ENABLE_APT:
        return ""

    choices = [
        "Apt " + str(random.randint(1, 999)),
        "Suite " + str(random.randint(1, 999)),
        "Unit " + str(random.randint(1, 99)),
        str(random.randint(1, 9)) + "F",  # floor number format
    ]
    return random.choice(choices)


# ---- NEW: helper functions for Monotonic-style FAKER tokens and COMPANY_NAME ----
# ---- CONFIG ----
ENABLE_APT = True   # turn off if you don't want apt/flat/suite lines


# ---- RANDOM APARTMENT/UNIT GENERATOR ----
def _random_apartment(country: str):
    """Generate country-correct apartment/unit line or empty string."""

    if not ENABLE_APT:
        return ""

    # COUNTRY-SPECIFIC FORMATS
    if country == "UK":
        choices = [
            "Flat " + str(random.randint(1, 99)),
            "Unit " + str(random.randint(1, 99)),
        ]
    elif country == "AU":
        choices = [
            "Unit " + str(random.randint(1, 99)),
            "Suite " + str(random.randint(1, 999)),
        ]
    elif country == "CA":
        choices = [
            "Apt " + str(random.randint(1, 999)),
            "Unit " + str(random.randint(1, 99)),
        ]
    else:  # US / DE / fallback
        choices = [
            "Apt " + str(random.randint(1, 999)),
            "Suite " + str(random.randint(1, 999)),
            "Unit " + str(random.randint(1, 99)),
        ]

    return random.choice(choices)


# ---- MAIN FAKER VALUE GENERATOR ----
def _generate_faker_value(rec: Dict[str, str], locale: Optional[str], key: str) -> str:
    """
    Generate faker value with multi-country address support.
    Locale (string like 'us', 'gb', 'ca', 'au', 'de') takes priority.
    If locale is None or empty, fallback to recipient domain TLD detection.
    Returns a string (HTML <br> line breaks) or '' on failure.
    """
    # quick fallback when Faker wasn't initialized
    if faker_us is None:
        if key == 'company_location':
            return "123 Main St<br>Sample City, Example<br>EX 00000, USA"
        if key == 'company_name':
            return "Acme Corp"
        if key == 'user_firstname':
            return "John"
        if key == 'user_lastname':
            return "Doe"
        return ""

    # Resolve country preference
    country = None
    if locale:
        lc = locale.lower()
        if "us" in lc:
            country = "US"
        elif lc in ("gb", "uk"):
            country = "UK"
        elif "ca" in lc:
            country = "CA"
        elif "au" in lc:
            country = "AU"
        elif "de" in lc:
            country = "DE"

    # fallback: try recipient email domain/TLD
    if country is None:
        email = rec.get("recipient") or rec.get("email") or ""
        domain = email.split("@")[-1].lower() if "@" in email else domain if (domain := "") else ""
        if domain.endswith(".us"):
            country = "US"
        elif domain.endswith(".co.uk") or domain.endswith(".uk"):
            country = "UK"
        elif domain.endswith(".ca"):
            country = "CA"
        elif domain.endswith(".com.au") or domain.endswith(".au"):
            country = "AU"
        elif domain.endswith(".de"):
            country = "DE"

    # final fallback
    if country is None:
        country = "US"

    # Names / companies (use US faker by default for names/company unless you want locale variants)
    if key == 'company_name':
        try:
            # prefer locale-specific faker if available
            if country == "UK" and faker_gb: return faker_gb.company()
            if country == "CA" and faker_ca: return faker_ca.company()
            if country == "AU" and faker_au: return faker_au.company()
            if country == "DE" and faker_de: return faker_de.company()
        except Exception:
            pass
        return faker_us.company()

    if key == 'user_firstname':
        try:
            if country == "UK" and faker_gb: return faker_gb.first_name()
            if country == "CA" and faker_ca: return faker_ca.first_name()
            if country == "AU" and faker_au: return faker_au.first_name()
            if country == "DE" and faker_de: return faker_de.first_name()
        except Exception:
            pass
        return faker_us.first_name()

    if key == 'user_lastname':
        try:
            if country == "UK" and faker_gb: return faker_gb.last_name()
            if country == "CA" and faker_ca: return faker_ca.last_name()
            if country == "AU" and faker_au: return faker_au.last_name()
            if country == "DE" and faker_de: return faker_de.last_name()
        except Exception:
            pass
        return faker_us.last_name()

    # Multi-country postal formatting (returns HTML with <br> for line breaks)
    if key == 'company_location':
        try:
            if country == "US":
                street = faker_us.street_address()
                city = faker_us.city()
                state_full = faker_us.state()
                state_abbr = faker_us.state_abbr()
                zipcode = getattr(faker_us, "zipcode", lambda: faker_us.postcode())()
                return f"{street}<br>{city}, {state_full}<br>{state_abbr} {zipcode}, USA"

            if country == "UK" and faker_gb:
                street = faker_gb.street_address()
                town = faker_gb.city()
                # many UK addresses omit county; include county if present
                county = getattr(faker_gb, "county", lambda: "")()
                postcode = faker_gb.postcode()
                lines = [street, town]
                if county:
                    lines.append(county)
                lines.append(postcode)
                lines.append("United Kingdom")
                return "<br>".join([ln for ln in lines if ln])

            if country == "CA" and faker_ca:
                street = faker_ca.street_address()
                city = faker_ca.city()
                province = getattr(faker_ca, "administrative_unit", lambda: "")()
                postal = getattr(faker_ca, "postalcode", lambda: "")()
                return f"{street}<br>{city}, {province}<br>{postal}, Canada"

            if country == "AU" and faker_au:
                street = faker_au.street_address()
                suburb = getattr(faker_au, "suburb", lambda: "")()
                city = faker_au.city()
                state = getattr(faker_au, "state_abbr", lambda: "")()
                postcode = getattr(faker_au, "postcode", lambda: "")()
                if suburb:
                    return f"{street}<br>{suburb}, {city}<br>{state} {postcode}, Australia"
                else:
                    return f"{street}<br>{city}<br>{state} {postcode}, Australia"

            if country == "DE" and faker_de:
                street = faker_de.street_address()
                city = faker_de.city()
                state_like = getattr(faker_de, "state", lambda: "")()
                postcode = getattr(faker_de, "postcode", lambda: "")()
                return f"{street}<br>{state_like}<br>{postcode} {city}, Germany"

            # final fallback -> US
            street = faker_us.street_address()
            city = faker_us.city()
            state_full = faker_us.state()
            state_abbr = faker_us.state_abbr()
            zipcode = getattr(faker_us, "zipcode", lambda: faker_us.postcode())()
            return f"{street}<br>{city}, {state_full}<br>{state_abbr} {zipcode}, USA"
        except Exception:
            return ""

    return ""





# ---- NEW: Stable per-recipient random cache ----

def _ensure_random_cache(rec: Dict[str, str]):
    """Each recipient gets a dict to store stable random tokens."""
    if '_random_cache' not in rec:
        rec['_random_cache'] = {}

def _stable_random_digits(rec: Dict[str, str], n: int) -> str:
    """Return same random digits for the same token per recipient."""
    key = f"random_digits({n})"
    if key not in rec['_random_cache']:
        rec['_random_cache'][key] = random_digits(n)
    return rec['_random_cache'][key]

def _stable_random_string(rec: Dict[str, str], n: int) -> str:
    """Return same random string for the same token per recipient."""
    key = f"random_string({n})"
    if key not in rec['_random_cache']:
        rec['_random_cache'][key] = random_string(n)
    return rec['_random_cache'][key]


# Small set of common words to help split concatenated domains like 'allsaints' -> 'All Saints'
_common_split_words = {
    'all', 'saint', 'saints', 'group', 'inc', 'ltd', 'corp', 'company', 'tech', 'solutions',
    'services', 'systems', 'health', 'care', 'medical', 'clinic', 'bank', 'trust',
    'financial', 'global', 'national', 'international', 'partners', 'holdings'
}

def _split_compound_word(word: str) -> List[str]:
    """
    Best-effort split of a compound domain token into multiple human words.
    Uses a small dictionary lookup to find plausible splits (e.g., 'allsaints' -> ['all','saints']).
    This is a heuristic to approximate Monotonic behavior.
    """
    lw = word.lower()
    results = []
    # greedy search for known splits
    for w in sorted(_common_split_words, key=len, reverse=True):
        if lw == w:
            results.append(w)
            return results
    # try to find any known split inside the word
    for w in sorted(_common_split_words, key=len, reverse=True):
        idx = lw.find(w)
        if idx > 0 and idx + len(w) < len(lw):
            left = lw[:idx]
            right = lw[idx:]
            # recursively split left
            left_parts = _split_compound_word(left) if len(left) > 3 else [left]
            right_parts = _split_compound_word(right) if len(right) > 3 else [right]
            return left_parts + right_parts
    # fallback: try to split roughly in the middle if long
    if len(word) > 8:
        mid = len(word) // 2
        return [word[:mid], word[mid:]]
    return [word]

def extract_company_name_from_domain(domain: str) -> str:
    """
    Convert domain root to human-friendly company name.

    Features:
      ✔ Expand abbreviation list
      ✔ Improve splitting of merged words
      ✔ Detect common org keywords (church, school, clinic, foundation, etc.)
      ✖ No auto-forcing capitalization of keywords — only normal Title Case
    """

    # ------------------------------
    # 1. Extract domain root
    # ------------------------------
    if not domain or '.' not in domain:
        root = domain
    else:
        root = domain.split('.')[0]

    # ------------------------------
    # 2. Known abbreviations that should remain UPPERCASE
    # ------------------------------
    ABBREVIATIONS = {
        "llc", "inc", "ltd", "co", "corp", "hhi",
        "usa", "uk", "eu", "ngo", "incorporated",
        "edu", "org", "gov", "min", "intl", "int"
    }

    # ------------------------------
    # 3. Recognizable organization keywords
    #    (these remain normally Title Cased, NOT auto-forced)
    # ------------------------------
    ORG_KEYWORDS = {
        "church", "school", "academy", "ministries", "ministry", "foundation",
        "clinic", "medical", "health", "center", "centre", "charity", "mission",
        "fellowship", "community", "outreach", "association", "trust", "group",
        "institute", "institutes"
    }

    # ------------------------------
    # 4. Split into words based on separators
    # ------------------------------
    tokens = re.split(r'[^A-Za-z0-9]+', root)
    human_parts = []

    for t in tokens:
        if not t:
            continue

        # ------------------------------
        # 5. Improved split for compound words:
        #    “allsaints” → ["all", "saints"]
        #    “healthclinic” → ["health", "clinic"]
        # ------------------------------
        subparts = _split_compound_word(t)
        if not subparts:
            subparts = [t]

        for sp in subparts:
            sp_low = sp.lower()

            # ------------------------------
            # 6. Abbreviations stay fully uppercase
            # ------------------------------
            if sp_low in ABBREVIATIONS:
                human_parts.append(sp.upper())
                continue

            # ------------------------------
            # 7. Organization keywords → Title Case
            # ------------------------------
            if sp_low in ORG_KEYWORDS:
                human_parts.append(sp.capitalize())
                continue

            # ------------------------------
            # 8. Normal words → Title Case
            # ------------------------------
            human_parts.append(sp.capitalize())

    # Join final name
    return " ".join(human_parts).strip()


# ------------------------------------------------

def token_map(rec: Dict[str, str], now: datetime.datetime) -> Dict[str, str]:
    email = rec['email']
    domain = email.split('@', 1)[1]
    user = email.split('@')[0]

    data = {
        '_email': email,
        '_domain': domain,
        '_user': title_case(re.search(r'\w+', user).group()),
        '_company': title_case(re.search(r'\w+', domain.split('.')[0]).group()),
        '_company_full': get_company_full(domain),
        '_masked_email': mask_email(email),
        'convert_to_base64(_email,FALSE)': base64_url_nopad(email)
    }

    # add Monotonic-style company name token for convenience
    # accessible as [[_company]] (handled by _company token in data)
    data['_COMPANY_NAME'] = extract_company_name_from_domain(domain)

    # date tokens
    date_formats = {
        '_now:MM, yy': '%B, %y',
        '_now:MM D, yy': '%B %d, %y',
        '_now:MM D, yy hh:ii: AP': '%B %d, %y %I:%M %p',
        '_now:WW MM dd, yy hh:ii: AP': '%A %B %d, %y %I:%M %p',
        '_now:dd/mm/yy h:ii:ss AP': '%d/%m/%y %I:%M:%S %p',
        '_now:yy-mm-dd h:ii:ss': '%Y-%m-%d %H:%M:%S',
        '_now:mm/dd/yy': '%m/%d/%y',
        '_now:MM dd,': '%B %d,',
    }
    for token, fmt in date_formats.items():
        data[token] = now.strftime(fmt.replace('MM','%B').replace('mm','%m')
                                     .replace('dd','%d').replace('yy','%Y')
                                     .replace('h','%H').replace('hh','%I')
                                     .replace('ii','%M').replace('ss','%S')
                                     .replace('AP','%p').replace('WW','%A')
                                     .replace('D','%d'))
    return data

def personalize(template: str, rec: Dict[str, str], links: Dict[str, str]) -> str:
    """
    Extends your existing personalize function to support:
      - Monotonic-style stable faker tokens like:
          [[_FAKER('us','user_firstname','stable')]]
      - Company name token using [[_company]]
    All other behavior remains unchanged.
    """
    # ensure rec has faker cache for stable tokens
    try:
        _ensure_faker_cache(rec)
    except Exception:
        # if rec is not dict or some error occurs, continue without caching
        pass

    now = datetime.datetime.now()

    def replacer(m):
        token = m.group(1)
        data = token_map(rec, now)

        # ---------------------
        # Handle FAKER tokens
        # format expected: _FAKER('us','user_firstname','stable')
        # we match starting with _FAKER( and ending ), arguments comma separated
        # ---------------------
        if token.startswith("_FAKER(") and token.endswith(")"):
            inner = token[len("_FAKER("):-1].strip()
            # parse comma-separated args while respecting quotes
            args = []
            cur = ''
            in_quote = False
            quote_char = ''
            for ch in inner:
                if ch in ("'", '"'):
                    if not in_quote:
                        in_quote = True
                        quote_char = ch
                        cur += ch
                    elif quote_char == ch:
                        in_quote = False
                        cur += ch
                    else:
                        cur += ch
                elif ch == ',' and not in_quote:
                    args.append(cur.strip())
                    cur = ''
                else:
                    cur += ch
            if cur.strip():
                args.append(cur.strip())
            # strip surrounding quotes from each arg
            args = [a.strip().strip('"').strip("'") for a in args]

            # expected args: locale, key, mode
            # treat empty first argument as no-locale (None) so generator falls back to domain
            locale = args[0].strip() if len(args) >= 1 else ''
            if locale == '':
                locale = None
            key = args[1].strip() if len(args) >= 2 else ''
            mode = args[2].strip() if len(args) >= 3 else ''

            cache_key = f"_FAKER|{locale or 'auto'}|{key}|{mode}"

            try:
                # if mode==stable cache per-recipient (reuse same generated value for that token)
                if mode.lower() == 'stable':
                    if cache_key in rec.get('_faker_cache', {}):
                        return rec['_faker_cache'][cache_key]
                    val = _generate_faker_value(rec, locale, key)
                    # ensure we cache only strings (safe)
                    if isinstance(val, str):
                        rec.setdefault('_faker_cache', {})[cache_key] = val
                    return val
                else:
                    return _generate_faker_value(rec, locale, key)
            except Exception:
                # on any failure, fall back to leaving token unchanged
                return m.group(0)


        # ---------------------
        # existing tokens (unchanged behavior)
        # ---------------------
        if token in data:
            return data[token]
        if token.startswith("random_digits(") and token.endswith(")"):
            n = int(token[len("random_digits("):-1])
            _ensure_random_cache(rec)
            return _stable_random_digits(rec, n)

        if token.startswith("random_string(") and token.endswith(")"):
            n = int(token[len("random_string("):-1])
            _ensure_random_cache(rec)
            return _stable_random_string(rec, n)
            
        if token in links:
            return personalize(links[token], rec, links)
        return m.group(0)
    # first pass replace [[...]] tokens
    result = TOKEN_RE.sub(replacer, template)

    # now handle [[_company]] style token(s)
    # ensure any legacy use of [-COMPANY_NAME-] (if present in templates) won't break:
    # replace occurrences of legacy token with the standard [[_company]] token
    try:
        if '[-COMPANY_NAME-]' in result:
            result = result.replace('[-COMPANY_NAME-]', '[[_company]]')
    except Exception:
        pass

    return result

def write_log(message: str = None, *, running_summary: bool = False,
              success: int = 0, fail: int = 0, invalid: int = 0, ignored: int = 0):
    """
    Writes messages or a running summary to LOG_FILE.

    Parameters:
        message (str): Regular log message to write (optional)
        running_summary (bool): If True, writes counters instead of message
        success, fail, invalid, ignored (int): Counters for summary
    """
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        if running_summary:
            summary = (f"RUNNING SUMMARY: ✅ Success {success} | "
                       f"❌ Failed {fail} | ⚠️ Invalid {invalid} | ⚠️ Ignored {ignored}")
            f.write(summary + "\n")
        elif message is not None:
            f.write(message + "\n")
    
    # Only print normal messages to terminal; running summary is logged silently
    if message and not running_summary:
        print(message)


def final_summary():
    """Always write summary, even on crash or Ctrl+C"""
    write_log("\n=== FINAL SUMMARY ===")
    write_log(f"Successful sent   : {sent_count}")
    write_log(f"Failed            : {fail_count}")
    write_log(f"Invalid addresses : {invalid_count}")
    write_log(f"Ignored           : {ignored_count}")
    write_log(f"Skipped (501)     : {skipped_count}")
    end_time = datetime.datetime.now()
    write_log(f"Run ended: {end_time}")

# Register exit/crash hooks
atexit.register(final_summary)
signal.signal(signal.SIGINT, lambda sig, frame: sys.exit(0))   # Ctrl+C
signal.signal(signal.SIGTERM, lambda sig, frame: sys.exit(0))  # Kill


# ------------------------------------------------
# From / Reply-To selector (supports spoof/custom/token)
# ------------------------------------------------
def select_sender(cfg: Dict, rec: Dict[str, str], links: Dict[str, str]) -> Optional[str]:
    """
    Return a plain email address (no display name) according to FROM_MODE.
    Use personalize for tokenized templates.
    """
    if FROM_MODE == 'smtp':
        return cfg['user']
    if FROM_MODE == 'custom':
        return FROM_CUSTOM
    if FROM_MODE == 'token':
        return personalize(FROM_TOKEN_TEMPLATE, rec, links)
    if FROM_MODE == 'spoof_recipient':
        # use full recipient as From (dangerous and often rejected by recipient servers)
        return rec.get('email', cfg['user'])
    if FROM_MODE == 'spoof_domain':
        # example "info@recipientdomain"
        email = rec.get('email', '')
        if '@' in email:
            domain = email.split('@',1)[1]
            return f"info@{domain}"
        return cfg['user']
    # fallback
    return cfg['user']

def select_replyto(cfg: Dict, rec: Dict[str, str], links: Dict[str, str]) -> Optional[str]:
    """
    Return a Reply-To email address (or None) based on REPLYTO_MODE.
    Uses personalize() for tokenized templates.
    """
    if REPLYTO_MODE == 'off':
        return None
    if REPLYTO_MODE == 'smtp':
        return cfg.get('user')
    if REPLYTO_MODE == 'custom':
        return REPLYTO_CUSTOM
    if REPLYTO_MODE == 'token':
        # personalize tokenized reply-to using the same links used for body/subject
        try:
            return personalize(REPLYTO_TOKEN_TEMPLATE, rec, links)
        except Exception:
            return REPLYTO_CUSTOM
    return None



# ------------------------------------------------
# ATTACHMENT HANDLER
# ------------------------------------------------
# Correct attachment handler
def load_attachment(rec: Dict[str, str], links: Dict[str, str], links2: Dict[str, str]):
    attach_path = pathlib.Path(ATTACHMENT_PATH)
    
    # Tokenize filename
    attach_filename = attach_path.name
    if ATTACHMENT_FILENAME_TEMPLATE and ATTACHMENT_USE_TOKENS_IN_FILENAME:
        attach_filename = personalize(ATTACHMENT_FILENAME_TEMPLATE, rec, links)
    
    # Load attachment content
    if attach_path.suffix.lower() == ".html":
        content = attach_path.read_text(encoding="utf-8")
        if USE_TOKENS_IN_ATTACH:
            content = personalize(content, rec, links2)
        if CONVERT_HTML_TO_PDF and pdfkit:
            content = pdfkit.from_string(content, False)
        content_bytes = content.encode("utf-8") if isinstance(content, str) else content
    else:
        content_bytes = attach_path.read_bytes()
    
    return content_bytes, attach_filename



# ------------------------------------------------
# SMTP SEND
# ------------------------------------------------
def open_smtp(cfg: Dict) -> bool:
    try:
        conn = smtplib.SMTP(cfg['host'], cfg['port'], timeout=15)
        conn.starttls()
        conn.login(cfg['user'], cfg['password'])
        cfg['conn'] = conn
        return True
    except Exception as e:
        print(Fore.RED + f"[ERROR] SMTP connect/login failed: {e}")
        cfg['conn'] = None
        return False

def send_one(cfg: Dict, sender: str, rec: Dict[str,str], subject: str, body: str, links: Dict[str,str], links2: Dict[str,str]):
    if USE_ATTACHMENT:
        msg = MIMEMultipart()
        msg['From'] = sender
        msg['To'] = rec['email']
        msg['Subject'] = subject
        
                # ✅ Add Read Receipt headers here
        receipt_addr = get_read_receipt_address(rec['email'], cfg['user'])
        if receipt_addr:
            msg["Disposition-Notification-To"] = receipt_addr
            msg["Return-Receipt-To"] = receipt_addr  # optional legacy header

        # set Reply-To header if selected by REPLYTO_MODE
        try:
            reply_to = select_replyto(cfg, rec, links)
            if reply_to:
                msg['Reply-To'] = reply_to
        except Exception:
            pass

        msg.attach(MIMEText(body, 'html'))

        if HIGH_PRIORITY == 1:
            msg["X-Priority"] = "1"
            msg["Priority"] = "urgent"
            msg["Importance"] = "high"

        # add actual attachment
        # add actual attachment
        attach_data, attach_filename = load_attachment(rec, links, links2)

        # Detect extension
        ext = attach_filename.lower().split(".")[-1]

        # HTML attachment → previewable
        if ext == "html":
            try:
                html_text = attach_data.decode("utf-8", errors="ignore")
            except:
                html_text = attach_data.decode("latin-1", errors="ignore")

            part = MIMEText(html_text, "html", "utf-8")
            part.add_header(
                "Content-Disposition",
                f'attachment; filename="{attach_filename}"'
            )
            msg.attach(part)

        # Everything else → normal file handling
        else:
            part = MIMEBase("application", "octet-stream")
            part.set_payload(attach_data)
            encoders.encode_base64(part)
            part.add_header(
                "Content-Disposition",
                f'attachment; filename="{attach_filename}"'
            )
            msg.attach(part)

    else:
        # no attachments → simple message (no paperclip)
        msg = MIMEText(body, 'html')
        msg['From'] = sender
        msg['To'] = rec['email']
        msg['Subject'] = subject
        
                # ✅ Add Read Receipt headers here
        receipt_addr = get_read_receipt_address(rec['email'], cfg['user'])
        if receipt_addr:
            msg["Disposition-Notification-To"] = receipt_addr
            msg["Return-Receipt-To"] = receipt_addr  # optional legacy header

        try:
            reply_to = select_replyto(cfg, rec, links)
            if reply_to:
                msg['Reply-To'] = reply_to
        except Exception:
            pass

        if HIGH_PRIORITY == 1:
            msg["X-Priority"] = "1"
            msg["Priority"] = "urgent"
            msg["Importance"] = "high"

    cfg['conn'].sendmail(sender.split('<')[1].strip('>'), [rec['email']], msg.as_string())


# ------------------------------------------------
# FORMATTING HELPERS
# ------------------------------------------------
def fmt_ok(num, smtp_user, sender, rec_email):
    msg = f"[{num:>4}] {smtp_user} ({sender}) → {rec_email} SENT"
    print(Fore.GREEN + msg + Style.RESET_ALL)
    write_log(msg)


def fmt_fail(num, smtp_user, sender, rec_email, err):
    msg = f"[{num:>4}] {smtp_user} ({sender}) → {rec_email} FAILED: {err}"
    print(Fore.RED + msg + Style.RESET_ALL)
    write_log(msg)


def fmt_invalid(num, rec_email):
    msg = f"[{num:>4}] INVALID {rec_email}"
    print(Fore.YELLOW + msg + Style.RESET_ALL)
    write_log(msg)

invalid_file = "invalid.txt"

def save_invalid(email: str, reason: str):
    """Append invalid email with reason to invalid.txt"""
    with open(invalid_file, "a", encoding="utf-8") as f:
        f.write(f"{email}  # {reason}\n")


def is_valid_email(email: str) -> bool:
    return '@' in email and '.' in email.split('@')[1]
# ------------------------------------------------
# Logging helper for messages outside fmt_* helpers
# ------------------------------------------------
def log_print(color, message: str):
    """Print to console with color and also write to log.txt"""
    print(color + message + Style.RESET_ALL)
    write_log(message)
    
# Cache MX lookups per domain
mx_cache = {}

def get_mx_hosts(domain: str) -> List[str]:
    """Return list of MX hosts for a domain, cached for speed."""
    if domain in mx_cache:
        return mx_cache[domain]
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        hosts = [str(r.exchange).rstrip('.') for r in answers]
        mx_cache[domain] = hosts
        return hosts
    except Exception:
        mx_cache[domain] = []
        return []


# ------------------------------------------------
# MAIN LOOP
# ------------------------------------------------
def main():
    # Load configs
    smtp_cfgs = load_smtps()
    links = load_links()     # for email body, subject, etc.
    links2 = load_links2()   # for attachments only
    ignore_keywords = load_ignore_keywords()  # <-- Load ignore keywords here

    body_template = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
    raw_recipients = load_recipients()
    recipients = [{'email': ln} for ln in raw_recipients]
    print(f"[INFO] Loaded {len(raw_recipients)} unique recipients (lists.txt + /extra/)")


    if USE_SINGLE_SMTP:
        smtp_names = [SMTP_NICK_SINGLE]
    else:
        smtp_names = list(smtp_cfgs.keys())

    num = 0
    smtp_idx = 0
    total_smtp = len(smtp_names)

    success_count = 0
    fail_count = 0
    invalid_count = 0
    ignored_count = 0  # count ignored

    smtp_sent_count = {name: 0 for name in smtp_names}  # real per-smtp counter

    i = 0
    while i < len(recipients):
        rec = recipients[i]
        rec_email = rec['email']
        rec["recipient"] = rec_email

        # Ensure faker cache exists for this recipient so tokens work everywhere consistently
        try:
            if isinstance(rec, dict) and '_faker_cache' not in rec:
                rec['_faker_cache'] = {}
        except Exception:
            pass

        # NEW: check ignore keywords - skip quietly
        if any(kw.lower() in rec_email.lower() for kw in ignore_keywords):
            num += 1
            ignored_count += 1
            msg = f"[{num:>4}] IGNORED: {rec_email} (matched ignore keywords)"
            log_print(Fore.MAGENTA, msg)
            i += 1
            continue
            
                # NEW: MX host ignore check
        domain = rec_email.split('@', 1)[1]
        mx_hosts = get_mx_hosts(domain)
        if any(any(kw.lower() in mx.lower() for kw in ignore_keywords) for mx in mx_hosts):
            num += 1
            ignored_count += 1
            msg = f"[{num:>4}] IGNORED: {rec_email} (MX matched ignore keywords: {mx_hosts})"
            log_print(Fore.MAGENTA, msg)
            i += 1
            continue


        # skip invalid syntax
        if not is_valid_email(rec_email):
            num += 1
            invalid_count += 1
            msg = f"[{num:>4}] INVALID {rec_email} (bad syntax)"
            log_print(Fore.YELLOW, msg)
            save_invalid(rec_email, "bad syntax")
            i += 1
            continue

        # skip if no MX records
        domain = rec_email.split('@', 1)[1]
        mx_hosts = get_mx_hosts(domain)
        if not mx_hosts:
            num += 1
            invalid_count += 1
            msg = f"[{num:>4}] INVALID {rec_email} (no MX found)"
            log_print(Fore.YELLOW, msg)
            save_invalid(rec_email, "no MX found")
            i += 1
            continue



        cfg_name = smtp_names[smtp_idx]
        cfg = smtp_cfgs[cfg_name]

        # ensure connection
        if cfg['conn'] is None:
            if not open_smtp(cfg):
                msg = f"[ERROR] Cannot login {cfg['user']} → skipping this SMTP"
                log_print(Fore.RED, msg)

                smtp_idx = (smtp_idx + 1) % total_smtp
                continue

        try:
            # enforce per-smtp max limit
            if smtp_sent_count[cfg_name] >= PER_SMTP_LIMIT:
                msg = f"[INFO] {cfg['user']} reached PER_SMTP_LIMIT → moving to next SMTP"
                log_print(Fore.YELLOW, msg)

                try:
                    cfg['conn'].quit()
                except Exception:
                    pass
                cfg['conn'] = None
                smtp_idx = (smtp_idx + 1) % total_smtp
                continue

            # pick random subject from subject.txt or fallback
            subject = personalize(random.choice(SUBJECTS), rec, links)
            display = personalize(FROM_DISP_TEMPLATE, rec, links)
            sender_email = select_sender(cfg, rec, links)   # <-- this line now respects FROM_MODE
            sender = f"{display} <{sender_email}>"
            body = personalize(body_template, rec, links)

            # send
            send_one(cfg, sender, rec, subject, body, links, links2)

            # ✅ Successful send
            num += 1
            success_count += 1
            smtp_sent_count[cfg_name] += 1
            fmt_ok(num, cfg['user'], sender_email, rec_email)

            time.sleep(SEND_DELAY)
            i += 1  # move to next recipient
            continue

        except Exception as e:
            num += 1
            fail_count += 1
            fmt_fail(num, cfg['user'], sender_email, rec_email, e)

            # normalize err_msg for all SMTP error types
            if isinstance(e, dict):
                # handles SMTPRecipientsRefused: {recipient: (code, msg)}
                err_msg = " ".join([
                    f"{v[0]} {v[1].decode() if isinstance(v[1], bytes) else v[1]}"
                    for v in e.values()
                ]).lower()
            else:
                err_msg = str(e).lower()
                
                
                # ✅ Rule X: recipient Spam error (550) → skip recipient
            if "550" in err_msg and "spam" in err_msg.lower():
                msg = f"[INFO] Recipient blocked as spam {rec_email} → skipping recipient"
                log_print(Fore.YELLOW, msg)
                i += 1   # move to next recipient
                continue
            

            # ✅ Rule X: recipient syntax error (501) → skip recipient
            if "501" in err_msg or "syntax" in err_msg:
                msg = f"[INFO] Skipping invalid recipient syntax {rec_email}"
                log_print(Fore.YELLOW, msg)
                fmt_invalid(num, rec_email)
                i += 1
                continue
                
             # ✅ Rule X: sender rejected (spoof attempt) → skip recipient
            if "553" in err_msg or "sender address rejected" in err_msg:
                msg = f"[INFO] Sender rejected by server for {rec_email} → skipping recipient"
                log_print(Fore.YELLOW, msg)
                i += 1   # move to next recipient
                continue


            # ✅ Rule 1: handle session limit → reconnect same smtp
            if "session" in err_msg and "limit" in err_msg:
                msg = f"[INFO] Session limit hit for {cfg['user']} → reconnecting same SMTP..."
                log_print(Fore.YELLOW, msg)
                try:
                    cfg['conn'].quit()
                except Exception:
                    pass
                cfg['conn'] = None
                continue

            # ✅ Rule 2: bad login → skip this smtp
            if "auth" in err_msg or "535" in err_msg:
                msg = f"[ERROR] Authentication failed for {cfg['user']} → skipping permanently"
                log_print(Fore.RED, msg)
                cfg['conn'] = None
                smtp_idx = (smtp_idx + 1) % total_smtp
                continue

            # ✅ Rule 3: daily limit → skip this smtp completely
            if ("daily sending limit" in err_msg 
                or "exceeded daily quota" in err_msg 
                or "daily limit exceeded" in err_msg):
                msg = f"[INFO] Daily limit hit for {cfg['user']} → skipping this SMTP"
                log_print(Fore.YELLOW, msg)
                try:
                    cfg['conn'].quit()
                except Exception:
                    pass
                cfg['conn'] = None
                smtp_idx = (smtp_idx + 1) % total_smtp
                continue

            # ✅ Rule 4: recipient-specific error → just skip recipient
            if "mailbox" in err_msg or "invalid" in err_msg or "mx" in err_msg:
                msg = f"[INFO] Skipping bad recipient {rec_email}"
                log_print(Fore.YELLOW, msg)
                i += 1
                continue
                
            # ✅ Rule X: recipient rejected (550 / 5.7.1 Message Rejected) → skip recipient
            if "550" in str(err_msg) and ("5.7.1" in str(err_msg) or "Message Rejected" in str(err_msg)):
                msg = f"[INFO] Recipient rejected {rec_email} → skipping recipient"
                log_print(Fore.YELLOW, msg)
                i += 1   # move to next recipient
                continue


            # ✅ Rule: fatal personalization/syntax error → skip recipient
            if "nonetype" in err_msg and "group" in err_msg:
                msg = f"[INFO] Skipping recipient {rec_email} due to fatal parsing error"
                log_print(Fore.YELLOW, msg)
                i += 1
                continue



            # ✅ Rule 5: any other error → reconnect same smtp, don't block
            msg = f"[INFO] Transient error on {cfg['user']} → reconnecting"
            log_print(Fore.YELLOW, msg)
            try:
                cfg['conn'].quit()
            except Exception:
                pass
            cfg['conn'] = None
            continue


    # cleanup
    for cfg in smtp_cfgs.values():
        if cfg['conn']:
            try:
                cfg['conn'].quit()
            except Exception:
                pass

    # final summary on screen
    print(Fore.CYAN + "\n=== FINAL SUMMARY ===" + Style.RESET_ALL)
    print(Fore.GREEN + f"✅ Total Success       : {success_count}" + Style.RESET_ALL)
    print(Fore.RED   + f"❌ Total Failed        : {fail_count}" + Style.RESET_ALL)
    print(Fore.YELLOW+ f"⚠️ Invalid/Unverified  : {invalid_count}" + Style.RESET_ALL)
    print(Fore.MAGENTA+ f"⚠️ Ignored Recipients   : {ignored_count}" + Style.RESET_ALL)
    print(Fore.CYAN + "=========================\n" + Style.RESET_ALL)
    
        
    # append summary to log.txt (behind the scenes)
    write_log("\n=== FINAL SUMMARY ===")
    write_log(f"✅ Total Success       : {success_count}")
    write_log(f"❌ Total Failed        : {fail_count}")
    write_log(f"⚠️ Invalid/Unverified  : {invalid_count}")
    write_log(f"⚠️ Ignored Recipients   : {ignored_count}")
    write_log("=========================")
    write_log(f"=== New run started: {datetime.datetime.now()} ===\n")


if __name__ == "__main__":
    main()
    input("\nPress Enter to close...")
