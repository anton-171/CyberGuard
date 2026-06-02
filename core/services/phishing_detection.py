"""
URL Feature Extraction

Calculates phishing-detection features from a URL.
"""

import re
import sys
import requests
import whois
import joblib
import pandas as pd
from pathlib import Path
from dataclasses import dataclass, field
from urllib.parse import urlparse, urljoin
from datetime import datetime
from bs4 import BeautifulSoup


# ─────────────────────────────────────────────
#  AI Model Initialization (SILENT MODE)
# ─────────────────────────────────────────────
# We use Path(__file__) so it finds the models automatically without Django settings
THIS_FILE = Path(__file__).resolve()
MODEL_DIR = THIS_FILE.parent / 'phishing_models'
KNN_PATH = MODEL_DIR / 'knn_model.pkl'
SCALER_PATH = MODEL_DIR / 'scaler.pkl'

try:
    knn_model = joblib.load(KNN_PATH)
    scaler = joblib.load(SCALER_PATH)
    # Notice: No print() statement here! We stay completely silent for the MCP server.
except Exception as e:
    knn_model = None
    scaler = None
    # We write to stderr so it doesn't corrupt the Chatbot's JSON data
    sys.stderr.write(f"❌ Phishing Detection AI Error: Could not load .pkl files. {e}\n")
# ─────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────

def _parse(url: str):
    """Return a ParseResult, adding scheme if missing."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return urlparse(url)


def _to_date(value) -> datetime | None:
    """Normalise whois dates (may be list or single value). Strips timezone info."""
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    return None


# ─────────────────────────────────────────────
#  Context – fetched once, reused everywhere
# ─────────────────────────────────────────────

@dataclass
class PageContext:
    """
    Holds everything that requires a network round-trip.
    Built once by `build_context()` and passed to all feature functions.
    """
    url:          str                        # original URL
    final_url:    str                        # URL after redirects
    soup:         BeautifulSoup | None       # parsed HTML (None on fetch failure)
    history:      list          = field(default_factory=list)   # redirect chain
    whois_record: object        = None       # raw whois result (None on failure)


def build_context(url: str, timeout: int = 10, verbose: bool = False) -> PageContext:
    """
    Perform exactly ONE HTTP GET and ONE WHOIS lookup.
    Failures are caught here so individual feature functions never have to worry.
    """
    # --- HTTP fetch ---
    final_url, soup, history = url, None, []
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        final_url = resp.url
        history   = resp.history
        soup      = BeautifulSoup(resp.text, "html.parser")
    except Exception as exc:
        if verbose:
            sys.stderr.write(f"  [WARN] HTTP fetch failed: {exc}\n")

    # --- WHOIS lookup ---
    whois_record = None
    try:
        hostname     = _parse(url).hostname or ""
        whois_record = whois.whois(hostname)
    except Exception as exc:
        if verbose:
            sys.stderr.write(f"  [WARN] WHOIS lookup failed: {exc}\n")

    return PageContext(
        url          = url,
        final_url    = final_url,
        soup         = soup,
        history      = history,
        whois_record = whois_record,
    )


# ─────────────────────────────────────────────
#  Group 1 – URL string only  (no context needed)
# ─────────────────────────────────────────────

def get_length_url(url: str, ctx: PageContext) -> int:
    """Total character length of the URL."""
    return len(url)


def get_length_hostname(url: str, ctx: PageContext) -> int:
    """Character length of the hostname."""
    return len(_parse(url).hostname or "")


def get_nb_slash(url: str, ctx: PageContext) -> int:
    """Number of '/' characters in the URL path."""
    return _parse(url).path.count("/")


def get_nb_dots(url: str, ctx: PageContext) -> int:
    """Number of '.' characters in the full URL."""
    return url.count(".")


def get_nb_hyphens(url: str, ctx: PageContext) -> int:
    """Number of '-' characters in the full URL."""
    return url.count("-")


def get_nb_qm(url: str, ctx: PageContext) -> int:
    """Number of '?' characters in the full URL (query string markers)."""
    return url.count("?")


def get_nb_eq(url: str, ctx: PageContext) -> int:
    """Number of '=' characters in the full URL (query parameter assignments)."""
    return url.count("=")


def get_ratio_digits_url(url: str, ctx: PageContext) -> float:
    """Ratio of digit characters to total characters in the URL."""
    if not url:
        return 0.0
    digits = sum(1 for c in url if c.isdigit())
    return round(digits / len(url), 4)


def get_nb_www(url: str, ctx: PageContext) -> int:
    """1 if hostname starts with 'www', else 0."""
    hostname = _parse(url).hostname or ""
    return 1 if hostname.startswith("www.") else 0


def get_shortest_word_host(url: str, ctx: PageContext) -> int:
    """Length of the shortest word in the hostname (split on '.' and '-')."""
    hostname = _parse(url).hostname or ""
    words = [w for w in re.split(r"[\.\-]", hostname) if w]
    return min(len(w) for w in words) if words else 0


def get_shortest_word_path(url: str, ctx: PageContext) -> int:
    """Length of the shortest word in the URL path (split on '/', '-', '_', '.')."""
    path  = _parse(url).path
    words = [w for w in re.split(r"[/\-_\.]", path) if w]
    return min(len(w) for w in words) if words else 0


def get_longest_word_path(url: str, ctx: PageContext) -> int:
    """Length of the longest word in the URL path (split on '/', '-', '_', '.')."""
    path  = _parse(url).path
    words = [w for w in re.split(r"[/\-_\.]", path) if w]
    return max(len(w) for w in words) if words else 0


# ─────────────────────────────────────────────
#  Group 2 – Use pre-fetched page (ctx.soup / ctx.history)
# ─────────────────────────────────────────────

PHISH_KEYWORDS = [
    "secure", "account", "update", "login", "signin", "verify",
    "banking", "confirm", "password", "credential", "paypal",
    "ebay", "amazon", "apple", "support", "free", "lucky", "bonus",
]


def get_phish_hints(url: str, ctx: PageContext) -> int:
    """Count phishing-related keywords found in anchor text + href attributes."""
    if ctx.soup is None:
        return 0
    count = 0
    for tag in ctx.soup.find_all("a"):
        text = (tag.get_text() + " " + (tag.get("href") or "")).lower()
        count += sum(1 for kw in PHISH_KEYWORDS if kw in text)
    return count


def get_nb_hyperlinks(url: str, ctx: PageContext) -> int:
    """Total number of <a> tags on the page."""
    if ctx.soup is None:
        return 0
    return len(ctx.soup.find_all("a"))


def get_ratio_intHyperlinks(url: str, ctx: PageContext) -> float:
    """Ratio of internal hyperlinks to total hyperlinks."""
    if ctx.soup is None:
        return 0.0
    base_domain = _parse(url).hostname or ""
    links = ctx.soup.find_all("a", href=True)
    if not links:
        return 0.0
    internal = sum(
        1 for a in links
        if urlparse(urljoin(url, a["href"])).hostname == base_domain
    )
    return round(internal / len(links), 4)


def get_ratio_extHyperlinks(url: str, ctx: PageContext) -> float:
    """Ratio of external hyperlinks to total hyperlinks."""
    return round(1.0 - get_ratio_intHyperlinks(url, ctx), 4)


def get_ratio_extRedirection(url: str, ctx: PageContext) -> float:
    """Ratio of redirect steps that crossed to an external domain."""
    if not ctx.history:
        return 0.0
    original_host = _parse(url).hostname or ""
    ext_redirects = sum(
        1 for r in ctx.history
        if (_parse(r.url).hostname or "") != original_host
    )
    return round(ext_redirects / len(ctx.history), 4)


def get_ratio_extErrors(url: str, ctx: PageContext) -> float:
    """
    Ratio of external links that returned an HTTP error (4xx / 5xx)
    to total external links found on the page.
    Each external link is HEAD-requested with a short timeout.
    """
    if ctx.soup is None:
        return 0.0
    base_domain = _parse(url).hostname or ""
    ext_links = [
        urljoin(url, a["href"])
        for a in ctx.soup.find_all("a", href=True)
        if urlparse(urljoin(url, a["href"])).hostname not in ("", None, base_domain)
    ]
    if not ext_links:
        return 0.0
    errors = 0
    headers = {"User-Agent": "Mozilla/5.0"}
    for link in ext_links:
        try:
            r = requests.head(link, headers=headers, timeout=5, allow_redirects=True)
            if r.status_code >= 400:
                errors += 1
        except Exception:
            errors += 1   # unreachable link counts as an error
    return round(errors / len(ext_links), 4)


def get_safe_anchor(url: str, ctx: PageContext) -> float:
    """Ratio of empty / '#' / javascript:void anchors to total anchors."""
    if ctx.soup is None:
        return 0.0
    links = ctx.soup.find_all("a", href=True)
    if not links:
        return 0.0
    safe = sum(
        1 for a in links
        if a["href"].strip() in ("#", "", "javascript:void(0)", "javascript:;")
    )
    return round(safe / len(links), 4)


def get_domain_in_title(url: str, ctx: PageContext) -> int:
    """1 if the page <title> contains the second-level domain name, else 0."""
    if ctx.soup is None:
        return 0
    hostname = (_parse(url).hostname or "").replace("www.", "")
    sld      = hostname.split(".")[0] if hostname else ""
    title    = ctx.soup.title.string.lower() if ctx.soup.title and ctx.soup.title.string else ""
    return 1 if sld and sld in title else 0


# ─────────────────────────────────────────────
#  Group 3 – Use pre-fetched WHOIS (ctx.whois_record)
# ─────────────────────────────────────────────

def get_domain_age(url: str, ctx: PageContext) -> int:
    """Domain age in days (today − creation date)."""
    if ctx.whois_record is None:
        return 0
    creation = _to_date(ctx.whois_record.creation_date)
    if creation is None:
        return 0
    return max((datetime.now() - creation).days, 0)


def get_domain_registration_length(url: str, ctx: PageContext) -> int:
    """Registration length in days (expiry date − creation date)."""
    if ctx.whois_record is None:
        return 0
    creation = _to_date(ctx.whois_record.creation_date)
    expiry   = _to_date(ctx.whois_record.expiration_date)
    if creation is None or expiry is None:
        return 0
    return max((expiry - creation).days, 0)


# ─────────────────────────────────────────────
#  Feature registry
# ─────────────────────────────────────────────

FEATURE_FUNCTIONS = {
    # --- URL string ---
    "length_url":                 get_length_url,
    "length_hostname":            get_length_hostname,
    "nb_dots":                    get_nb_dots,
    "nb_hyphens":                 get_nb_hyphens,
    "nb_qm":                      get_nb_qm,
    "nb_eq":                      get_nb_eq,
    "nb_slash":                   get_nb_slash,
    "nb_www":                     get_nb_www,
    "ratio_digits_url":           get_ratio_digits_url,
    "shortest_word_host":         get_shortest_word_host,
    "shortest_word_path":         get_shortest_word_path,
    "longest_word_path":          get_longest_word_path,
    # --- Page (uses ctx.soup / ctx.history) ---
    "phish_hints":                get_phish_hints,
    "nb_hyperlinks":              get_nb_hyperlinks,
    "ratio_intHyperlinks":        get_ratio_intHyperlinks,
    "ratio_extHyperlinks":        get_ratio_extHyperlinks,
    "ratio_extRedirection":       get_ratio_extRedirection,
    "ratio_extErrors":            get_ratio_extErrors,
    "safe_anchor":                get_safe_anchor,
    "domain_in_title":            get_domain_in_title,
    # --- WHOIS (uses ctx.whois_record) ---
    "domain_registration_length": get_domain_registration_length,
    "domain_age":                 get_domain_age,
}


# ─────────────────────────────────────────────
#  Master function
# ─────────────────────────────────────────────

def extract_url_features(url: str, verbose: bool = False) -> dict:
    """
    Extract all features for url.
    On any per-feature exception the value is set to 0.
    """
    ctx = build_context(url, verbose=verbose)

    results: dict = {"url": url}
    for name, fn in FEATURE_FUNCTIONS.items():
        try:
            results[name] = fn(url, ctx)
        except Exception as exc:
            if verbose:
                sys.stderr.write(f"  [WARN] {name} failed: {exc}\n")
            results[name] = 0

    return results


# ─────────────────────────────────────────────
#  The AI "Brain" (Tool for the Chatbot)
# ─────────────────────────────────────────────
def scan_url_phishing(url: str):
    """
    Primary tool for the AI Chatbot. 
    Returns a verdict after extracting features and running the KNN model.
    """
    if not knn_model or not scaler:
        return "System Error: AI Models not loaded."

    try:
        # 1. Extraction
        features = extract_url_features(url, verbose=False)

        # 2. Ordering (Matches the 'Recipe' exactly)
        feature_order = [
            'length_url', 'length_hostname', 'nb_dots', 'nb_hyphens', 'nb_qm', 'nb_eq', 
            'nb_slash', 'nb_www', 'ratio_digits_url', 'shortest_word_host', 
            'shortest_word_path', 'longest_word_path', 'phish_hints', 'nb_hyperlinks', 
            'ratio_intHyperlinks', 'ratio_extHyperlinks', 'ratio_extRedirection', 
            'ratio_extErrors', 'safe_anchor', 'domain_in_title', 
            'domain_registration_length', 'domain_age'
        ]
        
        # 3. Predict
        df = pd.DataFrame([features])[feature_order]
        scaled_data = scaler.transform(df)
        prediction = knn_model.predict(scaled_data)[0]
        
        return "PHISHING" if prediction == 1 else "LEGIT"
        
    except Exception as e:
        sys.stderr.write(f"Tool Error: {e}\n")
        return f"Error scanning URL: {str(e)}"