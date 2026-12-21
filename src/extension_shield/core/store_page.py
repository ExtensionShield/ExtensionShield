"""Read an extension's public Chrome Web Store page.

``read_listing(url)`` fetches https://chromewebstore.google.com/detail/... and
returns what the page shows: title, users, rating, update date, version, size,
developer details, privacy section, trader disclosure, badges and category.
The store renders these as label/value pairs ("Updated" then the date) and as
short phrases ("9,000,000+ users", "4.7 out of 5 stars"); each reader below
looks for one of them and gives None (False for badges) when it is absent.
"""

import logging
import re
from typing import Any, Callable, Dict, Iterable, Optional

import requests
from bs4 import BeautifulSoup

from extension_shield.utils.http_safety import safe_get
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

STORE_HOSTS = {"chromewebstore.google.com"}
_STORE_LINK_HOSTS = ("chrome.google.com", "chromewebstore.google.com")
_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept-Encoding": "gzip, deflate, br",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Connection": "keep-alive",
    "Accept-Language": "en-US,en;q=0.9",
}

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z|]{2,}\b")
_SIZE_UNIT = r"(?:KiB|MiB|KB|MB|GB)"
_STARTS_LIKE_VERSION = re.compile(r"^\d+\.\d+")


def read_listing(store_url: str) -> Optional[Dict[str, Any]]:
    """Fetch and read a store page; None when the page cannot be fetched."""
    return parse_listing(fetch_listing_page(store_url))


def fetch_listing_page(store_url: str) -> Optional[str]:
    """The page's HTML, or None. Only the store's own host is fetched."""
    try:
        response = safe_get(store_url, allowed_hosts=STORE_HOSTS, timeout=10, headers=dict(_HEADERS))
        response.raise_for_status()
        return response.text
    except (requests.RequestException, ValueError) as exc:
        logger.error("Could not fetch the store page: %s", describe(exc))
        return None


def parse_listing(html: Optional[str]) -> Optional[Dict[str, Any]]:
    """Everything the readers find on a saved page."""
    if not html:
        return None
    soup = BeautifulSoup(html, "html.parser")
    text = soup.get_text()
    return {
        "title": _read(_title, soup),
        "user_count": _read(_user_count, text),
        "rating": _read(_rating, soup),
        "ratings_count": _read(_ratings_count, text),
        "last_updated": _read(_updated, soup),
        "version": _read(_version, soup, text),
        "size": _read(_size, soup, text),
        "developer_name": _read(_developer_name, soup),
        "developer_email": _read(_developer_email, soup, text),
        "developer_website": _read(_website, soup),
        "privacy_policy": _read(_privacy_text, soup),
        "privacy_policy_url": privacy_policy_link(soup),
        "trader_status": _read(_trader_status, text),
        "follows_best_practices": _read(_has_practices_badge, soup, default=False),
        "is_featured": _read(_is_featured, soup, text, default=False),
        "category": _read(_category, soup),
    }


def _read(reader: Callable[..., Any], *args: Any, default: Any = None) -> Any:
    """Run one reader; a page it cannot make sense of gives ``default``."""
    try:
        found = reader(*args)
    except Exception as exc:  # one odd page element must not lose the rest
        logger.debug("%s failed: %s", reader.__name__, describe(exc))
        return default
    return default if found is None else found


# --- figures ------------------------------------------------------------------


def _title(soup: BeautifulSoup) -> Optional[str]:
    heading = soup.find("h1")
    return heading.get_text(strip=True) if heading else None


_SCALE = {"": 1, "K": 1_000, "M": 1_000_000, "B": 1_000_000_000}


def _count(number: str, suffix: str) -> int:
    """'5.2' and 'K' -> 5200; '9,000,000' -> 9000000."""
    return int(round(float(number.replace(",", "")) * _SCALE[suffix.upper()]))


def _user_count(text: str) -> Optional[int]:
    # The store writes "100K users", "5Musers" (no space once tags are removed)
    # or "9,000,000+ users".
    found = re.search(r"(\d[\d.,]*)\s*([KMB]?)\+?\s*users?(?![a-z])", text)
    return _count(found.group(1), found.group(2)) if found else None


def _rating(soup: BeautifulSoup) -> Optional[float]:
    stars = soup.find("div", {"role": "img"})
    if not stars or "aria-label" not in stars.attrs:
        return None
    found = re.search(r"([\d.]+)\s+out of 5 stars", stars["aria-label"])
    return float(found.group(1)) if found else None


def _ratings_count(text: str) -> Optional[int]:
    # "374 ratings" or "5.2K ratings". The average comes just before
    # "Ratings are ...", as "4.0Ratings are", and must not be read as a count:
    # the count is lower case and separated by a space.
    found = re.search(r"(\d[\d.,]*)\s*([KMB]?)\s+ratings?(?![a-z])", text)
    return _count(found.group(1), found.group(2)) if found else None


# --- label/value pairs ----------------------------------------------------------


def _labels(soup: BeautifulSoup, label: str) -> Iterable[Any]:
    """Elements whose own text is just ``label`` (optionally with a colon)."""
    pattern = re.compile(rf"^\s*{label}\s*:?\s*$", re.IGNORECASE)
    for node in soup.find_all(string=pattern):
        if node.parent:
            yield node.parent


def _updated(soup: BeautifulSoup) -> Optional[str]:
    for element in soup.find_all(["div", "span", "td"]):
        if not re.match(r"^\s*Updated\s*$", element.get_text(strip=True), re.IGNORECASE):
            continue
        value = element.find_next_sibling()
        date = value.get_text(strip=True) if value else ""
        if date:
            return date
    return None


def _version(soup: BeautifulSoup, text: str) -> Optional[str]:
    for label in _labels(soup, "Version"):
        for sibling in label.next_siblings:
            if sibling and hasattr(sibling, "text") and _STARTS_LIKE_VERSION.match(sibling.text.strip()):
                return sibling.text.strip()
        value = label.find_next_sibling()
        if value and _STARTS_LIKE_VERSION.match(value.text.strip()):
            return value.text.strip()
    found = re.search(r"Version[:\s\n]+(\d+\.\d+(?:\.\d+)?(?:\d+)?)", text, re.IGNORECASE)
    return found.group(1) if found else None


def _size(soup: BeautifulSoup, text: str) -> Optional[str]:
    for label in _labels(soup, "Size"):
        value = label.find_next_sibling()
        if value and re.search(rf"\d+\.?\d*\s*{_SIZE_UNIT}", value.text.strip(), re.IGNORECASE):
            return value.text.strip()
    found = re.search(rf"Size[:\s\n]+([\d.]+\s*{_SIZE_UNIT})", text, re.IGNORECASE)
    return found.group(1) if found else None


def _short_line(value: str) -> Optional[str]:
    """A name is one line of 3 to 99 characters."""
    if value and 2 < len(value) < 100:
        return value.split("\n")[0].strip()
    return None


def _developer_name(soup: BeautifulSoup) -> Optional[str]:
    for label in _labels(soup, "Offered by"):
        for following in label.find_all_next(limit=10):
            if following and following.string:
                name = _short_line(following.get_text(strip=True))
                if name is not None:
                    return name
    for label in _labels(soup, "Developer"):
        value = label.find_next_sibling()
        if value:
            name = _short_line(value.get_text(strip=True))
            if name is not None:
                return name
    return None


def _developer_email(soup: BeautifulSoup, text: str) -> Optional[str]:
    # The store shows contact details in <details><summary>Email</summary><div>…</div>.
    for details in soup.find_all("details"):
        summary = details.find("summary")
        if summary and "email" in summary.get_text(strip=True).lower():
            value = summary.find_next_sibling("div")
            email = value.get_text(strip=True) if value else ""
            if "@" in email and "." in email:
                return email
    for node in soup.find_all(string=re.compile(r"Email", re.IGNORECASE)):
        if not node.parent:
            continue
        for following in node.parent.find_all_next(limit=5):
            nearby = following.get_text(strip=True)
            found = _EMAIL.search(nearby) if "@" in nearby and "." in nearby else None
            if found:
                return found.group(0)
    for link in soup.find_all("a", href=True):
        if link["href"].startswith("mailto:"):
            email = link["href"].replace("mailto:", "").strip()
            if "@" in email and "." in email:
                return email
    found = _EMAIL.search(text)
    if found:
        skipped = ("example", "test", "noreply", "support@google", "support@chrome")
        if not any(word in found.group(0).lower() for word in skipped):
            return found.group(0)
    return None


def _off_store(href: str) -> bool:
    return not any(host in href for host in _STORE_LINK_HOSTS)


def _website(soup: BeautifulSoup) -> Optional[str]:
    links = [(a.get_text(strip=True).lower(), a["href"]) for a in soup.find_all("a", href=True)]
    for label, href in links:
        if "website" in label and href.startswith("http") and _off_store(href):
            return href
    words = ("visit", "homepage", "site", "official site")
    for label, href in links:
        if any(word in label for word in words) and href.startswith("http") and _off_store(href):
            return href
    for node in soup.find_all(string=re.compile(r"Website", re.IGNORECASE)):
        parent = node.parent
        if parent and parent.name == "a" and "href" in parent.attrs and parent["href"].startswith("http"):
            return parent["href"]
    return None


# --- privacy section ------------------------------------------------------------


def _privacy_section(soup: BeautifulSoup) -> Any:
    """The section under the "Privacy" heading (heading → its wrapper → the section)."""
    return soup.find("h2", string="Privacy").parent.parent


def _privacy_text(soup: BeautifulSoup) -> Optional[str]:
    section = _privacy_section(soup)
    if not section:
        return None
    lines = section.get_text(separator="\n", strip=True).split("\n")
    return "\n".join(lines[1:])  # without the heading itself


def privacy_policy_link(soup: BeautifulSoup) -> Optional[str]:
    """The http(s) target of the section's "privacy policy" link, if there is one."""
    try:
        for anchor in _privacy_section(soup).find_all("a", href=True):
            href = anchor["href"].strip()
            if anchor.get_text(" ", strip=True).lower() == "privacy policy" and href.lower().startswith(
                ("http://", "https://")
            ):
                return href
    except Exception as exc:
        logger.debug("No privacy policy link: %s", describe(exc))
    return None


# --- disclosures and badges -----------------------------------------------------


def _trader_status(text: str) -> Optional[str]:
    """EU listings say "Trader" or "Non-trader" about the developer."""
    lower = text.lower()
    if re.search(r"\bnon-?trader\b", lower):
        return "NON_TRADER"
    if re.search(r"\btrader\b", lower):
        # Page text runs words together, so "…itselfnon-trader" fails the first test.
        glued = "non-trader" in lower or "nontrader" in lower.replace(" ", "")
        return "NON_TRADER" if glued else "TRADER"
    return None


def _has_practices_badge(soup: BeautifulSoup) -> bool:
    """The "Follows recommended practices" badge links to the store's cws_badges help page."""
    if soup.find("a", attrs={"aria-label": lambda v: v and "recommended practices" in v.lower()}):
        return True
    if soup.find("a", href=lambda href: href and "cws_badges" in href):
        return True
    for link in soup.find_all("a"):
        label = link.get("aria-label", "").lower()
        if "recommended practices" in label or "best practices" in label:
            return True
    return False


def _is_featured(soup: BeautifulSoup, text: str) -> bool:
    if soup.find("span", string=lambda s: s and s.strip().lower() == "featured"):
        return True
    for element in soup.find_all(["span", "div", "badge"]):
        if element.get_text(strip=True).lower() == "featured":
            return True
    return bool(re.search(r"\bFeatured\b", text))


def _category(soup: BeautifulSoup) -> Optional[str]:
    names = []
    for link in soup.find_all("a", href=re.compile(r"/category/")):
        name = link.get_text(strip=True)
        if name and name not in names:
            names.append(name)
    return " > ".join(names) if names else None
