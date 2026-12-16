"""Mail classification from headers only. Pure functions; nothing is stored here.

Callers hand in a subject line, a display name or a sender domain, classify
in memory and keep only the resulting labels (README "Consent & privacy").
A subject never leaves this module inside a result.

- `subject_categories`: what a message says about the sender (a signup, a
  receipt, a password reset, a security alert, a breach notice, a newsletter).
- `is_personal_mail_domain`: free mailbox providers; their senders are
  people, not services.
- `impersonated_brand`: a display name that is a big brand ("PayPal Support")
  on mail from a domain that brand doesn't use.
- `lookalike_of`: a sender domain one typo or one character swap away from a
  domain the user really deals with (`paypa1.com` for `paypal.com`).

Rules favour precision over recall: a missed phish costs less here than a
false alarm about a real bank.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable

from .domains import registrable_domain

# --- subject categories ------------------------------------------------------

SIGNUP = "signup"
PASSWORD_RESET = "password_reset"
PURCHASE = "purchase"
SECURITY_NOTICE = "security_notice"
SUSPICIOUS_ACTIVITY = "suspicious_activity"  # a security notice that reads like a warning
BREACH_NOTICE = "breach_notice"
LOGIN_CODE = "login_code"
ACCOUNT_NOTICE = "account_notice"
NEWSLETTER = "newsletter"

# Categories that show the user has an account with the sender.
ACCOUNT_EVIDENCE = frozenset({
    SIGNUP, PASSWORD_RESET, PURCHASE, SECURITY_NOTICE, SUSPICIOUS_ACTIVITY,
    BREACH_NOTICE, LOGIN_CODE, ACCOUNT_NOTICE,
})


def _rx(*patterns: str) -> re.Pattern[str]:
    """Any of the patterns, as whole words, on a lowercased subject."""
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(patterns) + r")(?![a-z0-9])")


_SIGN_IN = r"(?:sign[- ]?in|log[- ]?in|login)"
_INCIDENT = r"(?:incident|breach|event|exposure|security incident)"
_EXPOSED = r"(?:involved|accessed|exposed|compromised|affected|stolen|leaked)"
_TWO_STEP = r"(?:2-step|two-step|two-factor|2fa|mfa|multi-factor)"

# Breach wording addressed to the reader: counts on any mail.
_BREACH_STRONG = _rx(
    r"notice of (?:a |an )?data",
    r"notice of (?:a |an )?(?:security|privacy|cyber ?security) " + _INCIDENT,
    r"notification of (?:a |an )?(?:data|security|privacy) " + _INCIDENT,
    r"(?:data|security|privacy|cyber ?security) (?:breach|incident) (?:notice|notification|update)",
    r"(?:important|urgent) (?:notice|information|update|message) (?:about|regarding|concerning) "
    r"(?:a |an |the |our |your )?(?:recent )?(?:data|security|cyber ?security|privacy) " + _INCIDENT,
    r"(?:your|customer) (?:personal )?(?:information|data|details|account|password|credentials) "
    r"(?:may have|might have|has|have|was|were)(?: been)? " + _EXPOSED,
    r"unauthori[sz]ed access to your",
)
# Breach wording that news and newsletters use too ("Data breach at X exposes millions"):
# counts only on mail that isn't bulk (no List-Unsubscribe header).
_BREACH_WEAK = _rx(
    r"data (?:security )?breach", r"security breach", r"(?:data |cyber ?)?security incident",
    r"cyber ?(?:attack|incident)", r"unauthori[sz]ed access",
    r"(?:may|might) have been " + _EXPOSED,
    r"(?:been|was|were|be|is|are) compromised",
    r"compromised (?:account|accounts|password|passwords|credentials|data|information)",
    r"data (?:exposure|leak)",
)

# Security wording that newsletters use too ("Security alert: patch Chrome now"): counts only
# on mail that isn't bulk. Specific wording ("new sign-in", "unusual activity") counts anywhere.
_SECURITY_GENERIC = _rx(r"security (?:alert|notification|warning|notice)")
_SUSPICIOUS_GENERIC = _rx(r"suspicious")

_CATEGORY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (SUSPICIOUS_ACTIVITY, _rx(
        r"(?:unusual|unrecogni[sz]ed|unfamiliar) (?:activity|" + _SIGN_IN + r"|attempt|access|device)",
        r"someone (?:has|knows|tried to use|may have) your password", r"critical security alert",
        r"blocked (?:a |an )?(?:" + _SIGN_IN + r"|attempt)", r"was this you",
        r"did you just " + _SIGN_IN,
        _TWO_STEP + r" (?:verification |authentication )?(?:was |has been |is )?"
        r"(?:turned off|disabled|removed)",
    )),
    (SECURITY_NOTICE, _rx(
        r"new " + _SIGN_IN, _SIGN_IN + r" attempt", r"new device", r"verify it'?s you", r"is this you",
        r"(?:signed|logged) in (?:from|on|to|with) (?:a )?new",
        r"password (?:was |has been |has |was successfully |has been successfully |successfully )?"
        r"(?:changed|updated)",
        r"password change(?: notification| confirmation)?", r"changed your password",
        r"(?:your )?password (?:was|has been) reset",
        r"recovery (?:email|phone|information|info) (?:was |has been )?(?:changed|updated|added)",
        _TWO_STEP + r" (?:verification|authentication) (?:is |was |has been )?"
        r"(?:on|enabled|turned on|changed)",
        r"unauthori[sz]ed (?:" + _SIGN_IN + r"|charge|transaction|purchase|payment)",
    )),
    (PASSWORD_RESET, _rx(
        r"reset (?:your |my )?password", r"password reset", r"forgot (?:your |my )?password",
        r"forgotten password", r"recover (?:your )?account", r"account recovery",
        r"password (?:recovery|assistance|help)", r"(?:set|create|choose) (?:a |your )?new password",
    )),
    (LOGIN_CODE, _rx(
        r"verification code", r"security code", r"one[- ]time (?:code|pass ?code|password|pin|link)", r"otp",
        r"(?:" + _SIGN_IN + r"|access|confirmation|authentication|auth|2fa) (?:code|link)",
        r"\d{4,8} is your", r"magic link",
    )),
    (PURCHASE, _rx(
        r"your order", r"order #?\d+",
        r"order (?:confirmation|confirmed|received|number|no|has shipped|shipped|update|status)",
        r"receipt", r"invoice",
        r"payment (?:received|confirmation|confirmed|successful|processed|receipt|failed|due)",
        r"thanks? (?:you )?for (?:your )?(?:order|purchase|payment|booking|reservation)",
        r"your (?:recent )?purchase", r"has shipped",
        r"(?:booking|reservation) (?:confirmation|confirmed|is confirmed)",
        r"your (?:booking|reservation|trip|itinerary)",
        r"subscription (?:confirmed|renewal|renewed|receipt|is active)",
        r"(?:trial|membership) (?:has started|is ending|ends|renewal|renewed)",
        r"billing", r"your (?:[a-z&'.-]+ )?bill",
    )),
    (SIGNUP, _rx(
        r"welcome", r"thanks? (?:you )?for (?:signing up|joining|registering|creating)",
        r"(?:confirm|verify) (?:your )?(?:email|e-mail|account|registration|sign[- ]?up|address|identity)",
        r"activate (?:your )?(?:account|membership|profile)",
        r"(?:account|registration|profile) (?:created|confirmed|activated|complete|completed)",
        r"complete (?:your )?(?:registration|sign[- ]?up|account|profile)",
        r"finish (?:setting up|signing up)", r"your new account", r"get started with",
        r"you'?re (?:all set|registered|signed up)", r"registration",
    )),
    (ACCOUNT_NOTICE, _rx(
        r"your (?:[a-z0-9&'.-]+ ){0,3}account (?:is|was|has|have|will|update|updates|notice|notification|"
        r"information|info|alert|activity|summary|settings|details|statement|balance|access|security|"
        r"status|change|changes|verification|review|suspended|locked|limited)",
        r"(?:about|regarding|on|for|to|in|into) your (?:[a-z0-9&'.-]+ ){0,3}account",
        r"account (?:update|notice|notification|information|alert|activity|summary|settings|details|"
        r"statement)",
    )),
    (NEWSLETTER, _rx(
        r"newsletter", r"digest",
        r"(?:weekly|monthly|daily) (?:update|roundup|recap|edition|briefing|newsletter)",
        r"this week (?:in|at|on)", r"confirm (?:your )?subscription",
        r"(?:you'?re|you are|successfully) subscribed", r"subscribe", r"issue #?\d+", r"edition",
    )),
)


def _normalize_text(value: str) -> str:
    v = unicodedata.normalize("NFKC", value or "").lower()
    v = v.replace("’", "'").replace("‘", "'").replace("ʼ", "'")
    return re.sub(r"\s+", " ", v).strip()


def subject_categories(subject: str, bulk: bool = False) -> set[str]:
    """Labels for one subject line. The subject is read in memory and not kept.

    `bulk` marks mailing-list mail (it had a List-Unsubscribe header): a news
    headline about a breach or a "security alert" there is not a notice to the user.
    """
    s = _normalize_text(subject)
    if not s:
        return set()
    cats = {name for name, rx in _CATEGORY_RULES if rx.search(s)}
    if _BREACH_STRONG.search(s) or (not bulk and _BREACH_WEAK.search(s)):
        cats.add(BREACH_NOTICE)
    if not bulk and _SECURITY_GENERIC.search(s):
        cats.add(SECURITY_NOTICE)
    if not bulk and _SUSPICIOUS_GENERIC.search(s):
        cats.add(SUSPICIOUS_ACTIVITY)
    if SUSPICIOUS_ACTIVITY in cats:
        cats.add(SECURITY_NOTICE)
    if NEWSLETTER in cats and cats & ACCOUNT_EVIDENCE <= {SIGNUP}:
        # "Welcome to the weekly digest", "Confirm your subscription": a mailing list, not an account.
        cats.discard(SIGNUP)
    return cats


def is_account_evidence(categories: Iterable[str]) -> bool:
    return any(c in ACCOUNT_EVIDENCE for c in categories)


# --- personal mailbox providers ------------------------------------------------

PERSONAL_MAIL_DOMAINS = frozenset("""
    gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com rocketmail.com
    aol.com aim.com icloud.com me.com mac.com proton.me protonmail.com protonmail.ch pm.me tutanota.com
    tutanota.de tuta.io tuta.com zoho.com zohomail.com yandex.com yandex.ru ya.ru mail.ru inbox.ru list.ru
    bk.ru mail.com email.com usa.com fastmail.com fastmail.fm hey.com hushmail.com mailfence.com web.de
    t-online.de freenet.de posteo.de posteo.net mailbox.org orange.fr wanadoo.fr free.fr laposte.net sfr.fr
    libero.it virgilio.it tiscali.it seznam.cz wp.pl o2.pl interia.pl onet.pl qq.com 163.com 126.com
    sina.com naver.com daum.net hanmail.net rediffmail.com comcast.net verizon.net att.net sbcglobal.net
    bellsouth.net cox.net charter.net earthlink.net optonline.net btinternet.com sky.com virginmedia.com
    ntlworld.com talktalk.net shaw.ca rogers.com sympatico.ca bigpond.com optusnet.com.au xtra.co.nz
""".split())
# Providers with a domain per country (gmx.de, yahoo.co.uk, hotmail.fr): matched by name.
PERSONAL_MAIL_NAMES = frozenset({"gmx", "yahoo", "hotmail", "outlook", "live", "ymail", "aol", "yandex"})


def _name_and_suffix(domain: str) -> tuple[str, str]:
    name, _, suffix = domain.partition(".")
    return name, suffix


def is_personal_mail_domain(domain: str) -> bool:
    """True for free mailbox providers (gmail.com, outlook.com, gmx.de, ...). Takes an address or a host."""
    d = registrable_domain(domain)
    if not d:
        return False
    return d in PERSONAL_MAIL_DOMAINS or _name_and_suffix(d)[0] in PERSONAL_MAIL_NAMES


# --- look-alike characters ----------------------------------------------------

# Cyrillic and Greek letters that render like Latin ones.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "ɡ": "g",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x",
})
# Characters that pass for each other in a name or a domain: paypa1, paypai, g00gle, rnicrosoft.
_FOLD = str.maketrans({"0": "o", "1": "l", "i": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def _deaccent(value: str) -> str:
    v = unicodedata.normalize("NFKD", value).translate(_HOMOGLYPHS)
    return "".join(ch for ch in v if not unicodedata.combining(ch))


def _fold(token: str) -> str:
    """Collapse look-alike characters, so `paypa1`, `paypai` and `paypal` compare equal."""
    return token.translate(_FOLD).replace("rn", "m").replace("vv", "w")


def _tokens(value: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", _deaccent(_normalize_text(value))) if t]


# --- brand impersonation ------------------------------------------------------


def _brand(aliases: str, domains: str, needs_qualifier: bool = False):
    """Display-name aliases ("|"-separated), the domains the brand really sends from, and
    whether a bare name is too common to judge ("Chase" is a first name; "Chase Bank" is not)."""
    return tuple(a.strip() for a in aliases.split("|")), frozenset(domains.split()), needs_qualifier


# A registrable domain whose name is the brand (paypal.de, amazon.co.uk) also counts as real.
_BRANDS: dict[str, tuple[tuple[str, ...], frozenset[str], bool]] = {
    "paypal": _brand("paypal", "paypal.com paypal.me paypal-communication.com paypalobjects.com venmo.com"),
    "apple": _brand("apple | apple id | icloud | itunes | app store | apple music | apple tv",
                    "apple.com icloud.com me.com mac.com itunes.com apple.news"),
    "microsoft": _brand(
        "microsoft | microsoft 365 | office 365 | microsoft office | microsoft outlook | outlook | onedrive"
        " | microsoft onedrive | microsoft teams | sharepoint | microsoft sharepoint | windows defender"
        " | microsoft defender | xbox",
        "microsoft.com microsoftonline.com office.com office365.com outlook.com live.com hotmail.com msn.com"
        " onedrive.com sharepoint.com sharepointonline.com skype.com xbox.com bing.com microsoft365.com"
        " windows.com azure.com microsoftstore.com linkedin.com"),
    "google": _brand(
        "google | gmail | google drive | google docs | google workspace | google play | youtube"
        " | google photos | google one | google storage",
        "google.com youtube.com googlemail.com android.com withgoogle.com googleplay.com"),
    "amazon": _brand(
        "amazon | amazon prime | prime video | amazon web services | aws | amazon seller | kindle",
        "amazon.com amazonaws.com aws.com primevideo.com audible.com amazonpay.com a2z.com kindle.com"),
    "netflix": _brand("netflix", "netflix.com netflix.net"),
    "chase": _brand("chase | jpmorgan chase | chase sapphire",
                    "chase.com jpmorganchase.com jpmorgan.com chasebank.com", needs_qualifier=True),
    "bank of america": _brand("bank of america | bankofamerica | bofa",
                              "bankofamerica.com bofa.com ml.com merrilledge.com"),
    "wells fargo": _brand("wells fargo | wellsfargo", "wellsfargo.com wf.com"),
    "citi": _brand("citi | citibank", "citi.com citibank.com citicards.com citigroup.com"),
    "capital one": _brand("capital one | capitalone", "capitalone.com"),
    "american express": _brand("american express | amex", "americanexpress.com aexp.com"),
    "facebook": _brand(
        "facebook | instagram | whatsapp",
        "facebook.com facebookmail.com fb.com meta.com metamail.com instagram.com whatsapp.com"),
    "linkedin": _brand("linkedin", "linkedin.com"),
    "docusign": _brand("docusign", "docusign.com docusign.net"),
    "dropbox": _brand("dropbox", "dropbox.com dropboxmail.com"),
    "adobe": _brand("adobe | adobe sign | adobe acrobat | adobe acrobat sign",
                    "adobe.com adobesign.com echosign.com"),
    "coinbase": _brand("coinbase", "coinbase.com"),
    "dhl": _brand("dhl | dhl express", "dhl.com dpdhl.com"),
    "fedex": _brand("fedex", "fedex.com"),
    "ups": _brand("ups", "ups.com theupsstore.com"),
    "usps": _brand("usps | us postal service | united states postal service", "usps.com usps.gov"),
    "irs": _brand("irs | internal revenue service", "irs.gov treasury.gov"),
    "geek squad": _brand("geek squad | geeksquad", "bestbuy.com geeksquad.com"),
    "norton": _brand("norton | norton lifelock", "norton.com nortonlifelock.com gen.com",
                     needs_qualifier=True),
    "mcafee": _brand("mcafee", "mcafee.com"),
    "ebay": _brand("ebay", "ebay.com"),
    "spotify": _brand("spotify", "spotify.com"),
    "walmart": _brand("walmart", "walmart.com"),
}

# Words that may surround a brand in a real or a fake display name: "PayPal Service", "Apple Support".
_QUALIFIERS = frozenset(_fold(w) for w in """
    support security account accounts team service services billing id notification notifications notice
    alert alerts customer customers care help helpdesk desk noreply no reply do not donotreply online
    official inc llc ltd corp corporation co com net org the center centre department dept verification
    verify update updates info information mail email message messages secure protection fraud prevention
    dispute resolution payment payments pay bank banking card cards member members membership rewards store
    app admin administrator system intl international global your via for and of us
""".split())

# Domains worth checking look-alikes against: the brands' main domains. Dictionary words such as
# office.com or live.com are left out; they sit one typo away from too many real sites.
LOOKALIKE_TARGETS = frozenset("""
    paypal.com apple.com icloud.com microsoft.com microsoftonline.com office365.com outlook.com
    onedrive.com sharepoint.com google.com gmail.com youtube.com amazon.com netflix.com chase.com
    bankofamerica.com wellsfargo.com citi.com citibank.com capitalone.com americanexpress.com
    facebook.com facebookmail.com instagram.com whatsapp.com linkedin.com docusign.com docusign.net
    dropbox.com adobe.com coinbase.com dhl.com fedex.com ups.com usps.com irs.gov ebay.com spotify.com
    walmart.com venmo.com
""".split())


def _alias_key(alias: str) -> tuple[str, ...]:
    return tuple(_fold(t) for t in _tokens(alias))


_BRAND_ALIASES: list[tuple[str, tuple[str, ...], bool]] = sorted(
    ((brand, _alias_key(alias), needs_qualifier)
     for brand, (aliases, _, needs_qualifier) in _BRANDS.items() for alias in aliases),
    key=lambda item: -len(item[1]),
)


def brand_named(display_name: str) -> str | None:
    """The brand a display name presents itself as ("PayPal Service" → "paypal"), or None.

    The name must be the brand plus qualifier words only, so "Big Apple Pizza"
    and "Chase Smith" are not brands. Look-alike characters count as the
    letters they imitate ("PayPa1", a Cyrillic "а").
    """
    words = [_fold(t) for t in _tokens(display_name)]
    for brand, alias, needs_qualifier in _BRAND_ALIASES:
        n = len(alias)
        for i in range(len(words) - n + 1):
            if tuple(words[i:i + n]) != alias:
                continue
            rest = words[:i] + words[i + n:]
            if all(w in _QUALIFIERS for w in rest) and (rest or not needs_qualifier):
                return brand
    return None


def is_brand_domain(brand: str, domain: str) -> bool:
    """Whether `domain` is one the brand really sends from: a listed domain or <brand>.<any suffix>."""
    d = registrable_domain(domain)
    if not d or brand not in _BRANDS:
        return False
    return d in _BRANDS[brand][1] or _name_and_suffix(d)[0] == brand.replace(" ", "")


def is_any_brand_domain(domain: str) -> bool:
    return any(is_brand_domain(brand, domain) for brand in _BRANDS)


def impersonated_brand(display_name: str, from_domain: str, signed_by: str = "") -> str | None:
    """The brand a sender pretends to be, or None.

    Fires when the display name is a big brand but neither the From domain nor
    the DKIM signing domain (`signed_by`) belongs to that brand.
    """
    brand = brand_named(display_name)
    if brand is None:
        return None
    if is_brand_domain(brand, from_domain) or (signed_by and is_brand_domain(brand, signed_by)):
        return None
    return brand


# --- look-alike domains -------------------------------------------------------


def _within_one_edit(a: str, b: str) -> bool:
    """Damerau-Levenshtein distance exactly 1: one insert, delete, substitution or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diffs = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        return (len(diffs) == 2 and diffs[1] == diffs[0] + 1
                and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


def _unicode_name(domain: str) -> str:
    """The domain's name part with punycode (xn--) decoded, so homoglyphs can be folded."""
    name = _name_and_suffix(domain)[0]
    if name.startswith("xn--"):
        try:
            name = name.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    return _deaccent(name)


def lookalike_of(domain: str, known_domains: Iterable[str]) -> str | None:
    """The known domain that `domain` imitates, or None.

    Two tests on the name part of the registrable domain:
    - look-alike characters, such as `paypa1` or `rnicrosoft` (any suffix);
    - one typo (insert, delete, substitution, swap) against a name of 6 or
      more characters under the same suffix. Shorter names sit too close to
      each other to judge.
    The same name under another suffix (`amazon.de` next to `amazon.com`) is
    not a look-alike: big companies own their country domains.
    """
    d = registrable_domain(domain)
    name, suffix = _name_and_suffix(d)
    if not suffix or len(name) < 4:
        return None
    folded = _fold(_unicode_name(d))
    for known in sorted({registrable_domain(k) for k in known_domains} - {"", d}):
        k_name, k_suffix = _name_and_suffix(known)
        if not k_name or k_name == name:
            continue
        if folded == _fold(k_name):
            return known
        if k_suffix == suffix and len(k_name) >= 6 and _within_one_edit(name, k_name):
            return known
    return None
