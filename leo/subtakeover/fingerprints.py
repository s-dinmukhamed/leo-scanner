"""Curated fingerprint DB of takeoverable third-party services.

Each entry pairs the CNAME a subdomain delegates to with the body marker the
service serves for an *unregistered* (claimable) resource — the deterministic
oracle. Derived from the public ``can-i-take-over-xyz`` corpus, trimmed to the
high-confidence, content-verifiable services (no guess-only entries).

WHY this is WAF-immune: the confirming GET goes to the third-party service
(github.io / s3.amazonaws.com / tildacdn ...), NOT to the target behind its WAF.
"""

from __future__ import annotations

from .models import Fingerprint

#: High-confidence, content-verifiable takeover fingerprints.
FINGERPRINTS: tuple[Fingerprint, ...] = (
    Fingerprint(
        service="AWS/S3",
        cnames=("s3.amazonaws.com", "s3-website", ".s3.", "amazonaws.com/"),
        bodies=("NoSuchBucket", "The specified bucket does not exist"),
        nxdomain_vulnerable=True,
    ),
    Fingerprint(
        service="GitHub Pages",
        cnames=("github.io", "github.map.fastly.net"),
        bodies=(
            "There isn't a GitHub Pages site here",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ),
        nxdomain_vulnerable=False,
    ),
    Fingerprint(
        service="Heroku",
        cnames=("herokuapp.com", "herokudns.com", "herokussl.com"),
        bodies=("No such app", "herokucdn.com/error-pages/no-such-app.html"),
        nxdomain_vulnerable=True,
    ),
    Fingerprint(
        service="Shopify",
        cnames=("myshopify.com",),
        bodies=("Sorry, this shop is currently unavailable",),
    ),
    Fingerprint(
        service="Fastly",
        cnames=("fastly.net",),
        bodies=("Fastly error: unknown domain", "Please check that this domain has been added to a service"),
    ),
    Fingerprint(
        service="Surge.sh",
        cnames=("surge.sh",),
        bodies=("project not found",),
    ),
    Fingerprint(
        service="Bitbucket",
        cnames=("bitbucket.io",),
        bodies=("Repository not found",),
        nxdomain_vulnerable=True,
    ),
    Fingerprint(
        service="Tilda",
        cnames=("tilda.ws", "tildacdn.com", "tildacdn.net"),
        bodies=("Please renew your subscription", "Domain has been assigned but the site is not published"),
    ),
    Fingerprint(
        service="Read the Docs",
        cnames=("readthedocs.io", "readthedocs.org"),
        bodies=("unknown to Read the Docs", "is unknown to Read"),
    ),
    Fingerprint(
        service="Ghost",
        cnames=("ghost.io",),
        bodies=("The thing you were looking for is no longer here, or never was",),
    ),
    Fingerprint(
        service="Pantheon",
        cnames=("pantheonsite.io",),
        bodies=("The gods are wise, but do not know of the site which you seek",),
    ),
    Fingerprint(
        service="Unbounce",
        cnames=("unbouncepages.com",),
        bodies=("The requested URL was not found on this server",),
    ),
    Fingerprint(
        service="Wordpress.com",
        cnames=("wordpress.com",),
        bodies=("Do you want to register",),
    ),
    Fingerprint(
        service="Zendesk",
        cnames=("zendesk.com",),
        bodies=("Help Center Closed", "this help center no longer exists"),
    ),
    Fingerprint(
        service="Webflow",
        cnames=("proxy.webflow.com", "proxy-ssl.webflow.com"),
        bodies=("The page you are looking for doesn't exist or has been moved",),
    ),
    Fingerprint(
        service="Cargo Collective",
        cnames=("cargocollective.com",),
        bodies=("404 Not Found", "If you're moving your domain away from Cargo"),
    ),
    Fingerprint(
        service="Help Scout",
        cnames=("helpscoutdocs.com",),
        bodies=("No settings were found for this company",),
    ),
    Fingerprint(
        service="Netlify",
        cnames=("netlify.app", "netlify.com"),
        bodies=("Not Found - Request ID",),
        nxdomain_vulnerable=False,
    ),
    Fingerprint(
        # Reg.ru shared hosting serves a "domain not attached to any site" parking page
        # when a delegated subdomain no longer maps to a hosting account — an attacker
        # can attach it to their own account (a reference target dev.example.com headline miss).
        service="Reg.ru shared hosting",
        cnames=(".reg.ru", "hosting.reg.ru", "regruhosting.ru"),
        bodies=(
            "домен не прикреплён ни к одному",
            "домен не прикреплен ни к одному",
            "домен не привязан",
            "домен припаркован",
            "домен зарегистрирован, но не привязан",
            "domain is not attached",
            "site not attached",
        ),
    ),
)


def match_fingerprint(cname_chain: list[str]) -> Fingerprint | None:
    """Return the first service whose CNAME substring appears in the chain, else None."""
    chain = [c.lower() for c in cname_chain]
    for fp in FINGERPRINTS:
        for cname in fp.cnames:
            if any(cname in entry for entry in chain):
                return fp
    return None
