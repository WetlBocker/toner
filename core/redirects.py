"""A device's key or password goes to that device and to no other host."""
from urllib.parse import urljoin, urlsplit

import requests


class SentElsewhere(requests.RequestException, ValueError):
    """A device answered with a redirect to another host."""


def stay(r, **_kw):
    """A response hook for every request that carries a device's key or password: a redirect to another host, or out of HTTPS, is refused before
    it is followed. requests takes only an Authorization header off on the way: a key in a header of its own (X-API-KEY, X-PAN-KEY) and a
    password in the body (with a 307 or 308) would go along."""
    if r.is_redirect:
        at, to = urlsplit(r.url), urlsplit(urljoin(r.url, r.headers["Location"]))
        if to.hostname != at.hostname or at.scheme == "https" != to.scheme:
            raise SentElsewhere(f"{at.hostname} sent the request on to another address ({to.scheme} on {to.hostname}), so the key or password was not sent there: "
                                "check the device's address and port", response=None)


STAY = {"response": stay}                                         # the hooks= of such a request
