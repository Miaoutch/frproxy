"""Official Python client for the frproxy.com API.

Documentation of the API: https://frproxy.com/api-documentation

    from frproxy import Client

    client = Client("PROXY_USER", "PROXY_PASS")
    print(client.rotate())

Standard library only. Unrelated to the Microsoft Defender detection
PUA:Win32/FRProxy.
"""

import base64
import json
import urllib.error
import urllib.parse
import urllib.request

__all__ = ["Client", "FRProxyError", "DEFAULT_BASE_URL", "__version__"]
__version__ = "0.2.0"

DEFAULT_BASE_URL = "https://frproxy.com"


class FRProxyError(Exception):
    """An error answer from the API, or a request that could not be completed.

    status       HTTP status code, or None when the server could not be reached.
    message      the "error" field of the answer when there is one, else the raw text.
    retry_after  seconds to wait before trying again (429 answers), else None.
    """

    def __init__(self, status, message, retry_after=None):
        self.status = status
        self.message = message
        self.retry_after = retry_after
        super().__init__(f"{status}: {message}" if status is not None else message)


class Client:
    """Client of one proxy.

    The API acts on one proxy at a time: the one whose username and password
    you give (the proxy's credentials from "My proxies", not the account's).
    For a WireGuard tunnel, the username is "wg" followed by the tunnel number
    and the password is the tunnel's token. Credentials are not needed for
    rotate_by_link().

    Every method returns the decoded JSON of the answer and raises
    FRProxyError on an error status (400 and above).
    """

    def __init__(self, username=None, password=None, base_url=DEFAULT_BASE_URL, timeout=90):
        self.username = username
        self.password = password
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    # --- routes -----------------------------------------------------------

    def rotate(self, method="POST"):
        """Change the proxy's IP: /api/v1/rotate (GET or POST).

        Answers at once and the rotation carries on in the background; wait
        `wait_sec` seconds before using the new IP. On an Essential proxy the
        answer includes the new `ip`.
        """
        return self._call(_get_or_post(method), "/api/v1/rotate", auth=True)

    def rotate_by_link(self, port, token, method="POST"):
        """Change the IP with the short link: /apix/<port>/<token> (GET or POST).

        No credentials are sent, whatever the client was given.
        """
        path = f"/apix/{int(port)}/{urllib.parse.quote(str(token), safe='')}"
        return self._call(_get_or_post(method), path, auth=False)

    def reboot(self):
        """Restart the line: POST /api/v1/reboot.

        Answers {"status": "ok"}, or {"status": "pending", ...} with a 202
        when the order takes long to go through. Not available on an
        Essential proxy (403).
        """
        return self._call("POST", "/api/v1/reboot", auth=True)

    def sms(self):
        """Read the SMS received since the proxy was assigned: GET /api/v1/sms.

        Returns a list of dicts with the keys Index, Phone, Content and Date
        (capitalised, as the API sends them). The list is empty when the SMS
        option is not active.
        """
        return self._call("GET", "/api/v1/sms", auth=True)

    def spoof(self, os=""):
        """Choose the OS fingerprint: POST /api/v1/spoof?os=<value>.

        `os` is "windows", "macos", "linux", "android" or "ios"; empty (the
        default) restores the device's original fingerprint. The value is
        sent as is: the API answers 400 for an unknown one.
        """
        query = urllib.parse.urlencode({"os": os})
        return self._call("POST", "/api/v1/spoof?" + query, auth=True)

    def wg_rotate(self, method="POST"):
        """Change the IP of a WireGuard tunnel: /api/v1/wg-rotate (GET or POST).

        Build the client with the tunnel's credentials ("wg12", token).
        """
        return self._call(_get_or_post(method), "/api/v1/wg-rotate", auth=True)

    # --- plumbing ---------------------------------------------------------

    def _call(self, method, path, auth):
        headers = {"Accept": "application/json", "User-Agent": f"frproxy-python/{__version__}"}
        if auth:
            if self.username is None or self.password is None:
                raise ValueError("this route needs a username and a password")
            token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            headers["Authorization"] = "Basic " + token
        data = b"" if method == "POST" else None
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as err:
            with err:
                raise _error_from(err.code, err.read(), err.headers.get("Retry-After")) from None
        except (urllib.error.URLError, OSError) as err:
            raise FRProxyError(None, f"request failed: {getattr(err, 'reason', err)}") from None
        try:
            return json.loads(raw)
        except ValueError:
            raise FRProxyError(status, "the answer is not JSON: " + _text(raw)) from None


def _get_or_post(method):
    method = str(method).upper()
    if method not in ("GET", "POST"):
        raise ValueError("method must be GET or POST")
    return method


def _text(raw):
    return raw.decode("utf-8", "replace").strip()[:200]


def _error_from(status, raw, retry_after):
    try:
        message = json.loads(raw)["error"]
    except (ValueError, KeyError, TypeError):
        message = _text(raw) or f"HTTP {status}"
    try:
        retry_after = int(retry_after)
    except (TypeError, ValueError):
        retry_after = None
    return FRProxyError(status, str(message), retry_after)
