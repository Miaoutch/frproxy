# frproxy

Official Python client for the [frproxy.com](https://frproxy.com) proxy API: change the IP of a
mobile proxy, restart its line, read its SMS, choose its OS fingerprint.

Official client for frproxy.com. Unrelated to the Microsoft Defender detection
`PUA:Win32/FRProxy`.

No dependency: standard library only. Python 3.9 or later.

## Installation

```bash
pip install git+https://github.com/Miaoutch/frproxy
```

This client is not on PyPI yet. The `frproxy` package there is an unrelated project, so
`pip install frproxy` does not install this client.

## Quick start

The API acts on one proxy at a time: the one whose username and password you give. Use the
**proxy's** credentials from `My proxies` on frproxy.com, not your account's.

```python
import time

from frproxy import Client, FRProxyError

client = Client("PROXY_USER", "PROXY_PASS")

try:
    result = client.rotate()          # POST /api/v1/rotate
except FRProxyError as err:
    if err.status == 429:             # too early: wait, then try again
        time.sleep(err.retry_after)
        result = client.rotate()
    else:
        raise

time.sleep(result["wait_sec"])        # the new IP is ready after this
```

## Methods

| Method | Route |
|---|---|
| `Client.rotate(method="POST")` | `/api/v1/rotate` (GET or POST) |
| `Client.rotate_by_link(port, token, method="POST")` | `/apix/<port>/<token>` (GET or POST), no credentials |
| `Client.reboot()` | `POST /api/v1/reboot` |
| `Client.sms()` | `GET /api/v1/sms` |
| `Client.spoof(os="")` | `POST /api/v1/spoof?os=<value>` |
| `Client.wg_rotate(method="POST")` | `/api/v1/wg-rotate` (GET or POST) |

Every method returns the decoded JSON (`sms()` returns a list, the others a `dict`). A `202`
answer is returned like a `200`; any status of 400 and above raises `FRProxyError`, which carries
`status`, `message` and, on a `429`, `retry_after` in seconds. `Client(..., base_url=...,
timeout=90)` changes the server or the timeout in seconds.

```python
Client("PROXY_USER", "PROXY_PASS").spoof("windows")     # TCP/IP fingerprint of a Windows machine
Client("PROXY_USER", "PROXY_PASS").sms()                # [{"Index": ..., "Phone": ..., ...}]
Client("wg12", "TUNNEL_TOKEN").wg_rotate()              # a WireGuard tunnel
Client().rotate_by_link(15002, "a1b2c3d4e5f6")          # the short link of "My proxies"
```

## Documentation

Routes, responses, limits and error codes: <https://frproxy.com/api-documentation>.

## Tests

```bash
python3 -m unittest -v
```

The tests start a local HTTP server that answers with the example responses of the documentation.

## License

MIT, see `LICENSE`.
