# Traffic Officer

A lightweight HTTP traffic inspector built with Python's standard library. It
forwards requests from a configured browser or client and displays request and
response details in a local dashboard.

## First-time setup (Windows)

### 1. Check Python

Open PowerShell and check that Python 3.10 or later is installed:

```powershell
py -3 --version
```

No packages need to be installed.

### 2. Create and activate a virtual environment (optional)

From the project folder in PowerShell, create the environment once and
activate it:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

In later sessions, activate the existing environment with
`.\.venv\Scripts\Activate.ps1`. Do not run `py -3 -m venv .venv` again while
the environment is active.

### 3. Start Traffic Officer

In PowerShell, change to the project folder, then run:

```powershell
python .\http_proxy.py
```

Keep this terminal open while you use the inspector. It starts:

- HTTP/HTTPS passthrough proxy: `127.0.0.1:8080`
- Dashboard: [http://127.0.0.1:8001](http://127.0.0.1:8001)

Press **Ctrl+C** in the terminal to stop it.

### 4. Configure Firefox

In Firefox, open **Settings → General → Network Settings → Settings…** and:

1. Select **Manual proxy configuration**.
2. Set **HTTP Proxy** to `127.0.0.1` and port to `8080`.
3. Enable **Also use this proxy for HTTPS**.
4. Remove `localhost`, `127.0.0.1`, and `::1` from **No proxy for** if you
   want to inspect local services such as MobSF.
5. Select **OK**, then load or reload the site you want to inspect.

Firefox may still bypass a proxy for loopback addresses. If local traffic
doesn't appear, open `about:config`, find
`network.proxy.allow_hijacking_localhost`, and set it to `true`. If the setting
is missing, add it as a Boolean with value `true`.

Alternatively, use FoxyProxy with a proxy of type **HTTP**, host `127.0.0.1`,
port `8080`. Make sure its active mode applies to the site and doesn't bypass
localhost.

### 5. Check the captured traffic

Open the dashboard at [http://127.0.0.1:8001](http://127.0.0.1:8001). Requests
appear in the traffic table; select a row to inspect its headers and body
preview.

To confirm the proxy works independently of browser settings, run this in a
second PowerShell window:

```powershell
curl.exe --proxy http://127.0.0.1:8080 --noproxy= -L -v http://localhost:8000/
```

This example assumes MobSF is running at `http://localhost:8000/`. The traffic
should appear in the dashboard. If this works but Firefox traffic doesn't,
check Firefox's proxy and localhost bypass settings.

## Dashboard filters

- **Domain** filters by hostname.
- **Endpoint** searches the URL path and query string. By default, only
  matching requests are shown; select **Hide matches** to hide them instead.
- **Hide extensions** hides requests whose URL path ends in one of the
  comma-separated extensions entered, for example `js, ico, jpg`.
- **Clear** resets the filters.

## Ports and binding

Default ports and bind addresses can be changed for `http_proxy.py` with `--proxy-host`,
`--proxy-port`, `--dashboard-host`, and `--dashboard-port`. For example:

```powershell
py -3 http_proxy.py --proxy-port 8081 --dashboard-port 8001
```

Both services bind to loopback by default. Keep them there unless you
intentionally need other machines to access them.

## HTTPS and privacy

To run a dedicated HTTPS tunnel proxy separately:

```powershell
python .\https_proxy.py
```

It listens for `CONNECT` requests on `127.0.0.1:8080` and exposes a tunnel
dashboard at [http://127.0.0.1:8002](http://127.0.0.1:8002). Configure a
client's HTTPS proxy to that host and port; the listener uses plain HTTP for
the proxy protocol and forwards the inner TLS stream unchanged.

- HTTPS is passed through as an encrypted `CONNECT` tunnel. This tool does not
  decrypt HTTPS, install certificates, or display the encrypted inner request
  methods, paths, or bodies.
- Authorization, Cookie, Proxy-Authorization, and Set-Cookie values are
  redacted from captured headers.
- Captures are stored in memory only, limited to the latest 500 records.
- Request bodies larger than 10 MiB are rejected. Request and response
  previews are limited to 64 KiB.
- Chunked request bodies are not supported.
- Use this tool only with traffic you own or are authorized to inspect. It is
  a basic development tool, not a full HTTP compliance proxy.
