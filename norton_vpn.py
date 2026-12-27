#!/usr/bin/env python3
"""
Norton VPN on Linux - self-contained client (stdlib only).

Runs the Norton VPN (SurfEasy/Avast SecureLine, se-platform backend) control plane
from Linux, for your OWN subscription: it logs in with your email + the e-mail OTP,
activates a device, mints the se-platform token, and gives you an OpenVPN config to
connect. No Android phone needed.

  python3 norton_vpn.py setup you@email.com   # login (OTP) + activate device
  python3 norton_vpn.py connect               # fastest server -> prints the openvpn cmd
  python3 norton_vpn.py connect GB            # pick a country (see: geos)
  python3 norton_vpn.py geos                  # list countries / location keys
  python3 norton_vpn.py renew                 # refresh the se-platform token (auto on connect)
  python3 norton_vpn.py status

State (tokens, generated device id) is kept in ./state.json next to this script.
The embedded client constants (api key, nsl secret, cert serial, SKUs) are the app's
own static identity, shipped in every Norton VPN install - not account secrets.

For personal interoperability with a subscription you own. Not affiliated with Norton/Gen.
"""
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "state.json")
ENV_FILE = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "norton-vpn.env")

if os.path.exists(ENV_FILE):  # KEY=VALUE lines; the environment wins
    for line in open(ENV_FILE):
        k, sep, v = line.strip().partition("=")
        if sep:
            os.environ.setdefault(k, v)
os.umask(0o077)  # tokens and credentials are private from creation

# --- app static identity (public; shipped in every Norton VPN Android install) ---
LOGIN = "https://login.norton.com"
CC = "https://cloudconnect2.norton.com"
SE = "https://api.se-platform.com"
NSL_CLIENT_ID = os.environ.get("NORTON_NSL_CLIENT_ID", "XP3VXGIM3H/accesstoken.nms.norton.com/symantec")
# tenant.id, nsl.shared_secret and se-client-api-key are app constants (assets/n360.properties).
# Not shipped here: extract them from YOUR OWN APK and put them in ENV_FILE (see README).
TENANT_ID = os.environ.get("NORTON_TENANT_ID", "SET_ME_from_n360.properties")
NSL_SHARED_SECRET = os.environ.get("NORTON_NSL_SHARED_SECRET", "SET_ME_from_n360.properties")
SE_CLIENT_API_KEY = os.environ.get("NORTON_SE_CLIENT_API_KEY", "SET_ME_from_n360.properties")
SE_CLIENT_TYPE = "nlk401"
SE_CLIENT_VERSION = "26.23.1"
APP_VERSION = "26.23.1.261209459"
NSV_UA = "NSV/%s/Android/17" % APP_VERSION
WV_UA = ("Mozilla/5.0 (Linux; Android 10; K; wv) AppleWebKit/537.36 (KHTML, like Gecko) "
         "Version/4.0 Chrome/159.0.0.0 Mobile Safari/537.36")
# product descriptor constants (same for every Norton VPN Android install)
APP_MAJOR = "2846"
LAYOUT_XLOK_SKU = 3690
LAYOUT_MEDIA_SKU = "21366757"
CERT_SERIAL = "71068027854080712644953743662061464845"


# ------------------------------- state -------------------------------
def load_state():
    if os.path.exists(STATE):
        return json.load(open(STATE))
    return {}


def save_state(s):
    tmp = STATE + ".tmp"
    open(tmp, "w").write(json.dumps(s, indent=2))
    os.replace(tmp, STATE)
    os.chmod(STATE, 0o600)


def device(s):
    """Stable per-install device identity (a new one would cost a license seat)."""
    if "fingerprint" not in s:
        s["fingerprint"] = secrets.token_hex(8).upper()
        s["endpoint"] = str(uuid.uuid4())
        s["machine_id"] = str(uuid.uuid4())
        save_state(s)
    return s


def now_iso():
    dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


def jwt_payload(tok):
    p = tok.split(".")[1]; p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


# ------------------------------- http -------------------------------
def req(url, method="GET", headers=None, body=None, opener=None, timeout=30):
    r = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    op = opener or urllib.request.urlopen
    try:
        resp = op(r, timeout=timeout) if opener is None else opener.open(r, timeout=timeout)
        raw = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            import gzip; raw = gzip.decompress(raw)
        return resp.status, raw.decode(errors="replace")
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, raw.decode(errors="replace")


# ------------------------------- NSL-HMAC login -------------------------------
def nsl_sign(method, path, headers, body):
    bh = hashlib.sha256(body).hexdigest()
    filt = {k.lower(): v for k, v in headers.items()
            if k.lower() in ("accept", "content-type") or k.lower().startswith(("x-gen-", "x-nlok-", "x-symc-"))}
    hs = "".join("%s:%s\n" % (k, filt[k]) for k in sorted(filt))
    ep = "".join(c if (c.isalnum() or c in "-._~") else "%" + format(ord(c), "02X") for c in path)
    s2s = "%s\n%s%s\n%s" % (method, hs, ep, bh)
    return base64.b64encode(hmac.new(NSL_SHARED_SECRET.encode(), s2s.encode(), hashlib.sha256).digest()).decode()


def nsl_call(path, obj, tenant, machine_id, flow_id):
    body = json.dumps(obj, separators=(",", ":")).encode()
    ts = now_iso()
    h = {"X-NLOK-TENANT-ID": tenant, "X-NLOK-TRACE-ID": "nsl_" + str(uuid.uuid4()),
         "X-Gen-Login-Flow-Id": flow_id, "X-Gen-Client-Timestamp": ts,
         "X-Gen-Device-Platform": "android", "User-Agent": NSV_UA,
         "X-Symc-Machine-Id": machine_id, "X-Gen-Request-Date": ts,
         "Accept": "application/vnd.gen.sso.v20260324+json", "Content-Type": "application/json"}
    h["Authorization"] = 'NSL-HMAC-SHA256 clientId="%s", signature="%s"' % (
        NSL_CLIENT_ID, nsl_sign("POST", path, h, body))
    return req(LOGIN + path, "POST", h, body)


def cmd_login(args):
    if not args:
        sys.exit("usage: norton_vpn.py login <email>")
    email = args[0]
    s = device(load_state())
    tenant = s.get("tenant", TENANT_ID)
    flow = str(uuid.uuid4())
    st, resp = nsl_call("/sso/api/login/passwordless/start",
                     {"username": email, "locale": "en-US", "authIntent": "SIGN_IN"},
                     tenant, s["machine_id"], flow)
    if st != 204:
        sys.exit("login start HTTP %s: %s\nNo OTP was sent. See Troubleshooting in the README." % (st, resp[:200]))
    otp = input("OTP sent to %s. Code: " % email).strip()
    st, resp = nsl_call("/sso/api/login/passwordless/verify",
                        {"username": email, "emailOTP": otp},
                        tenant, s["machine_id"], flow)
    if st != 200:
        sys.exit("verify HTTP %s: %s" % (st, resp[:200]))
    d = json.loads(resp)
    if d.get("authStatus") != "SUCCESS":
        sys.exit("authStatus: %s" % resp[:200])
    toks = next(iter(d["tokens"].values()))
    s["email"] = email
    s["oidc_access"] = toks["accessToken"]
    s["oidc_refresh"] = toks["refreshToken"]
    s["tenant"] = jwt_payload(toks["accessToken"]).get("tenant_id", tenant)
    save_state(s)
    print("login OK.")
    return s


# ------------------------------- onboard (mint elysium) -------------------------------
def cmd_onboard(args, s=None):
    s = device(s or load_state())
    at = s.get("oidc_access")
    if not at:
        sys.exit("log in first: norton_vpn.py login <email>")
    tenant = s["tenant"]
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    trace = "nsl_" + str(uuid.uuid4())

    def web(method, path, headers=None, body=None):
        h = {"User-Agent": WV_UA, "X-Requested-With": "com.symantec.securewifi",
             "Accept": "application/json, text/plain, */*",
             "Referer": CC + "/cloudconnect/home/?gentraceid=" + trace, "Origin": CC}
        if headers:
            h.update(headers)
        return req(CC + path, method, h, body, opener=op)

    # 1) home with Bearer + tenant -> authenticated .AspNetCore session + antiforgery
    st, body = web("GET", "/cloudconnect/home/?gentraceid=" + trace,
                   {"Authorization": "Bearer " + at, "Accept": "text/html,*/*",
                    "X-SYMC-USER-AGENT": NSV_UA, "X-NLOK-TENANT-ID": tenant, "X-NLOK-TRACE-ID": trace})
    if st != 200:
        sys.exit("home HTTP %s (OIDC token expired? run login)" % st)
    import re
    m = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', body)
    if not m:
        sys.exit("antiforgery token not found")
    xsrf = m.group(1)

    # CCT cookie with the product context (the plugin sets it client-side). It's a
    # query-string ("&k=v&k=v...") URL-encoded once; build it readably then encode.
    cct_params = {
        "pdt": "NSV/%s/Android/17" % APP_VERSION,
        "debug": "false",
        "xtenantname": "NortonGen",
        "xtenantid": tenant,
        "gentheme": "light",
        "showgenstacklayout": "true",
        "ismultitenantcapable": "true",
    }
    raw = "".join("&%s=%s" % (k, v) for k, v in cct_params.items())
    cct = urllib.parse.quote(raw, safe="")
    cj.set_cookie(http.cookiejar.Cookie(0, "CCT", cct, None, False, "cloudconnect2.norton.com",
                                        True, False, "/", True, True, None, False, None, None, {}))

    # 2) mine/save (onboard, product descriptor + B2B vpn_passage)
    payload = {
        "Action": "onboard", "OSLocale": "US", "OSLanguage": "en",
        "Fingerprint": s["fingerprint"], "EndPointId": s["endpoint"],
        "MachineName": "linux", "ManufacturerModel": "linux", "ManufacturerName": "generic",
        "Country": "us", "ApplicationMajorVersionId": APP_MAJOR, "LayoutProductLanguage": "en",
        "LayoutXlokSKU": LAYOUT_XLOK_SKU, "LayoutMediaSKU": LAYOUT_MEDIA_SKU,
        "SchemaCategory": "SBU_MOBILE", "SchemaVersion": "2.0.0.0",
        "RequesterIds": "https://accesstoken.securevpn.norton.com",
        "ClientCustomData": json.dumps({"authonlyprovidepi": False, "disablefreemiumcreation": True,
                                        "certificateserial": CERT_SERIAL}),
        "B2Bs": json.dumps([{"service": "vpn_passage",
                             "payload": {"clientVersion": SE_CLIENT_VERSION, "clientType": SE_CLIENT_TYPE}}]),
        "ClientData": str(uuid.uuid4()),
    }
    st, resp = web("POST", "/ccapi/mine/save",
                   {"Content-Type": "application/json", "X-XSRF-Token": xsrf},
                   json.dumps(payload).encode())
    if '"success":false' in resp or '"error":{' in resp:
        sys.exit("mine/save error: %s" % resp[:200])
    m2 = re.search(r'"AntiforgeryToken":"([^"]+)"', resp)
    if m2:
        xsrf = m2.group(1)

    # 3) discover the PSN and call license/activate (returns the elysium)
    web("GET", "/wifiapi/client/config", {"X-XSRF-Token": xsrf})
    st, lic = web("GET", "/wifiapi/license", {"X-XSRF-Token": xsrf})
    mp = re.search(r'"Psn":"([^"]+)"', lic)
    if not mp:
        sys.exit("PSN not found in license: %s" % lic[:200])
    psn = mp.group(1)
    st, resp = web("GET", "/ccapi/license/activate/" + psn, {"X-XSRF-Token": xsrf})

    def find_tokens(o):
        if isinstance(o, dict):
            a = o.get("access_token") or o.get("accessToken")
            r = o.get("refresh_token") or o.get("refreshToken")
            if a and r:
                return a, r
            for v in o.values():
                t = find_tokens(v)
                if t:
                    return t
            for v in o.values():
                if isinstance(v, str) and "refresh" in v.lower() and "token" in v.lower():
                    try:
                        t = find_tokens(json.loads(v))
                        if t:
                            return t
                    except Exception:
                        pass
        elif isinstance(o, list):
            for v in o:
                t = find_tokens(v)
                if t:
                    return t
        return None

    found = find_tokens(json.loads(resp))
    if not found:
        sys.exit("elysium not found (HTTP %s, %d bytes)" % (st, len(resp)))
    acc, ref = found
    s["se_jwt"] = acc
    s["se_refresh"] = ref
    s["psn"] = psn
    s["device_udid"] = jwt_payload(acc).get("sub", "")
    save_state(s)
    print("device activated; elysium minted. udid=%s" % s["device_udid"])
    return s


# ------------------------------- se-platform -------------------------------
def se_headers(jwt=None, basic=None):
    h = {"User-Agent": NSV_UA, "Accept": "application/json", "Content-Type": "application/json",
         "se-client-version": SE_CLIENT_VERSION, "se-operating-system-type": "Android",
         "se-operating-system-version": "17", "se-client-locale": "en",
         "se-client-type": SE_CLIENT_TYPE, "se-client-api-key": SE_CLIENT_API_KEY}
    if jwt:
        h["Authorization"] = "Bearer " + jwt
    if basic:
        h["Authorization"] = basic
    return h


def renew(s, force=False):
    """Renew the se-platform JWT if near expiry; rotates the refresh token."""
    if not s.get("device_udid") or not s.get("se_refresh"):
        sys.exit("not activated. run: norton_vpn.py setup <email>")
    jwt = s.get("se_jwt")
    if jwt and not force:
        try:
            if jwt_payload(jwt).get("exp", 0) - time.time() > 600:
                return s
        except Exception:
            pass
    udid = s["device_udid"]; rt = s["se_refresh"]
    basic = "Basic " + base64.b64encode(("nsv:" + udid).encode()).decode()
    body = json.dumps({"grant_type": "refresh_token", "refresh_token": rt}).encode()
    st, resp = req(SE + "/elysium/v1/renew", "POST", se_headers(basic=basic), body)
    if st != 200:
        sys.exit("renew HTTP %s (re-onboard: norton_vpn.py onboard). %s" % (st, resp[:150]))
    d = json.loads(resp); data = d.get("data", d)
    acc = d.get("access_token") or data.get("access_token")
    ref = d.get("refresh_token") or data.get("refresh_token")
    if not acc or not ref:
        sys.exit("renew: no tokens in the response; keeping the saved ones")
    s["se_jwt"], s["se_refresh"] = acc, ref
    save_state(s)
    return s


def se_get(s, path):
    s = renew(s)
    st, resp = req(SE + path, "GET", se_headers(jwt=s["se_jwt"]))
    if st != 200:
        sys.exit("HTTP %s on %s: %s" % (st, path, resp[:200]))
    return json.loads(resp)


# ------------------------------- commands -------------------------------
def cmd_setup(args):
    if not args:
        sys.exit("usage: norton_vpn.py setup <email>")
    s = cmd_login(args)
    cmd_onboard(args, s)
    print("done. now: norton_vpn.py connect")


def cmd_geos(args):
    g = se_get(load_state(), "/discovery/v12/geos").get("data", {})
    for c in sorted(g.get("geos", []), key=lambda x: x.get("country", "")):
        if c.get("state") == "active":
            print("%-4s %-26s %s" % (c.get("country_code"), c.get("country"), c.get("location_key")))


def cmd_status(args):
    s = load_state()
    if not s.get("se_jwt"):
        print("not activated. run: norton_vpn.py setup <email>"); return
    pl = jwt_payload(s["se_jwt"]); left = int((pl.get("exp", 0) - time.time()) / 60)
    print("email:", s.get("email"), "| udid:", s.get("device_udid", "")[:40])
    print("se_jwt valid for %d min | acc=%s" % (left, pl.get("acc")))


def cmd_connect(args):
    s = renew(load_state())
    loc = args[0] if args else ""
    data = se_get(s, "/discovery/v9/discover?location_key=" + loc + "&protocol=openvpn").get("data", {})
    srv = next((x for x in data.get("ips", []) if x.get("protocol") == "openvpn"), None)
    if not srv:
        sys.exit("no OpenVPN server for '%s'" % loc)
    ip = srv["ip"]; port = (srv.get("udp_ports") or [1194])[0]
    # PUT /credentials (rotates the password; use the one from this response)
    h = se_headers(jwt=s["se_jwt"]); h["Content-Type"] = "application/json; charset=utf-8"; h["Cache-Control"] = "no-cache"
    st, resp = req(SE + "/passage/v6/devices/" + s["device_udid"] + "/credentials", "PUT", h, b"null")
    if st != 200:
        sys.exit("credentials HTTP %s: %s" % (st, resp[:200]))
    c = json.loads(resp)["data"]["credentials"]
    # creds are ephemeral (password rotates each connect); write to a transient dir
    # just for openvpn to read. XDG_RUNTIME_DIR (tmpfs, cleared on reboot) or /tmp.
    rt = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
    auth = os.path.join(rt, "norton-auth.txt"); ca = os.path.join(rt, "norton-ca.crt")
    open(auth, "w").write(c["device_udid"] + "\n" + c["device_password"] + "\n"); os.chmod(auth, 0o600)
    open(ca, "w").write(c["openvpn_ca_certificate"]); os.chmod(ca, 0o600)
    print("server: %s:%s/udp  (%s)" % (ip, port, srv.get("geo", {}).get("city", "")))
    print("\nconnect with:\n")
    print("  sudo openvpn --client --dev tun --remote %s %s udp \\" % (ip, port))
    print("    --auth-user-pass %s --ca %s \\" % (auth, ca))
    print("    --remote-cert-tls server --auth-nocache --verb 3")
    print("\nCtrl+C disconnects. DNS leaks and AUTH_FAILED: see README.")


CMDS = {"login": cmd_login, "onboard": lambda a: cmd_onboard(a), "setup": cmd_setup,
        "renew": lambda a: (renew(load_state(), force=True), print("renewed."))[1],
        "connect": cmd_connect, "geos": cmd_geos, "status": cmd_status}


def _check_constants():
    missing = [n for n, v in (("NORTON_TENANT_ID", TENANT_ID),
                              ("NORTON_NSL_SHARED_SECRET", NSL_SHARED_SECRET),
                              ("NORTON_SE_CLIENT_API_KEY", SE_CLIENT_API_KEY))
               if not v or v.startswith("SET_ME")]
    if missing:
        sys.exit(
            "\n  Missing app constants: %s\n\n"
            "  These are values from the Norton VPN APK itself (assets/n360.properties),\n"
            "  not account secrets. Extract them once (see README):\n\n"
            "    unzip -p NortonVPN.apk assets/n360.properties \\\n"
            "      | grep -E 'tenant.id|nsl.shared_secret|se.?client.?api.?key'\n\n"
            "  and save them in %s:\n\n"
            "    NORTON_TENANT_ID=...\n"
            "    NORTON_NSL_SHARED_SECRET=...\n"
            "    NORTON_SE_CLIENT_API_KEY=...\n"
            % (", ".join(missing), ENV_FILE))


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in CMDS:
        print(__doc__); print("commands:", ", ".join(CMDS)); sys.exit(1)
    if sys.argv[1] != "status":  # status only reads local state
        _check_constants()
    CMDS[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
