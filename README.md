# norton-vpn-linux (client)

Run your **own** Norton VPN subscription natively on Linux, no Android phone needed.
One self-contained Python script (stdlib only): it logs in with your email + the e-mail
OTP, activates a device, mints the se-platform (VPN) token, and prints an OpenVPN command
to connect. Renews the token on its own.

Norton VPN is, underneath, the SurfEasy / Avast SecureLine SDK talking to the
`se-platform.com` control plane. This client speaks that protocol directly.

## Requirements

- Python 3 (standard library only).
- `openvpn` installed.
- Two **app constants** from the Norton VPN Android APK (shipped in every install, not
  account secrets): `nsl.shared_secret` and the `se-client-api-key`. Extract them once
  from `assets/n360.properties` in the APK:

  ```sh
  unzip -p NortonVPN.apk assets/n360.properties | grep -E 'nsl.shared_secret|se.?client.?api.?key|client_id'
  ```

  Then export them (or edit the constants at the top of `norton_vpn.py`):

  ```sh
  export NORTON_NSL_SHARED_SECRET=...        # nsl.shared_secret
  export NORTON_SE_CLIENT_API_KEY=...        # se-client-api-key (a.k.a. Product Code)
  ```

## Use

```sh
python3 norton_vpn.py setup you@email.com   # login (type the e-mail OTP) + activate device
python3 norton_vpn.py connect               # fastest server -> prints the openvpn command
python3 norton_vpn.py connect GB            # pick a country (see: geos)
python3 norton_vpn.py geos                  # list countries / location keys
python3 norton_vpn.py status
python3 norton_vpn.py renew                 # (automatic on connect)
```

`connect` writes the auth/CA files to `$XDG_RUNTIME_DIR` (transient, cleared on
reboot) and prints the `sudo openvpn ...` line. The server password rotates each `connect`.

## How it works (the cycle)

1. **Login** - passwordless OTP at `login.norton.com` (signed with the app's
   `NSL-HMAC-SHA256`), returns OIDC tokens.
2. **Onboard** - `GET /cloudconnect/home` (Bearer + `X-NLOK-TENANT-ID`) opens an
   authenticated web session; `POST /ccapi/mine/save` + `GET /ccapi/license/activate/<PSN>`
   return the elysium bundle (`access_token` + `refresh_token`) for your device.
3. **se-platform** - the elysium JWT drives `discovery`/`passage`; the refresh token
   renews it via `/elysium/v1/renew` (rotates each time).
4. **Connect** - `discover` an OpenVPN gateway, `PUT /credentials` for a fresh
   device password, connect with `openvpn`.

State (OIDC + elysium tokens, a generated device id) lives in `state.json` (gitignored).
A new device id costs one license seat, so the id is generated once and reused.

## Notes

- For personal interoperability with a subscription **you own**. Not affiliated with,
  endorsed by, or supported by Norton / Gen Digital. Use at your own risk.
- WireGuard isn't implemented (its handshake is proprietary/native); OpenVPN is used.
