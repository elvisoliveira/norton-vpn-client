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
- Three **app constants** from the Norton VPN Android APK (shipped in every install, not
  account secrets): `tenant.id`, `nsl.shared_secret` and the `se-client-api-key`. Extract them once
  from `assets/n360.properties` in the APK:

  ```sh
  unzip -p NortonVPN.apk assets/n360.properties | grep -E 'tenant.id|nsl.shared_secret|se.?client.?api.?key|client_id'
  ```

  Save them, in that order, in `~/.config/norton-vpn.env` (read automatically; never commit it):

  ```sh
  NORTON_TENANT_ID=...
  NORTON_NSL_SHARED_SECRET=...
  NORTON_SE_CLIENT_API_KEY=...
  ```

## Use

```sh
python3 norton_vpn.py setup you@email.com   # once per machine: e-mail OTP + activate device
python3 norton_vpn.py connect               # fastest server -> prints the openvpn command
python3 norton_vpn.py connect GB            # pick a country (see: geos)
python3 norton_vpn.py geos                  # list countries / location keys
python3 norton_vpn.py status
python3 norton_vpn.py renew                 # (automatic on connect)
```

Run the `sudo openvpn ...` line that `connect` prints; Ctrl+C disconnects. The auth/CA files
go to `$XDG_RUNTIME_DIR` (cleared on reboot) and the password rotates each `connect`.

Don't copy `state.json` between machines: tokens and password rotate, so they would break
each other. Run `setup` on each one (one license seat each).

## Troubleshooting

- **`login start HTTP 400` (`7002`)**: check `NORTON_TENANT_ID` and `NORTON_NSL_SHARED_SECRET`.
- **`AUTH_FAILED`**: wait a few seconds and rerun the same `openvpn` command.
- **No kill switch**: if the VPN drops, traffic goes out directly.
- **DNS leaks**: the server pushes its own DNS, but other network software may keep using the
  local one. Check your resolver once connected.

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
- Tested with OpenVPN 2.7.5 (UDP).
- WireGuard isn't implemented (its handshake is proprietary/native); OpenVPN is used.
