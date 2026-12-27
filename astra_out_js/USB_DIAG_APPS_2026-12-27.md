# USB diagnostic — Hyperion Browser / Opera Mini internet failures (2026-12-27)

Read-only USB checks via `bjavaloader` / `btool` (no device changes, no flash writes).

## Device state

- USB: `0fca:8004` Research In Motion BlackBerry, PIN `0x2a3919d9`, OS 7.1.0.342 (VM 7.1.1.86),
  platform 5.1.0.276, hardware `0x7001204`.
- `btool -t`: normal databases present (Application Permissions 23 records, Firewall Options 1,
  Service Book, Browser Bookmarks 3, etc.). Event log normal; no OS corruption indicators.
- Stock Browser / BoldPodcasts work; BoldPodcasts has its own BoldHTTPS TLS stack.

## Opera Mini

Event log (2026/12/27 21:49 and earlier installs) shows the installed app is **Opera Mini 4.5**
(`operette4$2dhifi`, downloaded from `m.opera.com` with `tag=mini4bb` / `bbfw=4.2`).
Repeated severe exceptions:

```
IOException: APN is not specified.
  net_rim_io_impl TcpClientConnection.<init>
  net_rim_io_impl Protocol.openConnection
  net_rim_cldc-8 RimConnector.open
  net_rim_cldc-28 RIMConnector.open
  net_rim_cldc-3 Connector.open
  operette4$2dhifi Code.run
```

Opera Mini is opening a direct TCP connection on the mobile/carrier path and failing because no
APN is configured. This happens before any HTTP or HTTPS request, so fresh install and plain HTTP
both fail. It is an app/transport issue, not OS corruption and not the `/reentry` patch.
Newer Opera Mini 7/8 BlackBerry builds exist; the old 4.5 build served by default is not usable
on this Wi-Fi-only/no-APN setup.

## Hyperion Browser

Hyperion Browser 1.2.1 (module `HyperionBrowser`, PID 354/359) uses the OS `Connector.open`
stack in its own process. Event log around 21:51–21:53 shows:

- 21:51:50 `net.rim.tcp open` → 21:51:51 `TLSAlertProtocol TLS: S222` → socket disconnect/close:
  an HTTPS attempt fails inside the unpatched OS TLS handshake. `/reentry` patches only the
  stock Browser process, so Hyperion HTTPS does not inherit it.
- 21:52:40 two TCP opens/closes without any request reaching the PC server (`served.log` has no
  phone hit) — consistent with Hyperion's URL normalizer turning a bare host/IP (or one without
  an explicit `http://` scheme) into `https://...`; see `Direct.address()` bytecode.
- 21:53:09 `MIDletSecurity$PermDialog` appears, then TCP open/close; Wi-Fi permission/transport
  is therefore also worth keeping allowed.

## Conclusion

- No evidence of OS corruption or damage from `/reentry`; the patches are Browser-process-only
  RAM changes and reboot restores them.
- Opera Mini 4.5 fails before the network with `APN is not specified` (mobile TCP path).
- Hyperion HTTPS fails in its own unpatched OS TLS handshake (`TLSAlertProtocol`); Hyperion HTTP
  requires an explicit `http://` URL so Hyperion does not auto-upgrade it to HTTPS.
- To fix other apps generally requires app-local TLS (like BoldPodcasts/BoldHTTPS) or a real
  OS-wide persistence solution, not the stock-Browser `/reentry` flow.
