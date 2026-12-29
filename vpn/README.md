# Dedicated OpenVPN Community 2.6 control (opt-in)

This is not a Wazuh command or a general management proxy. It is only for a
dedicated, certificate-only OpenVPN instance configured as follows. Do not
direct it at the old lab instance without reprovisioning. Persistent absence
of a registration or any ambiguity must prevent the playbook.

1. With one dedicated client-issuing CA, enroll exactly one public leaf
   certificate per VPN account (account = certificate CN). Each CN,
   certificate serial (canonical decimal), and SHA-256 leaf fingerprint
   (lowercase hex without colons) must be unique. Asset ID and name identify
   one asset and may appear together on multiple account bindings.
   SIEM resolves an exact asset-and-account match in this independently
   provisioned file. Example format (dummy certificate identity):
   ```json
   {
     "server":"lab-vpn",
     "bindings":[{"asset_id":11,"asset_name":"lab-a","account":"lab-a",
       "serial":"42","fingerprint":"aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffff0000000011111111"}]
   }
   ```
2. An administrator installs `openvpn_control.py` and the inventory in
   root-owned immutable directories, with neither group nor world write
   permissions. Pin the exact inventory SHA-256 to **both** processes. Never
   change inventory/assignment while retaining old sessions: stop both
   processes, end old sessions, reprovision and restart on change. OpenVPN
   and the adapter must run as the same dedicated unprivileged user (or the
   management socket is created by root on its behalf); do not give this
   account unrelated files or capabilities. Prepare a persistent private
   revoke directory owned and writable by that user. Preserve both the
   blocks and restore receipts on restart, and protect their backups.
   Controller instances serialize supported operations with a directory
   lock. Stop the controller before any out-of-band maintenance of this
   directory.
3. In the dedicated OpenVPN server profile, in addition to the normal TLS
   settings and the dedicated CA, use:
   ```text
   verify-client-cert require
   remote-cert-tls client
   x509-track CN
   script-security 2
   tls-verify "/opt/siem-vpn/openvpn_control.py verify-peer /etc/siem-vpn/inventory.json INVENTORY_SHA256 /var/lib/siem-vpn/revoked"
   crl-verify /var/lib/siem-vpn/revoked dir
   management /run/siem-vpn/openvpn.sock unix
   management-client-user siem-vpn
   ```
   Do not use `duplicate-cn`, `username-as-common-name`, alternate
   authentication, inline user scripts, or TCP management. Keep the
   management socket under a directory not writable by untrusted users.
   Ensure default OpenVPN leaf CN verification is in effect.
4. Install the complete OpenVPN profile as a non-writable, root-owned
   file in immutable directories. Use supported literal directives only,
   no nested config or command-line overrides. Obtain its SHA-256. Run
   this preflight in a separate process before starting OpenVPN:
   ```text
   /opt/siem-vpn/openvpn_control.py check-launch /etc/siem-vpn/inventory.json INVENTORY_SHA256 /var/lib/siem-vpn/revoked --management /run/siem-vpn/openvpn.sock --server-config /etc/siem-vpn/server.conf --server-config-sha256 SERVER_CONFIG_SHA256 --openvpn-binary /usr/sbin/openvpn
   ```
   In systemd use the preflight as `ExecStartPre` and use exactly
   `/usr/sbin/openvpn --config /etc/siem-vpn/server.conf` as `ExecStart`.
   The preflight waits for a freshly written profile to predate Linux's
   tick-rounded process start time. The controller still checks the pinned
   profile against the start time, executable and exact invocation of
   the connected Unix peer. Use a dedicated service identity with the needed
   startup capabilities if a post-start UID transition prevents peer inspection.
5. Launch the standalone adapter only on the dedicated instance's host. Use a
   private bind IP and a purpose-specific mTLS CA **with only the dedicated
   SIEM client as a client certificate holder**. Provision the server
   certificate for the exact IP used by the SIEM client. Do not reuse the VPN
   issuing CA as the control CA. Keep credentials outside Git. Example
   entry point (loopback only; replace arguments with lab configuration):
   ```text
   python3 /opt/siem-vpn/openvpn_control.py serve /etc/siem-vpn/inventory.json INVENTORY_SHA256 /var/lib/siem-vpn/revoked --management /run/siem-vpn/openvpn.sock --bind 127.0.0.1 --port 8443 --cert /etc/siem-vpn/control.crt --key /etc/siem-vpn/control.key --ca /etc/siem-vpn/control-ca.crt --server-config /etc/siem-vpn/server.conf --server-config-sha256 SERVER_CONFIG_SHA256 --openvpn-binary /usr/sbin/openvpn
   ```
   Firewall the listener to the single SIEM service; no public bind or
   Internet routes. Do not mount the OpenVPN management socket in SIEM.

OpenVPN rejects the registered serial on subsequent connections using its
native directory CRL. The controller resolves exactly one live session for
that TLS-verified account and closes that numeric session on the same local
management connection. It checks subsequent status for the selected account.
This process leaves the VPN service running.

`/v1/status` uses the saved binding and operation ID to report whether
the serial is clear, blocked by that operation, blocked by another operation,
restored, or unverified. For its own block, it also reports whether the
session is present, absent, or unverified. This request does not change VPN
access. An administrator can use the result to decide whether to resume the
same operation in SIEM.

`/v1/restore` explicitly moves only that operation's verified marker to a
durable restore receipt. OpenVPN's directory CRL reads the exact decimal
serial filename, so a receipt does not block connections. SIEM can query
the result after a lost response. An old operation cannot remove a newer
block or reapply its own restored block. Restoring access lets the client
connect again using its enrolled certificate.

The controller logs fixed operation, outcome and diagnostic codes, plus the
generated operation ID when known. Match this ID with SIEM audit when
investigating an unknown outcome. Keep certificate identities and raw
management responses out of the controller log.

References: [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/);
[OpenVPN management protocol](https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt).
