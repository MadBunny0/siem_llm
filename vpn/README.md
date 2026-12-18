# Dedicated OpenVPN Community 2.6 control (opt-in)

This is not a Wazuh command or a general management proxy. It is only for a
dedicated, certificate-only OpenVPN instance configured as follows. Do not
direct it at the old lab instance without reprovisioning. Persistent absence
of a registration or any ambiguity must prevent the playbook.

1. With one dedicated client-issuing CA, enroll exactly one public leaf
   certificate per VPN account (account = certificate CN). Give every asset,
   certificate serial (canonical decimal), SHA-256 leaf fingerprint (lowercase
   hex without colons), and CN a unique binding. The file is provisioned
   independently of SIEM, not from incident events. Example format (dummy
   certificate identity):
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
   revoke directory owned and writable by that user. Do not reset the
   directory on restart. Back it up without exposing certificate identity.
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
   no nested config or command-line overrides. Obtain its SHA-256 and
   launch OpenVPN with exactly `/usr/sbin/openvpn --config /etc/siem-vpn/server.conf`
   after saving the file. The adapter verifies its connected Unix peer
   identifies that binary and exact invocation and that the pinned file
   predates the running process; an unreadable peer identity blocks
   actions. If the OS prevents inspecting a daemon that dropped credentials
   after startup, do not disable the check; use a dedicated service identity
   with the required startup capabilities (no post-start UID transition).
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
native directory CRL. Then the adapter independently resolves exactly one
live session for that TLS-verified account and closes that numeric session
on the same local management connection, without a service restart. Missing
or ambiguous replies are not a successful disconnect. No automatic
un-revocation is provided. Provisioning a different authentication backend
or rotating a certificate for the account requires explicit administration.

References: [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/);
[OpenVPN management protocol](https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt).
