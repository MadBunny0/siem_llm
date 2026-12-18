# Linux triage report return

This optional sender is off until a lab administrator installs and configures
it on the authorized Linux agent. It does not execute the collector, use Wazuh
credentials, discover targets, or send logs. It only signs and sends a
strictly validated, fresh Linux triage report already generated in
`/var/lib/siem-triage/out` for the one configured agent ID.

Install `siem-triage-send.py` as root-owned `/usr/local/libexec/siem-triage-send.py`
and copy the two units to the systemd system unit directory. Provide the
root-owned `/etc/siem-triage/report-return.json` with permissions 0600, using the
example shape. Use a single literal loopback or RFC 1918 IPv4 address on
the isolated lab segment, with an IP subject alternative name on the HTTPS
certificate. System DNS and public IPs are not used. Provision the fixed
local CA and key filenames from the example. The endpoint path is exactly `/api/v1/internal/triage-report`. Install a distinct
32-byte key for this one enrolled agent, encoded as 64 lowercase ASCII hex digits with
an optional final LF, as a root-only 0600 file. Do not place actual keys in
this project, command arguments, or report bodies. The SIEM receiver and this agent
use the same agent-specific key; Wazuh Manager never receives it. Secure
key provisioning stays separate. Do not install this sender among Wazuh
active response commands; only the existing bounded collector goes there.

Prepare the existing spool and ancestors so all are real root-owned
directories and non-writable by group/others. Use a trusted local filesystem
supporting atomic rename, directory fsync and flock. The sender reads only the
fresh regular report files, saves a small root-only delivery ledger inside the
spool, and never edits/deletes report files. The manager revalidates the
request, freshness and signature. Use the service once on the isolated lab
before enabling the optional timer; enable it only after verifying the
allowlisted TLS origin and report visibility. No unit automatically starts
when the files are copied.

The timer polls every 10 seconds after completion, subject to systemd
scheduling. It considers reports for 120 seconds, tries each nonce at most
four times, and treats 204 as accepted and 409 as temporarily deferred.
Transient transport errors are also bounded; other HTTP results are terminal.
A durable attempt is recorded before posting. Replacing, corrupting, unlinking,
or moving the delivery ledger outside administrative controls defeats local
deduplication; use the required server idempotency as a second boundary.
There is no redirect or retry to a different origin. Response bodies and
credentials are never logged. Logs contain only aggregate counters.

Spool scanning is bounded to 65,536 entries and eight attempted deliveries
per activation. Keep stale reports below that bound using the lab's separately
defined retention procedure; this sender deliberately does not manage those
files. Large unexpected spools or invalid local setup fail closed. Node and
manager should have synchronized clocks.
