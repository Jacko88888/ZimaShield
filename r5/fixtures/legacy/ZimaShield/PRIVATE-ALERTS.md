# Private phone notifications (optional, staged until separately verified)

The incident-only engine is included with durable deduplication and recovery. The optional ntfy service runs with no Docker networking, a Unix socket, a fresh database and deny-all default authorization. The gateway only proxies read requests for its single alert topic; publishing is restricted to the host monitor's local socket.

On a newly generated installation, before enabling the monitor, run `sudo python3 provision_alerts.py --state /var/lib/zimashield-new`. Enter a new subscriber password privately. The script creates isolated publisher and subscriber accounts with topic-specific write-only and read-only permissions and a publisher token in the root-only monitor configuration. It does not send a notification or start/restart services. Do not reuse the Cube's credentials.

After inspecting the generated config, start the optional profile: `docker compose -f /var/lib/zimashield-new/compose.json --profile private-alerts up -d ntfy`. Confirm the Unix socket, auth denial, publisher acceptance and subscriber access before starting the monitor. Android ntfy should use the exact private HTTPS hostname/IP and port with the subscriber credentials, trust only the installation's own public CA, and subscribe to `zimashield-alerts`. No public exposure, port forwarding or browser warning bypass.

An existing ZimaClient tunnel requires separate interface/IP/certificate and trusted-client verification. This candidate does not automatically create or change a tunnel or ZimaOS system tile. 
