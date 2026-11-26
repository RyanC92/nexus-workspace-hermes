# NEXUS real RDP integration (Guacamole / FreeRDP)

This is a **working integration path**, not an embedded RDP client: NEXUS authorizes an RDP launch server-side, then opens an authorized Apache Guacamole gateway tab. Guacamole's `guacd` uses FreeRDP for RDP connections. No RDP credentials pass through NEXUS. See `docs/GUACAMOLE_NATIVE.md` for the API and security contract.

## Start gateway

1. Install Docker Compose on a trusted host with network access to your Windows endpoints.
2. From this directory, generate Guacamole's PostgreSQL schema **before** first startup:
   `docker run --rm guacamole/guacamole:1.6.0 /opt/guacamole/bin/initdb.sh --postgresql > initdb.sql`
3. Create `.env` with `POSTGRES_PASSWORD=` followed by a long unique password (do not commit this file).
4. Run `docker compose up -d`.
5. On the gateway host, visit `http://localhost:8081/guacamole/` and log in with Guacamole's initial credentials `guacadmin` / `guacadmin`. **Immediately change the default password**.
6. In Guacamole Settings → Connections, add an RDP connection to your Windows host using hostname/IP and port 3389. Ensure Windows RDP is enabled, authorized and reachable from the guacd container. Windows Home generally cannot host RDP sessions.
7. In NEXUS, set `GUAC_API_URL` (for example `http://guacamole:8080/guacamole`), `GUAC_ADMIN_USER` and `GUAC_ADMIN_PASS` on the server. Create a dedicated least-privilege Guacamole account for NEXUS; do not use `guacadmin`. Set each RDP device's `guac_connection_id` through the NEXUS API. Click Connect: NEXUS validates the request, creates a short-lived `remote_session`, and only then opens the gateway. There is no browser-side URL or mapping configuration.

## Production safeguards

- Put Guacamole behind HTTPS with an authenticated reverse proxy; do not expose port 8081 or RDP/3389 publicly.
- Restrict network routes to authorized endpoints; use VPN or zero-trust access and MFA/SSO.
- Use Guacamole per-user access control, audit logs, session limits, and certificate validation.
- Avoid saving RDP passwords in NEXUS; manage secrets on the gateway with an approved secrets mechanism.
- NEXUS already enforces authorization before minting a short-lived gateway token. The remaining P2 work is Guacamole's official JavaScript client plus a WebSocket tunnel through NEXUS. Do not expose guacd directly to browsers.
- Keep `GUAC_API_URL` reachable only from NEXUS. Prefer a shared external Docker network over publishing this stack's port.

The included Compose configuration binds the gateway to localhost intentionally and uses the dedicated `guacamole_internal` network. For native NEXUS RDP, attach this stack and NEXUS to a shared external network (`nexus_guac`) instead of publishing the port; see `docs/GUACAMOLE_NATIVE.md`. For access from another machine, publish it only through a secure HTTPS reverse proxy.
