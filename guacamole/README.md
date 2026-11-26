# NEXUS real RDP integration (Guacamole / FreeRDP)

This is a **working integration path**, not an embedded RDP client: the NEXUS RDP button opens an actual Apache Guacamole gateway in a new tab. Guacamole's `guacd` uses FreeRDP for RDP connections. No RDP credentials pass through NEXUS.

## Start gateway

1. Install Docker Compose on a trusted host with network access to your Windows endpoints.
2. From this directory, generate Guacamole's PostgreSQL schema **before** first startup:
   `docker run --rm guacamole/guacamole:1.6.0 /opt/guacamole/bin/initdb.sh --postgresql > initdb.sql`
3. Create `.env` with `POSTGRES_PASSWORD=` followed by a long unique password (do not commit this file).
4. Run `docker compose up -d`.
5. On the gateway host, visit `http://localhost:8081/guacamole/` and log in with Guacamole's initial credentials `guacadmin` / `guacadmin`. **Immediately change the default password**.
6. In Guacamole Settings → Connections, add an RDP connection to your Windows host using hostname/IP and port 3389. Ensure Windows RDP is enabled, authorized and reachable from the guacd container. Windows Home generally cannot host RDP sessions.
7. In NEXUS Settings, set the gateway URL and optionally map an endpoint IP to its Guacamole connection identifier. Click RDP → Connect to launch the gateway. If no mapping is configured, select the connection manually from the Guacamole homepage.

## Production safeguards

- Put Guacamole behind HTTPS with an authenticated reverse proxy; do not expose port 8081 or RDP/3389 publicly.
- Restrict network routes to authorized endpoints; use VPN or zero-trust access and MFA/SSO.
- Use Guacamole per-user access control, audit logs, session limits, and certificate validation.
- Avoid saving RDP passwords in NEXUS; manage secrets on the gateway with an approved secrets mechanism.
- For a truly embedded session, implement Guacamole's official JavaScript client + authenticated server-side tunnel, short-lived session authorization, CSRF protection, and secure WebSocket proxy. Do not expose guacd directly to browsers.
- The optional direct URL mapping is version/deployment dependent; if the mapped deep link fails, remove the mapping and select the connection in Guacamole.

The included Compose configuration binds the gateway to localhost intentionally. It uses the dedicated `guacamole_internal` network and a distinct `127.0.0.1:8081` port so it cannot collide with, or reach, the NEXUS stack. For access from another machine, publish it through a secure HTTPS reverse proxy.
