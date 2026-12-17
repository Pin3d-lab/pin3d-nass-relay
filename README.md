# PIN3D LAB NASS relay

Forwards the PIN3D LAB website's NASS payment-gateway calls from a fixed IP that NASS can whitelist.
Only three NASS paths are allowed, and only with the shared `RELAY_KEY` (set as an environment variable, never in code).
