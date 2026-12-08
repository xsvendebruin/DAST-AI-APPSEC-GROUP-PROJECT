# Track B · Discovery coverage

**Environment:** Open Inwoner v2.5.1 on loopback port 9000. Only synthetic accounts and read-only navigation. The terminal and signed-in browser checks were run live on 2026-12-08. Browser HTTP statuses were corroborated by the local nginx access log.

| Discovery target | Live browser observation (signed in) | Live terminal check (anonymous) | Not tested |
| --- | --- | --- | --- |
| **Samenwerken — plan detail** (`GET /collaborate/<uuid>/`) | HTTP 200; the synthetic creator opened a listed plan and saw its goal. | Not run. The model replay in the results is not a new HTTP request. | Whether a nonparticipant can see plan content. |
| **Berichten — conversation** (`GET /inbox/conversation/<uuid>/`) | HTTP 200; the signed-in synthetic account opened a listed conversation and saw messages. | Not run. | Whether a nonparticipant can see conversation content. |
| **Mijn profiel — profile** (`GET /profile/`) | HTTP 200; the signed-in synthetic account saw its own profile. | HTTP 302 to the login page. Only the login page returned HTTP 200. | Isolation between signed-in accounts. |

**Public control (not a discovery target):** `GET /products/` returned HTTP 200 in the same terminal run. Both terminal checks passed.

**Evidence:** See [discovery](discovery.md) for the routes and the [sanitized results](track-b-dast-results.json) for the separate model replays and synthetic evaluations. The fresh run used the [local terminal check](README.md#run-the-local-live-authentication-check) and wrote `reports/discovery-profile-20261208-164816.json` (local, Git-ignored).

**Conclusion:** We observed normal signed-in access on all three routes and verified the anonymous login redirect for the profile. We have not established object-level access isolation.
