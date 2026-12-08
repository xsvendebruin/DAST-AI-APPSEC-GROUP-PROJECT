# Discovery: Broken Access Control in Open Inwoner

**Environment:** Open Inwoner v2.5.1 at `http://127.0.0.1:9000`, using synthetic test data only. Discovery covered normal anonymous navigation and a read-only review of Django route definitions. No authenticated access-control outcomes or vulnerabilities have been verified.

## Routes observed locally

| Request | Observed | How to use it |
| --- | --- | --- |
| `GET /sitemap/` | The public sitemap listed **Onderwerpen** and the login page. | Starting point for normal navigation. |
| `GET /products/` | HTTP 200; listed as **Onderwerpen** in the sitemap. | Public control. In a test capture, verify the final path and page identity, not just the status. |
| `GET /accounts/login/` | HTTP 200; the page displayed login options. | Login-page reference. A final 200 on this route is not evidence that a protected page was served. |
| `GET /openklant/` | HTTP 200; the browser showed the **Contactformulier** title without private content. | Not currently an object-level test target. |
| `GET /mijn-profiel/` | HTTP 404. | Do not use this guessed URL as a protected-route test. The real local profile URL is not confirmed. |

## Protected candidates and acceptance criteria

These Django route names identify candidates in source. They are **not verified runtime URLs**: the CMS determines the mounted path. Record the exact local URL produced by the normal UI for a synthetic account before adding a route to the test scope. Do not infer a mount path from a Dutch menu label.

| Priority | Candidate and source route | What an independently reviewed capture must show | Prerequisite |
| --- | --- | --- | --- |
| P1 | **Samenwerken — plan detail**, [`collaborate:plan_detail`](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/cms/collaborate/urls.py#L36) | The owner can view the synthetic private plan. Evidence for a same-role account without a share must show no private plan content. A legitimately shared plan is a separate case, not a failed denial. | Confirm normal navigation, two synthetic accounts, and the plan's ownership and sharing state. |
| P2 | **Berichten — conversation**, [conversation route](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/cms/inbox/urls.py#L13) | A participant can view the synthetic conversation. Evidence for a nonparticipant must show no private message content. | Confirm the local messaging integration and participant membership. |
| P3 | **Mijn zaken — case detail**, [`cases:case_detail`](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/cms/cases/urls.py#L49) | The authorized test identity can view its synthetic case. Evidence for an unrelated identity must show no private case data. | Confirm the case integration is running and the fixture exists. A service error is not a denial. |
| Control | **Mijn profiel — profile detail**, [`profile:detail`](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/cms/profile/urls.py#L112) | The signed-in test account sees its profile. An anonymous capture of the confirmed route should show a redirect to login and no profile content, as expected by the [upstream test](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/accounts/tests/test_profile_views.py#L103). | Confirm local sign-in and the actual profile URL. This tests authentication, not object-level isolation. |

## Handoff

- Nominate **plan detail** as the first object-level candidate. Leave [`SCOPE_ENDPOINTS`](Todo.md) open until the local route and private/shared policy are confirmed.
- For each approved capture, record the method, sanitized path, synthetic actor label, relationship to the resource, status, final route, and a minimal content observation. Keep raw traffic, credentials, cookies, and private data out of this repository.
- Mark the decision **`unresolved`** when the route, identity, ownership, sharing state, or response evidence is missing. A `200` by itself does not prove access, and a `404` by itself does not prove denial.
- The harness reviews approved captures. It does not discover URLs, switch sessions, or send object-level requests.
