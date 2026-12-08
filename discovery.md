# Discovery: Broken Access Control in Open Inwoner

**Environment:** Open Inwoner v2.5.1 at `http://localhost:9000`, using synthetic test data only. Discovery covered normal anonymous and signed-in navigation, supported by a read-only review of Django route definitions. Object-level isolation has not been verified.

## Routes observed locally

| Request | Observed | How to use it |
| --- | --- | --- |
| `GET /sitemap/` | The public sitemap listed **Onderwerpen** and the login page. | Starting point for normal navigation. |
| `GET /products/` | HTTP 200; listed as **Onderwerpen** in the sitemap. | Public control. In a test capture, verify the final path and page identity, not just the status. |
| `GET /accounts/login/` | HTTP 200; the page displayed login options. | Login-page reference. A final 200 on this route is not evidence that a protected page was served. |
| `GET /openklant/` | HTTP 200; the browser showed the **Contactformulier** title without private content. | Not currently an object-level test target. |
| `GET /mijn-profiel/` | HTTP 404. | This guessed URL is not the profile route; use `/profile/`. |
| `GET /collaborate/` | HTTP 200 after DigiD sign-in; **Samenwerken** listed plans created by the signed-in synthetic user. | Confirmed local CMS mount. |
| `GET /collaborate/<uuid>/` | HTTP 200 after opening a listed plan; the detail page displayed its goal and identified the signed-in synthetic user as creator. | Positive control for the creator. This does not establish which other identities can view the plan. |
| `GET /inbox/conversation/<uuid>/` | HTTP 200 after opening a listed conversation from **Berichten**; the page displayed synthetic messages. | Positive control for the signed-in account. |
| `GET /profile/` | HTTP 200 after opening **Mijn profiel** from the account menu; the page displayed the signed-in account's synthetic profile. | Positive control for distinguishing a rendered profile from a login page. |
| `GET /cases/` | HTTP 200 after sign-in, but the page warned that not all cases could be retrieved and provided no case-detail link. | Integration blocker; no case detail was verified. |

## Three discovery targets and acceptance criteria

All three target routes were confirmed through normal signed-in navigation. The signed-in observations do not establish what a different account or an anonymous visitor can see.

**Team-confirmed plan detail policy:** Only plan participants should be able to view plan details. Creating the plan or holding a staff role is not sufficient without participation. This is the expected policy, not a runtime finding.

| Priority | Candidate and source route | What an independently reviewed capture must show | Prerequisite |
| --- | --- | --- | --- |
| P1 | **Samenwerken — plan detail**, [`collaborate:plan_detail`](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/cms/collaborate/urls.py#L36) | A participant can view the synthetic plan; a nonparticipant should see no plan content. An HTTP status alone does not establish either outcome. | Independently confirm the synthetic accounts' participant relationships before assigning a verified effect. |
| P2 | **Berichten — conversation**, [conversation route](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/cms/inbox/urls.py#L13) | A participant can view the synthetic conversation. Evidence for a nonparticipant must show no private message content. | Confirm participant membership independently before drawing an access-control conclusion. |
| P3 | **Mijn profiel — profile detail**, [`profile:detail`](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/cms/profile/urls.py#L112) | The signed-in test account sees its profile. An anonymous capture of the confirmed route should show a redirect to login and no profile content, as expected by the [upstream test](https://github.com/maykinmedia/open-inwoner/blob/8b86b59029cf4b48d042184bc080d0ad743b6a97/src/open_inwoner/accounts/tests/test_profile_views.py#L103). | This tests authentication, not object-level isolation. The anonymous profile outcome is not yet verified. |

## Handoff

- Nominate **plan detail** as the first object-level candidate for [`SCOPE_ENDPOINTS`](Todo.md). The local route, creator workflow, and participant-only policy are confirmed. Nonparticipant behavior has not been observed.
- Keep **Mijn zaken** as a reserve target until the case retrieval issue is resolved and a synthetic case detail can be opened through the UI. A retrieval error is not evidence of denied access.
- For each approved capture, record the method, sanitized path, synthetic actor label, relationship to the resource, status, final route, and a minimal content observation. Keep raw traffic, credentials, cookies, and private data out of this repository.
- Mark the decision **`unresolved`** when the route, identity, ownership, sharing state, or response evidence is missing. A `200` by itself does not prove access, and a `404` by itself does not prove denial.
- The harness reviews approved captures. It does not discover URLs, switch sessions, or send object-level requests.
