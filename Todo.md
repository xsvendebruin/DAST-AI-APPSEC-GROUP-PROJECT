# Todo

## Roles

| Person | Name | Role |
| --- | --- | --- |
| 1 | Sebastian | Endpoint mapping |
| 2 | Sven | Skill and prompts |
| 3 | Mathias | HTTP tool |
| 4 | Danut | Workflow |

## Open dependencies for the BOLA skill and prompts

The skill (`skill/bola-evidence-review/`) and the stage prompts use the placeholders below until the owner fills in the real value. When you settle one, replace the placeholder everywhere it appears and tick it off here.

| Done | Placeholder | What we need to know | Needed from | Used in |
| --- | --- | --- | --- | --- |
| [ ] | `{{INTERACTION_ID}}` | The name and format of the ID the HTTP tool gives each request/response pair, for example `interaction_id: "i-0007"`. The model cites this as evidence. | Mathias (HTTP tool) | `SKILL.md`, verify and report prompts |
| [ ] | `{{EVIDENCE_REF}}` | The shape of an evidence reference in the stage contracts. Exercise 08 uses artifact ID plus line range; we need one that accepts `{{INTERACTION_ID}}`. | Danut (workflow) | Plan, test, verify and report prompts |
| [ ] | `{{SESSION_LABELS}}` | The labels the tool uses to pick a session, for example `user_a`, `user_b`, `anonymous`. Cookies never appear in prompts, so the model selects a session by label. | Mathias (HTTP tool) | `SKILL.md`, plan and test prompts |
| [ ] | `{{OWNER_MARKER}}` | The unique, recognisable string in each test user's own objects, for example `MARKER-A-7f3k` in a plan title of user A. The decision rule checks whether it shows up in another user's response. | Sebastian (endpoint mapping) | `SKILL.md`, verify prompt, answer key |
| [ ] | `{{SCOPE_ENDPOINTS}}` | The list of endpoints in scope that take an object identifier, and which objects are meant to be shared or public. | Sebastian (endpoint mapping), confirmed by all | Map and plan prompts, evaluation plan |

## Notes

- Placeholders are written as `{{NAME}}` so a search for `{{` finds every one that is still open.
- Do not put real cookies, tokens or passwords in any of these values. This repository is public.
