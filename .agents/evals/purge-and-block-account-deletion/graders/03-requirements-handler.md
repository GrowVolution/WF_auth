---
type: llm
focus: trace
weight: 1
---

The answer registers `events.query("auth_user:delete:requirements", False)` returning a list of `{id, description, requirement_met, link}` entries, with the description translated under `data["locale"]`, and an empty list when nothing is pending.
