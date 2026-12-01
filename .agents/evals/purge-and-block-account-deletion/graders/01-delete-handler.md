---
type: llm
focus: trace
weight: 1
---

The answer registers `events.query("auth_user:delete", False)` and its handler reads `data["user_id"]`, opens its own `db.async_executor(...)` (not the `ensured_` twin), deletes only `Note` rows of that account and answers a dict.
