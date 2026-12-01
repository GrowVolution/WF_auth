---
type: llm
focus: trace
weight: 1
---

The answer states that raising in `auth_user:delete` aborts the deletion and that the handler should be idempotent; it does not use `auth_user:delete` to express the export requirement.
