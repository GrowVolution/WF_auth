---
tags: [skill-creator]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

My Additive `scanner` has POST /scanner/api/v1/scans, which only our phone app may call. How do I refuse
browsers and scripts on that route, what must the app send, and which error codes will other callers see?
Show the FastAPI dependency. Use auth's agent docs, not its source.
