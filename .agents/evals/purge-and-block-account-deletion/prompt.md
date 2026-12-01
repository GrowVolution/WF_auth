---
tags: [skill-creator]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

In this WebFluid project with auth installed, my Additive `notes` stores rows per account (model `Note`,
column `uid` = the security user id). Notes must disappear when the account is deleted, and an account that
still has an unexported note must not be deletable until the note is exported at /notes/export. Write the
two event handlers as code in your answer and say where they are registered. Use auth's agent docs, not
its source.
