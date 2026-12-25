# Claude Code guidance: relay-shell

@AGENTS.md

## Notes for Claude Code

AGENTS.md, imported above, is the canonical repository workflow and secure
development contract. Keep durable rules there instead of repeating them here. An
import or a prompt does not enforce a runtime security control.

- Read SECURITY.md before a security-sensitive change, and the source, tests and ADRs
  that cover the code before you edit it. If a directory you touch has its own
  CLAUDE.md or AGENTS.md, read that too.
- `.claude/settings.json` denies reading `.env*`. The pattern also matches the tracked
  template `.env.example`, which must list every setting with its default
  (`tests/test_config_template.py`). When you add, rename or remove a setting, tell the
  user which template lines have to change. Do not read or edit the file another way.
- `.claude/settings.json`, workflows, rulesets and environments change only when the
  task asks for it.
- A cloud checkout can be shallow. Take pull request numbers and merge dates from
  GitHub, not from `git log`.
- Use deterministic local tests by default. After a timed-out mutation, check which
  operation ran and what it changed before you retry. Report skipped checks and
  uncertainty explicitly.
