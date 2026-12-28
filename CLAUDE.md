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
  (`tests/test_config_template.py`). Run `python -m pytest -q tests/test_config_template.py`
  to check the template against the defaults. When you change settings, tell the
  user which template lines must change. Do not read or edit the file another way.
- An editable install can run build code. Follow the hash-locked local loop in
  `CONTRIBUTING.md` and review the exact install command and its target
  environment before authorizing it. Other permission sources can still apply.
- `.claude/settings.json`, workflows, rulesets and environments change only when the
  task asks for it.
- A cloud checkout can be shallow. Take pull request numbers and merge dates from
  GitHub, not from `git log`.
- Use deterministic local tests by default. After a timed-out mutation, check which
  operation ran and what it changed before you retry. Report skipped checks and
  uncertainty explicitly.
