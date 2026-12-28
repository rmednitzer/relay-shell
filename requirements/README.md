# Qualified dependency profiles

`runtime-py3.X.txt` contains only the complete application dependency closure.
`development-py3.X.txt` contains that same closure plus development and build tools.
The maintained profiles are CPython 3.12 on Ubuntu 24.04 LTS and CPython 3.14 on
Ubuntu 26.04 LTS. Python 3.13 has no maintained lock or installer admission.
An existing Python 3.13 installation must be migrated to a qualified interpreter
using the retained-source rebuild and full-state recovery procedure; do not rename
a lock or replace the interpreter underneath an existing venv.
Package compatibility ranges in pyproject.toml remain a separate library contract.

Use the [local loop](../CONTRIBUTING.md#local-loop) to bootstrap pip and install
the matching profile and checkout in a fresh virtual environment. Follow
[pip's secure install guidance](https://pip.pypa.io/en/stable/topics/secure-installs/)
for dependencies. Require hashes and wheels throughout the installation.
Binary-only installation fails when a qualified wheel is unavailable; it does
not silently compile a third-party source archive with unreviewed build tooling.

Regenerate each output with the uv command recorded in its header, from the
repository root. Review sources, selected versions, hashes, licensing and native
changes before acceptance. requirements.txt is the direct constraint input;
requirements-build.txt pins the build closure. Update all affected profiles
when either input changes. Renovate's pip-compile manager owns generated outputs.
The independent repository policy requires review of complete lock refreshes.
Renovate keeps each selected GitHub Actions Python minor on its existing 3.12 or
3.14 line. Changing a native or legacy-fixture minor requires explicit OS/profile,
lock and CI review; a dependency update must not collapse the qualification matrix.

requirements-audit.txt is a separate complete audit-tool environment, generated
from requirements-audit.in. Do not install it into the subject environment and
mistake the resulting mixed environment for either locked profile.

**Not in v0.7.0.** The [audit workflow](../.github/workflows/pip-audit.yml)
installs the Python 3.14 subject separately from the audit tool and checks
the Python 3.12 development pins directly. The development locks include
the runtime pins. Scheduled and manual runs also read the latest public
release locks. The scans send public package names and versions to PyPI.
Review maintainer notices [independently](../docs/runbook.md#independent-advisory-review)
for both revisions. A clean package feed cannot clear a conflicting notice.

The Zensical Pages build has a separate Python 3.12 lock, `requirements-docs.txt`.
Change the direct pin in `requirements-docs.in` and regenerate the lock with its
header command. Review the transitive changes, licenses and release artifacts,
including the [native and UI dependencies](../docs/runbook.md#74-docs-and-contribution).
Then run the isolated [documentation build](../CONTRIBUTING.md#documentation-build).
The docs job installs wheels with hashes, and the audit job checks every locked
version. Neither environment supplies application dependencies.

A lock fixes selected package bytes; it does not establish provenance by itself,
absence of vulnerabilities, cross-platform qualification or reproducible native
compilation. CI exercises each selected profile. The package is installed after
dependencies with --no-deps; source builds require the separately locked backend.

The requirements-bootstrap.txt lock, generated from requirements-bootstrap.in,
pins installer pip independently of application profiles and build dependencies.
The installer upgrades this hash-locked, binary-only bootstrap in its disposable
builder and in the stopped, transaction-protected runtime before installing their
dependency closures. Pip remains excluded from application-inventory reconciliation;
that exception does not mean its bootstrap version is unmanaged.
Regenerate the lock with its recorded command, review hashes/advisories, and run
the actual installer/recovery rehearsals on both qualified OS/Python profiles.
The pip-audit workflow audits this lock explicitly; Renovate's pip-compile manager
owns its generated output. Bootstrap failure retains the installer's existing
rollback and stopped-service behavior.
