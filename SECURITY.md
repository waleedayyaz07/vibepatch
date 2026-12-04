# Security policy

VibePatch is a security tool, so reports about it are taken seriously.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting
(Security tab → "Report a vulnerability") on this repository.

Helpful details: the VibePatch version (`vibepatch --version`), the command you ran,
and the smallest project or input that shows the problem.

You can expect an acknowledgement within 5 working days and a fix or a clear
plan within 30 days for confirmed issues. Reporters are credited unless they ask not to be.

## Supported versions

Only the latest 0.x release receives security fixes.

## In scope

* Code execution, file overwrite or path traversal triggered by scanning, `fix`, `rules` or `watch` on untrusted input.
* The `verify` and `site` probes touching hosts you did not authorise (the ownership gate failing).
* Secrets appearing in reports, logs, SARIF or `.vibepatch/` output.

## Out of scope

* A missed vulnerability or a false positive in a scan. Please file a normal issue with an example.
* Findings in third-party projects you scanned.

## Using VibePatch safely

* Run `verify` and `site` only against apps you own or have written permission to test.
* Treat scanning a repository you do not trust like opening it in an editor: review `fix` diffs before applying them.
* `.vibepatch/` contains proofs that may include sample data. It is git-ignored by default; keep it that way.
