# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately using GitHub's **Report a vulnerability** button on the repository's Security tab (private
vulnerability reporting). Include what you found, how to reproduce it, and which version or commit.

<!-- TODO before the first release: turn on private vulnerability reporting in the repository settings,
     and add a security contact address here if you want email as a second channel. -->

What to expect:

- an acknowledgement within 3 days;
- a first assessment within 7 days;
- a fix, or a plan with dates, within 30 days for confirmed issues, and credit in the release notes if you want it.

Please give us a reasonable time to fix the problem before you publish it.

## What counts

Anything that lets an attacker log in as someone else, keep a session after it should have ended, learn
whether an email has an account, read or forge tokens, or get secrets out of logs. Weaknesses in
the demo code are in scope too, since people copy it.

## Supported versions

Until v1.0.0 only the latest release gets fixes.

## What the module does and does not promise

See [docs/threat-model.md](docs/threat-model.md) for who we defend against and what is out of scope.
