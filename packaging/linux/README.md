# secagent Linux release

This archive contains the Linux `secagent` binary, its manual page and the
`linux-security-audit` agent skill.

## Verify and install

Verify the archive against the accompanying `SHA256SUMS` obtained from a
trusted release source. On Linux, run `sha256sum -c SHA256SUMS` from the
directory containing the archives and manifest. Checksums detect corruption
and require a trusted source to establish authenticity.

Extract the archive and run `bin/secagent --help` from the extracted directory.
To install for the current user, copy `bin/secagent` into a directory on your
PATH, such as `~/.local/bin`. The manual is in `share/man/man1/secagent.1`.
The skill is in `share/skills/linux-security-audit` and can be copied into
your agent's skills directory.

## Runtime requirements

The binary is built with CGO disabled. Listener checks require `ss` from
iproute2. Firewall status uses UFW when installed or firewalld when available.
The SSH check uses sshd where available and can fall back to explicit
configuration directives. Some checks depend on system permissions.

Run `secagent audit --format text` for a summary. Exit status 1 can accompany
a report with incomplete checks. Findings alone do not cause a nonzero status.
