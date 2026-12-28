# Security

Found a way to misuse secstatus? Please report it privately: open the repository's **Security** tab and press
**Report a vulnerability**. Or email a0merr05@louisville.edu.

Include the version, what you did and what happened. A small file that reproduces it helps most.
I'm one person, so expect a first reply within a week. Fixes go into the latest version.

**What counts:** anything a process without root can do to run code through the daemon or the panel, hide itself from a
sensor, or write a fake line into the status file. See
[Treating its own input as hostile](README.md#treating-its-own-input-as-hostile).
