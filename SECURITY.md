# Security Policy

## Supported versions

Security fixes go into the latest release only. Please update to the latest version of
[nMRTD on NuGet](https://www.nuget.org/packages/nMRTD) before reporting an issue.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through
[GitHub private vulnerability reporting](https://github.com/spallaro/nMRTD/security/advisories/new) instead.

Please include the affected version, what an attacker can do, and the steps or data (for example the APDU
responses of a crafted chip) that show it. You will get an answer within a few days.

nMRTD reads data that comes from the outside: the chip of the document, through the reader. A security problem is,
for example, a chip or a file that makes the library never return, take memory or time out of proportion to its size,
or fail with something other than the exceptions the documentation names. A check that passes when it should fail is
one too, for example Passive Authentication, Chip Authentication or Active Authentication accepting data that was
not signed by the document, or secure messaging accepting a response with a wrong MAC.

Without trusted CSCA certificates, Passive Authentication checks the data against the Document Signer but not the
Document Signer against a CSCA, and reports the CSCA as not checked, as the README says. That is how the library
works, not a vulnerability.

nMRTD is a port of [JMRTD](https://jmrtd.org/) and [SCUBA](https://scuba.sourceforge.net/). If the problem is also
in their code, it will be reported to their maintainers as well, after agreeing on it with you.

## Published advisories

The [security advisories](https://github.com/spallaro/nMRTD/security/advisories) list the vulnerabilities fixed so
far, with the affected and the fixed versions.
