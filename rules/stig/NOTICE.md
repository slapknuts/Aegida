# Bundled STIG and SCAP content

Aegida's own code is separate from this folder. These files are data, refreshed by hand with `tools/sync_stig.py`.

**`macos27.json`** is adapted (converted to JSON, trimmed, DISA values filled in) from the
[macOS Security Compliance Project](https://github.com/usnistgov/macos_security), release 27.1, baseline `disa_stig`.
Licence: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), except where the US Government's contributions are in
the public domain. Authors of the baseline: NIST, NASA, DISA, Jamf and contributors. No Apple "Vendor Description" text
is included.

**`ssg-opensuse16-ds.xml.xz`** is the compressed SCAP data stream for openSUSE Leap 16, with one broken reference
to a missing rule removed (it made `oscap` abort), from
[ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) 0.1.83, and **`opensuse16.json`** is extracted from it.
Licence: BSD-3-Clause, text in `LICENSE-ComplianceAsCode`.

DISA publishes no STIG for openSUSE Leap. That profile is the community's general-purpose operating system profile, so a
passing score on it is not a DISA STIG result. Neither project endorses Aegida.
