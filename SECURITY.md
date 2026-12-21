# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately by email to
**contact@mak8tech.com**, not in a public issue. Never include a real
password, not even one you think is already leaked. You will get an answer
within 14 days.

## What is in scope

* the strength check (`flyxpass/strength.py`)
* the breach check against the Have I Been Pwned range API
  (`flyxpass/pwned.py`)
* the command line interface (`flyxpass/cli.py`)

## What flyxpass promises, and its limits

The details are in the README section "Security notes". In short:

* The password is read without echo and never accepted as a command line
  argument.
* Only the first 5 hex characters of its SHA-1 hash leave the computer, over
  verified HTTPS. The server still sees that prefix, your IP address and the
  time of the request.
* Python cannot reliably wipe a string from memory.
* "Not found" does not mean a password is safe.
