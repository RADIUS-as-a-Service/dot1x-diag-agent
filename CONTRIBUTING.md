# Contributing

This repository publishes the source of the Identity Inspector capture agent. The agent is developed together with
the Identity Inspector service, so changes are made by glueckkanja AG and published here with each release.

- **Issues** are welcome: a bug in the agent, a Windows version or language where it misbehaves, or unclear output.
  Do not attach captures, event logs or pre-flight files - they contain data from your device and network. Describe
  the symptom and the agent's console output instead, with names and addresses removed.
- **Pull requests** are read, but not merged directly: a change is taken into the development repository, tested
  there with the service, and published with the next release.
- **Vulnerabilities:** see [SECURITY.md](SECURITY.md).

Rules for any change to `IdentityInspector.ps1`:

- Pure ASCII only (Windows PowerShell 5.1 reads a script without a byte order mark in the machine's code page).
- Never parse translated text (netsh labels, event messages, level names): read values by structure or number.
- It must work under Windows PowerShell 5.1 and PowerShell 7; run the tests under both (see the README).
- New pure logic gets a case in `tests/Test-AgentLogic.ps1`, on synthetic data only.
