# The agent's interface to Identity Inspector

Everything the agent sends, and to where. The service side is not in this repository; this note is the contract the
agent keeps.

## Environments

Two, written into the script (`$script:AgentEnvironments`):

| Environment | Portal | Upload |
| --- | --- | --- |
| production | `https://identity-inspector.support.radiusaas.com` | `https://upload.identity-inspector.support.radiusaas.com/api/upload` |
| uat (test) | `https://identity-inspector-uat.support.radiusaas.com` | `https://upload.identity-inspector-uat.support.radiusaas.com/api/upload` |

A code or a settings file names one of them; neither can carry an address. A new environment or host name needs a new
signed release.

## Swapping a code for settings

`POST <portal>/api/agent-config`, body `{"code":"7QK4-M2XD-9HPT"}` (the code is never put in the URL), header
`x-agent-version`. Codes are 12 Crockford base32 characters in three groups; test codes start with `UAT-`. The agent
reads codes by the same rules as the portal; both are tested on [tests/agent-code-vectors.json](../tests/agent-code-vectors.json).

The answer (schema `identity-inspector.config/1`) holds the environment, the upload key, the customer's name and
domain, when consent was recorded, when the key expires, and the run's settings (`target`, `timeoutSeconds`,
`watchMinutes`, `outputDir`). `ConvertFrom-AgentConfig` keeps only these, in their expected shapes, and refuses an
answer for another environment. An HTTP 403 carries the reason (`{"error": "..."}`), which the agent shows.

`-Prepare` writes the same settings to `IdentityInspector.config.json` beside the script (UTF-8 without BOM).

## Uploads

`POST <upload address>`, one request per file, body = the file's bytes.

| Header | Value |
| --- | --- |
| `Authorization` | `ApiKey <upload key>` |
| `x-file-type` | `preflight`, `events`, `pktmon` or `capture` |
| `x-device-name` | the computer name (for results sent from another PC: the name recorded by the capture) |
| `x-timestamp` | when the run started (device-local), `yyyy-MM-ddTHH-mm-ss`; the same for every file of a run (`-UploadCapture` takes it from the saved pre-flight's name, else the upload time) |
| `x-capture-label` | the `-CaptureLabel`, may be empty |
| `x-client-time` | the device's clock at upload, UTC ISO 8601; not sent for results relayed by another PC |

The `capture` file (the pktmon text export) is uploaded last: its arrival starts the analysis. `pktmon` is the
agent's own structured decode of the `.etl` (schema `identity-inspector.pktmon/1`). An HTTP 401 or 403 means the key
was refused; the agent then tells the user to get a new link instead of retrying.

## Files the agent writes

In the output folder (default `%TEMP%\8021x-capture`): `8021x.etl`, its text export `8021x-packets.txt`, `preflight-<ts>.json`,
`events-<ts>.json`, `pktmon-<ts>.json`, and `restore-pktmon-filters.ps1` when another tool's pktmon filters were saved
(deleted again once those filters are verified back). After a successful upload these files are deleted, and so are
this run's files when the agent stops before sending anything - for example a capture it could not confirm to hold
802.1X frames only, which is never uploaded. They are kept when the upload fails or is not wanted
(`-Local`, `-OfflineMode`, no upload key) and when the run is interrupted.

When the upload fails or is not wanted (`-OfflineMode`), a results ZIP `IdentityInspector-results-<computer>-<run>.zip`
for email is saved there too. After a failed upload in a run started with `-Code`, `IdentityInspector.config.json`
(which holds the upload key) is left beside the capture so `-UploadCapture` can send it later; a successful
`-UploadCapture` deletes it. On a USB stick (`-Prepare`), the settings file and a `README.txt` are written beside the
script, and a capture run there saves its results ZIP beside the script (in the output folder when the stick cannot be
written) and then deletes its loose copies.
