Beagle UI
=========

A simple web-interface to filter and browse CodeQL results. VSCode is also
available to browse the SARIF results thanks to the "SARIF Viewer" extension.

In its current form, it parses sarif results from the disk (from the workflow's
output folder tree to be exact).

# Build and Run

## Container setup

```
podman build -t beagle-ui .

echo -n "<your_password_here>" | podman secret create beagle-vscode-password -

podman run --rm -i --secret beagle-vscode-password,type=env,target=VSCODE_PASSWORD --name beagle-ui-container -p 127.0.0.1:8000:8080 -v ../workflow/output:/output:z -v ../codeql:/codeql:z localhost/beagle-ui
```

## Dev setup

Requires go >= 1.22.0.

```bash
go build -o beagle-ui .

VSCODE_PASSWORD="abcd" ./beagle-ui ui --run-vscode=podman --codeql-basedir=../codeql --data-basedir=../workflow/output
```

## SBOM support

SBOM support is opt-in. To enable it, provide `--sbom-json` (path to an empty
or pre-fetched SBOM database file) and optionally `--sbom-api-url` (base URL
for periodic refresh from an SBOM API).

Generate an SBOM database file with the `fetch-sbom` command:

```bash
./beagle-ui fetch-sbom --data-basedir=../workflow/output --output-file=sbom.json --sbom-api-url=http://localhost:9999
```

Then start the UI with it:

```bash
./beagle-ui ui --data-basedir=../workflow/output --sbom-json=sbom.json --sbom-api-url=http://localhost:9999
```

A mock SBOM API server is provided for testing:

```bash
./mock-sbom-api.py
```

# Model Context Protocol (MCP) Server

This is for LLM integration. For now, it has limited tools and docs
("resources" in MCP parlance).

There is no authentication required (since it doesn't offer any features
different from what is already available to unauthenticated users).

See `beagle/mcp`.

## Setup

Add a MCP server by using the Beagle instance URL:

```
claude mcp add --transport http beagle https://<your-beagle-host>/mcp
```

For local development:

```
NODE_TLS_REJECT_UNAUTHORIZED=0 npx -y mcp-remote https://127.0.0.1:4443/mcp
```

# Known issues

In VSCode, when the `result.sarif` is too big, double clicking on it in the
arborescence doesn't automatically start the SARIF Viewer extension. Therefore,
this has to be done manually:

```
F1 > Sarif show panel > Open Sarif file
```
