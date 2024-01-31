Beagle - CodeQL for OpenShift Operators and RPMs
================================================

![Project avatar of a beagle sniffing with a QL behind them](images/ProjectAvatarWide.jpg){width=60%}

Indicators, fine-grain SAST, and variant analysis tool.

# Rationale

Beagle is an attempt to scale the search for dangerous code patterns in
OpenShift/Kubernetes operators. Only operators written in Go are supported.
This was later extended to also support RPMs (written in C/C++, Go, and
Python). No custom CodeQL queries exist for RPMs.

CodeQL is used to identify code patterns. This tool allows to reason about
simple pattern-matching and dataflows (matching a source of data to a sink).
CodeQL requires building the codebase prior to analysis.

Beagle is split in these components:

- [Beagle's CodeQL queries](codeql/) A set of queries to define the code
  patterns (aka "indicators") and dataflows (aka "path queries"). 
- [Workflow](workflow/README.md) To automate the build and analysis of
  Operators and RPMs.
- [Web UI](ui/README.md) To visualize and filter the analysis results.

# Running Beagle

The following is a 101 example of how to run the "build+analyze" workflow for a
couple of operators and display results in the UI, [other workflows are
available](workflow/README.md).

## Workflow

```bash
cd workflow/
podman build -f Dockerfile.fedora-44 -t beagle .

# These are the operators to be analyzed
grep github.com build-analyze-input.yaml 
#  - https://github.com/3scale/apicast-operator
#  - https://github.com/kiegroup/kogito-operator

mkdir output codeql-queries-cache go-modules

# Download arcaflow from https://github.com/arcalot/arcaflow-engine/releases/tag/v0.21.0

arcaflow -input build-analyze-input.yaml -config config.yaml -workflow build-analyze-workflow.yaml
```

## UI

```bash
cd ui/

podman build -t beagle-ui .

echo -n "password123" | podman secret create beagle-vscode-password -

podman run --rm -i \
    --secret beagle-vscode-password,type=env,target=VSCODE_PASSWORD \
    --name beagle-ui-container \
    -p 127.0.0.1:8000:8080 \
    -v ../workflow/output:/output:z \
    -v ../codeql:/codeql:z \
    localhost/beagle-ui

# The results will be accessible at http://127.0.0.1:8000/
```

# Architecture

![Architecture](images/beagle-architecture.svg){width=80%}

# Development Setup

After cloning this repository, make sure to also clone the submodules:

```bash
git clone --recursive $this_repo
# OR
git clone $this_repo beagle; cd beagle; git submodule update --init --remote
```

VSCode is the only editor supporting CodeQL at the moment, follow GitHub's
documentation for how to set it up, then open the workspace file:
`codeql/dev.code-workspace`
