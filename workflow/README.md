Beagle Workflow
===============

Automation pipeline for building [CodeQL](https://codeql.github.com/) databases
and running analysis queries at scale. Built with
[Arcalot/Arcaflow](https://arcalot.io/) (tested with
[v0.21.0](https://github.com/arcalot/arcaflow-engine/releases/tag/v0.21.0);
previous versions will not work).

Arcaflow executes each workflow step inside a freshly spawned Podman container.
The container image must be built before running any workflow.

## Prerequisites

- [Podman](https://podman.io/)
- [Arcaflow engine](https://github.com/arcalot/arcaflow-engine) v0.21.0+

## Building the container image

```bash
podman build -f Dockerfile.fedora-44 -t beagle .
```

A `Dockerfile.rhel-10` is also provided for RHEL-based builds.

## Workflows

### Validate repository URLs

Files: `validate-repo-urls-{workflow,subworkflow,input}.yaml`, config
`validate-repo-urls-config.yaml`

Normalizes GitHub repository URLs, checks whether a repository is archived, and
verifies that Go is one of its languages. See `validate-repo-urls-input.yaml`
for the expected input format.

```bash
arcaflow -input validate-repo-urls-input.yaml -config config.yaml -workflow validate-repo-urls-workflow.yaml
```

### Build + Analyze (Go projects)

Files: `build-analyze-{workflow,subworkflow,input}.yaml`, config `config.yaml`

k3s variant: `*-k3s.yaml` files, config `config-k3s.yaml`, requires
`k3s-longhorn-pvc.yaml` for persistent storage setup.

Builds CodeQL databases from Go projects hosted on GitHub and runs Beagle and
standard CodeQL queries against them.

Steps:

1. Compute resource limits and parallelism
2. Pre-compile Beagle CodeQL queries
3. **Build** — clone a GitHub repository and run a CodeQL-traced build to
   produce a database. Several build-tuning options are available; in general,
   CodeQL will extract correctly even if the build partially fails.
4. **Analyze** — run Beagle indicator, path, and standard library queries to
   produce a SARIF file
5. Filter out results located in test files

```bash
mkdir output codeql-queries-cache go-modules
arcaflow -input build-analyze-input.yaml -config config.yaml -workflow build-analyze-workflow.yaml
```

### Build + Analyze (RPMs)

Files: `rpm-build-analyze-{workflow,subworkflow,input}.yaml`, config
`config-rpm.yaml`

Builds CodeQL databases from source RPMs (SRPMs) and analyzes them.

Steps:

1. Compute resource limits and SRPM parallelism
2. Deduplicate RPM names that resolve to the same SRPM
3. **Build** — install build dependencies, download the SRPM, detect language
   (C/C++, Go, or Python), and run a CodeQL-traced `rpmbuild`
4. **Analyze** — run standard library queries to produce a SARIF file
5. Filter out results in test files and recommendation-level results

```bash
mkdir rpm-output
arcaflow -input rpm-build-analyze-input.yaml -config config-rpm.yaml -workflow rpm-build-analyze-workflow.yaml
```

### Reanalyze

Files: `reanalyze-{workflow,subworkflow,input}.yaml`, uses `config.yaml`

Re-runs a set of queries on existing CodeQL databases without rebuilding them.
Useful for testing a new or modified query at scale.

```bash
arcaflow -input reanalyze-input.yaml -config config.yaml -workflow reanalyze-workflow.yaml
```

### Merge SARIF

Files: `merge-sarif-{workflow,subworkflow,input}.yaml`, uses `config.yaml`

Consolidates multiple SARIF result files into a single merged file per project
directory. See `merge-sarif-input.yaml` for configuration options.

```bash
arcaflow -input merge-sarif-input.yaml -config config.yaml -workflow merge-sarif-workflow.yaml
```

### Test Resources

Files: `test-resources-{workflow,input}.yaml`

### Shared / infrastructure

- Plugin: `plugin.py`, `requirements.txt`, `filter_test_files.yaml`,
  `sarif-tools-compact-output.patch`
- Container images: `Dockerfile.fedora-44`, `Dockerfile.rhel-10`
- Utilities: `utils/`

## Testing

Test fixtures are in `sample-inputs/`.

### Dev testing

Run plugin steps directly (no container):

```bash
python3 ./plugin.py -s build_step -f sample-inputs/no-tag_build_command.yaml
python3 ./plugin.py -s analyze_step -f sample-inputs/analyze.yaml
```

### Functional testing

Run plugin steps inside the container:

```bash
mkdir output go-modules

# Build step
cat sample-inputs/no-tag_build_command.yaml | \
  podman run --rm -i \
    -v ./go-modules:/root/go/pkg/mod:z \
    -v ./output:/output:z \
    localhost/beagle -s build_step -f -

# Analyze step
cat sample-inputs/analyze.yaml | \
  podman run --rm -i \
    -v ./output:/output:z \
    -v ../codeql:/beagle-codeql-packs:z \
    localhost/beagle -s analyze_step -f -
```
