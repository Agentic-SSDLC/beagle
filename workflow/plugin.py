#!/usr/bin/env python3
import dataclasses
import glob
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
import typing
import git
import os
import logging
import requests
import psutil
import dnf
import operator
from arcaflow_plugin_sdk import plugin, schema
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urljoin
from requests.auth import HTTPBasicAuth

# We need to move the tempdir out of /tmp (or we will get "out of space" errors since /tmp is mounted in memory)
tempfile.tempdir = str(Path("./workflow_temp_dir").resolve())
os.makedirs(tempfile.tempdir, exist_ok=True)


@dataclasses.dataclass
class GithubRepoChecks:
    repo_url: typing.Annotated[
        str,
        schema.name("Repository URL"),
        schema.description("GitHub repository URL"),
    ]
    github_token_user: typing.Annotated[
        str,
        schema.name("GitHub personal token username"),
        schema.description("GitHub personal token username (GitHub account name)")
    ]
    github_token_value: typing.Annotated[
        str,
        schema.name("GitHub personal token"),
        schema.description("GitHub personal token: https://github.com/settings/tokens?type=beta")
    ]


@dataclasses.dataclass
class GithubRepoChecksOutput:
    repo_url: typing.Annotated[
        str,
        schema.name("Normalized GitHub Repository URL"),
        schema.description("Normalized+sanity checked GitHub Repository URL"),
    ]


@dataclasses.dataclass
class InputPerJobResource:
    job_memory: typing.Annotated[
        int,
        schema.units(schema.UNIT_BYTE),
        schema.name("Job required memory"),
        schema.description("Job required memory."),
    ]
    job_cpu_threads: typing.Annotated[
        int,
        schema.name("Job required number of logical CPUs"),
        schema.description("Job required number of logical CPUs."),
    ]


@dataclasses.dataclass
class BuildInputParams:
    repo_url: typing.Annotated[
        str,
        schema.name("Repository URL"),
        schema.description("GitHub repository URL"),
    ]
    storage_path: typing.Annotated[
        str,
        schema.name("Storage path"),
        schema.description("Local path where the bundled CodeQL databases will be stored"),
    ]
    job_resource_config: typing.Annotated[
        InputPerJobResource,
        schema.name("Job Resource Config"),
        schema.description("Job Resource Config"),
    ]
    tag: typing.Annotated[
        typing.Optional[str],
        schema.name("Git Tag"),
        schema.description("Git tag to checkout"),
    ] = None
    build_command: typing.Annotated[
        typing.Optional[str],
        schema.id("build_command"),
        schema.name("Build command"),
        schema.description("Command for the `-c` option to `codeql database create`"),
        schema.conflicts("build_trace_commands"),
    ] = None
    build_trace_commands: typing.Annotated[
        typing.Optional[typing.List[str]],
        schema.id("build_trace_commands"),
        schema.name("Build trace commands"),
        schema.description("Commands to be executed by 'codeql database trace-command'"),
        schema.conflicts("build_command"),
    ] = None


@dataclasses.dataclass
class BuildSuccessOutput:
    metadata_path: str
    database_path: str
    base_path: str
    language: str


@dataclasses.dataclass
class AnalyzeInputParams:
    base_path: typing.Annotated[
        str,
        schema.name("Base path for database, metadata, and result files"),
        schema.description(
            "Storage directory for database.zip and metadata.json. The result.sarif file will be written there."),
    ]
    job_resource_config: typing.Annotated[
        InputPerJobResource,
        schema.name("Job Resource Config"),
        schema.description("Job Resource Config"),
    ]
    queries: typing.Annotated[
        typing.Optional[str],
        schema.name("CodeQL queries"),
        schema.description("CodeQL queries or pack to execute, space delimited. Only change for variant analysis."),
    ] = "redhat/beagle-queries-indicators redhat/beagle-path-queries codeql/go-queries:codeql-suites/go-security-and-quality.qls codeql/go-queries:codeql-suites/go-security-experimental.qls codeql/go-queries:codeql-suites/go-security-extended.qls"
    results_filename: typing.Annotated[
        typing.Optional[str],
        schema.name("Results filename"),
        schema.description("Result filename. Only change for variant analysis."),
    ] = "result.sarif.analyze-raw"


@dataclasses.dataclass
class AnalyzeSuccessOutput:
    sarif_output_file: str


@dataclasses.dataclass
class ErrorOutput:
    error: str


@dataclasses.dataclass
class Metadata:
    type: str
    identifier: str
    repo_url: str
    version_tag: str
    version_commit_id: str
    built_at: str
    pretty_name: str
    language: str


@dataclasses.dataclass
class ForEachMixerBuildParams:
    storage_path: typing.Annotated[
        str,
        schema.name("Base path for database, metadata, and result files"),
        schema.description(
            "Storage directory for database.zip and metadata.json. The result.sarif file will be written there."),
    ]
    repo_urls: typing.Annotated[
        typing.List[str],
        schema.name("Repository URLs"),
        schema.description("List of GitHub repository URLs, format: https://github.com/<org>/<repo> https://github.com/<org>/<repo>/tree/<tag> https://github.com/<org>/<repo>/tree/<commit>"),
    ]
    job_resource_config: typing.Annotated[
        InputPerJobResource,
        schema.name("Job Resource Config"),
        schema.description("Job Resource Config"),
    ]
    phony_query_compiled: typing.Annotated[
        typing.Optional[str],
        schema.name("Phony"),
        schema.description("Phony target to force query compilation to complete first")
    ] = None


@dataclasses.dataclass
class ForEachMixerResult:
    items: typing.Annotated[
        typing.List[BuildInputParams],
        schema.name("Base path and Repository URL"),
        schema.description("Base path and Repository URL")
    ]


@dataclasses.dataclass
class ForEachMixerAnalysisInput(AnalyzeInputParams):
    pass


@dataclasses.dataclass
class ForEachMixerAnalysisResult:
    items: typing.Annotated[
        typing.List[AnalyzeInputParams],
        schema.name("Base path and Repository URL"),
        schema.description("Base path and Repository URL")
    ]


@dataclasses.dataclass
class CodeqlQueryCompiler:
    queries: typing.Annotated[
        str,
        schema.name("CodeQL queries to compile"),
        schema.description("Space separated list of queries to compile (or compiled)")
    ]


@dataclasses.dataclass
class FilterOutTestFilesInput:
    raw_sarif_file: typing.Annotated[
        str,
        schema.name("Raw SARIF file path"),
        schema.description("Raw SARIF filename."),
    ]
    filter_file: typing.Annotated[
        typing.Optional[str],
        schema.name("Filter file"),
        schema.description(
            "Filter file to use, the default is to remove results in test files. See https://github.com/microsoft/sarif-tools#filtering")
    ] = "/filter_test_files.yaml"
    sarif_output_filename: typing.Annotated[
        typing.Optional[str],
        schema.name("Filtered SARIF filename (relative path)"),
        schema.description("Filtered SARIF filename.")
    ] = "result.sarif"


@dataclasses.dataclass
class FilterOutTestFilesOutput:
    sarif_filtered_file_path: str


@dataclasses.dataclass
class MergeSarifFileInput:
    base_path: typing.Annotated[
        str,
        schema.name("Directory path to the SARIF files to merge"),
        schema.description("Directory path to the SARIF files to merge."),
    ]
    input_sarif_filenames: typing.Annotated[
        typing.List[str],
        schema.name("SARIF filenames to merge"),
        schema.description("SARIF filenames to merge. Those are expected to be under the 'base_path' directory."),
    ]
    sarif_merged_filename: typing.Annotated[
        str,
        schema.name("Merged SARIF filename (relative path)"),
        schema.description("Merged SARIF filename.")
    ]


@dataclasses.dataclass
class MergedSarifFile:
    sarif_merged_file_path: str


@dataclasses.dataclass
class ForEachMixerMergeSarifFileInput(MergeSarifFileInput):
    pass


@dataclasses.dataclass
class ForEachMixerSarifMergedResult:
    items: typing.Annotated[
        typing.List[MergeSarifFileInput],
        schema.name("Base path, sarif files to merge and output"),
        schema.description("Base path, sarif files to merge and output.")
    ]


@dataclasses.dataclass
class ResourcesAllocation:
    parallelism: typing.Annotated[
        int,
        schema.name("Parallelism value for foreach loops"),
        schema.description("Parallelism value for foreach loops"),
    ]
    num_cpu: typing.Annotated[
        int,
        schema.name("(debug) number of logical cpus"),
        schema.description("(debug) number of logical cpus"),
    ]
    available_memory: typing.Annotated[
        int,
        schema.units(schema.UNIT_BYTE),
        schema.name("(debug) amount of available memory (in bytes)"),
        schema.description("(debug) amount of available memory (in bytes)"),
    ]


@dataclasses.dataclass
class RawRpmNames:
    rpms: typing.Annotated[
        typing.List[str],
        schema.name("RPM names"),
        schema.description("List of RPM names"),
    ]


@dataclasses.dataclass
class SourceRpmNames:
    rpms: typing.Annotated[
        typing.List[str],
        schema.name("List of Source RPMs package names"),
        schema.description("List of Source RPMs package names")
    ]


@dataclasses.dataclass
class BuildRpmInputParams:
    rpm: typing.Annotated[
        str,
        schema.name("RPM"),
        schema.description("RPM"),
    ]
    storage_path: typing.Annotated[
        str,
        schema.name("Storage path"),
        schema.description("Local path where the bundled CodeQL databases will be stored"),
    ]
    job_resource_config: typing.Annotated[
        InputPerJobResource,
        schema.name("Job Resource Config"),
        schema.description("Job Resource Config"),
    ]
    language: typing.Annotated[
        typing.Optional[str],
        schema.name("CodeQL language"),
        schema.description("CodeQL language to use for this rpm: cpp, python, go, or auto")
    ] = "auto"


SAFE_CHARS_REGEX = re.compile(r"[^a-zA-Z0-9-_\.]")
CODEQL_BINARY_PATH = shutil.which("codeql") or "/codeql/codeql"
BEAGLE_CODEQL_PACKS_PATH = '/beagle-codeql-packs/'

# For local testing
if not os.path.isdir(BEAGLE_CODEQL_PACKS_PATH):
    BEAGLE_CODEQL_PACKS_PATH = str(Path(__file__).parent.parent / "codeql")
    assert os.path.isdir(
        BEAGLE_CODEQL_PACKS_PATH), f"CodeQL packs not found for local testing at {BEAGLE_CODEQL_PACKS_PATH}"


def validate_url(repo_url: str) -> (str, str):
    parsed_url = urlparse(repo_url, scheme="https", allow_fragments=False)
    if parsed_url.hostname != "github.com":
        raise RuntimeError("Host is not GitHub")

    parsed_url_paths = parsed_url.path.split("/")
    if len(parsed_url_paths) != 3 or parsed_url_paths[0] != '':
        raise RuntimeError(f"Unexpected number of paths in the URL: {len(parsed_url_paths)} for {parsed_url.path}")

    _, repo_org, repo_name = parsed_url_paths

    if SAFE_CHARS_REGEX.search(repo_org):
        raise RuntimeError("Unsafe chars in URL path for repository organisation")
    if SAFE_CHARS_REGEX.search(repo_name):
        raise RuntimeError("Unsafe chars in URL path for repository name")

    return repo_org, repo_name


def unpack_github_repository_url(repo_url: str) -> (str, str):
    _, repo_org, repo_name = repo_url.rsplit('/', 2)
    return repo_org, repo_name


def clone_and_resolve_commit_id(clean_url: str, path: str, tag: str) -> (str, str):
    repo = git.Repo.clone_from(clean_url, path)

    if tag is None:
        return None, repo.commit("HEAD").hexsha

    try:
        # Try to interpret the tag as a git tag
        local_tag = repo.tags[tag]
        repo.git.checkout(local_tag)
        return str(local_tag), local_tag.commit.hexsha
    except IndexError:
        # If not found as a tag, try to interpret it as a commit hash
        try:
            repo.git.checkout(tag)
            return tag, repo.commit(tag).hexsha
        except Exception as e:
            raise RuntimeError(f"Failed to resolve {tag} as either a tag or a commit hash: {e}")


def is_repo_archived(repo_api_url: str, auth: HTTPBasicAuth) -> bool:
    resp = requests.get(repo_api_url, auth=auth)
    try:
        return resp.json()['archived']
    except Exception as e:
        raise RuntimeError(f'{repo_api_url=} {resp.status_code=}: {str(e)} {resp.json()}')


def repo_has_go_language(repo_api_url: str, auth: HTTPBasicAuth) -> bool:
    resp = requests.get(f'{repo_api_url}/languages', auth=auth)
    try:
        return "Go" in resp.json().keys()
    except Exception as e:
        raise RuntimeError(f'{repo_api_url=} {resp.status_code=}: {str(e)} {resp.json()}')


def bytes_to_megabytes(bytes_quantity: int) -> int:
    return math.floor(bytes_quantity / (1024 ** 2))


@plugin.step(
    id="github_repo_checks",
    name="Github Repository Checks and URL Normalizer",
    description="Normalizes+dedup Github URL for repositories, then performs several checks to ensure build will work",
    outputs={"success": GithubRepoChecksOutput, "error": ErrorOutput}
)
def github_repo_checks(params: GithubRepoChecks):
    log_filename = tempfile.mktemp(suffix=".log")
    log_stream = open(log_filename, "w+")
    logging.basicConfig(stream=log_stream, level=logging.DEBUG,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt='%Y-%m-%d %H:%M:%S')

    # 1. Url validation/normalization
    logging.debug(f"URL validation start for: {params.repo_url}")

    try:
        repo_org, repo_name = validate_url(params.repo_url)
    except RuntimeError as e:
        return "error", ErrorOutput(str(e))

    normalized_url = urljoin("https://github.com/", str(Path(repo_org) / repo_name))
    normalized_api_url = urljoin("https://api.github.com/repos/", str(Path(repo_org) / repo_name))
    logging.debug(f"URL validation end, reconstructed URLs: {normalized_url=} {normalized_api_url=}")

    auth = HTTPBasicAuth(params.github_token_user, params.github_token_value)

    # 2. Check if the repository is archived, bail if so
    try:
        if is_repo_archived(normalized_api_url, auth):
            return "error", ErrorOutput(
                "The repository is archived. It isn't likely to be in use, we are not building it since the build might fail.")
        logging.debug(f"Repository {normalized_url} is not archived")
    except Exception as e:
        return "error", ErrorOutput(f"Failed to check if the repository is archived with error: {str(e)}")

    # 3. Check if the repository has "Go" in its list of languages, bail if not
    try:
        if not repo_has_go_language(normalized_api_url, auth):
            return "error", ErrorOutput(
                "The 'Go' language is not listed for the repository. Aborting, the build will likely fail.")
        logging.debug(f"Repository {normalized_url} has 'Go' language listed")
    except Exception as e:
        return "error", ErrorOutput(f"Failed to check if the repository has language 'Go' with error: {str(e)}")

    return "success", GithubRepoChecksOutput(repo_url=normalized_url)


@plugin.step(
    id="build_step",
    name="Beagle CodeQL Database Builder",
    description="Builds a CodeQL database for a given GitHub repository URL",
    outputs={"success": BuildSuccessOutput, "error": ErrorOutput},
)
def build_step(params: BuildInputParams):
    # 1. Unpack URL
    # We don't know yet where to write this step's log, so let's write that in a temp file we will move later.
    log_filename = tempfile.mktemp(suffix=".log")
    log_stream = open(log_filename, "w+")
    logging.basicConfig(stream=log_stream, level=logging.DEBUG,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt='%Y-%m-%d %H:%M:%S')

    try:
        repo_org, repo_name = unpack_github_repository_url(params.repo_url)
    except RuntimeError as e:
        return ErrorOutput(f"error split_github_repository_url({params.repo_url}): {str(e)}")

    # 2. Clone the repository and set tag
    logging.debug(f"Validating release start: {params.tag=}")

    if isinstance(params.tag, str) and params.tag:
        clean_tag = SAFE_CHARS_REGEX.sub(repl="_", string=params.tag)
    else:
        clean_tag = None

    repo_path = tempfile.mkdtemp("_repo")
    logging.debug(f"Git cloning start: {params.repo_url} in {repo_path=} for {clean_tag=}")

    try:
        found_tag, commit_id = clone_and_resolve_commit_id(params.repo_url, repo_path, clean_tag)
    except Exception as e:
        shutil.rmtree(repo_path)
        return "error", ErrorOutput(f"Failed to clone repository {params.repo_url} (or checkout tag '{clean_tag}'): {e}")

    clean_commit_id = re.sub(r'[^a-f0-9]+', "_", commit_id)
    logging.debug(f"Git cloning end with {clean_commit_id=} for {found_tag=}")

    # 3. Build using CodeQl
    codeql_db_path = tempfile.mkdtemp("_codeql_db")

    if not found_tag:
        # We need the short commit id to differentiate between versions
        found_tag = f"HEAD-{clean_commit_id[:8]}"

    base_path = Path(params.storage_path) / repo_org / repo_name / found_tag
    base_path.mkdir(parents=True, exist_ok=True)
    shutil.move(log_filename, Path(base_path) / "workflow.build_step.log")
    database_path = base_path / "database.zip"
    database_pretty_name = f"{repo_org}_{repo_name}_{found_tag}"
    logging.debug(f"CodeQL database build start for {database_pretty_name=} in {repo_path=} to {codeql_db_path=}")
    subprocess_flags = {
        "check": True,
        "stderr": subprocess.STDOUT,
        "stdout": open(base_path / "workflow.build_step.codeql.log", "w+")
    }

    try:
        base_cmd = [CODEQL_BINARY_PATH, "database"]
        job_memory_mb = bytes_to_megabytes(params.job_resource_config.job_memory)

        if params.build_trace_commands:
            # For some (older) operators, giving only _one_ build command isn't doable, we have to run many (possibly
            # quirky) commands. This deals with that use-case.
            init_cmd = base_cmd + ["init", "-s", repo_path, "--language=go", "-v", "--", codeql_db_path]
            subprocess.run(init_cmd, **subprocess_flags)
            trace_command_base = base_cmd + ["trace-command", f"--threads={params.job_resource_config.job_cpu_threads}",
                                             f"--ram={job_memory_mb}",
                                             codeql_db_path]

            for cmd in params.build_trace_commands:
                subprocess.run(trace_command_base + cmd.split(' '), cwd=repo_path, **subprocess_flags)

            subprocess.run(base_cmd + ["finalize", "--", codeql_db_path], cwd=repo_path, **subprocess_flags)

        else:
            build_cmd = base_cmd + ["create", codeql_db_path, "--language=go", "-s", repo_path,
                                    f"--threads={params.job_resource_config.job_cpu_threads}",
                                    f"--ram={job_memory_mb}"]

            if params.build_command:
                build_cmd.append("-c")
                build_cmd.append(params.build_command)

            subprocess.run(build_cmd, cwd=repo_path, **subprocess_flags)

        bundle_cmd = base_cmd + ["bundle", codeql_db_path, f"--name={database_pretty_name}", "-o", str(database_path)]
        subprocess.run(bundle_cmd, **subprocess_flags)

    except Exception as e:
        shutil.rmtree(repo_path)
        shutil.rmtree(codeql_db_path)
        subprocess_flags["stdout"].close()
        log_stream.close()
        return "error", ErrorOutput(f"Failed to build or bundle the CodeQL database: {e}")

    logging.debug(f"CodeQL database build end for {database_pretty_name=} with bundled database in {database_path=}")

    # 3. Construct and store the metadata file
    built_at = datetime.now().replace(second=0, microsecond=0).isoformat()
    metadata_contents = Metadata(type="operator",
                                 identifier=params.repo_url,
                                 repo_url=params.repo_url,
                                 version_commit_id=clean_commit_id,
                                 version_tag=found_tag,
                                 built_at=built_at,
                                 pretty_name=database_pretty_name,
                                 language="go")
    metadata_path = base_path / "metadata.json"
    logging.debug(f"Metadata generation and storage in {metadata_path=}")

    with open(metadata_path, "w") as metadata_file:
        json.dump(dataclasses.asdict(metadata_contents), metadata_file)

    # 5. Cleanup of temporary resources
    logging.debug("Finished, cleaning up")
    shutil.rmtree(repo_path)
    shutil.rmtree(codeql_db_path)
    subprocess_flags["stdout"].close()
    log_stream.close()

    return "success", BuildSuccessOutput(metadata_path=str(metadata_path),
                                         database_path=str(database_path),
                                         base_path=str(base_path),
                                         language="go")


@plugin.step(
    id="analyze_step",
    name="Beagle CodeQL Database Analyze",
    description="Analyze a CodeQL database",
    outputs={"success": AnalyzeSuccessOutput, "error": ErrorOutput},
)
def analyze_step(params: AnalyzeInputParams):
    logging.basicConfig(filename=Path(params.base_path) / "workflow.analyze_step.log", level=logging.DEBUG,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt='%Y-%m-%d %H:%M:%S')
    base_cmd = [CODEQL_BINARY_PATH, "database"]

    # 1. Get the metadata for this CodeQL database
    with open(Path(params.base_path) / "metadata.json", "r") as metadata_file:
        metadata = json.load(metadata_file)
        database_pretty_name = metadata['pretty_name']

    # 2. Unbundle the CodeQL database in a temp directory
    database_path = Path(params.base_path) / "database.zip"
    unbundled_db = tempfile.mkdtemp("_unbundled_db")
    logging.debug(f"Unbundling CodeQL database {database_path} into {unbundled_db}")
    subprocess_flags = {
        "check": True,
        "stderr": subprocess.STDOUT,
        "stdout": open(Path(params.base_path) / "workflow.analyze_step.codeql.log", "w+")
    }

    try:
        unbundle_cmd = base_cmd + ["unbundle", database_path, f"--target={unbundled_db}", "--name=db"]
        subprocess.run(unbundle_cmd, **subprocess_flags)
    except RuntimeError as e:
        subprocess_flags["stdout"].close()
        return "error", ErrorOutput(f"Failed to unbundle the CodeQL database: {e}")

    logging.debug(f"CodeQL database {database_path} unbundled into {unbundled_db}")

    logging.debug(
        f"CodeQL database analyze for {database_pretty_name} (in {unbundled_db}) with queries/query-packs: {params.queries}")
    # We don't need a metadata for the results since it is already self-contained in the sarif file
    results_path = Path(params.base_path) / params.results_filename

    try:
        start_time = datetime.now()
        job_memory_mb = bytes_to_megabytes(params.job_resource_config.job_memory)
        analyze_cmd = base_cmd + ["analyze", Path(unbundled_db) / "db",
                                  f"--threads={params.job_resource_config.job_cpu_threads}", f"--ram={job_memory_mb}",
                                  "--format=sarif-latest", "--no-group-results",
                                  "--sarif-include-query-help=always", "--sarif-add-snippets",
                                  f"--search-path={BEAGLE_CODEQL_PACKS_PATH}", "-o", results_path,
                                  *params.queries.split(" ")]
        subprocess.run(analyze_cmd, **subprocess_flags)
        elapsed_time = datetime.now() - start_time
    except Exception as e:
        shutil.rmtree(unbundled_db)
        subprocess_flags["stdout"].close()
        return "error", ErrorOutput(f"Failed to analyze the CodeQL database: {e}")

    logging.debug(
        f"CodeQL database analysis for {database_pretty_name=} with queries/query-packs {params.queries} finished in {elapsed_time}")
    shutil.rmtree(unbundled_db)
    subprocess_flags["stdout"].close()

    return "success", AnalyzeSuccessOutput(sarif_output_file=str(results_path))


@plugin.step(
    id="foreach_mixer_builder_step",
    name="Foreach Mixer Builder Step",
    description="Foreach loops requires us to pass self-contained items to the sub workflow. This step takes one storage_path and injects it into an object alongside the repository URL.",
    outputs={"success": ForEachMixerResult},
)
def foreach_mixer_builder_step(params: ForEachMixerBuildParams):
    res = []

    for repo_url in params.repo_urls:
        repo_url_base, tree, tag = repo_url.partition("/tree/")
        res.append(BuildInputParams(storage_path=params.storage_path,
                                    repo_url=repo_url_base,
                                    tag=tag,
                                    job_resource_config=params.job_resource_config))

    return "success", ForEachMixerResult(items=res)


@plugin.step(
    id="foreach_mixer_analysis_step",
    name="Foreach Mixer Analysis Step",
    description="Find the databases' directory path in the storage_path. Foreach loops requires us to pass self-contained items to the sub workflow. This step takes one storage_path (and optional result sarif with queries) and injects it into an object.",
    outputs={"success": ForEachMixerAnalysisResult},
)
def foreach_mixer_analysis_step(params: ForEachMixerAnalysisInput):
    res = []

    for p in [x.parent.resolve() for x in Path(params.base_path).rglob("**/database.zip")]:
        res.append(AnalyzeInputParams(base_path=str(p),
                                      results_filename=params.results_filename,
                                      queries=params.queries,
                                      job_resource_config=params.job_resource_config))

    return "success", ForEachMixerAnalysisResult(items=res)


@plugin.step(
    id="query_compiler_step",
    name="CodeQL query Compiler",
    description="Using compiled queries is faster than having to do that before every analysis. Resource consumption limits at 3/4 of available memory and all but one logical CPU.",
    outputs={"success": CodeqlQueryCompiler, "error": ErrorOutput},
)
def query_compiler_step(params: CodeqlQueryCompiler):
    logging.basicConfig(filename=Path("/root/.codeql") / "workflow.query_compiler.log", level=logging.DEBUG,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt='%Y-%m-%d %H:%M:%S')

    res = []
    subprocess_flags = {
        "check": True,
        "stderr": subprocess.STDOUT,
        "stdout": open(Path("/root/.codeql") / "workflow.query_compiler.codeql.log", "w+")
    }

    logging.info("Starting CodeQL all queries compilation")
    start_time = datetime.now()

    for q in params.queries.split(" "):
        try:
            logging.debug(f"Compiling query {q}")
            fraction_available_memory_mb = math.floor((psutil.virtual_memory().available * 0.75) / (1024 ** 2))
            compile_cmd = [CODEQL_BINARY_PATH, "query", "compile", f"--ram={fraction_available_memory_mb}",
                           "--threads=-1", "-v", q]
            subprocess.run(compile_cmd, **subprocess_flags)
        except RuntimeError as e:
            subprocess_flags["stdout"].close()
            error_string = f"Failed to compile query {q}: {e}"
            logging.error(error_string)
            return "error", ErrorOutput(error_string)

    logging.info(f'CodeQL queries compilation finished in {datetime.now() - start_time}')

    return "success", CodeqlQueryCompiler(queries=" ".join(res))


@plugin.step(
    id="filter_out_test_files",
    name="Filter out results in test files",
    description="CodeQL does not allow filtering out test files, so we have to do that here.",
    outputs={"success": FilterOutTestFilesOutput, "error": ErrorOutput},
)
def filter_out_test_files(params: FilterOutTestFilesInput):
    base_path = Path(params.raw_sarif_file).parent
    output_file = str((Path(base_path) / params.sarif_output_filename).resolve())

    with open(base_path / "workflow.filter_out_tests_files.process.log", "w+") as log_file:
        try:
            compile_cmd = ["python3", "-m", "sarif", "copy", f"--filter={params.filter_file}", "-o", output_file,
                           params.raw_sarif_file]
            result = subprocess.run(compile_cmd, stderr=subprocess.STDOUT, stdout=log_file)
        except Exception as e:
            return "error", ErrorOutput(f"Could not run filter {params.filter_file} for file {params.raw_sarif_file}: {e}")

    if result.returncode != 0:
        if result.returncode == -9 or result.returncode == 137:
            return "error", ErrorOutput(f"sarif copy was OOM-killed for {params.raw_sarif_file}")
        return "error", ErrorOutput(f"sarif copy exited with code {result.returncode} for {params.raw_sarif_file}")

    if not Path(output_file).exists():
        return "error", ErrorOutput(f"sarif copy did not produce output file {output_file}")

    return "success", FilterOutTestFilesOutput(output_file)


@plugin.step(
    id="merge_sarif_files",
    name="Merge several sarif files",
    description="Merge several sarif files into one",
    outputs={"success": MergedSarifFile, "error": ErrorOutput}
)
def merge_sarif_files(params: MergeSarifFileInput):
    base_path = Path(params.base_path).resolve()
    if not base_path.exists():
        return "error", ErrorOutput(f"Base Path {base_path} doesn't exist.")

    subprocess_flags = {
        "check": True,
        "stderr": subprocess.STDOUT,
        "stdout": open(base_path / "workflow.merge_sarif_files.process.log", "w+"),
        "cwd": str(base_path)
    }
    output_file = str((base_path / params.sarif_merged_filename).resolve())

    try:
        merge_cmd = ["python3", "-m", "sarif", "copy", "-o", output_file] + params.input_sarif_filenames
        subprocess.run(merge_cmd, **subprocess_flags)
    except RuntimeError as e:
        subprocess_flags["stdout"].close()
        return "error", ErrorOutput(f"Could not run sarif merge for files {params.input_sarif_filenames}: {e}")

    return "success", MergedSarifFile(output_file)


@plugin.step(
    id="foreach_mixer_sarif_merge_step",
    name="Foreach Mixer SARIF merge Step",
    description="Find the databases' directory path in the storage_path. Foreach loops requires us to pass self-contained items to the sub workflow. This step takes one storage_path and injects it into an object.",
    outputs={"success": ForEachMixerSarifMergedResult},
)
def foreach_mixer_sarif_merge_step(params: ForEachMixerMergeSarifFileInput):
    res = []

    for p in [x.parent.resolve() for x in Path(params.base_path).rglob("**/database.zip")]:
        res.append(MergeSarifFileInput(base_path=str(p),
                                       input_sarif_filenames=params.input_sarif_filenames,
                                       sarif_merged_filename=params.sarif_merged_filename))

    return "success", ForEachMixerSarifMergedResult(items=res)


@plugin.step(
    id="compute_parallelism",
    name="Compute Parallelism value",
    description="Compute Parallelism for build/analysis given one job resource requirements",
    outputs={"success": ResourcesAllocation, "error": ErrorOutput},
)
def compute_parallelism(params: InputPerJobResource):
    num_cpu = os.cpu_count()
    if num_cpu is None:
        return "error", ErrorOutput("Could not retrieve the number of logical CPUs")

    available_memory = psutil.virtual_memory().available

    if num_cpu < params.job_cpu_threads:
        return "error", ErrorOutput(
            f"Number of available logical CPUs ({num_cpu}) < required minimum number of CPUs for one job ({params.job_cpu_threads})")

    if available_memory < params.job_memory:
        return "error", ErrorOutput(
            f"Amount of available memory ({available_memory / 1000000} MB) < required minimum amount of free memory for one job ({params.job_memory / 1000000} MB)")

    possible_cpus = math.floor(num_cpu / params.job_cpu_threads)
    possible_ram = math.floor(available_memory / params.job_memory)
    parallelism = min(possible_cpus, possible_ram)
    print(f'[debug] {num_cpu=} {available_memory=} -> {possible_cpus=} {possible_ram=}', end='')

    if parallelism < 1:
        return "error", ErrorOutput(f"Value for parallelism ({parallelism}) is < 1.")

    return "success", ResourcesAllocation(num_cpu=num_cpu, available_memory=available_memory, parallelism=parallelism)


def find_files_with_ext(directory: str, ext: dict[str, str]) -> dict[str, int]:
    result = {k: 0 for k in ext.values()}

    for root, dirs, files in os.walk(directory):
        for file in files:
            suffix = Path(file).suffix
            if suffix in ext:
                result[ext[suffix]] += 1

    return result


def detect_language(build_dir: Path) -> str:
    extensions_mapping = {
        ".py": "python",
        ".c": "cpp",
        ".cc": "cpp",
        ".h": "cpp",
        ".hh": "cpp",
        ".go": "go"
    }

    d = build_dir
    logging.debug(f"In {d=}")
    languages_found = find_files_with_ext(str(d.resolve()), extensions_mapping)
    logging.debug(f"In {d=} {languages_found=}")
    most_prevalent_language = max(languages_found.items(), key=operator.itemgetter(1))[0]
    logging.debug(f"{most_prevalent_language=}")
    assert languages_found[most_prevalent_language] > 0, "(Assert) No language could be identified"
    return most_prevalent_language


@plugin.step(
    id="filter_source_rpm",
    name="Filter raw RPM package names to only keep source RPM package names",
    description="Filter raw RPM package names to only keep source RPM package names",
    outputs={"success": SourceRpmNames}
)
def filter_source_rpm(params: RawRpmNames):
    base = dnf.Base()
    base.conf.debuglevel = 0  # Reduce log output
    base.read_all_repos()
    base.fill_sack()
    packages = base.sack.query().available()
    res = []

    for rpm_name in params.rpms:
        srpm = [p.source_name for p in packages if p.name == rpm_name and p.sourcerpm]
        logging.debug(f"Mapping '{rpm_name}' to {srpm}")
        res += srpm

    return "success", SourceRpmNames(rpms=list(set(res)))


@plugin.step(
    id="build_rpm_step",
    name="Beagle CodeQL Database RPM Builder",
    description="Builds a CodeQL database for a given RPM",
    outputs={"success": BuildSuccessOutput, "error": ErrorOutput},
)
def build_rpm_step(params: BuildRpmInputParams):
    # 1. Get rpm version
    base = dnf.Base()
    base.conf.debuglevel = 0  # Reduce log output
    base.read_all_repos()
    base.fill_sack()
    packages = base.sack.query().filter(name=params.rpm).available()
    versions = {pkg.version: pkg for pkg in packages}

    if not packages:
        return "error", ErrorOutput(f"Package {params.rpm} could not be found")
    elif not versions:
        return "error", ErrorOutput(f"Package {params.rpm} could not be found")
    elif len(versions) > 1:
        print(f"Found Multiple versions for package name '{params.rpm}' (only taking the first one): {repr(versions)}")

    for k, v in versions.items():
        rpm_version = k
        rpm_repo = v.remote_location('Packages')

    base_path = Path(params.storage_path) / params.rpm / rpm_version
    base_path.mkdir(parents=True, exist_ok=True)
    language = params.language

    log_stream = open(base_path / "workflow.build_rpm_step.codeql.log", "w+")
    logging.basicConfig(stream=log_stream, level=logging.DEBUG, format="%(asctime)s %(levelname)s %(message)s",
                        datefmt='%Y-%m-%d %H:%M:%S')
    subprocess_flags = {
        "check": True,
        "stderr": subprocess.STDOUT,
        "stdout": log_stream
    }

    # 2. Install build dependencies
    try:
        subprocess.run(['dnf', 'builddep', '-y', params.rpm], **subprocess_flags)

    except subprocess.CalledProcessError as cpe:
        return "error", ErrorOutput(
            f"Failed to install build dependencies for {params.rpm} with error code {cpe.returncode}: {cpe.output}")

    # 3. Download and install the source package
    src_rpm_file = None
    try:
        subprocess.run(['dnf', 'download', '--source', '-y', params.rpm], **subprocess_flags)

        for file in glob.glob(f'{params.rpm}*.src.rpm', root_dir='/'):
            src_rpm_file = str(Path(file).resolve())
            break

        logging.debug(f"Installing {src_rpm_file}")
        subprocess.run(['rpm', '-i', src_rpm_file], **subprocess_flags)
        logging.debug(f"Installing {src_rpm_file} ... OK")

        for f in Path("/root/rpmbuild/SPECS").glob(f"{params.rpm}*.spec"):
            logging.debug(f"Running %prep {f}")
            subprocess.run(['rpmbuild', '-bp', f], **subprocess_flags)
            logging.debug(f"Running %prep {f} ... OK")

    except subprocess.CalledProcessError as cpe:
        return "error", ErrorOutput(
            f"Failed to download/install source package {params.rpm} with error code {cpe.returncode}: {cpe}")

    except Exception as e:
        return "error", ErrorOutput(
            f"Failed to download/install source package {params.rpm} with error: {e}")

    if src_rpm_file is None:
        return "error", ErrorOutput(f"Could not find src.rpm for {params.rpm}")

    # Packages names and packages BUILD dir are sometimes different, so we need to shoot wide to get the right one
    build_dir = None
    for d in Path("/root/rpmbuild/BUILD").glob('*'):
        if str(d).endswith('-SPECPARTS'):
            continue
        if d.is_dir():
            build_dir = d
            break

    if build_dir is None:
        dirs = [str(d.resolve()) for d in Path("/root/rpmbuild/BUILD").glob('*') if d.is_dir()]
        return "error", ErrorOutput(f"Couldn't find the build directory, looked amongst: {', '.join(dirs)}")

    if language == "auto":
        logging.info(f"{language=}, attempting to determine the principal language")

        try:
            language = detect_language(build_dir)
            logging.info(f"Language identified as '{language}'")

        except Exception as e:
            return "error", ErrorOutput(f"Failed to detect language for package {params.rpm} with error: {e}")

    database_path = base_path / "database.zip"
    database_pretty_name = f"rpm_{params.rpm}_{rpm_version}"
    logging.debug(f"CodeQL database build start for {database_pretty_name=} to {database_path=}")

    # 4. Compile the package with CodeQL
    try:
        base_cmd = [CODEQL_BINARY_PATH, "database"]
        job_memory_mb = bytes_to_megabytes(params.job_resource_config.job_memory)
        build_cmd = base_cmd + ["create", database_pretty_name, f"--language={language}", "-s", build_dir,
                                f"--threads={params.job_resource_config.job_cpu_threads}", f"--ram={job_memory_mb}"]

        if params.rpm in ['rhc', 'yggdrasil', 'yggdrasil-worker-package-manager']:
            # These 3 need special attention
            build_cmd += ['-c', f"go build {build_dir}"]
        else:
            build_cmd += ["-c", f"rpmbuild -rc --noclean {src_rpm_file}"]

        subprocess.run(build_cmd, cwd="/root/", **subprocess_flags)

        bundle_cmd = base_cmd + ["bundle", database_pretty_name, f"--name={database_pretty_name}",
                                 "-o", f"{str(database_path.resolve())}"]
        subprocess.run(bundle_cmd, cwd="/root/", **subprocess_flags)

    except Exception as e:
        subprocess_flags["stdout"].close()
        log_stream.close()
        return "error", ErrorOutput(f"Failed to build or bundle the CodeQL database: {e}")

    logging.debug(f"CodeQL database build end for {database_pretty_name=} with bundled database in {database_path=}")

    # 5. Construct and store the metadata file
    built_at = datetime.now().replace(second=0, microsecond=0).isoformat()
    metadata_contents = Metadata(type="rpm",
                                 identifier=params.rpm,
                                 repo_url=rpm_repo,
                                 version_tag=rpm_version,
                                 version_commit_id="",
                                 built_at=built_at,
                                 pretty_name=database_pretty_name,
                                 language=language)
    metadata_path = base_path / "metadata.json"
    logging.debug(f"Metadata generation and storage in {metadata_path=}")

    with open(metadata_path, "w") as metadata_file:
        json.dump(dataclasses.asdict(metadata_contents), metadata_file)

    subprocess_flags["stdout"].close()
    log_stream.close()

    return "success", BuildSuccessOutput(metadata_path=str(metadata_path),
                                         database_path=str(database_path),
                                         base_path=str(base_path),
                                         language=language)


if __name__ == "__main__":
    sys.exit(
        plugin.run(
            plugin.build_schema(
                github_repo_checks,
                build_step,
                analyze_step,
                foreach_mixer_builder_step,
                foreach_mixer_analysis_step,
                query_compiler_step,
                filter_out_test_files,
                merge_sarif_files,
                foreach_mixer_sarif_merge_step,
                compute_parallelism,
                build_rpm_step,
                filter_source_rpm,
            )
        )
    )
