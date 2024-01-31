#!/usr/bin/env python3

import multiprocessing
import subprocess
import json

'''
Generates a list of CodeQL queries that have a severity ("problem.severity") of "recommendation".
This is useful to filter them out with sarif-tool.
'''

codeql_suites = "codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls codeql/cpp-queries:codeql-suites/cpp-security-experimental.qls codeql/cpp-queries:codeql-suites/cpp-security-extended.qls " + \
    "codeql/python-queries:codeql-suites/python-security-and-quality.qls codeql/python-queries:codeql-suites/python-security-experimental.qls codeql/python-queries:codeql-suites/python-security-extended.qls " + \
    "codeql/go-queries:codeql-suites/go-security-and-quality.qls codeql/go-queries:codeql-suites/go-security-experimental.qls codeql/go-queries:codeql-suites/go-security-extended.qls"

def get_output_for_command(command):
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    return result.stdout.strip()

queries_output = get_output_for_command(["codeql", "resolve", "queries"] + codeql_suites.split(' '))
query_paths = [l for l in queries_output.split('\n') if l.endswith('.ql')]

def process_query(query_path):
    metadata_command = ["codeql", "resolve", "metadata", query_path]
    metadata_output = get_output_for_command(metadata_command)
    metadata = json.loads(metadata_output)

    if metadata.get("problem.severity", "recommendation") == "recommendation":
        print(metadata.get("id"))

# Parallelize the metadata extraction (we can only do one query at a time)
with multiprocessing.Pool(processes=multiprocessing.cpu_count()) as pool:
    pool.map(process_query, query_paths)
