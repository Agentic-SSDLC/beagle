#!/usr/bin/env python
import yaml

def parse_yaml_errors(file_path) -> tuple[dict[str, list[str]], dict[str, list[str]], list[str]]:
    # Load the YAML file
    with open(file_path, 'r') as file:
        data = yaml.safe_load(file)

    # Dictionary to store errors and corresponding repos
    build_errors = {}
    analyze_errors = {}
    no_errors = []

    # Process items
    for item in data['output_data']['items']['data']:
        repo = item.get('repo')

        # Check for error_build
        if 'error_build' in item:
            error_message = item['error_build'].get('error')
            if error_message:
                if "Could not find src.rpm" in error_message:
                    error_message = "Could not find src.rpm"

                if "No language could be identified" in error_message:
                    error_message = "No language could be identified"

                if "Failed to build or bundle the CodeQL database" in error_message:
                    error_message = "Failed to build or bundle the CodeQL database"

                if "Failed to detect language for package" in error_message:
                    error_message = "Failed to detect language for package"

                if error_message not in build_errors:
                    build_errors[error_message] = []
                build_errors[error_message].append(repo)

        # Check for other potential error types (can be expanded as needed)
        # For example, if there's an error_analyze field:
        elif 'error_analyze' in item:
            error_message = item['error_analyze'].get('error')
            if error_message:
                if error_message not in analyze_errors:
                    analyze_errors[error_message] = []
                analyze_errors[error_message].append(repo)

        else:
            # no errors
            no_errors.append(repo)

    return build_errors, analyze_errors, no_errors


def print_errors(error_type: str, dict: dict[str, list[str]]):
    print(f"{error_type} errors and affected repositories:")

    for error, repos in dict.items():
        print(f"\nError: {error}")
        print(f"Repositories:\n\t{'\n\t'.join(repos)}")

# Usage
if __name__ == "__main__":
    file_path = "./rhel10.arcaflow_log.yaml"  # Replace with your actual file path
    build, analyze, no_errors = parse_yaml_errors(file_path)

    # Get all repos with errors
    repos_with_build_errors = set()
    for repos in build.values():
        repos_with_build_errors.update(repos)

    repos_with_analyze_errors = set()
    for repos in analyze.values():
        repos_with_analyze_errors.update(repos)

    print_errors("Build", build)
    print("="*80 + "\n")
    print_errors("Analyze", analyze)
    print("="*80 + "\n")

    print("Successful build+analyze repos:\n\t" + "\n\t".join(no_errors))
