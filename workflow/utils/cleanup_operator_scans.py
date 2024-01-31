#!/usr/bin/env python3
"""
Script to clean up duplicate and failed operator scan results.

Usage:
    python cleanup_operator_scans.py [--dry-run] <output_directory>

Features:
- Removes older scan directories when multiple versions exist (keeps newest based on built_at)
- Flags and prompts for deletion of failed scans (missing result.sarif)
- Supports dry-run mode to preview changes without executing
"""

import argparse
import json
import os
import shutil
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class ScanDirectory:
    """Represents a single scan directory with metadata."""

    def __init__(self, path: Path):
        self.path = path
        self.has_result_sarif = (path / "result.sarif").exists()
        self.metadata_path = path / "metadata.json"
        self.built_at: Optional[datetime] = None
        self.metadata: Optional[dict] = None
        self.error: Optional[str] = None

        self._load_metadata()

    def _load_metadata(self):
        """Load and parse metadata.json file."""
        if not self.metadata_path.exists():
            self.error = "Missing metadata.json"
            return

        try:
            with open(self.metadata_path, 'r') as f:
                self.metadata = json.load(f)

            if 'built_at' in self.metadata:
                # Parse ISO format timestamp
                built_at_str = self.metadata['built_at']
                self.built_at = datetime.fromisoformat(built_at_str.replace('Z', '+00:00'))
            else:
                self.error = "Missing 'built_at' field in metadata.json"
        except json.JSONDecodeError as e:
            self.error = f"Invalid JSON in metadata.json: {e}"
        except ValueError as e:
            self.error = f"Invalid timestamp format: {e}"

    def is_valid(self) -> bool:
        """Check if this scan has result.sarif and parseable metadata for age comparison."""
        return self.has_result_sarif and self.built_at is not None

    def is_successful(self) -> bool:
        """Check if this scan has result.sarif (regardless of metadata)."""
        return self.has_result_sarif

    def is_failed(self) -> bool:
        """Check if this is a failed scan (missing result.sarif)."""
        return not self.has_result_sarif

    def __repr__(self):
        return f"ScanDirectory({self.path.name}, built_at={self.built_at}, has_sarif={self.has_result_sarif})"


class OperatorScans:
    """Manages all scan directories for a single operator."""

    def __init__(self, operator_path: Path):
        self.operator_path = operator_path
        self.scans: List[ScanDirectory] = []
        self._load_scans()

    def _load_scans(self):
        """Load all scan directories for this operator."""
        if not self.operator_path.is_dir():
            return

        for item in self.operator_path.iterdir():
            if item.is_dir():
                scan = ScanDirectory(item)
                self.scans.append(scan)

    def get_newest_valid_scan(self) -> Optional[ScanDirectory]:
        """Get the scan with the most recent built_at timestamp."""
        valid_scans = [s for s in self.scans if s.is_valid()]
        if not valid_scans:
            return None
        return max(valid_scans, key=lambda s: s.built_at)

    def get_outdated_scans(self) -> List[ScanDirectory]:
        """Get all valid scans except the newest one."""
        newest = self.get_newest_valid_scan()
        if newest is None:
            return []
        return [s for s in self.scans if s.is_valid() and s != newest]

    def get_failed_scans(self) -> List[ScanDirectory]:
        """Get all scans that are missing result.sarif."""
        return [s for s in self.scans if s.is_failed()]

    def get_invalid_scans(self) -> List[ScanDirectory]:
        """Get scans with metadata errors but have result.sarif."""
        return [s for s in self.scans if s.has_result_sarif and s.error is not None]

    def has_only_failed_scans(self) -> bool:
        """Check if all scans are failed (no successful scans exist)."""
        return len(self.scans) > 0 and all(not s.is_successful() for s in self.scans)

    def should_skip_auto_deletion(self) -> bool:
        """Check if we should skip auto-deletion due to metadata issues."""
        # If we have multiple successful scans but can't compare ages, skip
        successful_scans = [s for s in self.scans if s.is_successful()]
        if len(successful_scans) > 1:
            valid_scans = [s for s in successful_scans if s.built_at is not None]
            # If not all successful scans have valid metadata, we can't safely determine which to keep
            return len(valid_scans) != len(successful_scans)
        return False


def ask_user_confirmation(prompt: str) -> bool:
    """Ask user for yes/no confirmation."""
    while True:
        response = input(f"{prompt} [y/n]: ").strip().lower()
        if response in ('y', 'yes'):
            return True
        elif response in ('n', 'no'):
            return False
        else:
            print("Please answer 'y' or 'n'")


def delete_directory(path: Path, dry_run: bool, reason: str, interactive: bool = False):
    """Delete a directory with logging and optional confirmation.

    Args:
        path: Path to delete
        dry_run: If True, only simulate deletion
        reason: Reason for deletion
        interactive: If True, ask for confirmation

    Returns:
        True if deleted (or would be deleted in dry-run), False if skipped
    """
    if interactive:
        print(f"\nDirectory marked for deletion: {path}")
        print(f"  Reason: {reason}")
        if not ask_user_confirmation("Delete this directory?"):
            print(f"[SKIP] {path}")
            return False

    action = "[DRY-RUN]" if dry_run else "[DELETE]"
    print(f"{action} {path}")
    print(f"  Reason: {reason}")

    if not dry_run:
        shutil.rmtree(path)

    return True


def is_scan_directory(path: Path) -> bool:
    """Check if a directory looks like a scan version directory."""
    # A scan directory typically contains metadata.json or result.sarif or .codeql.log files
    # and has a version-like name or timestamp-based name
    if not path.is_dir():
        return False

    has_scan_artifacts = False
    for item in path.iterdir():
        if item.name in ('metadata.json', 'result.sarif') or item.name.endswith('.codeql.log'):
            has_scan_artifacts = True
            break

    return has_scan_artifacts


def process_operator(operator_scans: OperatorScans, dry_run: bool, interactive: bool) -> Tuple[Dict[str, int], bool]:
    """Process a single operator's scan directories.

    Returns:
        Tuple of (stats dict, operator_deleted bool)
    """
    stats = {
        'outdated_deleted': 0,
        'failed_deleted': 0,
        'failed_skipped': 0,
        'parent_deleted': 0,
        'kept': 0,
        'invalid': 0,
        'skipped_metadata_issues': 0
    }

    operator_name = operator_scans.operator_path
    operator_deleted = False

    # Check if we should skip auto-deletion due to metadata issues
    if operator_scans.should_skip_auto_deletion():
        print(f"[SKIP] {operator_name}")
        print(f"  Reason: Multiple successful scans found, but cannot determine ages due to missing/invalid metadata")
        stats['skipped_metadata_issues'] += 1
        # Still check for invalid scans and warn
        invalid = operator_scans.get_invalid_scans()
        for scan in invalid:
            print(f"  [WARNING] {scan.path.name}: {scan.error}")
            stats['invalid'] += 1
        # Count successful scans as kept
        stats['kept'] += len([s for s in operator_scans.scans if s.is_successful()])
        return stats, operator_deleted

    # Track which scans we deleted (or would delete in dry-run)
    deleted_scan_paths = set()

    # Handle outdated scans (automatic deletion - no prompting needed)
    outdated = operator_scans.get_outdated_scans()
    for scan in outdated:
        if delete_directory(
            scan.path,
            dry_run,
            f"Outdated scan (built_at: {scan.built_at})",
            interactive=False  # Outdated scans are auto-deleted
        ):
            deleted_scan_paths.add(scan.path)
            stats['outdated_deleted'] += 1

    # Handle failed scans (prompt for deletion in interactive mode)
    failed = operator_scans.get_failed_scans()

    for scan in failed:
        # Failed scans are missing result.sarif - that's the only criterion
        error_msg = "Missing result.sarif"

        if delete_directory(scan.path, dry_run, f"Failed scan: {error_msg}", interactive=interactive):
            deleted_scan_paths.add(scan.path)
            stats['failed_deleted'] += 1
        else:
            stats['failed_skipped'] += 1

    # Handle invalid scans (have result.sarif but metadata issues)
    invalid = operator_scans.get_invalid_scans()
    for scan in invalid:
        print(f"[WARNING] {scan.path}")
        print(f"  Issue: {scan.error}")
        stats['invalid'] += 1

    # Count kept scans
    newest = operator_scans.get_newest_valid_scan()
    if newest:
        stats['kept'] += 1

    # Check if operator directory should be deleted (all scans failed/deleted)
    if operator_scans.has_only_failed_scans() and stats['failed_deleted'] == len(failed):
        # Check if operator directory only contains scan directories (no other files)
        remaining_items = []
        for item in operator_scans.operator_path.iterdir():
            # Skip items we've deleted (or marked for deletion)
            if item in deleted_scan_paths:
                continue
            if item.is_file():
                remaining_items.append(item)
            elif item.is_dir():
                # Directories from iterdir() always exist, so just add them
                remaining_items.append(item)

        if not remaining_items:
            if delete_directory(
                operator_scans.operator_path,
                dry_run,
                "Parent directory contains only failed scans",
                interactive=interactive
            ):
                stats['parent_deleted'] += 1
                operator_deleted = True

    return stats, operator_deleted


def main():
    parser = argparse.ArgumentParser(
        description="Clean up duplicate and failed operator scan results"
    )
    parser.add_argument(
        'output_dir',
        type=Path,
        help="Path to output directory (e.g., output-operators-latest)"
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help="Preview changes without executing deletions"
    )
    parser.add_argument(
        '--non-interactive',
        action='store_true',
        help="Don't prompt for confirmation on failed scans (auto-delete in dry-run)"
    )

    args = parser.parse_args()

    if not args.output_dir.exists():
        print(f"Error: Directory '{args.output_dir}' does not exist", file=sys.stderr)
        sys.exit(1)

    if not args.output_dir.is_dir():
        print(f"Error: '{args.output_dir}' is not a directory", file=sys.stderr)
        sys.exit(1)

    print(f"Processing: {args.output_dir}")
    print(f"Mode: {'DRY-RUN' if args.dry_run else 'LIVE'}")
    print(f"Interactive: {not args.non_interactive}")
    print("-" * 80)

    # Global statistics
    total_stats = defaultdict(int)
    operators_processed = 0
    org_dirs_to_check = {}  # Map org_dir -> set of deleted operator paths

    # Walk through directory structure
    # Support both 2-level (operator/version) and 3-level (org/operator/version) structures
    for top_level_dir in sorted(args.output_dir.iterdir()):
        if not top_level_dir.is_dir():
            continue

        # Check if this is a scan directory (2-level structure: operator/version)
        # or an org directory (3-level structure: org/operator/version)
        children = list(top_level_dir.iterdir())
        if not children:
            # Empty directory - mark for deletion
            if delete_directory(
                top_level_dir,
                args.dry_run,
                "Empty directory",
                interactive=not args.non_interactive
            ):
                total_stats['parent_deleted'] += 1
            continue

        # Sample the first child to determine structure
        first_child = children[0]
        if first_child.is_dir() and is_scan_directory(first_child):
            # 2-level structure: top_level_dir is an operator directory
            operator_dir = top_level_dir
            operator_scans = OperatorScans(operator_dir)

            # Skip if no scan directories found
            if not operator_scans.scans:
                continue

            # Only process if there's something to do
            if (operator_scans.get_outdated_scans() or
                operator_scans.get_failed_scans() or
                operator_scans.get_invalid_scans()):

                print(f"\nProcessing: {operator_dir.name}")
                stats, operator_deleted = process_operator(
                    operator_scans,
                    args.dry_run,
                    not args.non_interactive
                )

                for key, value in stats.items():
                    total_stats[key] += value

                operators_processed += 1
        else:
            # 3-level structure: top_level_dir is an org directory
            org_dir = top_level_dir
            if org_dir not in org_dirs_to_check:
                org_dirs_to_check[org_dir] = set()

            for operator_dir in sorted(org_dir.iterdir()):
                if not operator_dir.is_dir():
                    continue

                operator_scans = OperatorScans(operator_dir)

                # Skip if no scan directories found
                if not operator_scans.scans:
                    continue

                # Only process if there's something to do
                if (operator_scans.get_outdated_scans() or
                    operator_scans.get_failed_scans() or
                    operator_scans.get_invalid_scans()):

                    print(f"\nProcessing: {org_dir.name}/{operator_dir.name}")
                    stats, operator_deleted = process_operator(
                        operator_scans,
                        args.dry_run,
                        not args.non_interactive
                    )

                    if operator_deleted:
                        org_dirs_to_check[org_dir].add(operator_dir)

                    for key, value in stats.items():
                        total_stats[key] += value

                    operators_processed += 1

    # Clean up empty org directories
    for org_dir, deleted_operators in org_dirs_to_check.items():
        if not org_dir.exists():
            # Already deleted
            continue

        # Check if org directory is now empty
        remaining_items = []
        for item in org_dir.iterdir():
            # Skip items we've deleted (or marked for deletion)
            if item in deleted_operators:
                continue
            remaining_items.append(item)

        if not remaining_items:
            if delete_directory(
                org_dir,
                args.dry_run,
                "Organization directory is now empty after cleanup",
                interactive=not args.non_interactive
            ):
                total_stats['parent_deleted'] += 1

    # Print summary
    print("\n" + "=" * 80)
    print("SUMMARY")
    print("=" * 80)
    print(f"Outdated scans deleted: {total_stats['outdated_deleted']}")
    print(f"Failed scans deleted (missing result.sarif): {total_stats['failed_deleted']}")
    print(f"Failed scans skipped: {total_stats['failed_skipped']}")
    print(f"Parent directories deleted: {total_stats['parent_deleted']}")
    print(f"Successful scans kept: {total_stats['kept']}")
    print(f"Operators skipped (metadata issues): {total_stats['skipped_metadata_issues']}")
    print(f"Scans with metadata warnings: {total_stats['invalid']}")

    if args.dry_run:
        print("\n*** DRY-RUN MODE: No changes were made ***")

    return 0


if __name__ == '__main__':
    sys.exit(main())
