#!/usr/bin/env python3
import argparse
import yaml
import re
import curses
from collections import defaultdict

parser = argparse.ArgumentParser(description="Analyze build results and interactively select failure clusters.")
parser.add_argument("build_yaml", help="Path to the build.yaml file to analyze")
args = parser.parse_args()

with open(args.build_yaml) as f:
    raw = yaml.safe_load(f)

data = raw["output_data"]["items"]["data"]

clusters = defaultdict(list)

for item in data:
    repo = item.get("repo", "unknown")

    if item.get("ok_build") and not item.get("error_analyze"):
        continue

    if "error_build" in item:
        err = item["error_build"]["error"]

        if "could not read Username" in err:
            clusters["Clone failed: auth/access error (could not read Username)"].append(repo)
        elif "clone" in err.lower() and "No space left on device" in err:
            clusters["Clone failed: no space left on device"].append(repo)
        elif re.search(r"RPC failed|early EOF|bytes of body", err):
            clusters["Clone failed: network error (RPC/EOF/connection reset)"].append(repo)
        elif "database" in err and "create" in err and "exit status 134" in err:
            clusters["CodeQL DB create failed: exit 134 (OOM/abort)"].append(repo)
        elif "database" in err and "create" in err and "exit status 2" in err:
            clusters["CodeQL DB create failed: exit 2 (build error)"].append(repo)
        elif "database" in err and "create" in err and "exit status 32" in err:
            clusters["CodeQL DB create failed: exit 32"].append(repo)
        else:
            clusters["Other build error"].append(repo)

    elif "error_analyze" in item:
        clusters["CodeQL analyze failed: exit 134 (analysis crash)"].append(repo)

    elif item.get("ok_build") is None:
        clusters["No result (repo listed but no build attempted)"].append(repo)

sorted_clusters = sorted(clusters.items(), key=lambda x: -len(x[1]))
total = len(data)
failed = sum(len(v) for v in clusters.values())


def checklist(stdscr):
    curses.curs_set(0)
    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)

    items = [(reason, len(repos)) for reason, repos in sorted_clusters]
    checked = [False] * len(items)
    cursor = 0
    scroll = 0

    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()

        header = f"  Total: {total}  |  OK: {total - failed}  |  Failed: {failed}"
        stdscr.addnstr(0, 0, header, w - 1, curses.A_BOLD)
        stdscr.addnstr(1, 0, "  ↑/↓ navigate  ⎵ toggle  a toggle all  ⏎ confirm", w - 1, curses.A_DIM)

        visible = h - 4
        if cursor < scroll:
            scroll = cursor
        elif cursor >= scroll + visible:
            scroll = cursor - visible + 1

        for idx in range(scroll, min(len(items), scroll + visible)):
            y = 3 + idx - scroll
            reason, count = items[idx]
            mark = "✓" if checked[idx] else " "
            line = f"  [{mark}] {reason}  ({count})"
            if len(line) > w - 1:
                line = line[: w - 4] + "..."
            attr = curses.color_pair(1) | curses.A_BOLD if idx == cursor else 0
            stdscr.addnstr(y, 0, line, w - 1, attr)

        stdscr.refresh()
        key = stdscr.getch()

        if key in (curses.KEY_UP, ord("k")):
            cursor = max(0, cursor - 1)
        elif key in (curses.KEY_DOWN, ord("j")):
            cursor = min(len(items) - 1, cursor + 1)
        elif key == ord(" "):
            checked[cursor] = not checked[cursor]
        elif key == ord("a"):
            toggle = not all(checked)
            checked = [toggle] * len(items)
        elif key in (ord("\n"), curses.KEY_ENTER):
            return [i for i, c in enumerate(checked) if c]
        elif key == ord("q"):
            return []


selected = curses.wrapper(checklist)

repos_out = set()
for idx in selected:
    repos_out.update(sorted_clusters[idx][1])

for repo in sorted(repos_out):
    print(repo)
