#!/usr/bin/env python3
"""
downloads_cleanup.py — scan your Downloads folder, match files against
keyword/extension rules, and sort them into subfolders — safely.

Safety model (read this before running with --apply):
  - Dry-run by default. Nothing moves until you pass --apply.
  - Even with --apply, you get a full preview and must confirm, unless
    you also pass --yes.
  - Nothing is ever deleted. Files are only ever MOVED into subfolders
    inside the same target directory (default: ~/Downloads) — so the
    absolute worst case is "my file is now in a subfolder", never
    "my file is gone."
  - Every run that applies changes writes a manifest (a JSON log of
    every move). --undo reverses the most recent run using that log.

Matching:
  - Filename keyword rules (e.g. "invoice" -> Finance/) — case-insensitive,
    checked first, in rule order.
  - Extension rules (e.g. .dmg/.pkg -> Installers/) as a fallback.
  - Optional age rule (--archive-age N) for anything untouched in N days
    that didn't match anything else.
  - Optional --content flag also greps INSIDE small plaintext files
    (.txt .md .csv .log .json) for keyword matches — off by default
    since it's slower and most keyword cleanup is filename-driven.

Usage:
    python3 downloads_cleanup.py                       # preview only
    python3 downloads_cleanup.py --apply                # preview, confirm, then move
    python3 downloads_cleanup.py --apply --yes           # move, no confirmation prompt
    python3 downloads_cleanup.py --keyword "tax:Finance/Tax"
    python3 downloads_cleanup.py --archive-age 90
    python3 downloads_cleanup.py --content
    python3 downloads_cleanup.py --undo                  # revert the last applied run
"""

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

MANIFEST_DIRNAME = ".cleanup_manifests"
CONTENT_EXTENSIONS = {".txt", ".md", ".csv", ".log", ".json"}
CONTENT_READ_LIMIT = 200_000  # bytes — cap so huge files don't slow the scan

# (keywords, destination subfolder) — first match wins, so order matters.
DEFAULT_KEYWORD_RULES = [
    (["invoice", "receipt", "statement", "payslip"], "Finance"),
    (["resume", "cv", "cover letter"], "Documents/Resumes"),
    (["screenshot", "screen shot", "screen recording"], "Screenshots"),
    (["contract", "agreement", "nda"], "Documents/Contracts"),
    (["wallpaper", "background"], "Pictures/Wallpapers"),
]

EXTENSION_RULES = {
    ".dmg": "Installers", ".pkg": "Installers", ".exe": "Installers", ".msi": "Installers",
    ".zip": "Archives/Compressed", ".rar": "Archives/Compressed", ".7z": "Archives/Compressed",
    ".tar": "Archives/Compressed", ".gz": "Archives/Compressed",
    ".mp4": "Videos", ".mov": "Videos", ".avi": "Videos", ".mkv": "Videos",
    ".mp3": "Audio", ".wav": "Audio", ".m4a": "Audio",
    ".pdf": "Documents/PDFs",
}


def parse_keyword_arg(spec):
    """'tax:Finance/Tax' -> (['tax'], 'Finance/Tax'). Multiple keywords can
    be comma-separated: 'tax,irs:Finance/Tax'."""
    if ":" not in spec:
        raise argparse.ArgumentTypeError(f"--keyword must be 'word:Folder', got {spec!r}")
    kw_part, folder = spec.split(":", 1)
    keywords = [k.strip().lower() for k in kw_part.split(",") if k.strip()]
    return keywords, folder.strip()


def load_rules(args):
    rules = [parse_keyword_arg(k) for k in args.keyword] if args.keyword else []
    if args.rules:
        with open(args.rules) as f:
            custom = json.load(f)
        rules += [(r["keywords"], r["folder"]) for r in custom]
    rules += DEFAULT_KEYWORD_RULES
    return rules


def content_matches(path, keywords):
    try:
        with open(path, "r", errors="ignore") as f:
            text = f.read(CONTENT_READ_LIMIT).lower()
        return next((kw for kw in keywords if kw in text), None)
    except OSError:
        return None


def classify(path, keyword_rules, args):
    """Return (destination_folder, reason) or (None, None) if unmatched."""
    name_lower = path.name.lower()

    for keywords, folder in keyword_rules:
        hit = next((kw for kw in keywords if kw in name_lower), None)
        if hit:
            return folder, f"filename matched '{hit}'"

    if args.content and path.suffix.lower() in CONTENT_EXTENSIONS:
        for keywords, folder in keyword_rules:
            hit = content_matches(path, keywords)
            if hit:
                return folder, f"file contents matched '{hit}'"

    ext_folder = EXTENSION_RULES.get(path.suffix.lower())
    if ext_folder:
        return ext_folder, f"extension {path.suffix.lower()}"

    if args.archive_age:
        age_days = (time.time() - path.stat().st_mtime) / 86400
        if age_days >= args.archive_age:
            return "Archive", f"untouched for {int(age_days)} days"

    return None, None


def scan(target_dir, args):
    entries = []
    for path in sorted(target_dir.iterdir()):
        if path.is_dir():
            continue
        if not args.include_hidden and path.name.startswith("."):
            continue
        if MANIFEST_DIRNAME in path.parts:
            continue
        entries.append(path)
    return entries


def build_plan(entries, keyword_rules, args):
    plan = []  # list of (src_path, dest_folder, reason)
    for path in entries:
        folder, reason = classify(path, keyword_rules, args)
        if folder:
            plan.append((path, folder, reason))
    return plan


def preview(plan, unmatched_count):
    if not plan:
        print("Nothing matched any rule. Downloads is either clean or your rules need tuning.")
        return
    by_folder = {}
    for src, folder, reason in plan:
        by_folder.setdefault(folder, []).append((src, reason))

    total_size = 0
    print(f"\n{'PLAN':-^70}")
    for folder, items in sorted(by_folder.items()):
        size = sum(s.stat().st_size for s, _ in items)
        total_size += size
        print(f"\n  -> {folder}/  ({len(items)} file{'s' if len(items) != 1 else ''}, "
              f"{size / 1024:.0f} KB)")
        for src, reason in items[:8]:
            print(f"       {src.name}   [{reason}]")
        if len(items) > 8:
            print(f"       ... and {len(items) - 8} more")

    print(f"\n{'-' * 70}")
    print(f"Total: {len(plan)} files, {total_size / 1024:.0f} KB, into {len(by_folder)} folders.")
    print(f"{unmatched_count} file(s) matched no rule and will be left alone.")


def unique_destination(dest_path):
    if not dest_path.exists():
        return dest_path
    stem, suffix, parent = dest_path.stem, dest_path.suffix, dest_path.parent
    n = 1
    while True:
        candidate = parent / f"{stem} ({n}){suffix}"
        if not candidate.exists():
            return candidate
        n += 1


def apply_plan(plan, target_dir):
    manifest_dir = target_dir / MANIFEST_DIRNAME
    manifest_dir.mkdir(exist_ok=True)
    records = []
    for src, folder, reason in plan:
        dest_dir = target_dir / folder
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = unique_destination(dest_dir / src.name)
        src.rename(dest)
        records.append({"src": str(src), "dest": str(dest), "reason": reason})

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    manifest_path = manifest_dir / f"manifest_{stamp}.json"
    with open(manifest_path, "w") as f:
        json.dump({"timestamp": stamp, "target_dir": str(target_dir), "moves": records}, f, indent=2)
    print(f"\nMoved {len(records)} files. Manifest saved to {manifest_path.relative_to(target_dir)}")
    print("Run with --undo to reverse this if needed.")


def undo(target_dir, manifest_name=None):
    manifest_dir = target_dir / MANIFEST_DIRNAME
    if not manifest_dir.exists():
        print("No manifests found — nothing to undo.")
        return
    manifests = sorted(manifest_dir.glob("manifest_*.json"))
    if not manifests:
        print("No manifests found — nothing to undo.")
        return
    target = manifest_dir / manifest_name if manifest_name else manifests[-1]
    if not target.exists():
        print(f"Manifest {target.name} not found.")
        return

    with open(target) as f:
        data = json.load(f)

    restored, skipped = 0, 0
    for record in reversed(data["moves"]):
        dest, src = Path(record["dest"]), Path(record["src"])
        if not dest.exists():
            print(f"  skip (already moved/renamed): {dest.name}")
            skipped += 1
            continue
        src.parent.mkdir(parents=True, exist_ok=True)
        dest.rename(src)
        restored += 1

    print(f"Restored {restored} files, skipped {skipped}, from {target.name}.")
    target.rename(target.with_suffix(".json.undone"))


def main():
    parser = argparse.ArgumentParser(
        description="Scan and organize a folder (default ~/Downloads) using keyword rules.")
    parser.add_argument("--folder", type=Path, default=Path.home() / "Downloads",
                         help="target directory (default: ~/Downloads)")
    parser.add_argument("--apply", action="store_true", help="actually move files (default: dry-run preview only)")
    parser.add_argument("--yes", action="store_true", help="skip the confirmation prompt when applying")
    parser.add_argument("--keyword", action="append", metavar="word:Folder",
                         help="add a custom keyword rule, e.g. --keyword 'tax:Finance/Tax'. Repeatable.")
    parser.add_argument("--rules", type=Path, help="JSON file with [{'keywords': [...], 'folder': ...}, ...]")
    parser.add_argument("--content", action="store_true",
                         help="also search inside small plaintext files (.txt/.md/.csv/.log/.json)")
    parser.add_argument("--archive-age", type=int, default=0, metavar="DAYS",
                         help="move unmatched files older than DAYS to Archive/ (0 = disabled)")
    parser.add_argument("--include-hidden", action="store_true", help="include dotfiles in the scan")
    parser.add_argument("--undo", nargs="?", const=True, metavar="manifest_file.json",
                         help="revert the most recent applied run, or a specific manifest file")
    args = parser.parse_args()

    target_dir = args.folder.expanduser().resolve()
    if not target_dir.is_dir():
        print(f"Error: {target_dir} is not a directory.")
        sys.exit(1)

    if args.undo:
        manifest_name = args.undo if isinstance(args.undo, str) else None
        undo(target_dir, manifest_name)
        return

    keyword_rules = load_rules(args)
    entries = scan(target_dir, args)
    plan = build_plan(entries, keyword_rules, args)
    unmatched = len(entries) - len(plan)

    print(f"Scanned {target_dir} — {len(entries)} files.")
    preview(plan, unmatched)

    if not plan:
        return

    if not args.apply:
        print("\n(dry run — re-run with --apply to actually move these files)")
        return

    if not args.yes:
        answer = input(f"\nMove these {len(plan)} files now? [y/N] ").strip().lower()
        if answer != "y":
            print("Cancelled — nothing moved.")
            return

    apply_plan(plan, target_dir)


if __name__ == "__main__":
    main()
