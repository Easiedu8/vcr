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

Matching, in priority order:
  1. Region rules — ONLY for spreadsheet-type files (.xlsx/.xls/.xlsm/.csv/
     .numbers/.ods): filename tokens checked against region codes (EMEA,
     APAC, UK, NO, US, NA, ...) -> Regions/<CODE>/. Short codes like "NO"
     or "UK" require an exact token match (split on non-alphanumeric
     characters) so they don't false-positive inside words like "notes"
     or "truck".
  2. Filename keyword rules (e.g. "invoice" -> Finance/) — same exact-token
     safety for short keywords, substring match for longer ones.
  3. Optional --content flag also greps INSIDE small plaintext files
     (.txt .md .csv .log .json) for keyword matches — off by default
     since it's slower and most keyword cleanup is filename-driven.
  4. Extension rules (broad coverage: images, docs, spreadsheets, code,
     archives, installers, video, audio, fonts, ebooks...) as a fallback
     for anything that didn't match a keyword or region.
  5. Age rule (--archive-age N, default 180 days) for anything STILL
     unmatched that hasn't been touched in N days -> Archive/. Set
     --archive-age 0 to disable this.

Usage:
    python3 downloads_cleanup.py                       # preview only
    python3 downloads_cleanup.py --apply                # preview, confirm, then move
    python3 downloads_cleanup.py --apply --yes           # move, no confirmation prompt
    python3 downloads_cleanup.py --keyword "tax:Finance/Tax"
    python3 downloads_cleanup.py --region "dach:Regions/DACH"
    python3 downloads_cleanup.py --archive-age 90
    python3 downloads_cleanup.py --content
    python3 downloads_cleanup.py --undo                  # revert the last applied run
"""

import argparse
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path

MANIFEST_DIRNAME = ".cleanup_manifests"
CONTENT_EXTENSIONS = {".txt", ".md", ".csv", ".log", ".json"}
CONTENT_READ_LIMIT = 200_000  # bytes — cap so huge files don't slow the scan
SPREADSHEET_EXTENSIONS = {".xlsx", ".xls", ".xlsm", ".csv", ".numbers", ".ods"}
EXACT_MATCH_LENGTH = 4  # keywords this short or shorter must match a whole filename token

# (keywords, destination subfolder) — first match wins, so order matters.
DEFAULT_KEYWORD_RULES = [
    (["invoice", "receipt", "statement", "payslip"], "Finance"),
    (["resume", "cv", "cover letter"], "Documents/Resumes"),
    (["screenshot", "screen shot", "screen recording"], "Screenshots"),
    (["contract", "agreement", "nda"], "Documents/Contracts"),
    (["wallpaper", "background"], "Pictures/Wallpapers"),
]

# Region codes for spreadsheets only (see SPREADSHEET_EXTENSIONS above).
# Add more with --region "code:Regions/CODE" — repeatable.
DEFAULT_REGION_RULES = [
    (["emea"], "Regions/EMEA"),
    (["apac"], "Regions/APAC"),
    (["uk", "gb"], "Regions/UK"),
    (["no", "norway"], "Regions/NO"),
    (["us", "usa"], "Regions/US"),
    (["na"], "Regions/NA"),
    (["latam"], "Regions/LATAM"),
    (["anz"], "Regions/ANZ"),
]

EXTENSION_RULES = {
    # images
    **{ext: "Pictures" for ext in
       (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".tif", ".heic", ".webp", ".svg")},
    # word processing
    **{ext: "Documents/Word" for ext in (".doc", ".docx", ".rtf", ".pages", ".odt")},
    # presentations
    **{ext: "Documents/Presentations" for ext in (".ppt", ".pptx", ".key", ".odp")},
    # spreadsheets (only reached if no region/keyword rule matched first)
    **{ext: "Documents/Spreadsheets" for ext in SPREADSHEET_EXTENSIONS},
    ".pdf": "Documents/PDFs",
    # code / data
    **{ext: "Code" for ext in
       (".py", ".js", ".ts", ".sh", ".json", ".ipynb", ".html", ".css", ".java", ".cpp", ".c", ".rb", ".go")},
    # archives
    **{ext: "Archives/Compressed" for ext in (".zip", ".rar", ".7z", ".tar", ".gz", ".bz2")},
    # installers / disk images
    **{ext: "Installers" for ext in (".dmg", ".pkg", ".exe", ".msi", ".deb", ".appimage", ".iso")},
    # video
    **{ext: "Videos" for ext in (".mp4", ".mov", ".avi", ".mkv", ".wmv", ".flv")},
    # audio
    **{ext: "Audio" for ext in (".mp3", ".wav", ".m4a", ".flac", ".aac")},
    # fonts
    **{ext: "Fonts" for ext in (".ttf", ".otf", ".woff", ".woff2")},
    # ebooks
    **{ext: "Books" for ext in (".epub", ".mobi", ".azw3")},
    ".torrent": "Torrents",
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
    keyword_rules = [parse_keyword_arg(k) for k in args.keyword] if args.keyword else []
    if args.rules:
        with open(args.rules) as f:
            custom = json.load(f)
        keyword_rules += [(r["keywords"], r["folder"]) for r in custom]
    keyword_rules += DEFAULT_KEYWORD_RULES

    region_rules = [parse_keyword_arg(r) for r in args.region] if args.region else []
    region_rules += DEFAULT_REGION_RULES

    return keyword_rules, region_rules


def tokenize(name_lower):
    return set(t for t in re.split(r"[^a-z0-9]+", name_lower) if t)


def keyword_hit(name_lower, tokens, keyword):
    """Short keywords (<=4 chars, e.g. 'no', 'uk', 'apac') must match a
    whole filename token to avoid false positives like 'no' inside
    'notes.xlsx'. Longer keywords use a plain substring check."""
    if len(keyword) <= EXACT_MATCH_LENGTH:
        return keyword in tokens
    return keyword in name_lower


def content_matches(path, keywords):
    try:
        with open(path, "r", errors="ignore") as f:
            text = f.read(CONTENT_READ_LIMIT).lower()
        return next((kw for kw in keywords if kw in text), None)
    except OSError:
        return None


def classify(path, keyword_rules, region_rules, args):
    """Return (destination_folder, reason) or (None, None) if unmatched."""
    name_lower = path.name.lower()
    tokens = tokenize(name_lower)
    ext = path.suffix.lower()

    if ext in SPREADSHEET_EXTENSIONS:
        for keywords, folder in region_rules:
            hit = next((kw for kw in keywords if keyword_hit(name_lower, tokens, kw)), None)
            if hit:
                return folder, f"region matched '{hit}'"

    for keywords, folder in keyword_rules:
        hit = next((kw for kw in keywords if keyword_hit(name_lower, tokens, kw)), None)
        if hit:
            return folder, f"filename matched '{hit}'"

    if args.content and ext in CONTENT_EXTENSIONS:
        for keywords, folder in keyword_rules:
            hit = content_matches(path, keywords)
            if hit:
                return folder, f"file contents matched '{hit}'"

    ext_folder = EXTENSION_RULES.get(ext)
    if ext_folder:
        return ext_folder, f"extension {ext}"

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


def build_plan(entries, keyword_rules, region_rules, args):
    plan = []  # list of (src_path, dest_folder, reason)
    for path in entries:
        folder, reason = classify(path, keyword_rules, region_rules, args)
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
    parser.add_argument("--region", action="append", metavar="code:Folder",
                         help="add a custom region rule for spreadsheets, e.g. --region 'dach:Regions/DACH'. "
                              "Repeatable. Defaults already cover EMEA/APAC/UK/NO/US/NA/LATAM/ANZ.")
    parser.add_argument("--rules", type=Path, help="JSON file with [{'keywords': [...], 'folder': ...}, ...]")
    parser.add_argument("--content", action="store_true",
                         help="also search inside small plaintext files (.txt/.md/.csv/.log/.json)")
    parser.add_argument("--archive-age", type=int, default=180, metavar="DAYS",
                         help="move unmatched files older than DAYS to Archive/ (default: 180, 0 = disabled)")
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

    keyword_rules, region_rules = load_rules(args)
    entries = scan(target_dir, args)
    plan = build_plan(entries, keyword_rules, region_rules, args)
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
