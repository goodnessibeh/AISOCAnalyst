#!/usr/bin/env python3
"""Validate the agent against Microsoft 365 Copilot Agent Builder limits and build skill zips.

Usage:
    python3 tools/build_skills.py            # validate + build dist/<skill>.zip
    python3 tools/build_skills.py --check    # validate only

Each skill folder holds one <NAME>-SKILL.md source file (repo naming convention).
Agent Builder requires a file named exactly SKILL.md at the root of the zip, so the
build renames it. Limits enforced (Microsoft Learn, "Skills in declarative agents",
"Add skills to your declarative agent in Agent Builder", "Build agents in Agent Builder"):
  - max 8 skills per agent
  - SKILL.md: YAML front matter with name + description; instructions < 20,000 chars
  - name: 1-64 chars, lowercase alphanumerics and single hyphens, matches folder name
  - description: 1-1,024 chars
  - max 350 files across all skills; max directory depth 3; zip <= 50 MB; file <= 25 MB
  - supported file types only
  - agent instructions <= 8,000 chars; agent name <= 30; agent description <= 1,000
"""
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
DIST = ROOT / "dist"
AGENT_INSTRUCTIONS = ROOT / "agent" / "instructions.md"
AGENT_PROFILE = ROOT / "agent" / "agent-profile.md"

MAX_SKILLS = 8
MAX_SKILL_CHARS = 20_000
MAX_DESC = 1_024
MAX_FILES_TOTAL = 350
MAX_DEPTH = 3
MAX_ZIP_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_INSTRUCTIONS = 8_000
MAX_AGENT_NAME = 30
MAX_AGENT_DESC = 1_000
NAME_RX = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ALLOWED_EXT = {
    ".json", ".xml", ".yaml", ".yml", ".ini", ".config", ".utf8", ".docx", ".doc", ".docm", ".pdf",
    ".txt", ".rtf", ".md", ".ppt", ".pptx", ".ppsm", ".xlsx", ".xls", ".xlsm", ".csv", ".tsv",
    ".html", ".htm", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".log",
    ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".sh", ".bash",
}
IGNORE = {"__pycache__", ".DS_Store"}


def parse_front_matter(text: str):
    m = re.match(r"^---\n(.*?)\n---\n", text, flags=re.S)
    if not m:
        return None, text
    fm = {}
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fm[k.strip()] = v.strip()
    return fm, text[m.end():]


def skill_files(folder: Path):
    for p in sorted(folder.rglob("*")):
        if p.is_file() and not any(part in IGNORE for part in p.parts):
            yield p


def section(text: str, heading: str) -> str:
    m = re.search(rf"## {re.escape(heading)}.*?\n```\n(.*?)\n```", text, flags=re.S)
    return m.group(1).strip() if m else ""


def main() -> int:
    check_only = "--check" in sys.argv
    errors, report = [], []

    # Agent-level checks
    instr = AGENT_INSTRUCTIONS.read_text(encoding="utf-8")
    report.append(f"agent/instructions.md: {len(instr):,} / {MAX_INSTRUCTIONS:,} chars")
    if len(instr) > MAX_INSTRUCTIONS:
        errors.append("agent instructions exceed 8,000 characters")
    profile = AGENT_PROFILE.read_text(encoding="utf-8")
    name, desc = section(profile, "Name"), section(profile, "Description")
    report.append(f"agent name: {len(name)} / {MAX_AGENT_NAME} chars; description: {len(desc)} / {MAX_AGENT_DESC} chars")
    if not name or len(name) > MAX_AGENT_NAME:
        errors.append("agent name missing or > 30 chars")
    if not desc or len(desc) > MAX_AGENT_DESC:
        errors.append("agent description missing or > 1,000 chars")

    folders = sorted(p for p in SKILLS.iterdir() if p.is_dir())
    report.append(f"skills: {len(folders)} / {MAX_SKILLS}")
    if len(folders) > MAX_SKILLS:
        errors.append(f"{len(folders)} skills exceeds the {MAX_SKILLS}-skill limit")

    referenced_skills = set(re.findall(r"^- ([a-z0-9-]+):", instr, flags=re.M))
    missing = referenced_skills - {f.name for f in folders}
    if missing:
        errors.append(f"instructions reference skills that don't exist: {sorted(missing)}")
    unreferenced = {f.name for f in folders} - referenced_skills
    if unreferenced:
        errors.append(f"skills not listed in instructions: {sorted(unreferenced)}")

    total_files = 0
    builds = []
    for folder in folders:
        src = list(folder.glob("*-SKILL.md"))
        if len(src) != 1:
            errors.append(f"{folder.name}: expected exactly one <NAME>-SKILL.md, found {len(src)}")
            continue
        src = src[0]
        text = src.read_text(encoding="utf-8")
        fm, body = parse_front_matter(text)
        if fm is None:
            errors.append(f"{folder.name}: missing YAML front matter")
            continue
        sname, sdesc = fm.get("name", ""), fm.get("description", "")
        if not NAME_RX.match(sname) or not (1 <= len(sname) <= 64):
            errors.append(f"{folder.name}: invalid name '{sname}'")
        if sname != folder.name:
            errors.append(f"{folder.name}: front-matter name '{sname}' must match folder name")
        if not (1 <= len(sdesc) <= MAX_DESC):
            errors.append(f"{folder.name}: description length {len(sdesc)} not in 1..{MAX_DESC}")
        if len(text) >= MAX_SKILL_CHARS:
            errors.append(f"{folder.name}: {src.name} is {len(text):,} chars (must be < {MAX_SKILL_CHARS:,})")

        files = list(skill_files(folder))
        total_files += len(files)
        for f in files:
            rel = f.relative_to(folder)
            if f.suffix.lower() not in ALLOWED_EXT:
                errors.append(f"{folder.name}: unsupported file type {rel}")
            if len(rel.parts) > MAX_DEPTH:
                errors.append(f"{folder.name}: {rel} deeper than {MAX_DEPTH} levels")
            if f.stat().st_size > MAX_FILE_BYTES:
                errors.append(f"{folder.name}: {rel} larger than 25 MB")
        # Every references/ or scripts/ path mentioned in the skill must exist.
        for ref in set(re.findall(r"`((?:references|scripts)/[^`\s]+)`", text)):
            if not (folder / ref).exists():
                errors.append(f"{folder.name}: references missing file {ref}")
        report.append(f"  {folder.name:36} {src.name:36} {len(text):>6,} chars | desc {len(sdesc):>4} | files {len(files)}")
        builds.append((folder, src, files))

    report.append(f"total files across skills: {total_files} / {MAX_FILES_TOTAL}")
    if total_files > MAX_FILES_TOTAL:
        errors.append("more than 350 files across all skills")

    print("\n".join(report))
    if errors:
        print("\nVALIDATION FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("\nValidation passed.")
    if check_only:
        return 0

    DIST.mkdir(exist_ok=True)
    current = {f"{folder.name}.zip" for folder, _, _ in builds}
    for stale in DIST.glob("*.zip"):
        if stale.name not in current:
            stale.unlink()
            print(f"removed stale dist/{stale.name}")
    for folder, src, files in builds:
        out = DIST / f"{folder.name}.zip"
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for f in files:
                arc = "SKILL.md" if f == src else f.relative_to(folder).as_posix()
                zf.write(f, arc)
        size = out.stat().st_size
        if size > MAX_ZIP_BYTES:
            print(f"ERROR: {out.name} is larger than 50 MB")
            return 1
        print(f"built dist/{out.name} ({size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
