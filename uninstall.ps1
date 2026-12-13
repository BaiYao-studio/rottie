<#
.SYNOPSIS
  无损卸载 Agent Guardrails Kit（Antigravity / Codex / Claude Code 三端完整清理）。
  默认移除：Antigravity hooks.json 中的 agent-guardrails-kit 键注册 + 三端 hooks/guardrails-kit 部署目录。
  可选 -RemoveSkills：一并移除 ~/.agents/skills/{clean-handoff,deep-research}/SKILL.md（空目录自动清理）。
  默认保留：用户可编辑的 AGENTS.md / CLAUDE.md、$CODEX_HOME/hooks.json 与 ~/.claude/settings.json 手动接线条目，以及全局技能（未传 -RemoveSkills 时）。
#>
param(
  [switch]$RemoveSkills
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Stop"

$HomeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath('UserProfile') }
$CodexDir = if ($env:CODEX_HOME -and $env:CODEX_HOME.Trim()) { $env:CODEX_HOME.Trim() } else { Join-Path $HomeDir ".codex" }

$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
  Write-Error "未检测到 python 命令，请先安装 Python 3.10+ 并加入 PATH。"
  exit 2
}

$removeSkillsFlag = if ($RemoveSkills) { "1" } else { "0" }

$pyUninstall = @'
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

home_dir = Path(sys.argv[1]).expanduser()
codex_dir = Path(sys.argv[2]).expanduser()
remove_skills = sys.argv[3] == "1"
key = "agent-guardrails-kit"

removed: list[str] = []
skipped: list[str] = []


def is_symlink_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_attr)


def tree_has_symlink_or_reparse(root_dir: Path) -> bool:
    stack = [root_dir]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    ep = Path(entry.path)
                    if is_symlink_or_reparse(ep):
                        return True
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        return True
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(ep)
        except OSError:
            return True
    return False


# 1. Atomically unregister agent-guardrails-kit from Antigravity hooks.json
raw_hooks = home_dir / ".gemini" / "config" / "hooks.json"
hooks_path = raw_hooks.resolve() if raw_hooks.is_symlink() else raw_hooks
if hooks_path.is_file():
    try:
        data = json.loads(hooks_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        print(f"ERROR: Failed to parse {raw_hooks}: {exc}", file=sys.stderr)
        raise SystemExit(2)
    if not isinstance(data, dict):
        print(f"ERROR: {raw_hooks} root must be a JSON object", file=sys.stderr)
        raise SystemExit(2)
    if key in data:
        del data[key]
        fd, tmp_name = tempfile.mkstemp(dir=str(hooks_path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.write("\n")
            os.replace(tmp_name, hooks_path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        removed.append(f"Antigravity hooks.json registration ({key}) in {raw_hooks}")
    else:
        skipped.append(f"{key} not registered in {raw_hooks}")
else:
    skipped.append(f"{raw_hooks} does not exist")

# 2. Safely remove all 3 kit-owned hooks/guardrails-kit deployment directories
kit_targets = [
    ("Antigravity", home_dir / ".gemini" / "config" / "hooks" / "guardrails-kit"),
    ("Codex", codex_dir / "hooks" / "guardrails-kit"),
    ("Claude Code", home_dir / ".claude" / "hooks" / "guardrails-kit"),
]
seen_dirs: set[str] = set()
for label, target_dir in kit_targets:
    norm_key = os.path.normcase(os.path.abspath(str(target_dir)))
    if norm_key in seen_dirs:
        continue
    seen_dirs.add(norm_key)
    if not os.path.lexists(target_dir):
        continue
    if target_dir.name != "guardrails-kit" or target_dir.parent.name != "hooks":
        skipped.append(f"{label} kit dir (unexpected path): {target_dir}")
        continue
    if is_symlink_or_reparse(target_dir) or is_symlink_or_reparse(target_dir.parent):
        skipped.append(f"{label} kit dir (symlink/reparse point skipped): {target_dir}")
        continue
    try:
        st = os.lstat(target_dir)
    except OSError as exc:
        skipped.append(f"{label} kit dir (stat failed: {exc}): {target_dir}")
        continue
    if not stat.S_ISDIR(st.st_mode):
        skipped.append(f"{label} kit dir (not a directory): {target_dir}")
        continue
    if tree_has_symlink_or_reparse(target_dir):
        skipped.append(f"{label} kit dir (nested symlink/reparse point skipped): {target_dir}")
        continue
    shutil.rmtree(target_dir)
    removed.append(f"{label} kit directory: {target_dir}")

# 3. Optional global skills purge
if remove_skills:
    for skill_name in ("clean-handoff", "deep-research"):
        skill_dir = home_dir / ".agents" / "skills" / skill_name
        skill_md = skill_dir / "SKILL.md"
        if not os.path.lexists(skill_md):
            continue
        if (
            is_symlink_or_reparse(skill_md)
            or is_symlink_or_reparse(skill_dir)
            or is_symlink_or_reparse(skill_dir.parent)
        ):
            skipped.append(f"Skill {skill_name} (symlink/reparse point skipped): {skill_md}")
            continue
        try:
            st = os.lstat(skill_md)
        except OSError as exc:
            skipped.append(f"Skill {skill_name} (stat failed: {exc}): {skill_md}")
            continue
        if not stat.S_ISREG(st.st_mode):
            skipped.append(f"Skill {skill_name} (not a regular file): {skill_md}")
            continue
        skill_md.unlink()
        try:
            skill_dir.rmdir()
        except OSError:
            pass
        removed.append(f"Global skill: {skill_md}")

# 4. Crisp summary separating Removed vs Preserved
print("=== Agent Guardrails Kit Uninstall Summary ===")
print("Removed:")
if removed:
    for item in removed:
        print(f"  - {item}")
else:
    print("  - (nothing to remove)")

if skipped:
    print("Skipped:")
    for item in skipped:
        print(f"  - {item}")

print("Preserved (manual review if you want full removal):")
print(f"  - User-editable rule files: {home_dir / '.gemini' / 'config' / 'AGENTS.md'}, {codex_dir / 'AGENTS.md'}, {home_dir / '.claude' / 'CLAUDE.md'}")
print(f"  - Manual hook entries (if configured): {codex_dir / 'hooks.json'}, {home_dir / '.claude' / 'settings.json'}")
if not remove_skills:
    print(f"  - Global skills (pass -RemoveSkills to purge): {home_dir / '.agents' / 'skills' / 'clean-handoff' / 'SKILL.md'}, {home_dir / '.agents' / 'skills' / 'deep-research' / 'SKILL.md'}")
'@

$pyUninstall | & python -I -S -X utf8 - $HomeDir $CodexDir $removeSkillsFlag
if ($LASTEXITCODE -ne 0) {
  Write-Error "卸载失败（退出码 $LASTEXITCODE），请检查错误信息。"
  exit $LASTEXITCODE
}
