<#
.SYNOPSIS
  Windows 三端通用护栏套件一键安装器 v3.3（Antigravity / Codex / Claude Code）。
  平台验证状态：Windows 11 全量实机验证（Full real-machine verified on Windows 11）。
  特点：统一 guardrails/ 内核 + 四大薄钩子、强制 python -I -S -X utf8 隔离启动、
  无损原子修改 hooks.json、修复幂等标记防重复追加、唯一备份绝不覆写。
#>
param(
  [switch]$AppendRulesOnly
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Stop"

$KitRoot = $PSScriptRoot
$HooksSrc = Join-Path $KitRoot "hooks"
$CoreSrc = Join-Path $KitRoot "guardrails"
$BinSrc = Join-Path $KitRoot "bin"
$ProbesSrc = Join-Path $KitRoot "probes"
$ScriptsSrc = Join-Path $KitRoot "scripts"
$SkillsSrc = Join-Path $KitRoot "skills"
$RuleTemplate = Join-Path $KitRoot "templates\GLOBAL_RULES.md"
$HomeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath('UserProfile') }
$RunTag = (Get-Date -Format "yyyyMMdd-HHmmss") + "-" + ([Guid]::NewGuid().ToString("N").Substring(0, 6))

Write-Host "=== Agent Guardrails Kit v3.3 (Windows 三端通用安装器 | Windows 11 全量实机验证) ===" -ForegroundColor Cyan

$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
  Write-Warning "未检测到 python 命令，请先安装 Python 3.10+ 并加入 PATH。"
  exit 2
}
& python -I -S -X utf8 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) {
  Write-Warning "检测到 Python 版本低于 3.10，请升级到 Python 3.10+ 后重试。"
  exit 2
}

$RequiredFiles = @(
  $RuleTemplate,
  (Join-Path $CoreSrc "__init__.py"),
  (Join-Path $CoreSrc "protocol.py"),
  (Join-Path $CoreSrc "policy.py"),
  (Join-Path $CoreSrc "cmd_classifier.py"),
  (Join-Path $CoreSrc "path_guard.py"),
  (Join-Path $CoreSrc "db.py"),
  (Join-Path $CoreSrc "ledger.py"),
  (Join-Path $CoreSrc "lease.py"),
  (Join-Path $CoreSrc "lease_cli.py"),
  (Join-Path $CoreSrc "complexity_gate.py"),
  (Join-Path $CoreSrc "sanitizer.py"),
  (Join-Path $CoreSrc "secrets_scanner.py"),
  (Join-Path $CoreSrc "doctor.py"),
  (Join-Path $CoreSrc "snapshot.py"),
  (Join-Path $CoreSrc "explain_cli.py"),
  (Join-Path $HooksSrc "anti_drift_hook.py"),
  (Join-Path $HooksSrc "self_protect_hook.py"),
  (Join-Path $HooksSrc "post_tool_ledger.py"),
  (Join-Path $HooksSrc "stop_verify_gate.py"),
  (Join-Path $HooksSrc "dual_guard_evolve.py"),
  (Join-Path $HooksSrc "dual_guard_rules.json"),
  (Join-Path $HooksSrc "audit_ai_bypasses.py"),
  (Join-Path $BinSrc "guardrails-lease"),
  (Join-Path $BinSrc "guardrails-lease.cmd"),
  (Join-Path $BinSrc "ai-snap"),
  (Join-Path $BinSrc "ai-snap.cmd"),
  (Join-Path $BinSrc "guardrails-explain"),
  (Join-Path $BinSrc "guardrails-explain.cmd"),
  (Join-Path $ProbesSrc "probe_hosts.py"),
  (Join-Path $SkillsSrc "deep-research\SKILL.md")
)
foreach ($req in $RequiredFiles) {
  if (-not (Test-Path -LiteralPath $req)) {
    throw "缺少必需源文件: $req"
  }
}

function Backup-Unique([string]$path) {
  if (Test-Path -LiteralPath $path) {
    $bak = "$path.bak-$RunTag"
    Copy-Item -LiteralPath $path -Destination $bak -ErrorAction Stop
    Write-Host "  [已备份] $bak" -ForegroundColor DarkGray
  }
}

function Copy-KitCore([string]$targetDir) {
  New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
  $coreDst = Join-Path $targetDir "guardrails"
  $binDst = Join-Path $targetDir "bin"
  $probesDst = Join-Path $targetDir "probes"
  New-Item -ItemType Directory -Force -Path $coreDst, $binDst, $probesDst | Out-Null
  foreach ($f in (Get-ChildItem -LiteralPath $CoreSrc -Filter "*.py" -File)) {
    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $coreDst $f.Name) -Force
  }
  foreach ($h in @("anti_drift_hook.py", "self_protect_hook.py", "post_tool_ledger.py", "stop_verify_gate.py", "dual_guard_evolve.py", "audit_ai_bypasses.py")) {
    Copy-Item -LiteralPath (Join-Path $HooksSrc $h) -Destination (Join-Path $targetDir $h) -Force
  }
  $rulesDst = Join-Path $targetDir "dual_guard_rules.json"
  if (-not (Test-Path -LiteralPath $rulesDst)) {
    Copy-Item -LiteralPath (Join-Path $HooksSrc "dual_guard_rules.json") -Destination $rulesDst -Force
  }
  foreach ($b in @("guardrails-lease", "guardrails-lease.cmd", "ai-snap", "ai-snap.cmd", "guardrails-explain", "guardrails-explain.cmd")) {
    Copy-Item -LiteralPath (Join-Path $BinSrc $b) -Destination (Join-Path $binDst $b) -Force
  }
  Copy-Item -LiteralPath (Join-Path $ProbesSrc "probe_hosts.py") -Destination (Join-Path $probesDst "probe_hosts.py") -Force
  $blindSrc = Join-Path $ScriptsSrc "blind-review.py"
  if (Test-Path -LiteralPath $blindSrc) {
    Copy-Item -LiteralPath $blindSrc -Destination (Join-Path $targetDir "blind-review.py") -Force
  }
}

function Merge-GlobalRule([string]$targetFile) {
  $tplText = [System.IO.File]::ReadAllText($RuleTemplate, [System.Text.UTF8Encoding]::new($false, $true))
  $startMarker = "<!-- AGENT-GUARDRAILS-KIT:GLOBAL-RULES:START -->"
  $endMarker = "<!-- AGENT-GUARDRAILS-KIT:GLOBAL-RULES:END -->"
  $legacyMarker = "## 5. 社区最新高星铁律与 Prompt/Skill 深度跨构查杀"
  $v33Marker = "## 6. 社区最新高星铁律、先广后深调研与跨构闭环"
  $wrapped = "$startMarker`r`n" + $tplText.Trim() + "`r`n$endMarker`r`n"
  $parent = Split-Path -Parent $targetFile
  New-Item -ItemType Directory -Force -Path $parent | Out-Null

  if (-not (Test-Path -LiteralPath $targetFile)) {
    [System.IO.File]::WriteAllText($targetFile, $wrapped, [System.Text.UTF8Encoding]::new($false))
    Write-Host "  [新建规则] $targetFile" -ForegroundColor Green
    return
  }

  try {
    $existing = [System.IO.File]::ReadAllText($targetFile, [System.Text.UTF8Encoding]::new($false, $true))
  } catch {
    Write-Warning "  [跳过] $targetFile 不是有效 UTF-8 编码，已保留原文件不动。"
    return
  }

  if ($existing.Contains($startMarker) -or $existing.Contains($legacyMarker) -or $existing.Contains($v33Marker)) {
    Write-Host "  [跳过] $targetFile 已包含本套全局铁律（幂等跳过）" -ForegroundColor Yellow
    return
  }

  Backup-Unique $targetFile
  $merged = $existing.TrimEnd() + "`r`n`r`n---`r`n`r`n" + $wrapped
  $tmp = "$targetFile.tmp-$RunTag"
  [System.IO.File]::WriteAllText($tmp, $merged, [System.Text.UTF8Encoding]::new($false))
  Move-Item -LiteralPath $tmp -Destination $targetFile -Force
  Write-Host "  [已追加规则] $targetFile（保留了你原有的全部内容）" -ForegroundColor Green
}

# 1. Antigravity
$agyCfg = Join-Path $HomeDir ".gemini\config"
if (Test-Path -LiteralPath $agyCfg) {
  Write-Host "`n[1/3] 检测到 Antigravity ($agyCfg)" -ForegroundColor Cyan
  $agyKitDir = Join-Path $agyCfg "hooks\guardrails-kit"

  if (-not $AppendRulesOnly) {
    $pyReparseCheck = @'
import sys
sys.path.insert(0, sys.argv[1])
from guardrails.path_guard import assert_no_reparse_point_ancestry
try:
    assert_no_reparse_point_ancestry(sys.argv[2], allow_missing_leaf=True)
except Exception as exc:
    print(exc)
    raise SystemExit(2)
'@
    $reparseOut = ($pyReparseCheck | & python -I -S -X utf8 - $KitRoot $agyKitDir) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      Write-Warning "检测到 Antigravity 钩子安装路径包含符号链接 / Windows Junction / 重解析点，已中止写入 hooks.json 以防止 AI 工具调用被 [UNTRUSTED_HOOK_ROOT] 锁死！"
      Write-Warning "  目标路径: $agyKitDir"
      if ($reparseOut) { Write-Warning "  检测详情: $reparseOut" }
      Write-Warning "  修复方式: 请移除 ~/.gemini/config/hooks 路径祖先上的符号链接或 Junction 后安装到真实物理目录，或改用 -AppendRulesOnly 仅合并全局规则。"
      exit 2
    }

    $hooksJsonPath = Join-Path $agyCfg "hooks.json"
    if (Test-Path -LiteralPath $hooksJsonPath) {
      & python -I -S -X utf8 -c "import json,sys; d=json.loads(open(sys.argv[1],encoding='utf-8-sig').read()); assert isinstance(d,dict)" $hooksJsonPath
      if ($LASTEXITCODE -ne 0) { throw "现有 hooks.json 不是合法 JSON 对象，已中止安装。" }
    }
    Backup-Unique $hooksJsonPath
    Copy-KitCore $agyKitDir

    $pyMerge = @'
import json, os, sys, tempfile
from pathlib import Path

hooks_path = Path(sys.argv[1])
kit_dir = Path(sys.argv[2])
key = "agent-guardrails-kit"

data = json.loads(hooks_path.read_text(encoding="utf-8-sig")) if hooks_path.is_file() else {}
if not isinstance(data, dict):
    raise ValueError("hooks.json root must be an object")

data[key] = {
    "enabled": True,
    "PreInvocation": [
        {"type": "command", "command": f'python -I -S -X utf8 "{kit_dir / "anti_drift_hook.py"}" --host antigravity', "timeout": 5}
    ],
    "PreToolUse": [
        {
            "matcher": "*",
            "hooks": [
                {"type": "command", "command": f'python -I -S -X utf8 "{kit_dir / "self_protect_hook.py"}" --host antigravity', "timeout": 5}
            ]
        }
    ],
    "PostToolUse": [
        {
            "matcher": "*",
            "hooks": [
                {"type": "command", "command": f'python -I -S -X utf8 "{kit_dir / "post_tool_ledger.py"}" --host antigravity', "timeout": 5}
            ]
        }
    ],
    "Stop": [
        {"type": "command", "command": f'python -I -S -X utf8 "{kit_dir / "stop_verify_gate.py"}" --host antigravity', "timeout": 10}
    ]
}

hooks_path.parent.mkdir(parents=True, exist_ok=True)
fd, tmp_name = tempfile.mkstemp(dir=str(hooks_path.parent), suffix=".tmp")
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp_name, hooks_path)
finally:
    if os.path.exists(tmp_name):
        os.unlink(tmp_name)
print("OK")
'@
    $pyMerge | & python -I -S -X utf8 - $hooksJsonPath $agyKitDir
    if ($LASTEXITCODE -ne 0) { throw "无损写入 hooks.json 失败，原文件已保留备份。" }
    Write-Host "  [已启用钩子] $hooksJsonPath (独立键: agent-guardrails-kit, 全量 -I -S -X utf8 隔离)" -ForegroundColor Green
  }

  Merge-GlobalRule (Join-Path $agyCfg "AGENTS.md")
} else {
  Write-Host "`n[1/3] 未检测到 Antigravity，跳过" -ForegroundColor DarkGray
}

# 2. Codex
$codexDir = if ($env:CODEX_HOME -and $env:CODEX_HOME.Trim()) { $env:CODEX_HOME.Trim() } else { Join-Path $HomeDir ".codex" }
if (Test-Path -LiteralPath $codexDir) {
  Write-Host "`n[2/3] 检测到 Codex ($codexDir)" -ForegroundColor Cyan
  $codexKitDir = Join-Path $codexDir "hooks\guardrails-kit"
  if (-not $AppendRulesOnly) {
    Copy-KitCore $codexKitDir
    Write-Host "  [已安装 Codex 全套钩子与内核] $codexKitDir" -ForegroundColor Green
  }
  Merge-GlobalRule (Join-Path $codexDir "AGENTS.md")
} else {
  Write-Host "`n[2/3] 未检测到 Codex，跳过" -ForegroundColor DarkGray
}

# 3. Claude Code
$claudeDir = Join-Path $HomeDir ".claude"
if (Test-Path -LiteralPath $claudeDir) {
  Write-Host "`n[3/3] 检测到 Claude Code ($claudeDir)" -ForegroundColor Cyan
  $claudeKitDir = Join-Path $claudeDir "hooks\guardrails-kit"
  if (-not $AppendRulesOnly) {
    Copy-KitCore $claudeKitDir
    Write-Host "  [已安装 Claude Code 全套钩子与内核] $claudeKitDir" -ForegroundColor Green
  }
  Merge-GlobalRule (Join-Path $claudeDir "CLAUDE.md")
} else {
  Write-Host "`n[3/3] 未检测到 Claude Code，跳过" -ForegroundColor DarkGray
}

# 4. Global skills (clean-handoff & deep-research)
if (-not $AppendRulesOnly) {
  foreach ($skillName in @("clean-handoff", "deep-research")) {
    $skillSrc = Join-Path $SkillsSrc "$skillName\SKILL.md"
    if (Test-Path -LiteralPath $skillSrc) {
      $skillDir = Join-Path $HomeDir ".agents\skills\$skillName"
      $skillDst = Join-Path $skillDir "SKILL.md"
      New-Item -ItemType Directory -Force -Path $skillDir | Out-Null
      Backup-Unique $skillDst
      Copy-Item -LiteralPath $skillSrc -Destination $skillDst -Force
      Write-Host "`n[附加技能] 已安装全局技能 $skillName -> $skillDst" -ForegroundColor Green
    }
  }
}

Write-Host "`n安装完成！所有钩子统一采用 python -I -S -X utf8 隔离启动。" -ForegroundColor Green
