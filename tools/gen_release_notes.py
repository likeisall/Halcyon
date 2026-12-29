#!/usr/bin/env python3
"""Extract structured Chinese release notes from CHANGELOG.md and append download/SHA-256 details.

Standard-library only (Python 3.9+).
Usage:
  python3 tools/gen_release_notes.py --tag v3.1.1 --sums dist/SHA256SUMS.txt --out dist/RELEASE_NOTES.md
  python3 tools/gen_release_notes.py --verify
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

REPO_DEFAULT = "likeisall/Halcyon"
SECTION_RE = re.compile(r"^##\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b.*$", re.MULTILINE)
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def read_cargo_version(root: pathlib.Path) -> str:
    text = (root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
    if not m:
        raise ValueError("Cannot find workspace version in Cargo.toml")
    return m.group(1)


def parse_changelog_sections(changelog_path: pathlib.Path) -> list[tuple[str, str]]:
    text = changelog_path.read_text(encoding="utf-8")
    matches = list(SECTION_RE.finditer(text))
    sections: list[tuple[str, str]] = []
    for idx, m in enumerate(matches):
        ver = m.group(1)
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = text[start:end].strip()
        body = re.sub(r"\n---\s*$", "", body).strip()
        sections.append((ver, body))
    return sections


def parse_sha256sums(sums_path: pathlib.Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for raw in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, label = parts[0].strip(), parts[1].strip().lstrip("*").strip()
        if label.startswith("./"):
            label = label[2:]
        if HEX64_RE.match(digest):
            mapping[label] = digest.lower()
    return mapping


def render_release_notes(
    root: pathlib.Path,
    tag: str,
    repo: str,
    sums_path: pathlib.Path | None,
) -> str:
    version = tag.lstrip("v").strip()
    changelog_path = root / "CHANGELOG.md"
    sections = parse_changelog_sections(changelog_path)
    section_body = ""
    prev_version = ""
    for i, (ver, body) in enumerate(sections):
        if ver == version:
            section_body = body
            if i + 1 < len(sections):
                prev_version = sections[i + 1][0]
            break

    lines: list[str] = [f"## Halcyon v{version}", ""]
    if section_body:
        lines.append(section_body)
        lines.append("")
    else:
        lines.append(f"Halcyon `v{version}` 正式发布。")
        lines.append("")

    setup_name = f"Halcyon-{version}-win-x64-setup.exe"
    portable_name = f"Halcyon-{version}-win-x64-portable.zip"
    linux_name = f"halcyon-{version}-linux-x64.tar.gz"
    winget_name = f"Halcyon-{version}-winget-manifests.zip"

    lines.append("### 下载与安装")
    lines.append(
        f"- **Windows 安装版（推荐）**：下载 `{setup_name}`，无需管理员权限即可安装，后续升级自动保留配置与账号，并无缝接管 Windows 系统服务。"
    )
    lines.append(
        f"- **Windows 便携免安装版**：下载 `{portable_name}`，解压到普通权限固定目录，保持三个文件同目录运行。"
    )
    if tuple(int(x) for x in version.split("-", 1)[0].split(".")[:3]) >= (3, 1, 0):
        lines.append(
            f"- **Scoop（命令行）**：`scoop bucket add halcyon https://github.com/{repo}` 后执行 `scoop install halcyon/halcyon`（升级用 `scoop update halcyon`）。"
        )
        lines.append(
            f"- **Winget 清单**：本版本附带标准 Winget 清单压缩包 `{winget_name}`。"
        )
    lines.append(
        f"- **Linux 无头版**：下载 `{linux_name}`，解压后运行 `./halcyon daemon --headless` 与 CLI。"
    )
    lines.append("")

    if sums_path is not None and sums_path.is_file():
        sums = parse_sha256sums(sums_path)
        shown = [
            name
            for name in (setup_name, portable_name, linux_name)
            if name in sums
        ]
        if shown:
            lines.append("### SHA-256 校验与 SmartScreen 放行")
            lines.append(
                "个人开源发行包未购买商业签名证书；首次运行如遇 SmartScreen 提示，核对下方 SHA-256（或附件 `SHA256SUMS.txt`）一致后点击 **更多信息 → 仍要运行**："
            )
            for name in shown:
                lines.append(f"- `{name}`: `{sums[name]}`")
            lines.append("")

    if prev_version:
        lines.append(
            f"**Full Changelog**: https://github.com/{repo}/compare/v{prev_version}...v{version}"
        )

    return "\n".join(lines).rstrip() + "\n"


def verify_repo(root: pathlib.Path, repo: str) -> None:
    changelog_path = root / "CHANGELOG.md"
    assert changelog_path.is_file(), f"Missing {changelog_path}"
    cargo_ver = read_cargo_version(root)
    sections = parse_changelog_sections(changelog_path)
    versions = [v for v, _ in sections]
    assert cargo_ver in versions, (
        f"CHANGELOG.md is missing an entry for current Cargo.toml version v{cargo_ver} (found: {versions})"
    )
    rendered = render_release_notes(root, f"v{cargo_ver}", repo, None)
    assert f"## Halcyon v{cargo_ver}" in rendered
    assert "### 下载与安装" in rendered
    print(f"[OK] Release notes verified (CHANGELOG.md covers v{cargo_ver}, {len(versions)} releases total)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or verify Halcyon GitHub Release notes")
    parser.add_argument("--tag", default="", help="Release tag (e.g. v3.1.1)")
    parser.add_argument("--sums", default="", help="Optional path to SHA256SUMS.txt")
    parser.add_argument("--repo", default=REPO_DEFAULT, help="GitHub owner/repo")
    parser.add_argument("--out", default="", help="Output markdown path (stdout if omitted)")
    parser.add_argument("--verify", action="store_true", help="Verify CHANGELOG.md covers current Cargo.toml version")
    args = parser.parse_args()

    root = pathlib.Path(__file__).resolve().parent.parent
    if args.verify:
        verify_repo(root, args.repo)
        return 0

    tag = args.tag.strip() or f"v{read_cargo_version(root)}"
    sums_path = pathlib.Path(args.sums) if args.sums else None
    md = render_release_notes(root, tag, args.repo, sums_path)
    if args.out:
        out_p = pathlib.Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
