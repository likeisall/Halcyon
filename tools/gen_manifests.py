#!/usr/bin/env python3
"""Generate and validate Scoop & Winget package manifests for Halcyon releases.

Standard-library only (Python 3.9+).
Usage:
  python3 tools/gen_manifests.py --version 3.1.0 --sums dist/SHA256SUMS.txt \
      --out-scoop bucket/halcyon.json --out-winget dist/winget
  python3 tools/gen_manifests.py --verify
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import sys
import tempfile

REPO_DEFAULT = "likeisall/Halcyon"
WINGET_ID = "likeisall.Halcyon"
WINGET_SCHEMA_VER = "1.9.0"
INNO_PRODUCT_CODE = "{B4E7C1A2-8D9F-4E3B-A6C5-1F2E3D4C5B6A}_is1"
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


def read_cargo_version(root: pathlib.Path) -> str:
    text = (root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
    if not m:
        raise ValueError("Cannot find workspace version in Cargo.toml")
    return m.group(1)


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


def build_scoop_manifest(version: str, portable_sha256: str, repo: str) -> dict:
    if not SEMVER_RE.match(version):
        raise ValueError(f"Invalid version: {version!r}")
    if not HEX64_RE.match(portable_sha256):
        raise ValueError(f"Invalid portable SHA256: {portable_sha256!r}")
    base_url = f"https://github.com/{repo}"
    zip_name = f"Halcyon-{version}-win-x64-portable.zip"
    stop_own_proc = (
        "$r = (Split-Path $dir -Parent).TrimEnd('\\') + '\\'; "
        "Get-Process -Name Halcyon -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Path -and $_.Path.StartsWith($r, [System.StringComparison]::OrdinalIgnoreCase) } | "
        "Stop-Process -Force -ErrorAction SilentlyContinue"
    )
    return {
        "version": version,
        "description": "Lightweight Rust campus network auto-login daemon & WebView2 client (Dr.COM / Huawei ePortal)",
        "homepage": base_url,
        "license": "MIT",
        "architecture": {
            "64bit": {
                "url": f"{base_url}/releases/download/v{version}/{zip_name}",
                "hash": portable_sha256.lower(),
            }
        },
        "bin": [["Halcyon.com", "halcyon"]],
        "shortcuts": [["Halcyon.exe", "Halcyon"]],
        "persist": "data",
        "pre_install": [stop_own_proc],
        "pre_uninstall": [stop_own_proc],
        "checkver": {"github": base_url},
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": f"{base_url}/releases/download/v$version/Halcyon-$version-win-x64-portable.zip"
                }
            },
            "hash": {"url": "$baseurl/SHA256SUMS.txt"},
        },
    }


def build_winget_manifests(
    version: str,
    setup_sha256: str,
    repo: str,
    release_date: str,
) -> dict[str, str]:
    if not SEMVER_RE.match(version):
        raise ValueError(f"Invalid version: {version!r}")
    if not HEX64_RE.match(setup_sha256):
        raise ValueError(f"Invalid setup SHA256: {setup_sha256!r}")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", release_date):
        raise ValueError(f"Invalid release date (expected YYYY-MM-DD): {release_date!r}")

    base_url = f"https://github.com/{repo}"
    setup_url = f"{base_url}/releases/download/v{version}/Halcyon-{version}-win-x64-setup.exe"
    release_notes_url = f"{base_url}/releases/tag/v{version}"
    sha_upper = setup_sha256.upper()

    version_yaml = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.{WINGET_SCHEMA_VER}.schema.json\n"
        "\n"
        f"PackageIdentifier: {WINGET_ID}\n"
        f"PackageVersion: {version}\n"
        "DefaultLocale: en-US\n"
        "ManifestType: version\n"
        f"ManifestVersion: {WINGET_SCHEMA_VER}\n"
    )

    installer_yaml = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.{WINGET_SCHEMA_VER}.schema.json\n"
        "\n"
        f"PackageIdentifier: {WINGET_ID}\n"
        f"PackageVersion: {version}\n"
        "Platform:\n"
        "- Windows.Desktop\n"
        "MinimumOSVersion: 10.0.17763.0\n"
        "InstallerType: inno\n"
        "Scope: user\n"
        "InstallModes:\n"
        "- interactive\n"
        "- silent\n"
        "- silentWithProgress\n"
        "UpgradeBehavior: install\n"
        f"ProductCode: '{INNO_PRODUCT_CODE}'\n"
        f"ReleaseDate: {release_date}\n"
        "AppsAndFeaturesEntries:\n"
        "- DisplayName: Halcyon\n"
        "  Publisher: likeisall\n"
        f"  DisplayVersion: {version}\n"
        f"  ProductCode: '{INNO_PRODUCT_CODE}'\n"
        "  InstallerType: inno\n"
        "Installers:\n"
        "- Architecture: x64\n"
        f"  InstallerUrl: {setup_url}\n"
        f"  InstallerSha256: {sha_upper}\n"
        "ManifestType: installer\n"
        f"ManifestVersion: {WINGET_SCHEMA_VER}\n"
    )

    locale_en = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.{WINGET_SCHEMA_VER}.schema.json\n"
        "\n"
        f"PackageIdentifier: {WINGET_ID}\n"
        f"PackageVersion: {version}\n"
        "PackageLocale: en-US\n"
        "Publisher: likeisall\n"
        f"PublisherUrl: {base_url}\n"
        f"PublisherSupportUrl: {base_url}/issues\n"
        "Author: likeisall\n"
        "PackageName: Halcyon\n"
        f"PackageUrl: {base_url}\n"
        "License: MIT\n"
        f"LicenseUrl: {base_url}/blob/HEAD/LICENSE\n"
        "ShortDescription: Lightweight campus network auto-login daemon and WebView2 client.\n"
        "Description: >-\n"
        "  Halcyon is an ultra-lightweight Rust campus network auto-login and reconnect daemon\n"
        "  with a detached WebView2 UI. It supports Dr.COM and Huawei ePortal variants, multi-account\n"
        "  failover, network profiles, quiet hours, and self-service balance/device management.\n"
        "Moniker: halcyon\n"
        "Tags:\n"
        "- campus-network\n"
        "- drcom\n"
        "- eportal\n"
        "- auto-login\n"
        "- rust\n"
        f"ReleaseNotesUrl: {release_notes_url}\n"
        "ManifestType: defaultLocale\n"
        f"ManifestVersion: {WINGET_SCHEMA_VER}\n"
    )

    locale_zh = (
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.locale.{WINGET_SCHEMA_VER}.schema.json\n"
        "\n"
        f"PackageIdentifier: {WINGET_ID}\n"
        f"PackageVersion: {version}\n"
        "PackageLocale: zh-CN\n"
        "Publisher: likeisall\n"
        f"PublisherUrl: {base_url}\n"
        f"PublisherSupportUrl: {base_url}/issues\n"
        "PackageName: Halcyon\n"
        f"PackageUrl: {base_url}\n"
        "License: MIT\n"
        "ShortDescription: 极轻常驻的校园网自动登录与断网自愈守护客户端。\n"
        "Description: >-\n"
        "  Halcyon 是一款基于纯 Rust 与进程分离 WebView2 构建的轻量级校园网自动认证与断网自愈客户端，\n"
        "  支持 Dr.COM 与华为 ePortal 多种高校协议、多账号故障转移、多网络情境自适应、定时免打扰与自助服务管理。\n"
        f"ReleaseNotesUrl: {release_notes_url}\n"
        "ManifestType: locale\n"
        f"ManifestVersion: {WINGET_SCHEMA_VER}\n"
    )

    return {
        f"{WINGET_ID}.yaml": version_yaml,
        f"{WINGET_ID}.installer.yaml": installer_yaml,
        f"{WINGET_ID}.locale.en-US.yaml": locale_en,
        f"{WINGET_ID}.locale.zh-CN.yaml": locale_zh,
    }


def write_manifests(
    version: str,
    sums_path: pathlib.Path,
    repo: str,
    out_scoop: pathlib.Path | None,
    out_winget: pathlib.Path | None,
    release_date: str,
) -> None:
    sums = parse_sha256sums(sums_path)
    setup_name = f"Halcyon-{version}-win-x64-setup.exe"
    portable_name = f"Halcyon-{version}-win-x64-portable.zip"

    if out_scoop is not None:
        if portable_name not in sums:
            raise ValueError(f"Missing {portable_name} in {sums_path}")
        scoop_doc = build_scoop_manifest(version, sums[portable_name], repo)
        out_scoop.parent.mkdir(parents=True, exist_ok=True)
        out_scoop.write_text(
            json.dumps(scoop_doc, indent=4, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    if out_winget is not None:
        if setup_name not in sums:
            raise ValueError(f"Missing {setup_name} in {sums_path}")
        files = build_winget_manifests(version, sums[setup_name], repo, release_date)
        out_winget.mkdir(parents=True, exist_ok=True)
        for fname, content in files.items():
            (out_winget / fname).write_text(content, encoding="utf-8", newline="\n")


def verify_repo(root: pathlib.Path, repo: str) -> None:
    scoop_path = root / "bucket" / "halcyon.json"
    assert scoop_path.is_file(), f"Missing Scoop manifest: {scoop_path}"
    doc = json.loads(scoop_path.read_text(encoding="utf-8"))

    ver = doc.get("version", "")
    assert SEMVER_RE.match(ver), f"Invalid Scoop version: {ver!r}"
    assert doc.get("homepage") == f"https://github.com/{repo}", "Unexpected Scoop homepage"
    assert doc.get("license") == "MIT", "Unexpected Scoop license"
    arch64 = doc.get("architecture", {}).get("64bit", {})
    url = arch64.get("url", "")
    h = arch64.get("hash", "")
    expected_url = f"https://github.com/{repo}/releases/download/v{ver}/Halcyon-{ver}-win-x64-portable.zip"
    assert url == expected_url, f"Scoop URL mismatch: {url!r} != {expected_url!r}"
    assert HEX64_RE.match(h), f"Scoop hash must be 64-char hex, got: {h!r}"
    assert doc.get("bin") == [["Halcyon.com", "halcyon"]], "Scoop bin must expose Halcyon.com -> halcyon"
    assert doc.get("persist") == "data", "Scoop persist must be 'data' directory junction"
    for hook_name in ("pre_install", "pre_uninstall"):
        hook_cmds = doc.get(hook_name, [])
        assert isinstance(hook_cmds, list) and hook_cmds, f"Scoop {hook_name} must be non-empty list"
        joined = "\n".join(hook_cmds)
        assert "$appdir" not in joined, f"Scoop {hook_name} must not reference undefined $appdir"
        assert "$dir" in joined, f"Scoop {hook_name} must scope process stop to $dir"
    auto = doc.get("autoupdate", {})
    assert auto.get("hash", {}).get("url") == "$baseurl/SHA256SUMS.txt", "Scoop autoupdate must use SHA256SUMS.txt"

    # Dry-run Winget + Scoop generation against a synthetic SHA256SUMS.txt
    cargo_ver = read_cargo_version(root)
    fake_setup = "a" * 64
    fake_zip = "b" * 64
    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)
        sums_file = td_path / "SHA256SUMS.txt"
        sums_file.write_text(
            f"{fake_setup}  Halcyon-{cargo_ver}-win-x64-setup.exe\n"
            f"{fake_zip}  Halcyon-{cargo_ver}-win-x64-portable.zip\n",
            encoding="utf-8",
            newline="\n",
        )
        winget_dir = td_path / "winget"
        scoop_tmp = td_path / "halcyon.json"
        write_manifests(cargo_ver, sums_file, repo, scoop_tmp, winget_dir, "2026-12-29")
        expected_winget = {
            f"{WINGET_ID}.yaml",
            f"{WINGET_ID}.installer.yaml",
            f"{WINGET_ID}.locale.en-US.yaml",
            f"{WINGET_ID}.locale.zh-CN.yaml",
        }
        actual_winget = {p.name for p in winget_dir.iterdir()}
        assert actual_winget == expected_winget, f"Winget files mismatch: {actual_winget}"
        inst_text = (winget_dir / f"{WINGET_ID}.installer.yaml").read_text(encoding="utf-8")
        assert f"InstallerSha256: {fake_setup.upper()}" in inst_text
        assert f"ProductCode: '{INNO_PRODUCT_CODE}'" in inst_text
        assert "InstallerType: inno" in inst_text
        assert "Scope: user" in inst_text
        en_text = (winget_dir / f"{WINGET_ID}.locale.en-US.yaml").read_text(encoding="utf-8")
        assert f"PackageVersion: {cargo_ver}" in en_text
        zh_text = (winget_dir / f"{WINGET_ID}.locale.zh-CN.yaml").read_text(encoding="utf-8")
        assert "PackageLocale: zh-CN" in zh_text

    print(
        f"[OK] Package manifests verified (Scoop v{ver} + Winget generator v{cargo_ver}, schema {WINGET_SCHEMA_VER})"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or verify Halcyon Scoop/Winget manifests")
    parser.add_argument("--version", default="", help="Release version without leading v (defaults to Cargo.toml)")
    parser.add_argument("--sums", default="", help="Path to SHA256SUMS.txt")
    parser.add_argument("--repo", default=REPO_DEFAULT, help="GitHub owner/repo")
    parser.add_argument("--out-scoop", default="", help="Output path for Scoop manifest JSON")
    parser.add_argument("--out-winget", default="", help="Output directory for Winget YAML manifests")
    parser.add_argument(
        "--release-date",
        default=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        help="Release date (YYYY-MM-DD, UTC)",
    )
    parser.add_argument("--verify", action="store_true", help="Verify repo bucket/halcyon.json and generator")
    args = parser.parse_args()

    root = pathlib.Path(__file__).resolve().parent.parent
    if args.verify:
        verify_repo(root, args.repo)
        return 0

    if not args.sums:
        parser.error("--sums is required unless --verify is passed")
    version = args.version.lstrip("v").strip() or read_cargo_version(root)
    out_scoop = pathlib.Path(args.out_scoop) if args.out_scoop else None
    out_winget = pathlib.Path(args.out_winget) if args.out_winget else None
    if out_scoop is None and out_winget is None:
        parser.error("Provide at least one of --out-scoop or --out-winget")

    write_manifests(
        version=version,
        sums_path=pathlib.Path(args.sums),
        repo=args.repo,
        out_scoop=out_scoop,
        out_winget=out_winget,
        release_date=args.release_date,
    )
    print(f"Generated manifests for Halcyon v{version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
