#!/usr/bin/env python3

import argparse
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
MAIN_ENTITLEMENTS = ROOT / "AltStore/Resources/ReleaseEntitlements.plist"
WIDGET_ENTITLEMENTS = ROOT / "AltWidget/Resources/ReleaseEntitlements.plist"
BACKUP_ENTITLEMENTS = ROOT / "SideBackup/SideBackup.entitlements"
WIDGET_PATH = "PlugIns/AltWidgetExtension.appex"
BACKUP_IPA_NAME = "SideBackup.ipa"
APP_GROUPS_KEY = "com.apple.security.application-groups"


def read_plist(path):
    with path.open("rb") as plist:
        return plistlib.load(plist)


def bundle_executable(bundle, info):
    name = info["CFBundleExecutable"]
    if not name or name in {".", ".."} or name != Path(name).name:
        raise ValueError(f"Invalid executable name in {bundle}")

    executable = bundle / name
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError(f"Missing or non-executable binary at {executable}")

    return executable


def packaging_entitlements(template, bundle_id, team_id, app_group):
    entitlements = read_plist(template)
    entitlements[APP_GROUPS_KEY] = [app_group]
    if "application-identifier" in entitlements:
        entitlements["application-identifier"] = f"{team_id}.{bundle_id}"
        entitlements["com.apple.developer.team-identifier"] = team_id
    return entitlements


def sign_bundle(bundle, template, team_id, app_group):
    info = read_plist(bundle / "Info.plist")
    executable = bundle_executable(bundle, info)
    entitlements = packaging_entitlements(template, info["CFBundleIdentifier"], team_id, app_group)
    with tempfile.TemporaryDirectory() as temp_dir:
        entitlements_path = Path(temp_dir) / "Entitlements.plist"
        with entitlements_path.open("wb") as plist:
            plistlib.dump(entitlements, plist)
        subprocess.run(["ldid", f"-S{entitlements_path}", str(executable)], check=True)


def unpack_ipa(ipa, directory, app_name):
    subprocess.run(["unzip", "-q", str(ipa.resolve())], cwd=directory, check=True)
    payload = directory / "Payload"
    bundle = payload / f"{app_name}.app"
    if not bundle.is_dir() or set(payload.iterdir()) != {bundle} or set(directory.iterdir()) != {payload}:
        raise ValueError(f"Expected a single Payload/{app_name}.app in {ipa}")
    return bundle


def sign_apps(bundle, team_id):
    app_group = f"group.{read_plist(bundle / 'Info.plist')['CFBundleIdentifier']}"
    sign_bundle(bundle, MAIN_ENTITLEMENTS, team_id, app_group)
    sign_bundle(bundle / WIDGET_PATH, WIDGET_ENTITLEMENTS, team_id, app_group)


def sign_sidebackup(bundle, team_id):
    app_group = f"group.{read_plist(bundle / 'Info.plist')['CFBundleIdentifier']}"
    ipa = bundle / BACKUP_IPA_NAME
    with tempfile.TemporaryDirectory(dir=bundle.parent) as temp_dir:
        stage = Path(temp_dir)
        backup = unpack_ipa(ipa, stage, "SideBackup")
        sign_bundle(backup, BACKUP_ENTITLEMENTS, team_id, app_group)
        subprocess.run(["zip", "-qry", BACKUP_IPA_NAME, "Payload"], cwd=stage, check=True)
        (stage / BACKUP_IPA_NAME).replace(ipa)


def verify_bundle(bundle, bundle_id, base_id, template, team_id, app_group):
    info = read_plist(bundle / "Info.plist")
    if info["CFBundleIdentifier"] != bundle_id or "iPhoneOS" not in info["CFBundleSupportedPlatforms"]:
        raise ValueError(f"Expected iPhoneOS bundle {bundle_id} in {bundle}")
    if info.get("ALTStoreBundleIdentifier") != base_id:
        raise ValueError(f"Expected stable MiniStore identity {base_id} in {bundle}")
    if "ALTCertificateID" in info:
        raise ValueError(f"Unexpected signing certificate reference in {bundle}")

    for name in ("embedded.mobileprovision", "ALTCertificate.p12"):
        if (bundle / name).exists():
            raise ValueError(f"Unexpected signing material {name} in {bundle}")

    executable = bundle_executable(bundle, info)
    result = subprocess.run(["ldid", "-e", str(executable)], check=True, stdout=subprocess.PIPE)
    entitlements = plistlib.loads(result.stdout)
    expected = packaging_entitlements(template, bundle_id, team_id, app_group)
    extra = entitlements.keys() - expected.keys()
    if extra:
        raise ValueError(f"Unexpected additional entitlements {', '.join(sorted(extra))} in {bundle}")
    for key, value in expected.items():
        if entitlements.get(key) != value:
            raise ValueError(f"Unexpected entitlement {key} in {bundle}")

    return info


def verify_ipa(ipa, bundle_id, team_id):
    app_group = f"group.{bundle_id}"
    with tempfile.TemporaryDirectory() as temp_dir:
        stage = Path(temp_dir)
        bundle = unpack_ipa(ipa, stage, "MiniStore")
        info = verify_bundle(bundle, bundle_id, bundle_id, MAIN_ENTITLEMENTS, team_id, app_group)
        if info["CFBundleDisplayName"] != "MiniStore":
            raise ValueError("Incorrect MiniStore display name")
        schemes = {
            scheme
            for url_type in info["CFBundleURLTypes"]
            for scheme in url_type["CFBundleURLSchemes"]
        }
        if schemes != {"ministore", f"sidestore-{bundle_id}"}:
            raise ValueError("MiniStore URL schemes do not match the release identity")

        verify_bundle(bundle / WIDGET_PATH, f"{bundle_id}.AltWidget", bundle_id, WIDGET_ENTITLEMENTS, team_id, app_group)

        backup_stage = stage / "SideBackup"
        backup_stage.mkdir()
        backup_bundle = unpack_ipa(bundle / BACKUP_IPA_NAME, backup_stage, "SideBackup")
        verify_bundle(backup_bundle, f"{bundle_id}.SideBackup", bundle_id, BACKUP_ENTITLEMENTS, team_id, app_group)

    print(f"Verified {ipa} ({bundle_id}, {info['CFBundleShortVersionString']})")


def main():
    parser = argparse.ArgumentParser(description="Prepare and verify an IPA for re-signing")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("sign-apps", "sign-sidebackup"):
        subparser = commands.add_parser(command)
        subparser.add_argument("bundle", type=Path)
        subparser.add_argument("team_id")
    verify = commands.add_parser("verify")
    verify.add_argument("ipa", type=Path)
    verify.add_argument("bundle_id")
    verify.add_argument("team_id")
    args = parser.parse_args()

    try:
        if args.command == "sign-apps":
            sign_apps(args.bundle, args.team_id)
        elif args.command == "sign-sidebackup":
            sign_sidebackup(args.bundle, args.team_id)
        else:
            verify_ipa(args.ipa, args.bundle_id, args.team_id)
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"IPA {args.command} failed. {error}\n")


if __name__ == "__main__":
    main()
