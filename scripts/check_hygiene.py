#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""UniOHOS public repository hygiene, zero-blob, secret, and DCO 1.1 gate."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

FORBIDDEN_EXTS = (
    ".so", ".ko", ".img", ".erofs", ".hap", ".apk",
    ".ta", ".bin", ".fw", ".dtb", ".dtbo", ".aml",
    ".o", ".a", ".pyc", ".key", ".pem", ".der", ".p12",
    ".ttf", ".otf", ".sdf",
    ".zip", ".tar", ".gz", ".xz", ".zst", ".7z", ".rar",
)

IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico")
ALLOWED_IMAGE_PREFIXES = ("docs/", "brand/", "assets/")

FORBIDDEN_PATTERNS = [
    (
        "host_user_home",
        re.compile(
            r"(?<![A-Za-z0-9_./-])/" + "home" + r"/(?!runner\b|ubuntu\b|user\b|debian\b|uniohos\b|builder\b|dev\b|yourname\b)[a-zA-Z0-9._-]+/"
        ),
    ),
    (
        "macos_user_home",
        re.compile(r"(?<![A-Za-z0-9_./-])/Users/(?!runner\b|user\b|yourname\b|currentUser\b)[a-zA-Z0-9._-]+/"),
    ),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
]


def _is_allowed_image(rel: str) -> bool:
    norm = rel.replace("\\", "/").lstrip("./")
    low = norm.lower()
    if not low.endswith(IMAGE_EXTS):
        return False
    return norm.startswith(ALLOWED_IMAGE_PREFIXES)


def _select_dco_revs(root: str, all_commits: bool) -> list[str]:
    if all_commits:
        return subprocess.check_output(
            ["git", "-C", root, "rev-list", "--no-merges", "--all"], text=True
        ).splitlines()
    base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    if base_ref:
        cand = f"origin/{base_ref}"
        rc = subprocess.call(
            ["git", "-C", root, "rev-parse", "--verify", "-q", cand],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if rc == 0:
            return subprocess.check_output(
                ["git", "-C", root, "rev-list", "--no-merges", f"{cand}..HEAD"], text=True
            ).splitlines()
    return subprocess.check_output(
        ["git", "-C", root, "rev-list", "--no-merges", "-n", "1", "HEAD"], text=True
    ).splitlines()


def scan_repo(root: str, check_dco: bool = True, all_commits: bool = False) -> int:
    failures: list[str] = []
    checked_files = 0

    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "dist", "build", "__pycache__")]
        for name in fn:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            if os.path.islink(full):
                target = os.readlink(full)
                resolved = os.path.normpath(os.path.join(os.path.dirname(full), target))
                if not os.path.exists(resolved):
                    failures.append(f"broken_symlink:{rel}->{target}")
                continue
            low = name.lower()
            if low.endswith(FORBIDDEN_EXTS):
                failures.append(f"forbidden_binary_ext:{rel}")
                continue
            if _is_allowed_image(rel):
                checked_files += 1
                continue
            if low.endswith(IMAGE_EXTS):
                failures.append(f"disallowed_image_location:{rel}")
                continue
            raw = open(full, "rb").read()
            if b"\x00" in raw:
                failures.append(f"binary_nul_blob:{rel}")
                continue
            try:
                txt = raw.decode("utf-8")
            except UnicodeDecodeError:
                failures.append(f"non_utf8_file:{rel}")
                continue
            checked_files += 1
            for label, rx in FORBIDDEN_PATTERNS:
                if rx.search(txt):
                    failures.append(f"{label}:{rel}")

    if check_dco and os.path.isdir(os.path.join(root, ".git")):
        revs = [r for r in _select_dco_revs(root, all_commits) if r.strip()]
        for rev in revs:
            body = subprocess.check_output(
                ["git", "-C", root, "show", "-s", "--format=%B", rev], text=True
            )
            if "Signed-off-by:" not in body:
                failures.append(f"missing_dco_signoff:{rev[:12]}")

    print(f"checked_files={checked_files} failures={len(failures)}")
    if failures:
        for item in failures[:30]:
            print(f"  FAIL: {item}", file=sys.stderr)
        return 1
    print("UNIOHOS_HYGIENE_GATE=PASS")
    return 0


def main() -> int:
    default_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="UniOHOS public repository hygiene gate")
    ap.add_argument("--root", default=default_root, help="Repository root directory")
    ap.add_argument("--no-dco", action="store_true", help="Skip Git DCO commit check")
    ap.add_argument("--all-commits", action="store_true", help="Check DCO across full Git history")
    args = ap.parse_args()
    return scan_repo(os.path.abspath(args.root), check_dco=not args.no_dco, all_commits=args.all_commits)


if __name__ == "__main__":
    raise SystemExit(main())
