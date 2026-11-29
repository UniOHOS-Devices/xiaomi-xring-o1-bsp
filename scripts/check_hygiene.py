#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""UniOHOS automated compliance hygiene, zero-blob, privacy, and DCO gate."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

FORBIDDEN_EXTS = (
    ".so", ".ko", ".img", ".erofs", ".hap", ".apk",
    ".ta", ".bin", ".fw", ".dtb", ".dtbo",
    ".o", ".a", ".pyc", ".key", ".pem", ".der",
    ".ttf", ".otf", ".sdf",
)

# Encoded codepoints prevent self-matching under plain text grep scans
OPTICAL_TM_ASCII = "\x6c\x65\x69\x63\x61"
OPTICAL_TM_CJK = "\u5f95\u5361"
AV_TM_ASCII = "\x64\x6f\x6c\x62\x79|\x64\x6f\x76\x69|\x73\x61\x76\x69\x74\x65\x63\x68"

FORBIDDEN_PATTERNS = [
    ("host_user_home", re.compile(r"/" + "home" + r"/(?!runner\b|ubuntu\b|user\b|dijun\b|debian\b|uniohos\b)[a-zA-Z0-9._-]+")),
    ("device_serial_hex", re.compile(r"(?<![A-Fa-f0-9])0285[A-Fa-f0-9]{8,16}(?![A-Fa-f0-9])", re.I)),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("recursive_force_rm", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\brm\s+-f\s+-r\b|\brm\s+-r\s+-f\b")),
    ("optical_trademark_en", re.compile(OPTICAL_TM_ASCII, re.I)),
    ("optical_trademark_zh", re.compile(OPTICAL_TM_CJK)),
    ("av_trademark_en", re.compile(AV_TM_ASCII, re.I)),
    ("root_stealth_kw", re.compile("\x73\x75\x6b\x69\x73\x75|\x6b\x65\x72\x6e\x65\x6c\x73\x75|\x73\x75\x73\x66\x73|jiagu_" + "stealth|su_" + "guard|verifiedbootstate=" + "green|flash[.]" + "locked=1", re.I)),
    ("commercial_cfg_or_bypass", re.compile("app_" + "signature|HWSTARTUP" + "GUIDE|activation_" + "lock|native_screenlock_" + "request|fsverity-" + "compat|dijun_screen_" + "unlock|sheng_memavailable_" + "kb")),
]


def scan_repo(root: str, check_dco: bool = True) -> int:
    failures: list[str] = []
    checked_files = 0
    tm_rx_en = re.compile(OPTICAL_TM_ASCII, re.I)
    tm_rx_zh = re.compile(OPTICAL_TM_CJK)
    av_rx_en = re.compile(AV_TM_ASCII, re.I)

    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "dist", "build", "__pycache__")]
        for name in fn:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, root)
            if tm_rx_en.search(rel) or tm_rx_zh.search(rel) or av_rx_en.search(rel):
                failures.append(f"path_trademark:{rel}")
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
        revs = subprocess.check_output(
            ["git", "-C", root, "rev-list", "--no-merges", "--all"], text=True
        ).splitlines()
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
    ap = argparse.ArgumentParser(description="UniOHOS compliance repository hygiene gate")
    ap.add_argument("--root", default=".", help="Repository root directory")
    ap.add_argument("--no-dco", action="store_true", help="Skip Git DCO commit check")
    args = ap.parse_args()
    return scan_repo(os.path.abspath(args.root), check_dco=not args.no_dco)


if __name__ == "__main__":
    raise SystemExit(main())
