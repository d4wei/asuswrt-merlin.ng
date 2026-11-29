#!/usr/bin/env python3
"""Inspect the staged root filesystem of a firmware build.

Usage: inspect_rootfs.py <rootfs-dir> [expected-versions-file]

Two checks, both written to stdout as a plain-text report:

1. Component versions. Looks for version strings inside the built binaries and
   compares them with the expected values, so a port that silently failed to
   land in the image is noticed.

2. Shared-library linkage. For every ELF file, each library it needs must
   exist in the image, and each symbol it imports must be exported by some
   library in the image. This is what tells us whether the closed-source
   vendor binaries still fit the libraries after an update.

Exit status is 1 if any version differs from the expected one or any library
or symbol is missing, else 0. Uses `readelf` from the host binutils, which
reads ARM files regardless of the host architecture.
"""

import os
import re
import subprocess
import sys

# label, file name pattern, regex over the file's bytes (group 1 = version)
VERSION_PROBES = [
    ("openssl", r"^libcrypto\.so\.1\.1$", rb"OpenSSL (1\.1\.1[a-z]*) "),
    # The banner may omit the version, so look for the bare version string.
    ("dropbear", r"^dropbearmulti$", rb"(?:dropbear_|\x00)(20[2-9][0-9]\.[0-9]{2,3})\x00"),
    ("dnsmasq", r"^dnsmasq$", rb"\x00(2\.[0-9]{2}[0-9A-Za-z.-]{0,12})\x00"),
    ("curl", r"^libcurl\.so[0-9.]*$", rb"libcurl/([0-9.]+)"),
    # The title string is followed by the target triple; other mentions of
    # "OpenVPN x.y.z" in help text are not.
    ("openvpn", r"^openvpn$", rb"OpenVPN ([0-9]+\.[0-9]+\.[0-9]+) [a-z0-9_]+-[a-z0-9_]+-"),
    ("miniupnpd", r"^miniupnpd$", rb"MiniUPnPd/([0-9.]+)"),
    ("zlib", r"^libz\.so[0-9.]*$", rb"(?:deflate|inflate) ([0-9]+\.[0-9.]+) Copyright"),
    ("wget", r"^wget$", rb"\x00(1\.[0-9]{2}(?:\.[0-9]+)?)\x00"),
]


def walk_files(root):
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(dirpath, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            yield path


def is_elf(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def readelf(args, path):
    result = subprocess.run(
        ["readelf", "-W"] + args + [path],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        universal_newlines=True,
        errors="replace",
    )
    return result.stdout


def dynamic_info(path):
    """Return (soname, needed list) from the dynamic section."""
    soname, needed = None, []
    for line in readelf(["-d"], path).splitlines():
        match = re.search(r"\((NEEDED|SONAME)\).*\[(.+)\]", line)
        if match and match.group(1) == "NEEDED":
            needed.append(match.group(2))
        elif match:
            soname = match.group(2)
    return soname, needed


def dynamic_symbols(path):
    """Return (defined, undefined) symbol name sets, ignoring weak imports."""
    defined, undefined = set(), set()
    for line in readelf(["--dyn-syms"], path).splitlines():
        parts = line.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(parts) < 8 or not parts[0].rstrip(":").isdigit():
            continue
        bind, index, name = parts[4], parts[6], parts[7].split("@")[0]
        if not name:
            continue
        if index == "UND":
            if bind != "WEAK":
                undefined.add(name)
        else:
            defined.add(name)
    return defined, undefined


def check_versions(root, expected):
    print("== Component versions ==")
    problems = 0
    names = {}
    for path in walk_files(root):
        names.setdefault(os.path.basename(path), path)
    for label, name_pattern, regex in VERSION_PROBES:
        found = None
        for name, path in sorted(names.items()):
            if not re.match(name_pattern, name):
                continue
            with open(path, "rb") as handle:
                match = re.search(regex, handle.read())
            if match:
                found = match.group(1).decode("ascii", "replace")
                break
        want = expected.get(label)
        if found is None:
            status = "NOT FOUND"
            problems += 1
        elif want is None:
            status = "(no expectation)"
        elif found == want:
            status = "ok"
        else:
            status = "MISMATCH, expected %s" % want
            problems += 1
        print("%-10s %-14s %s" % (label, found or "-", status))
    libs = sorted(n for n in names if re.match(r"^lib(nettle|hogweed)\.so", n))
    print("nettle     files: %s" % (", ".join(libs) or "none"))
    return problems


def check_linkage(root):
    print("\n== Shared-library linkage ==")
    elves = [p for p in walk_files(root) if is_elf(p)]
    info = {}
    providers = {}  # soname or file name -> path
    for path in elves:
        soname, needed = dynamic_info(path)
        info[path] = needed
        providers.setdefault(os.path.basename(path), path)
        if soname:
            providers.setdefault(soname, path)
    # Symlinked names (libfoo.so.1 -> libfoo.so.1.2) also satisfy NEEDED.
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(dirpath, name)
            if os.path.islink(path) and os.path.isfile(path):
                providers.setdefault(name, os.path.realpath(path))

    exports = {}

    def exported(path):
        if path not in exports:
            exports[path] = dynamic_symbols(path)[0]
        return exports[path]

    all_exports = None
    problems = 0
    for path in sorted(elves):
        needed = info[path]
        if not needed:
            continue
        rel = os.path.relpath(path, root)
        missing_libs = [lib for lib in needed if lib not in providers]
        for lib in missing_libs:
            print("MISSING LIBRARY  %s needs %s" % (rel, lib))
            problems += 1
        available = set()
        for lib in needed:
            if lib in providers:
                available |= exported(providers[lib])
        unresolved = dynamic_symbols(path)[1] - available
        if unresolved:
            # A symbol may legitimately come from a library loaded indirectly
            # or by the program that loads this plugin; only report it if no
            # library in the whole image exports it.
            if all_exports is None:
                all_exports = set()
                for other in elves:
                    all_exports |= exported(other)
            for symbol in sorted(unresolved - all_exports):
                print("MISSING SYMBOL   %s imports %s" % (rel, symbol))
                problems += 1
    print("%d ELF files checked, %d problems" % (len(elves), problems))
    return problems


def main():
    if len(sys.argv) < 2 or not os.path.isdir(sys.argv[1]):
        print(__doc__)
        return 2
    root = sys.argv[1]
    expected = {}
    if len(sys.argv) > 2:
        with open(sys.argv[2]) as handle:
            for line in handle:
                line = line.split("#")[0].strip()
                if line:
                    label, version = line.split()
                    expected[label] = version
    problems = check_versions(root, expected)
    problems += check_linkage(root)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
