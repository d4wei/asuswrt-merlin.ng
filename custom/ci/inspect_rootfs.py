#!/usr/bin/env python3
"""Inspect a firmware build: the staged root filesystem and the packed image.

Usage:
  inspect_rootfs.py <rootfs-dir> [--expected FILE] [--required FILE]
                    [--known-issues FILE]
                    [--trx FILE --rootfs-image FILE --model NAME]

Checks, written to stdout as a plain-text report:

1. Required paths. Every path in the required list must resolve, through
   symlinks, to a file inside the image.
2. Component versions. Version strings inside the built binaries are compared
   with the expected values, so a port that did not land is noticed.
3. ELF sanity and linkage, resolved the way the target's loader would:
   - every ELF must parse and be 32-bit little-endian ARM;
   - an executable's interpreter must exist in the image;
   - every needed library must be found by file name in the library search
     path (following symlinks), never by its internal name alone;
   - every symbol an executable imports must be exported by a library in
     that executable's own dependency closure.
   The libraries an executable loads are checked with it, in that process's
   closure. A shared object no executable links against is treated as a
   plugin: the loading program may supply symbols, so one is only reported
   when nothing in the image exports it.
   Not checked: ELF symbol versions. Files without a classic hash table
   (DT_HASH) are reported as unreadable.
4. Packed image (optional). The .trx must have a valid header and checksum,
   carry the expected model name, and contain the exact root filesystem
   image that was built from the inspected directory.

Problems listed in the known-issues file (one report line per entry) are
shown but do not fail the run; they record defects already present in the
unmodified firmware. Exit status is 1 if any other problem is found.

No external tools are used; ELF and TRX structures are parsed directly.
"""

import argparse
import os
import re
import struct
import sys
import zlib

LIB_DIRS = ["/lib", "/usr/lib"]

# label, path pattern (matched against the in-image path), regex over the
# file's bytes (group 1 = version)
VERSION_PROBES = [
    ("openssl", r"/libcrypto\.so\.1\.1$", rb"OpenSSL (1\.1\.1[a-z]*) "),
    ("libssl", r"/libssl\.so\.1\.1$", rb"OpenSSL (1\.1\.1[a-z]*) "),
    # The SSH banner omits the version, so look for the bare version string.
    ("dropbear", r"/dropbearmulti$", rb"(?:dropbear_|\x00)(20[2-9][0-9]\.[0-9]{2,3})\x00"),
    ("dnsmasq", r"/dnsmasq$", rb"\x00(2\.[0-9]{2}[0-9A-Za-z.-]{0,12})\x00"),
    ("curl", r"/libcurl\.so[0-9.]*$", rb"libcurl/([0-9.]+)"),
    # The title string is followed by the target triple; other mentions of
    # "OpenVPN x.y.z" in help text are not.
    ("openvpn", r"/openvpn$", rb"OpenVPN ([0-9]+\.[0-9]+\.[0-9]+) [a-z0-9_]+-[a-z0-9_]+-"),
    ("miniupnpd", r"/miniupnpd$", rb"MiniUPnPd/([0-9.]+)"),
    ("zlib", r"/libz\.so[0-9.]*$", rb"(?:deflate|inflate) ([0-9]+\.[0-9.]+) Copyright"),
    ("wget", r"/wget$", rb"\x00(1\.[0-9]{2}(?:\.[0-9]+)?)\x00"),
]

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB = 1, 4, 5, 6
DT_STRSZ, DT_SONAME, DT_RPATH, DT_RUNPATH = 10, 14, 15, 29
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
EM_ARM = 40


class ElfError(Exception):
    pass


class Elf:
    """Just enough of a 32-bit little-endian ELF file for linkage checks."""

    def __init__(self, data):
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ElfError("not an ELF file")
        if data[4] != 1 or data[5] != 1:
            raise ElfError("not 32-bit little-endian")
        (self.type, self.machine) = struct.unpack_from("<HH", data, 16)
        (phoff,) = struct.unpack_from("<I", data, 28)
        (phentsize, phnum) = struct.unpack_from("<HH", data, 42)
        self.interp = None
        self.needed, self.rpath, self.soname = [], [], None
        self.defined, self.undefined = set(), set()
        self.has_dynamic = False
        if self.type == ET_REL:
            return
        if self.type not in (ET_EXEC, ET_DYN):
            raise ElfError("unexpected ELF type %d" % self.type)
        if phnum == 0 or phentsize < 32:
            raise ElfError("no usable program header table")
        loads, dynamic = [], None
        for index in range(phnum):
            off = phoff + index * phentsize
            if off + 32 > len(data):
                raise ElfError("program header table runs past end of file")
            p_type, p_offset, p_vaddr, _pa, p_filesz, _memsz, _fl, _al = struct.unpack_from(
                "<8I", data, off
            )
            if p_type == PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == PT_DYNAMIC:
                dynamic = (p_offset, p_filesz)
            elif p_type == PT_INTERP:
                raw = data[p_offset : p_offset + p_filesz]
                self.interp = raw.split(b"\x00")[0].decode("ascii", "replace")
        if not loads:
            raise ElfError("no loadable segment")
        if dynamic is None:
            return
        self.has_dynamic = True

        def file_offset(vaddr):
            for seg_vaddr, seg_offset, seg_size in loads:
                if seg_vaddr <= vaddr < seg_vaddr + seg_size:
                    return vaddr - seg_vaddr + seg_offset
            raise ElfError("address 0x%x is not in any loaded segment" % vaddr)

        entries = []
        off, end = dynamic[0], dynamic[0] + dynamic[1]
        if end > len(data):
            raise ElfError("dynamic section runs past end of file")
        while off + 8 <= end:
            tag, value = struct.unpack_from("<II", data, off)
            if tag == 0:
                break
            entries.append((tag, value))
            off += 8
        tags = dict(entries)
        if DT_STRTAB not in tags or DT_SYMTAB not in tags:
            raise ElfError("dynamic section has no string or symbol table")
        strtab = file_offset(tags[DT_STRTAB])
        strsz = tags.get(DT_STRSZ, 0)

        def string(index):
            if index >= strsz:
                raise ElfError("string index outside the dynamic string table")
            end_index = data.index(b"\x00", strtab + index)
            return data[strtab + index : end_index].decode("ascii", "replace")

        for tag, value in entries:
            if tag == DT_NEEDED:
                self.needed.append(string(value))
            elif tag == DT_SONAME:
                self.soname = string(value)
            elif tag in (DT_RPATH, DT_RUNPATH):
                self.rpath += [part for part in string(value).split(":") if part]

        if DT_HASH not in tags:
            raise ElfError("no DT_HASH table, cannot size the symbol table")
        (_nbucket, nchain) = struct.unpack_from("<II", data, file_offset(tags[DT_HASH]))
        symtab = file_offset(tags[DT_SYMTAB])
        if symtab + nchain * 16 > len(data):
            raise ElfError("symbol table runs past end of file")
        for index in range(1, nchain):
            st_name, _value, _size, st_info, _other, st_shndx = struct.unpack_from(
                "<IIIBBH", data, symtab + index * 16
            )
            name = string(st_name)
            if not name:
                continue
            binding = st_info >> 4
            if st_shndx == 0:
                if binding == 1:  # global; weak imports may stay unresolved
                    self.undefined.add(name)
            elif binding in (1, 2):
                self.defined.add(name)


class Image:
    """A root filesystem directory, with symlinks resolved inside it."""

    def __init__(self, root):
        self.root = os.path.realpath(root)

    def resolve(self, path):
        """Return the in-image path a path leads to, or None if it dangles."""
        parts = [part for part in path.split("/") if part]
        current = "/"
        hops = 0
        while parts:
            part = parts.pop(0)
            if part == ".":
                continue
            if part == "..":
                current = os.path.dirname(current)
                continue
            candidate = os.path.join(current, part)
            host = self.root + candidate
            if os.path.islink(host):
                hops += 1
                if hops > 40:
                    return None
                target = os.readlink(host)
                if target.startswith("/"):
                    current = "/"
                parts = [p for p in target.split("/") if p] + parts
                continue
            if not os.path.lexists(host):
                return None
            current = candidate
        return current

    def host(self, path):
        return self.root + path

    def is_file(self, path):
        return path is not None and os.path.isfile(self.host(path))

    def files(self):
        for dirpath, dirs, names in os.walk(self.root):
            dirs.sort()
            for name in sorted(names):
                host = os.path.join(dirpath, name)
                if os.path.islink(host) or not os.path.isfile(host):
                    continue
                yield host[len(self.root) :]


class Report:
    def __init__(self, known):
        self.known = known
        self.failures = 0
        self.accepted = 0

    def problem(self, text):
        if text in self.known:
            self.accepted += 1
            print("known    " + text)
        else:
            self.failures += 1
            print("PROBLEM  " + text)


def read_list(path):
    entries = []
    if path:
        with open(path) as handle:
            for line in handle:
                line = line.split("#")[0].strip()
                if line:
                    entries.append(line)
    return entries


def check_required(image, required, report):
    """Each entry is `path` or `path -> target`.

    The path must resolve to a regular file in the image; with a target, it
    must resolve to exactly that file. Anything under a bin or sbin directory
    must also be executable.
    """
    print("== Required paths ==")
    for entry in required:
        path, _, want = [part.strip() for part in entry.partition("->")]
        target = image.resolve(path)
        if not image.is_file(target):
            report.problem("required path %s is missing or dangling" % path)
            continue
        if want and target != want:
            report.problem("required path %s leads to %s, expected %s" % (path, target, want))
            continue
        if re.search(r"/s?bin/[^/]+$", target) and not os.access(image.host(target), os.X_OK):
            report.problem("required path %s leads to %s, which is not executable" % (path, target))
            continue
        print("ok       %s%s" % (path, "" if target == path else " -> " + target))


def check_versions(image, expected, report):
    print("\n== Component versions ==")
    paths = list(image.files())
    for label in sorted(set(expected) - set(probe[0] for probe in VERSION_PROBES)):
        report.problem("version %s: listed as expected but there is no probe for it" % label)
    for label, pattern, regex in VERSION_PROBES:
        want = expected.get(label)
        matches = [path for path in paths if re.search(pattern, path)]
        if not matches:
            report.problem("version %s: no file matches %s" % (label, pattern))
        # Every copy must be right: a stale copy earlier in the library
        # search path would be the one the router loads.
        for path in matches:
            with open(image.host(path), "rb") as handle:
                match = re.search(regex, handle.read())
            found = match.group(1).decode("ascii", "replace") if match else None
            if found is None:
                report.problem("version %s: no version string in %s" % (label, path))
            elif want is None:
                print("info     %-10s %s in %s (no expectation)" % (label, found, path))
            elif found != want:
                report.problem("version %s: %s has %s, expected %s" % (label, path, found, want))
            else:
                print("ok       %-10s %s in %s" % (label, found, path))
    # dnsmasq links nettle statically, so there is no nettle file to probe;
    # instead confirm DNSSEC support was actually compiled in.
    for path in paths:
        if path.endswith("/dnsmasq"):
            with open(image.host(path), "rb") as handle:
                blob = handle.read()
            if b"no-DNSSEC" in blob or b"DNSSEC" not in blob:
                report.problem("dnsmasq at %s was built without DNSSEC" % path)
            else:
                print("ok       dnsmasq    built with DNSSEC (nettle linked statically)")


def check_elves(image, report):
    print("\n== ELF sanity and linkage ==")
    elves = {}
    for path in image.files():
        with open(image.host(path), "rb") as handle:
            head = handle.read(4)
            if head != b"\x7fELF":
                continue
            data = head + handle.read()
        try:
            elf = Elf(data)
        except (ElfError, ValueError, struct.error) as error:
            report.problem("%s: unreadable ELF (%s)" % (path, error))
            continue
        if elf.machine != EM_ARM:
            report.problem("%s: built for machine type %d, not ARM" % (path, elf.machine))
            continue
        if elf.type == ET_REL:
            continue  # kernel modules: architecture checked, no userspace linkage
        elves[path] = elf

    def find_library(name, origin):
        for directory in elves[origin].rpath + LIB_DIRS:
            target = image.resolve(directory.rstrip("/") + "/" + name)
            if target in elves:
                return target
        return None

    def closure(start):
        seen, queue, missing = [], [start], []
        while queue:
            current = queue.pop(0)
            for name in elves[current].needed:
                target = find_library(name, current)
                if target is None:
                    missing.append((current, name))
                elif target not in seen and target != start:
                    seen.append(target)
                    queue.append(target)
        return seen, missing

    everything = set()
    for elf in elves.values():
        everything |= elf.defined

    # Libraries that some executable loads are checked as part of that
    # executable. Anything else is treated as a plugin.
    closures = {}
    loaded_by_executable = set()
    for path, elf in elves.items():
        if elf.has_dynamic:
            closures[path] = closure(path)
            if elf.interp is not None:
                loaded_by_executable |= set(closures[path][0])

    checked = 0
    for path in sorted(closures):
        elf = elves[path]
        checked += 1
        libraries, missing = closures[path]
        if elf.interp is not None and image.resolve(elf.interp) not in elves:
            report.problem("%s: interpreter %s is not in the image" % (path, elf.interp))
        for owner, name in missing:
            via = "" if owner == path else " (via %s)" % owner
            report.problem("%s: needs %s, not found in the library path%s" % (path, name, via))
        if missing:
            continue  # the missing library explains any unresolved symbols
        available = set(elf.defined)
        for library in libraries:
            available |= elves[library].defined
        if elf.interp is not None:
            # Everything this process loads must resolve inside the process.
            for member in [path] + libraries:
                for symbol in sorted(elves[member].undefined - available):
                    via = "" if member == path else " (in %s)" % member
                    report.problem(
                        "%s: imports %s, which nothing it loads exports%s" % (path, symbol, via)
                    )
        elif path not in loaded_by_executable:
            # A plugin: the program that loads it may supply the rest, so
            # only report symbols nothing in the image exports.
            for symbol in sorted(elf.undefined - available - everything):
                report.problem("%s: plugin imports %s, which nothing exports" % (path, symbol))
    print("%d dynamic ELF files checked" % checked)


def check_trx(trx_path, rootfs_image, model, report):
    print("\n== Packed image ==")
    name = os.path.basename(trx_path)
    if not name.upper().startswith(model.upper() + "_"):
        report.problem("image file %s is not named for model %s" % (name, model))
    with open(trx_path, "rb") as handle:
        trx = handle.read()
    if len(trx) < 28 or trx[:4] != b"HDR0":
        report.problem("%s: not a TRX image (bad magic)" % name)
        return
    length, crc, _flags, kernel_off, rootfs_off, _third = struct.unpack_from("<6I", trx, 4)
    if length < 28 + 64 or length > len(trx):
        report.problem("%s: header length %d does not fit file size %d" % (name, length, len(trx)))
        return
    actual = ~zlib.crc32(trx[12:length]) & 0xFFFFFFFF
    if actual != crc:
        report.problem("%s: checksum mismatch (header %08x, computed %08x)" % (name, crc, actual))
    else:
        print("ok       header and checksum valid, %d bytes" % length)

    # The firmware reads the model from a fixed field: 12 bytes, 4 bytes into
    # the 64-byte trailer that ends the checksummed image.
    product = trx[length - 60 : length - 48].split(b"\x00")[0].decode("ascii", "replace")
    if product.upper() != model.upper():
        report.problem("%s: product ID in the trailer is %r, expected %s" % (name, product, model))
    else:
        print("ok       product ID %s" % product)

    # The boot loader takes the kernel from the first offset and the root
    # filesystem from the second; both must lie inside the checksummed image.
    with open(rootfs_image, "rb") as handle:
        rootfs = handle.read()
    if not 28 <= kernel_off < rootfs_off:
        report.problem(
            "%s: bad partition offsets (kernel %d, root filesystem %d)"
            % (name, kernel_off, rootfs_off)
        )
    elif rootfs_off + len(rootfs) > length:
        report.problem("%s: root filesystem partition runs past the checksummed image" % name)
    elif trx[rootfs_off : rootfs_off + len(rootfs)] != rootfs:
        report.problem(
            "%s: root filesystem partition is not the image that was built and inspected" % name
        )
    else:
        print("ok       root filesystem partition at offset %d is the built image" % rootfs_off)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("rootfs")
    parser.add_argument("--expected")
    parser.add_argument("--required")
    parser.add_argument("--known-issues")
    parser.add_argument("--trx")
    parser.add_argument("--rootfs-image")
    parser.add_argument("--model")
    args = parser.parse_args()
    if not os.path.isdir(args.rootfs):
        print("root filesystem directory %s does not exist" % args.rootfs)
        return 2
    if args.trx and not (args.rootfs_image and args.model):
        parser.error("--trx needs --rootfs-image and --model")

    expected = dict(line.split()[:2] for line in read_list(args.expected))
    report = Report(set(read_list(args.known_issues)))
    image = Image(args.rootfs)

    check_required(image, read_list(args.required), report)
    check_versions(image, expected, report)
    check_elves(image, report)
    if args.trx:
        check_trx(args.trx, args.rootfs_image, args.model, report)

    print("\n%d problem(s), %d known issue(s) accepted" % (report.failures, report.accepted))
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
