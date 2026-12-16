from __future__ import annotations

import re
import shutil
import struct

from ..flags import find_flags
from ..models import Artifact, Confidence, Finding, Hypothesis, RawResult
from .base import BasePlugin

MACHINES = {3: "x86", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
SUSPICIOUS = ("system", "popen", "execve", "gets", "strcpy", "strcat", "sprintf",
              "scanf", "read", "write", "mprotect", "VirtualAlloc", "CreateRemoteThread",
              "IsDebuggerPresent", "ptrace", "flag", "win", "shell", "/bin/sh")


def _strings(data: bytes, min_len: int = 5, cap: int = 300) -> list[str]:
    return [s.decode() for s in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)[:cap]]


def parse_elf(data: bytes) -> list[str]:
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return ["not an ELF"]
    ei_class, ei_data = data[4], data[5]
    bits = {1: 32, 2: 64}.get(ei_class, 0)
    endian = "<" if ei_data == 1 else ">"
    notes = [f"ELF{bits} {'little' if endian == '<' else 'big'}-endian"]
    try:
        e_type, e_machine = struct.unpack(endian + "HH", data[16:20])
        notes.append(f"type={'PIE/shared (ET_DYN)' if e_type == 3 else 'exec (ET_EXEC)' if e_type == 2 else e_type} "
                     f"machine={MACHINES.get(e_machine, e_machine)}")
        if bits == 64:
            entry, phoff, shoff = struct.unpack(endian + "QQQ", data[24:48])
            phentsize, phnum = struct.unpack(endian + "HH", data[54:58])
            shentsize, shnum, shstrndx = struct.unpack(endian + "HHH", data[58:64])
        else:
            entry, phoff, shoff = struct.unpack(endian + "III", data[24:36])
            phentsize, phnum = struct.unpack(endian + "HH", data[42:46])
            shentsize, shnum, shstrndx = struct.unpack(endian + "HHH", data[46:52])
        notes.append(f"entry=0x{entry:x} program_headers={phnum} sections={shnum}")
        # checksec-ish from program headers
        gnu_stack_exec = relro = False
        for i in range(min(phnum, 128)):
            off = phoff + i * phentsize
            if off + 8 > len(data):
                break
            p_type, p_flags = struct.unpack(endian + "II", data[off:off + 8])
            if p_type == 0x6474E551:  # PT_GNU_STACK
                gnu_stack_exec = bool(p_flags & 1)
            if p_type == 0x6474E552:  # PT_GNU_RELRO
                relro = True
        notes.append(f"NX stack: {'NO (exec stack)' if gnu_stack_exec else 'yes/no GNU_STACK exec'}; "
                     f"RELRO segment: {'yes' if relro else 'no'}; "
                     f"PIE: {'yes' if e_type == 3 else 'no'}; canary: check __stack_chk_fail string")
        # Section names via shstrtab (64-bit layout; best-effort)
        if bits == 64 and shoff and shstrndx < shnum:
            def shdr(idx: int) -> tuple[int, int, int]:
                off = shoff + idx * shentsize
                name_off = struct.unpack(endian + "I", data[off:off + 4])[0]
                sh_offset, sh_size = struct.unpack(endian + "QQ", data[off + 24:off + 40])
                return name_off, sh_offset, sh_size
            _, str_off, str_size = shdr(shstrndx)
            strtab = data[str_off:str_off + str_size]
            names = []
            for i in range(min(shnum, 128)):
                name_off, _, _ = shdr(i)
                end = strtab.find(b"\x00", name_off)
                if 0 <= name_off < len(strtab) and end > name_off:
                    names.append(strtab[name_off:end].decode(errors="ignore"))
            if names:
                notes.append("sections: " + ", ".join(names[:40]))
    except (struct.error, IndexError) as exc:
        notes.append(f"ELF parse incomplete: {exc}")
    return notes


def parse_pe(data: bytes) -> list[str]:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return ["not a PE"]
    notes = ["PE executable"]
    try:
        pe_off = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return notes + ["missing PE signature"]
        machine, num_sections = struct.unpack("<HH", data[pe_off + 4:pe_off + 8])
        opt_size = struct.unpack("<H", data[pe_off + 20:pe_off + 22])[0]
        opt = pe_off + 24
        magic = struct.unpack("<H", data[opt:opt + 2])[0]
        dll_chars = struct.unpack("<H", data[opt + 70:opt + 72])[0]
        notes.append(f"machine=0x{machine:x} sections={num_sections} "
                     f"{'PE32+' if magic == 0x20B else 'PE32'}")
        notes.append(f"ASLR(dynamic base): {'yes' if dll_chars & 0x40 else 'no'}; "
                     f"NX: {'yes' if dll_chars & 0x100 else 'no'}; "
                     f"CFG: {'yes' if dll_chars & 0x4000 else 'no'}")
        sec_off = opt + opt_size
        names = []
        for i in range(min(num_sections, 96)):
            off = sec_off + i * 40
            name = data[off:off + 8].split(b"\x00")[0].decode(errors="ignore")
            if name:
                names.append(name)
        if names:
            notes.append("sections: " + ", ".join(names))
    except (struct.error, IndexError) as exc:
        notes.append(f"PE parse incomplete: {exc}")
    return notes


def pwn_scaffold(name: str = "challenge") -> str:
    return f'''#!/usr/bin/env python3
"""PwnPal scaffold — fill in after static triage. Run binary only in sandbox/VM."""
# from pwn import *
# context.binary = elf = ELF("./{name}")
# p = process("./{name}")          # local sandbox only
# p = remote("host", port)         # CTF service only, in scope
# TODO: offset = cyclic_find(...)  # from crash triage in sandbox
# payload = b"A" * offset + p64(elf.symbols.get("win", 0))
# p.sendline(payload); p.interactive()
'''


class ReversePlugin(BasePlugin):
    name = "reverse"

    def __init__(self, known_prefixes: tuple[str, ...] = ()) -> None:
        self._artifact: Artifact | None = None
        self.known_prefixes = known_prefixes

    def detect(self, artifact: Artifact) -> bool:
        data = artifact.content
        return data.startswith((b"\x7fELF", b"MZ")) or artifact.name.lower().endswith(
            (".elf", ".exe", ".dll", ".so", ".bin", ".apk", ".class", ".jar"))

    def hypotheses(self, artifact: Artifact) -> list[Hypothesis]:
        self._artifact = artifact
        return [Hypothesis("re-triage", self.name,
                           "Static RE/pwn triage (never executes binary)", "triage")]

    def run(self, hypothesis: Hypothesis) -> RawResult:
        assert self._artifact is not None
        data = self._artifact.content
        notes = parse_elf(data) if data.startswith(b"\x7fELF") else parse_pe(data)
        strs = _strings(data)
        hits = [s for s in strs if any(k.lower() in s.lower() for k in SUSPICIOUS)]
        notes.append(f"strings={len(strs)} suspicious: " + " | ".join(hits[:30]))
        notes.append("canary: " + ("__stack_chk_fail present" if b"__stack_chk_fail" in data
                                   else "not seen in strings"))
        for tool in ("ghidra", "analyzeHeadless", "radare2", "r2", "gdb", "checksec"):
            notes.append(f"{tool}: {shutil.which(tool) or 'not installed (optional)'}")
        notes.append("Next: decompile in Ghidra/radare2, find win/flag path, "
                     "crash-triage only in sandbox/VM. Scaffold:\n" + pwn_scaffold(self._artifact.name))
        flags = find_flags(data.decode(errors="ignore"), (), self.known_prefixes)
        return RawResult(hypothesis.id, True, "\n".join(notes),
                         {"flags": flags, "notes": notes})

    def parse(self, raw: RawResult) -> Finding:
        return Finding(self.name, "RE/pwn Static triage (never executes binary)", raw.output,
                       Confidence.LIKELY, raw.output,
                       tuple(raw.data.get("flags", [])))
