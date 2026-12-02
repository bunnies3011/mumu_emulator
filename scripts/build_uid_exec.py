"""Generate a minimal static x86_64 Linux ELF binary `uid_exec` (~320 bytes).

Usage on Android x86_64 (as root):
    uid_exec <numeric_uid> <script_path>

Performs:
  1. Parse decimal UID from argv[1]
  2. setgroups(0, NULL)             [syscall 116] — drop all root/shell/adb supplementary groups
  3. setresgid(uid, uid, uid)       [syscall 119]
  4. setresuid(uid, uid, uid)       [syscall 117]
  5. execve("/system/bin/sh", ["/system/bin/sh", argv[2], NULL], envp) [syscall 59]

Used by emulator_qa/snapshot.py (combined with `runcon u:r:untrusted_app:s0`) so the
Consistency Snapshot measures the EXACT visibility of an unprivileged Android app UID
instead of root (uid=0).
"""

from __future__ import annotations

import struct
from pathlib import Path

OUT_BIN = Path(__file__).resolve().parent.parent / "tools" / "uid_exec_x86_64"


def build_uid_exec(out_path: Path = OUT_BIN) -> Path:
    base_vaddr = 0x400000
    ehdr_size = 64
    phdr_size = 56
    code_offset = ehdr_size + phdr_size  # 120 (0x78)
    code_vaddr = base_vaddr + code_offset

    # Assemble tiny, clean x86_64 machine code:
    # Initial Linux stack layout at _start:
    #   [rsp + 0]  = argc
    #   [rsp + 8]  = argv[0]
    #   [rsp + 16] = argv[1] (decimal uid string)
    #   [rsp + 24] = argv[2] (script path)
    #   [rsp + 8*(argc+2)] = envp[0]...
    code = bytearray()

    # Check argc >= 3: cmp qword [rsp], 3 ; jge ok ; mov eax, 60 ; mov edi, 2 ; syscall
    code += b"\x48\x83\x3c\x24\x03"          # cmp qword ptr [rsp], 3
    code += b"\x7d\x0c"                      # jge +12
    code += b"\xb8\x3c\x00\x00\x00"          # mov eax, 60 (exit)
    code += b"\xbf\x02\x00\x00\x00"          # mov edi, 2
    code += b"\x0f\x05"                      # syscall

    # Save argc -> r12, argv[2] -> r13, envp -> r14
    code += b"\x4c\x8b\x24\x24"              # mov r12, [rsp]          (argc)
    code += b"\x4c\x8b\x6c\x24\x18"          # mov r13, [rsp+24]       (argv[2])
    code += b"\x4e\x8d\x74\xe4\x10"          # lea r14, [rsp+r12*8+16] (envp)

    # Parse decimal UID from rsi = [rsp+16] into r15d
    code += b"\x48\x8b\x74\x24\x10"          # mov rsi, [rsp+16]
    code += b"\x45\x31\xff"                  # xor r15d, r15d
    # loop:
    loop_start = len(code)
    code += b"\x0f\xb6\x06"                  # movzx eax, byte ptr [rsi]
    code += b"\x83\xe8\x30"                  # sub eax, '0'
    code += b"\x83\xf8\x09"                  # cmp eax, 9
    code += b"\x77\x0c"                      # ja done (+12)
    code += b"\x45\x6b\xff\x0a"              # imul r15d, r15d, 10
    code += b"\x41\x01\xc7"                  # add r15d, eax
    code += b"\x48\xff\xc6"                  # inc rsi
    jmp_rel = loop_start - (len(code) + 2)
    code += b"\xeb" + struct.pack("<b", jmp_rel)  # jmp loop_start
    # done:

    # 1. setgroups(0, NULL) -> rax=116, rdi=0, rsi=0
    code += b"\xb8\x74\x00\x00\x00"          # mov eax, 116
    code += b"\x31\xff"                      # xor edi, edi
    code += b"\x31\xf6"                      # xor esi, esi
    code += b"\x0f\x05"                      # syscall

    # 2. setresgid(r15d, r15d, r15d) -> rax=119
    code += b"\xb8\x77\x00\x00\x00"          # mov eax, 119
    code += b"\x44\x89\xff"                  # mov edi, r15d
    code += b"\x44\x89\xfe"                  # mov esi, r15d
    code += b"\x44\x89\xfa"                  # mov edx, r15d
    code += b"\x0f\x05"                      # syscall

    # 3. setresuid(r15d, r15d, r15d) -> rax=117
    code += b"\xb8\x75\x00\x00\x00"          # mov eax, 117
    code += b"\x44\x89\xff"                  # mov edi, r15d
    code += b"\x44\x89\xfe"                  # mov esi, r15d
    code += b"\x44\x89\xfa"                  # mov edx, r15d
    code += b"\x0f\x05"                      # syscall

    # 4. Build argv on stack: [ &"/system/bin/sh", argv[2] (r13), NULL ]
    # lea rdi, [rip + disp32] -> placeholder for "/system/bin/sh\0"
    code += b"\x48\x8d\x3d"
    rip_patch_pos = len(code)
    code += b"\x00\x00\x00\x00"
    rip_next = len(code)

    code += b"\x6a\x00"                      # push 0       (NULL terminator)
    code += b"\x41\x55"                      # push r13     (argv[2] = script path)
    code += b"\x57"                          # push rdi     ("/system/bin/sh")
    code += b"\x48\x89\xe6"                  # mov rsi, rsp (new argv)
    code += b"\x4c\x89\xf2"                  # mov rdx, r14 (envp)
    code += b"\xb8\x3b\x00\x00\x00"          # mov eax, 59  (execve)
    code += b"\x0f\x05"                      # syscall

    # If execve fails -> exit(127)
    code += b"\xb8\x3c\x00\x00\x00"          # mov eax, 60
    code += b"\xbf\x7f\x00\x00\x00"          # mov edi, 127
    code += b"\x0f\x05"                      # syscall

    sh_offset = len(code)
    code += b"/system/bin/sh\x00"

    # Patch rip-relative displacement to "/system/bin/sh"
    struct.pack_into("<i", code, rip_patch_pos, sh_offset - rip_next)

    total_size = code_offset + len(code)

    # ELF64 header
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,  # e_ident (ELF64, LE, Linux)
        2,              # e_type = ET_EXEC
        0x3E,           # e_machine = EM_X86_64
        1,              # e_version
        code_vaddr,     # e_entry
        ehdr_size,      # e_phoff
        0,              # e_shoff
        0,              # e_flags
        ehdr_size,      # e_ehsize
        phdr_size,      # e_phentsize
        1,              # e_phnum
        0,              # e_shentsize
        0,              # e_shnum
        0,              # e_shstrndx
    )

    # Single PT_LOAD segment (R+X)
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,              # p_type = PT_LOAD
        5,              # p_flags = PF_R | PF_X
        0,              # p_offset
        base_vaddr,     # p_vaddr
        base_vaddr,     # p_paddr
        total_size,     # p_filesz
        total_size,     # p_memsz
        0x1000,         # p_align
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(ehdr + phdr + bytes(code))
    return out_path


if __name__ == "__main__":
    p = build_uid_exec()
    print(f"Built {p} ({p.stat().st_size} bytes)")
