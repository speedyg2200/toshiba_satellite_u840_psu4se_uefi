#!/usr/bin/env python3
"""
Toshiba Satellite U840-10M (InsydeH2O v1.60) Pure UEFI ACPI, Setup & GPT Boot Patcher

Validates bios.bin SHA256, applies exact proven minimal patches:
  1a. [123] SmmPlatform (99c20a37-042a-46e2-80f4-e4027fdbc86f) DXE_DEPEX:
      Replaces EFI_SMM_THUNK_PROTOCOL (2a82fce6-...) with EFI_SMM_BASE_PROTOCOL
      (1390954d-...) so SmmPlatform dispatches in pure UEFI mode (0x79 == 0x02)
      without requiring LegacyBios / ChipsetSmmThunk, registering EnableAcpiCallback
      (0x07CC -> sets PM1a_CNT.SCI_EN=1 on SW SMI 0xA0), S3/S4/S5, and Reset 0xFB.
  1b. [123] SmmPlatform PE32 SW SMI 0xB2 handler (RVA 0x0B48..0x0BA9):
      Adds NULL-pointer guard on mSmmThunk ([0x18000A080]) before calling
      mSmmThunk->SmmInt86 so pure UEFI mode can never NULL-deref while keeping
      CSM behavior 100% identical.
  2.  [103] SetupUtility (fe3542fe-c1d3-4ef8-657c-8048606ff670) IFR (0x19180):
      Changes SuppressIf EqIdValList QuestionId 0x12 values [0, 1] -> [254, 255]
      so "Boot Mode" is permanently visible in F2 Setup without altering IFR nesting.
  3.  [051] Ahci (3acc966d-8e33-45c6-b4fe-62724bcd15a9) PE32 IsRaidController (RVA 0x0FF2):
      Changes `mov al, 1` (B0 01) -> `mov al, 0` (B0 00) so Ahci installs
      EFI_BLOCK_IO_PROTOCOL (and uninstalls symmetrically) on internal SATA SSDs/HDDs
      even when the PCH SATA controller is in factory RAID mode (Setup[0x39] = 0x02,
      PCI 00:1f.2 Class 0x0104, DID 8086:282A), where no Intel RST UEFI driver exists
      in the ROM. Restores DiskIo/Partition/Fat/SimpleFileSystem on internal GPT disks
      so Bds persists Windows Boot Manager and scans fallback \\EFI\\Boot\\bootx64.efi.
  4.  [217] UEFIT23DxeServiceBody (95ac0c50-9ded-4f7b-98a7-99c28b76b2fe) PE32
      ClassifyUefiBootDevice (RVA 0x2703..0x2709):
      Changes `jne 0x270C; mov eax, 0EF07h` (75 07 B8 07 EF 00 00) ->
      `nop; nop; mov eax, 0EF02h` (90 90 B8 02 EF 00 00) so any SATA/ATAPI port
      beyond Port 0/1 (e.g., mSATA or alternate SATA ports) classifies as UEFI HDD
      (0xEF02 -> 0x02) instead of 0xEFFF (0xFF), preventing Toshiba's BootOrder
      hook (0x1210) from dropping it from BootOrder.

Recalculates all affected GUIDED CRC32, FFS header/data, and FV checksums,
re-compresses FV_MAIN_WRAPPER (LZMA1), performs full round-trip verification,
and writes patched_bios.bin without modifying bios.bin.
"""

import argparse
import hashlib
import lzma
import struct
import sys
import zlib
from pathlib import Path

EXPECTED_SHA256 = "881652064E0927E438BD5F2F5CC8EC4B7B6954D27B9A373F9D799D42020F524B"
EXPECTED_SIZE = 0x280000

# FV_MAIN_WRAPPER layout in bios.bin
WRAPPER_FV_OFF = 0x022000
WRAPPER_FV_LEN = 0x1A0000
WRAPPER_FV_HDR_LEN = 0x48
WRAPPER_FFS_OFF = WRAPPER_FV_OFF + WRAPPER_FV_HDR_LEN  # 0x022048
WRAPPER_SEC_OFF = WRAPPER_FFS_OFF + 24                 # 0x022060
WRAPPER_LZMA_HDR_OFF = WRAPPER_SEC_OFF + 9             # 0x022069
WRAPPER_LZMA_DATA_OFF = WRAPPER_LZMA_HDR_OFF + 13      # 0x022076
EXPECTED_UNCOMP_LEN = 0x780010
DXE_FV_PREFIX_LEN = 0x10
DXE_FV_LEN = 0x780000

# Target FFS offsets inside uncompressed DXE FV (dxe_fv.bin)
FFS_051_OFF = 0x0E32B8  # Ahci                  (3acc966d-8e33-45c6-b4fe-62724bcd15a9)
FFS_103_OFF = 0x16DF28  # SetupUtility          (fe3542fe-c1d3-4ef8-657c-8048606ff670)
FFS_123_OFF = 0x20DDD0  # SmmPlatform           (99c20a37-042a-46e2-80f4-e4027fdbc86f)
FFS_217_OFF = 0x416D10  # UEFIT23DxeServiceBody (95ac0c50-9ded-4f7b-98a7-99c28b76b2fe)

# Patch 1a: [123] SmmPlatform DXE_DEPEX GUID replacement (16 bytes)
P1A_FV_OFF = 0x20DE98
P1A_OLD = bytes.fromhex("e6 fc 82 2a b6 8b 3e 41 b9 eb 45 df c0 52 2d f3")  # EFI_SMM_THUNK_PROTOCOL
P1A_NEW = bytes.fromhex("4d 95 90 13 95 da 27 42 93 28 72 82 c2 17 da a8")  # EFI_SMM_BASE_PROTOCOL

# Patch 1b: [123] SmmPlatform PE32 SW SMI 0xB2 handler (RVA 0x0B48..0x0BA9, 98 bytes)
P1B_FV_OFF = 0x20DED4 + 0x0B48  # 0x20EA1C
P1B_OLD = bytes.fromhex(
    "48 83 ec 58"                    # 0B48: sub rsp, 58h
    "48 8b 05 2d 95 00 00"           # 0B4C: mov rax, [rip+0x952D] (0x18000A080 mSmmThunk)
    "48 8d 54 24 20"                 # 0B53: lea rdx, [rsp+20h]
    "c6 44 24 21 0f"                 # 0B58: mov byte ptr [rsp+21h], 0Fh
    "48 8b c8"                       # 0B5D: mov rcx, rax
    "ff 50 08"                       # 0B60: call [rax+8]
    "44 0f b7 5c 24 20"              # 0B63: movzx r11d, word ptr [rsp+20h]
    "4c 89 1c 25 e0 04 00 00"        # 0B69: mov [0x4E0], r11
    "0f b7 44 24 24"                 # 0B71: movzx eax, word ptr [rsp+24h]
    "48 89 04 25 e2 04 00 00"        # 0B76: mov [0x4E2], rax
    "0f b7 44 24 28"                 # 0B7E: movzx eax, word ptr [rsp+28h]
    "48 89 04 25 e4 04 00 00"        # 0B83: mov [0x4E4], rax
    "0f b7 44 24 2c"                 # 0B8B: movzx eax, word ptr [rsp+2Ch]
    "48 89 04 25 e6 04 00 00"        # 0B90: mov [0x4E6], rax
    "0f b7 44 24 38"                 # 0B98: movzx eax, word ptr [rsp+38h]
    "66 89 04 25 e8 04 00 00"        # 0B9D: mov [0x4E8], ax
    "48 83 c4 58"                    # 0BA5: add rsp, 58h
    "c3"                             # 0BA9: ret
)
P1B_NEW = bytes.fromhex(
    "48 8b 05 31 95 00 00"           # 0B48: mov rax, [rip+0x9531] (0x18000A080 mSmmThunk)
    "48 85 c0"                       # 0B4F: test rax, rax
    "74 55"                          # 0B52: je 0x0BA9 (ret cleanly if NULL)
    "48 83 ec 58"                    # 0B54: sub rsp, 58h
    "48 8d 54 24 20"                 # 0B58: lea rdx, [rsp+20h]
    "c6 44 24 21 0f"                 # 0B5D: mov byte ptr [rsp+21h], 0Fh
    "48 8b c8"                       # 0B62: mov rcx, rax
    "ff 50 08"                       # 0B65: call [rax+8]
    "b9 e0 04 00 00"                 # 0B68: mov ecx, 4E0h
    "44 0f b7 5c 24 20"              # 0B6D: movzx r11d, word ptr [rsp+20h]
    "4c 89 19"                       # 0B73: mov [rcx], r11
    "0f b7 44 24 24"                 # 0B76: movzx eax, word ptr [rsp+24h]
    "48 89 41 02"                    # 0B7B: mov [rcx+2], rax
    "0f b7 44 24 28"                 # 0B7F: movzx eax, word ptr [rsp+28h]
    "48 89 41 04"                    # 0B84: mov [rcx+4], rax
    "0f b7 44 24 2c"                 # 0B88: movzx eax, word ptr [rsp+2Ch]
    "48 89 41 06"                    # 0B8D: mov [rcx+6], rax
    "0f b7 44 24 38"                 # 0B91: movzx eax, word ptr [rsp+38h]
    "66 89 41 08"                    # 0B96: mov [rcx+8], ax
    "48 83 c4 58"                    # 0B9A: add rsp, 58h
    "c3"                             # 0B9E: ret
    "90 90 90 90 90 90 90 90 90 90"  # 0B9F..0BA8: nop pad
    "c3"                             # 0BA9: ret
)
assert len(P1B_OLD) == len(P1B_NEW) == 98

# Patch 2: [103] SetupUtility IFR Boot Mode unhide (4 bytes at SetupUtility.efi 0x19180)
P2_FV_OFF = 0x16DFC0 + 0x19180  # 0x187140
P2_CTX_FV_OFF = 0x16DFC0 + 0x19178
P2_CTX_OLD = bytes.fromhex("0a 82 14 0a 12 00 02 00 00 00 01 00")
P2_OLD = bytes.fromhex("00 00 01 00")
P2_NEW = bytes.fromhex("fe 00 ff 00")

# Patch 3: [051] Ahci PE32 IsRaidController (RVA 0x0FF2, 2 bytes: mov al, 1 -> mov al, 0)
P3_PE_FV_OFF = 0x0E3318
P3_FV_OFF = P3_PE_FV_OFF + 0x0FF2  # 0x0E430A
P3_CTX_FV_OFF = P3_PE_FV_OFF + 0x0FE6
P3_CTX_OLD = bytes.fromhex("b9 04 01 00 00 66 39 4c 24 40 75 04 b0 01 eb 02")
P3_OLD = bytes.fromhex("b0 01")
P3_NEW = bytes.fromhex("b0 00")

# Patch 4: [217] UEFIT23DxeServiceBody PE32 ClassifyUefiBootDevice (RVA 0x2703..0x2709, 7 bytes)
P4_PE_FV_OFF = 0x416D60
P4_FV_OFF = P4_PE_FV_OFF + 0x2703  # 0x419463
P4_CTX_FV_OFF = P4_PE_FV_OFF + 0x26FC
P4_CTX_OLD = bytes.fromhex("0f b6 41 07 48 3b d0 75 07 b8 07 ef 00 00 eb 6e")
P4_OLD = bytes.fromhex("75 07 b8 07 ef 00 00")
P4_NEW = bytes.fromhex("90 90 b8 02 ef 00 00")

LZMA1_FILTERS = [{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 0x800000}]


def ffs_hdr_checksum(hdr24: bytes) -> int:
    s = sum(hdr24[i] for i in range(23) if i not in (16, 17))
    return (-s) & 0xFF


def ffs_data_checksum(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def fv_hdr_checksum(hdr: bytes) -> int:
    buf = bytearray(hdr)
    buf[0x32:0x34] = b"\x00\x00"
    words = struct.unpack(f"<{len(buf) // 2}H", buf)
    return (-sum(words)) & 0xFFFF


def update_guided_ffs_checksums(fv: bytearray, ffs_off: int, label: str) -> None:
    hdr = fv[ffs_off : ffs_off + 24]
    ffs_sz = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16)
    attr = hdr[19]
    sec_off = ffs_off + 24
    sec_sz = fv[sec_off] | (fv[sec_off + 1] << 8) | (fv[sec_off + 2] << 16)
    sec_type = fv[sec_off + 3]
    if sec_type != 0x02:
        raise ValueError(f"{label}: expected GUID_DEFINED section (0x02), got {sec_type:#x}")
    data_off = struct.unpack_from("<H", fv, sec_off + 20)[0]
    if data_off != 0x1C:
        raise ValueError(f"{label}: unexpected GUIDED DataOffset {data_off:#x}")

    # Recalculate CRC32 over GUIDED payload
    payload = bytes(fv[sec_off + data_off : sec_off + sec_sz])
    new_crc = zlib.crc32(payload) & 0xFFFFFFFF
    old_crc = struct.unpack_from("<I", fv, sec_off + 24)[0]
    struct.pack_into("<I", fv, sec_off + 24, new_crc)

    # Recalculate FFS header & data checksums
    new_hdr_cs = ffs_hdr_checksum(bytes(fv[ffs_off : ffs_off + 24]))
    fv[ffs_off + 16] = new_hdr_cs
    if attr & 0x40:
        new_data_cs = ffs_data_checksum(bytes(fv[ffs_off + 24 : ffs_off + ffs_sz]))
    else:
        new_data_cs = 0xAA
    fv[ffs_off + 17] = new_data_cs
    print(f"  [checksum] {label}: CRC32 {old_crc:#010x} -> {new_crc:#010x}, FFS hdr={new_hdr_cs:#04x} data={new_data_cs:#04x}")


def verify_guided_ffs(fv: bytes, ffs_off: int, label: str) -> None:
    hdr = fv[ffs_off : ffs_off + 24]
    ffs_sz = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16)
    attr = hdr[19]
    assert hdr[16] == ffs_hdr_checksum(hdr), f"{label}: FFS header checksum mismatch"
    if attr & 0x40:
        assert hdr[17] == ffs_data_checksum(fv[ffs_off + 24 : ffs_off + ffs_sz]), f"{label}: FFS data checksum mismatch"
    sec_off = ffs_off + 24
    sec_sz = fv[sec_off] | (fv[sec_off + 1] << 8) | (fv[sec_off + 2] << 16)
    data_off = struct.unpack_from("<H", fv, sec_off + 20)[0]
    stored_crc = struct.unpack_from("<I", fv, sec_off + 24)[0]
    calc_crc = zlib.crc32(fv[sec_off + data_off : sec_off + sec_sz]) & 0xFFFFFFFF
    assert stored_crc == calc_crc, f"{label}: GUIDED CRC32 mismatch ({stored_crc:#x} != {calc_crc:#x})"


def main() -> int:
    parser = argparse.ArgumentParser(description="Patch Toshiba Satellite U840-10M InsydeH2O v1.60 BIOS for pure UEFI ACPI.")
    parser.add_argument("--input", default="bios.bin", help="Input stock BIOS ROM (default: bios.bin)")
    parser.add_argument("--output", default="patched_bios.bin", help="Output patched BIOS ROM (default: patched_bios.bin)")
    parser.add_argument("--skip-unhide", action="store_true", help="Skip optional SetupUtility Boot Mode unhide patch")
    args = parser.parse_args()

    in_path = Path(args.input).resolve()
    out_path = Path(args.output).resolve()
    if in_path == out_path:
        print("ERROR: refusing to overwrite input ROM!", file=sys.stderr)
        return 1

    rom = in_path.read_bytes()
    if len(rom) != EXPECTED_SIZE:
        print(f"ERROR: unexpected ROM size {len(rom):#x} (expected {EXPECTED_SIZE:#x})", file=sys.stderr)
        return 1

    sha = hashlib.sha256(rom).hexdigest().upper()
    if sha != EXPECTED_SHA256:
        print(f"ERROR: SHA256 mismatch!\n  got:      {sha}\n  expected: {EXPECTED_SHA256}", file=sys.stderr)
        return 1
    print(f"[OK] Verified input {in_path.name} ({len(rom):#x} bytes, SHA256={sha})")

    # 1. Extract and decompress FV_MAIN_WRAPPER LZMA1 stream
    orig_ffs_sz = rom[WRAPPER_FFS_OFF + 20] | (rom[WRAPPER_FFS_OFF + 21] << 8) | (rom[WRAPPER_FFS_OFF + 22] << 16)
    orig_sec_sz = rom[WRAPPER_SEC_OFF] | (rom[WRAPPER_SEC_OFF + 1] << 8) | (rom[WRAPPER_SEC_OFF + 2] << 16)
    uncomp_len, comp_type = struct.unpack_from("<IB", rom, WRAPPER_SEC_OFF + 4)
    assert uncomp_len == EXPECTED_UNCOMP_LEN and comp_type == 0x02, "Unexpected FV_MAIN_WRAPPER compression header"
    lzma_hdr = rom[WRAPPER_LZMA_HDR_OFF : WRAPPER_LZMA_DATA_OFF]
    assert lzma_hdr == bytes.fromhex("5d 00 00 80 00 10 00 78 00 00 00 00 00"), f"Unexpected LZMA1 header: {lzma_hdr.hex()}"

    comp_stream = rom[WRAPPER_LZMA_DATA_OFF : WRAPPER_FFS_OFF + orig_ffs_sz]
    decomp = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA1_FILTERS)
    uncomp = decomp.decompress(comp_stream)
    assert len(uncomp) == EXPECTED_UNCOMP_LEN, f"Decompressed length {len(uncomp):#x} != {EXPECTED_UNCOMP_LEN:#x}"
    print(f"[OK] Decompressed FV_MAIN_WRAPPER ({len(comp_stream):#x} -> {len(uncomp):#x} bytes)")

    prefix = uncomp[:DXE_FV_PREFIX_LEN]
    dxe_fv = bytearray(uncomp[DXE_FV_PREFIX_LEN:])
    assert len(dxe_fv) == DXE_FV_LEN

    # Sanity-check unmodified target FFS checksums before patching
    verify_guided_ffs(dxe_fv, FFS_123_OFF, "123_SmmPlatform (pre)")
    verify_guided_ffs(dxe_fv, FFS_103_OFF, "103_SetupUtility (pre)")
    verify_guided_ffs(dxe_fv, FFS_051_OFF, "051_Ahci (pre)")
    verify_guided_ffs(dxe_fv, FFS_217_OFF, "217_UEFIT23DxeServiceBody (pre)")

    # 2. Apply Patch 1a & 1b to [123] SmmPlatform (preserved unchanged)
    assert bytes(dxe_fv[P1A_FV_OFF : P1A_FV_OFF + len(P1A_OLD)]) == P1A_OLD, "Patch 1a mismatch"
    dxe_fv[P1A_FV_OFF : P1A_FV_OFF + len(P1A_NEW)] = P1A_NEW
    print(f"[PATCH 1a] SmmPlatform DXE_DEPEX @ DXE FV {P1A_FV_OFF:#x}: EFI_SMM_THUNK_PROTOCOL -> EFI_SMM_BASE_PROTOCOL")

    assert bytes(dxe_fv[P1B_FV_OFF : P1B_FV_OFF + len(P1B_OLD)]) == P1B_OLD, "Patch 1b mismatch"
    dxe_fv[P1B_FV_OFF : P1B_FV_OFF + len(P1B_NEW)] = P1B_NEW
    print(f"[PATCH 1b] SmmPlatform SW SMI 0xB2 guard @ DXE FV {P1B_FV_OFF:#x}: added NULL check on mSmmThunk")

    update_guided_ffs_checksums(dxe_fv, FFS_123_OFF, "123_SmmPlatform")

    # 3. Apply Patch 2 to [103] SetupUtility (optional Boot Mode unhide)
    if not args.skip_unhide:
        assert bytes(dxe_fv[P2_CTX_FV_OFF : P2_CTX_FV_OFF + len(P2_CTX_OLD)]) == P2_CTX_OLD, "Patch 2 context mismatch"
        assert bytes(dxe_fv[P2_FV_OFF : P2_FV_OFF + len(P2_OLD)]) == P2_OLD, "Patch 2 bytes mismatch"
        dxe_fv[P2_FV_OFF : P2_FV_OFF + len(P2_NEW)] = P2_NEW
        print(f"[PATCH 2 ] SetupUtility IFR @ DXE FV {P2_FV_OFF:#x} (SetupUtility.efi 0x19180): [0, 1] -> [254, 255]")
        update_guided_ffs_checksums(dxe_fv, FFS_103_OFF, "103_SetupUtility")

    # 4. Apply Patch 3 to [051] Ahci (install BlockIo on RAID-mode SATA controller 0x0104)
    assert bytes(dxe_fv[P3_CTX_FV_OFF : P3_CTX_FV_OFF + len(P3_CTX_OLD)]) == P3_CTX_OLD, "Patch 3 context mismatch"
    assert bytes(dxe_fv[P3_FV_OFF : P3_FV_OFF + len(P3_OLD)]) == P3_OLD, "Patch 3 bytes mismatch"
    dxe_fv[P3_FV_OFF : P3_FV_OFF + len(P3_NEW)] = P3_NEW
    print(f"[PATCH 3 ] Ahci IsRaidController @ DXE FV {P3_FV_OFF:#x} (Ahci.efi RVA 0x0FF2): mov al, 1 -> mov al, 0")
    update_guided_ffs_checksums(dxe_fv, FFS_051_OFF, "051_Ahci")

    # 5. Apply Patch 4 to [217] UEFIT23DxeServiceBody (classify unmatched SATA ports as 0xEF02 HDD)
    assert bytes(dxe_fv[P4_CTX_FV_OFF : P4_CTX_FV_OFF + len(P4_CTX_OLD)]) == P4_CTX_OLD, "Patch 4 context mismatch"
    assert bytes(dxe_fv[P4_FV_OFF : P4_FV_OFF + len(P4_OLD)]) == P4_OLD, "Patch 4 bytes mismatch"
    dxe_fv[P4_FV_OFF : P4_FV_OFF + len(P4_NEW)] = P4_NEW
    print(f"[PATCH 4 ] UEFIT23DxeServiceBody @ DXE FV {P4_FV_OFF:#x} (RVA 0x2703): fallback SATA ports -> 0xEF02 (HDD)")
    update_guided_ffs_checksums(dxe_fv, FFS_217_OFF, "217_UEFIT23DxeServiceBody")

    # Verify inner DXE FV header checksum
    inner_fv_hdr = bytes(dxe_fv[:0x48])
    assert struct.unpack_from("<H", inner_fv_hdr, 0x32)[0] == fv_hdr_checksum(inner_fv_hdr), "Inner DXE FV header checksum mismatch"

    # 4. Recompress DXE FV with exact LZMA1 parameters
    new_uncomp = prefix + bytes(dxe_fv)
    comp = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=LZMA1_FILTERS)
    new_comp = comp.compress(new_uncomp) + comp.flush()

    new_sec_sz = 9 + 13 + len(new_comp)  # 4B sec hdr + 4B uncomp_len + 1B comp_type + 13B LZMA1 hdr + stream
    new_ffs_sz = 24 + new_sec_sz
    max_ffs_sz = WRAPPER_FV_LEN - WRAPPER_FV_HDR_LEN
    if new_ffs_sz > max_ffs_sz:
        print(f"ERROR: recompressed FFS ({new_ffs_sz:#x}) exceeds FV_MAIN_WRAPPER capacity ({max_ffs_sz:#x})!", file=sys.stderr)
        return 1
    print(f"[OK] Recompressed FV_MAIN_WRAPPER ({len(comp_stream):#x} -> {len(new_comp):#x} bytes, free={max_ffs_sz - new_ffs_sz:#x})")

    # 5. Rebuild patched ROM image
    patched = bytearray(rom)
    # Fill wrapper payload area with 0xFF
    patched[WRAPPER_FFS_OFF : WRAPPER_FV_OFF + WRAPPER_FV_LEN] = b"\xFF" * max_ffs_sz

    # Write wrapper FFS header (copy original, update size + checksums)
    w_ffs_hdr = bytearray(rom[WRAPPER_FFS_OFF : WRAPPER_FFS_OFF + 24])
    w_ffs_hdr[20] = new_ffs_sz & 0xFF
    w_ffs_hdr[21] = (new_ffs_sz >> 8) & 0xFF
    w_ffs_hdr[22] = (new_ffs_sz >> 16) & 0xFF

    # Build compression section (type=0x01, comp_type=0x02)
    w_sec_hdr = bytearray(9)
    w_sec_hdr[0] = new_sec_sz & 0xFF
    w_sec_hdr[1] = (new_sec_sz >> 8) & 0xFF
    w_sec_hdr[2] = (new_sec_sz >> 16) & 0xFF
    w_sec_hdr[3] = 0x01
    struct.pack_into("<IB", w_sec_hdr, 4, EXPECTED_UNCOMP_LEN, 0x02)

    w_ffs_data = bytes(w_sec_hdr) + lzma_hdr + new_comp
    assert len(w_ffs_data) == new_sec_sz

    w_ffs_hdr[16] = ffs_hdr_checksum(bytes(w_ffs_hdr))
    w_ffs_hdr[17] = ffs_data_checksum(w_ffs_data)

    patched[WRAPPER_FFS_OFF : WRAPPER_FFS_OFF + 24] = w_ffs_hdr
    patched[WRAPPER_SEC_OFF : WRAPPER_SEC_OFF + new_sec_sz] = w_ffs_data

    # 6. Full round-trip verification before writing
    assert len(patched) == EXPECTED_SIZE
    assert struct.unpack_from("<H", patched, WRAPPER_FV_OFF + 0x32)[0] == fv_hdr_checksum(bytes(patched[WRAPPER_FV_OFF : WRAPPER_FV_OFF + 0x48]))
    rt_hdr = bytes(patched[WRAPPER_FFS_OFF : WRAPPER_FFS_OFF + 24])
    rt_ffs_sz = rt_hdr[20] | (rt_hdr[21] << 8) | (rt_hdr[22] << 16)
    rt_data = bytes(patched[WRAPPER_SEC_OFF : WRAPPER_FFS_OFF + rt_ffs_sz])
    assert rt_hdr[16] == ffs_hdr_checksum(rt_hdr), "Round-trip wrapper FFS hdr checksum failed"
    assert rt_hdr[17] == ffs_data_checksum(rt_data), "Round-trip wrapper FFS data checksum failed"
    rt_decomp = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA1_FILTERS).decompress(rt_data[9 + 13 :])
    assert rt_decomp == new_uncomp, "Round-trip LZMA1 decompression mismatch"
    rt_fv = rt_decomp[DXE_FV_PREFIX_LEN:]
    verify_guided_ffs(rt_fv, FFS_123_OFF, "123_SmmPlatform (round-trip)")
    verify_guided_ffs(rt_fv, FFS_103_OFF, "103_SetupUtility (round-trip)")
    verify_guided_ffs(rt_fv, FFS_051_OFF, "051_Ahci (round-trip)")
    verify_guided_ffs(rt_fv, FFS_217_OFF, "217_UEFIT23DxeServiceBody (round-trip)")
    assert rt_fv[P1A_FV_OFF : P1A_FV_OFF + len(P1A_NEW)] == P1A_NEW
    assert rt_fv[P1B_FV_OFF : P1B_FV_OFF + len(P1B_NEW)] == P1B_NEW
    if not args.skip_unhide:
        assert rt_fv[P2_FV_OFF : P2_FV_OFF + len(P2_NEW)] == P2_NEW
    assert rt_fv[P3_FV_OFF : P3_FV_OFF + len(P3_NEW)] == P3_NEW
    assert rt_fv[P4_FV_OFF : P4_FV_OFF + len(P4_NEW)] == P4_NEW
    # Confirm everything outside FV_MAIN_WRAPPER is byte-identical to original
    assert bytes(patched[:WRAPPER_FV_OFF]) == rom[:WRAPPER_FV_OFF]
    assert bytes(patched[WRAPPER_FV_OFF + WRAPPER_FV_LEN :]) == rom[WRAPPER_FV_OFF + WRAPPER_FV_LEN :]

    out_path.write_bytes(patched)
    out_sha = hashlib.sha256(patched).hexdigest().upper()
    print(f"[OK] Round-trip verified! Wrote {out_path.name} ({len(patched):#x} bytes, SHA256={out_sha})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
