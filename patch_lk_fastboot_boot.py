#!/usr/bin/env python3
"""Patch the D031C LK (official V14 lk.img) so that `fastboot boot` can work, and re-sign cert2.

1. boot table buffer (0x482df8cc): 0 -> 0x49100000, the fastboot download buffer,
   so that the shared bootimg decap finds the downloaded image.
2. 0x4822933c in the fastboot boot handler: `bl printf` (the "=====" banner) ->
   `bl 0x4822a91c` (prepare_kernel_dtb). Without it the boot image DTB is never
   merged with dtbo and copied to the tags address, which the normal boot path does
   right after decap.
3. 0x4822961a..0x48229626 in the fastboot boot handler: fix the ABI mismatch when
   calling FUN_48226bc8 (boot_linux wrapper). FUN_48226bc8 takes 5 arguments
   (kernel, tags, machtype, ramdisk_addr, ramdisk_size), whereas the handler passed
   6 arguments with cmdline inserted in r2, shifting machtype into ramdisk_addr and
   ramdisk_addr into ramdisk_size.
4. 0x48229372..0x4822937d in the fastboot boot handler: the "Page Size" header
   print -> `ldr r0, [r4, #0x20]; nop x3; bl 0x48229c90` (bootargs_init(tags)).
   The normal path calls bootargs_init, which puts the DTB /chosen/bootargs
   (console=, vmalloc=400M, clk_ignore_unused, ramoops.*, ...) in front of the
   LK cmdline and keeps what was appended before; fastboot boot never calls it.
   r4 is the copied boot image header and +0x20 its tags_addr, where
   prepare_kernel_dtb (patch 2) has already put the DTB.

5. 0x4822932c..0x48229385 and 0x482295e2..0x48229609 in the fastboot boot handler
   (replaces the header/address printf blocks, subsuming patches 2 and 4):
   - Back up the downloaded boot image from r6 (0x49100000, r9 bytes) to 0x4d000000
     (still inside the 128 MiB MMU-mapped download buffer 0x49100000..0x51100000,
     well past the 40 MiB stock boot_a copy at 0x49100000..0x4b900000).
   - Call FUN_4825c0e0(0) (AVB verify stock slot from storage, populate root-of-trust
     OS version / patch level / vbmeta digest globals and AVB cmdline args) and
     FUN_48247c04() (append androidboot.verifiedbootstate=orange).
   - Restore the downloaded boot image from 0x4d000000 back to 0x49100000.
   - Run decap (FUN_4824706c), prepare_kernel_dtb (FUN_4822a91c),
     bootargs_init (FUN_48229c90), and append "androidboot.force_normal_boot=1".
   - Before jumping to the kernel (0x482295e2), call FUN_48222660() to send the
     root of trust to the TEE via SMC 0x82000120.
6. 0x4825be5c and 0x4825be62 in FUN_4825bdb8 (AVB post-process): NOP the two
   branches that strip androidboot.vbmeta.{hash_alg,size,digest} out of the
   cmdline and move them into the DTB /firmware/android node. Because patch 5
   runs a second prepare_kernel_dtb() for the RAM boot image's own DTB, any
   properties placed into the DTB by FUN_4825bdb8 would be overwritten; keeping
   them in cmdline preserves ro.boot.vbmeta.* for both normal boot and custom
   RAM-boot DTBs.

The lk data hash in cert2 is replaced and the cert2 TBS is signed again with the
MediaTek test image key (RSA-PSS, SHA-256, MGF1-SHA-256, salt 32).

usage: patch_lk_fastboot_boot.py lk.img img_prvk.pem out.bin [--no-dtb] [--no-args]
       [--no-bootargs] [--no-avb-rot] [--no-keep-vbmeta]
"""

import argparse
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

LK_VA = 0x48200000
LK_BODY = 0x200  # partition offset of the lk payload
STOCK_LK_LEN = 1088480
STOCK_LK_SHA256 = '2c442911425891448b152f58c7c77812ee84b00cd103fcf853a4fb4a427bec41'
CERT2 = 0xE16D0  # partition offset of the lk cert2 DER
CERT2_LEN = 0x3D6
OID_DATA_HASH = bytes.fromhex(
    '060760867693160201032100'
)  # 2.16.886.2454.2.1, BIT STRING (33, 0 unused bits)
OID_HDR_HASH = bytes.fromhex('060760867693160204032100')  # 2.16.886.2454.2.4


def thumb_bl(at, target):
    off = target - (at + 4)
    assert -(1 << 24) <= off < (1 << 24) and off % 2 == 0
    s = (off >> 24) & 1
    i1, i2 = (off >> 23) & 1, (off >> 22) & 1
    imm10, imm11 = (off >> 12) & 0x3FF, (off >> 1) & 0x7FF
    j1, j2 = (~i1 ^ s) & 1, (~i2 ^ s) & 1
    hw1 = 0xF000 | s << 10 | imm10
    hw2 = 0xD000 | j1 << 13 | j2 << 11 | imm11
    return struct.pack('<HH', hw1, hw2)


def thumb_blx(at, target):
    assert target % 4 == 0
    off = target - ((at + 4) & ~3)
    assert -(1 << 24) <= off < (1 << 24) and off % 4 == 0
    s = (off >> 24) & 1
    i1, i2 = (off >> 23) & 1, (off >> 22) & 1
    imm10h, imm10l = (off >> 12) & 0x3FF, (off >> 2) & 0x3FF
    j1, j2 = (~i1 ^ s) & 1, (~i2 ^ s) & 1
    hw1 = 0xF000 | s << 10 | imm10h
    hw2 = 0xC000 | j1 << 13 | j2 << 11 | imm10l << 1
    return struct.pack('<HH', hw1, hw2)


def thumb_mov_imm16(rd, imm16, top=False):
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    hw1 = (0xF2C0 if top else 0xF240) | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack('<HH', hw1, hw2)


def patch(img, va, old, new):
    off = va - LK_VA + LK_BODY
    if img[off : off + len(old)] != old:
        raise SystemExit(
            f'unexpected bytes at {va:#x}: {img[off : off + len(old)].hex()}'
        )
    img[off : off + len(new)] = new
    print(f'{va:#x} (partition {off:#x}): {old.hex()} -> {new.hex()}')


def der_len(b, i):
    """Return (header length, content length) of the DER element at b[i]."""
    n = b[i + 1]
    if n < 0x80:
        return 2, n
    k = n & 0x7F
    return 2 + k, int.from_bytes(b[i + 2 : i + 2 + k], 'big')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('lk', type=Path)
    ap.add_argument('key', type=Path)
    ap.add_argument('out', type=Path)
    ap.add_argument(
        '--no-dtb', action='store_true', help='skip the prepare_kernel_dtb call patch'
    )
    ap.add_argument(
        '--no-args',
        action='store_true',
        help='skip the FUN_48226bc8 5-argument ABI fix',
    )
    ap.add_argument(
        '--no-bootargs', action='store_true', help='skip the bootargs_init call patch'
    )
    ap.add_argument(
        '--no-avb-rot',
        action='store_true',
        help='skip patch 5 (AVB verify + force_normal_boot + root of trust SMC)',
    )
    ap.add_argument(
        '--no-keep-vbmeta',
        action='store_true',
        help='skip patch 6 (keep androidboot.vbmeta.* in cmdline instead of moving to DTB)',
    )
    a = ap.parse_args()

    if a.lk.resolve() == a.out.resolve():
        raise SystemExit('refusing to overwrite input image in place')

    img = bytearray(a.lk.read_bytes())
    if len(img) < STOCK_LK_LEN or any(img[STOCK_LK_LEN:]):
        raise SystemExit(
            f'unexpected input size or non-zero trailing bytes: {len(img)} bytes'
        )
    got_sha = hashlib.sha256(img[:STOCK_LK_LEN]).hexdigest()
    if got_sha != STOCK_LK_SHA256:
        raise SystemExit(
            f'unexpected stock lk.img SHA-256: {got_sha} (expected {STOCK_LK_SHA256})'
        )

    orig_cert = bytes(img[CERT2 : CERT2 + CERT2_LEN])

    patch(img, 0x482DF8CC, bytes(4), struct.pack('<I', 0x49100000))
    if not a.no_avb_rot:
        # Patch 5 part A (0x4822932c..0x48229386, 90 bytes; subsumes patches 2 and 4):
        # save RAM image -> AVB verify -> verifiedbootstate -> restore RAM image ->
        # decap -> prepare_kernel_dtb -> bootargs_init -> force_normal_boot=1
        slot_a_va = 0x4822932C
        slot_a_len = 0x48229386 - slot_a_va
        old_a = bytes(
            img[slot_a_va - LK_VA + LK_BODY : slot_a_va - LK_VA + LK_BODY + slot_a_len]
        )
        # Verify expected head/tail of the original header-printf block
        if old_a[:4] != struct.pack('<2H', 0x4630, 0x4DD2) or old_a[-4:] != thumb_bl(
            0x48229382, 0x48233E54
        ):
            raise SystemExit('unexpected bytes in header-printf block')

        code_a = bytearray()
        emit = lambda b: code_a.extend(b)
        pc = lambda: slot_a_va + len(code_a)

        # memcpy(0x4d000000, r6, r9)
        emit(struct.pack('<4H', 0x204D, 0x0600, 0x4631, 0x464A))
        emit(thumb_blx(pc(), 0x48234DFC))
        # FUN_4825c0e0(0)  (AVB verify stock slot_a, populate RoT globals + cmdline)
        emit(struct.pack('<H', 0x2000))
        emit(thumb_bl(pc(), 0x4825C0E0))
        # FUN_48247c04()   (append androidboot.verifiedbootstate=orange)
        emit(thumb_bl(pc(), 0x48247C04))
        # memcpy(r6, 0x4d000000, r9)
        emit(struct.pack('<4H', 0x4630, 0x214D, 0x0609, 0x464A))
        emit(thumb_blx(pc(), 0x48234DFC))
        # FUN_4824706c(r6) (decap RAM boot image)
        emit(struct.pack('<H', 0x4630))
        emit(thumb_bl(pc(), 0x4824706C))
        # FUN_4822a91c()   (prepare_kernel_dtb)
        emit(thumb_bl(pc(), 0x4822A91C))
        # FUN_48229c90([r4, #0x20]) (bootargs_init(tags))
        emit(struct.pack('<H', 0x6A20))
        emit(thumb_bl(pc(), 0x48229C90))
        # FUN_48229f04("androidboot.force_normal_boot=1" @ 0x482960ac)
        emit(thumb_mov_imm16(0, 0x60AC, top=False))
        emit(thumb_mov_imm16(0, 0x4829, top=True))
        emit(thumb_bl(pc(), 0x48229F04))
        # r7 = 0; [r4, #7] = 0 (required by following code at 0x48229388)
        emit(struct.pack('<2H', 0x2700, 0x71E7))
        if len(code_a) > slot_a_len or (slot_a_len - len(code_a)) % 2 != 0:
            raise SystemExit(f'patch 5 part A overflow: {len(code_a)} > {slot_a_len}')
        code_a.extend(struct.pack('<H', 0xBF00) * ((slot_a_len - len(code_a)) // 2))
        patch(img, slot_a_va, old_a, bytes(code_a))

        # Patch 5 part B (0x482295e2..0x4822960a, 40 bytes):
        # replace address/cmdline printf block with FUN_48222660() (send RoT to TEE)
        slot_b_va = 0x482295E2
        slot_b_len = 0x4822960A - slot_b_va
        old_b = bytes(
            img[slot_b_va - LK_VA + LK_BODY : slot_b_va - LK_VA + LK_BODY + slot_b_len]
        )
        if old_b[:4] != struct.pack('<2H', 0x483B, 0x68E1) or old_b[-4:] != thumb_bl(
            0x48229606, 0x48233E54
        ):
            raise SystemExit('unexpected bytes in address-printf block')
        code_b = thumb_bl(slot_b_va, 0x48222660) + struct.pack('<H', 0xBF00) * (
            (slot_b_len - 4) // 2
        )
        patch(img, slot_b_va, old_b, code_b)
    else:
        if not a.no_dtb:
            patch(
                img,
                0x4822933C,
                thumb_bl(0x4822933C, 0x48233E54),
                thumb_bl(0x4822933C, 0x4822A91C),
            )
        if not a.no_bootargs:
            # 48229372: ldr r0,[pc,#0x31c]; mov r1,r5; ldr r2,[r4,#0x24]; add r0,pc; bl printf
            #        -> ldr r0,[r4,#0x20]; nop; nop; nop; bl bootargs_init
            patch(
                img,
                0x48229372,
                struct.pack('<4H', 0x48C7, 0x4629, 0x6A62, 0x4478)
                + thumb_bl(0x4822937A, 0x48233E54),
                struct.pack('<4H', 0x6A20, 0xBF00, 0xBF00, 0xBF00)
                + thumb_bl(0x4822937A, 0x48229C90),
            )
    if not a.no_args:
        # 4822961a..48229626: 6-arg call -> 5-arg call matching FUN_48226bc8
        #   mov r2, r0; ldr r3, [r4, #0x14]; mov r0, r5; ldr r5, [r4, #0x10];
        #   str r5, [sp]; nop; nop
        patch(
            img,
            0x4822961A,
            struct.pack('<7H', 0x4632, 0x4603, 0x4628, 0x6965, 0x9500, 0x6925, 0x9501),
            struct.pack('<7H', 0x4602, 0x6963, 0x4628, 0x6925, 0x9500, 0xBF00, 0xBF00),
        )
    if not a.no_keep_vbmeta:
        # Patch 6 (0x4825be5c..0x4825be65 in FUN_4825bdb8):
        # NOP cbz r0, 0x5beac and bne.w 0x5c016 so androidboot.vbmeta.{hash_alg,size,digest}
        # stay in cmdline instead of being stripped and moved to /firmware/android in DTB.
        patch(
            img,
            0x4825BE5C,
            struct.pack('<5H', 0xB330, 0x683B, 0x2B00, 0xF040, 0x80D8),
            struct.pack('<5H', 0xBF00, 0x683B, 0x2B00, 0xBF00, 0xBF00),
        )

    size = struct.unpack_from('<I', img, 4)[0]
    body = bytes(img[LK_BODY : LK_BODY + size])
    data_hash = hashlib.sha256(body + bytes(-len(body) % 16)).digest()
    hdr_hash = hashlib.sha256(img[:LK_BODY]).digest()

    cert = bytearray(orig_cert)
    i = cert.index(OID_HDR_HASH) + len(OID_HDR_HASH)
    if cert[i : i + 32] != hdr_hash:
        raise SystemExit('header hash in cert2 does not match')
    i = cert.index(OID_DATA_HASH) + len(OID_DATA_HASH)
    cert[i : i + 32] = data_hash

    # cert2 = SEQUENCE { tbs SEQUENCE, AlgorithmIdentifier, BIT STRING signature }
    h, _ = der_len(cert, 0)
    th, tl = der_len(cert, h)
    orig_tbs = orig_cert[h : h + th + tl]
    tbs = bytes(cert[h : h + th + tl])
    p = h + th + tl
    ah, al = der_len(cert, p)
    p += ah + al
    sh, sl = der_len(cert, p)
    if cert[p] != 0x03 or sl != 257 or cert[p + sh] != 0:
        raise SystemExit('unexpected cert2 signature BIT STRING layout')
    sig_off = p + sh + 1
    orig_sig = orig_cert[sig_off : sig_off + 256]

    pss = [
        '-sigopt',
        'rsa_padding_mode:pss',
        '-sigopt',
        'rsa_pss_saltlen:32',
        '-sigopt',
        'rsa_mgf1_md:sha256',
    ]
    with tempfile.TemporaryDirectory() as t:
        orig_tbs_f, orig_sig_f = Path(t, 'orig_tbs'), Path(t, 'orig_sig')
        tbs_f, sig_f, pub_f = Path(t, 'tbs'), Path(t, 'sig'), Path(t, 'pub')
        subprocess.run(
            ['openssl', 'pkey', '-in', a.key, '-pubout', '-out', pub_f], check=True
        )
        # Verify that the supplied key matches the original stock cert2 signature
        orig_tbs_f.write_bytes(orig_tbs)
        orig_sig_f.write_bytes(orig_sig)
        r = subprocess.run(
            [
                'openssl',
                'dgst',
                '-sha256',
                '-verify',
                pub_f,
                *pss,
                '-signature',
                orig_sig_f,
                orig_tbs_f,
            ],
            capture_output=True,
            check=False,
            text=True,
        )
        if r.returncode != 0:
            raise SystemExit(
                'signing key does not match the original stock lk.img cert2 signature'
            )

        tbs_f.write_bytes(tbs)
        subprocess.run(
            ['openssl', 'dgst', '-sha256', '-sign', a.key, *pss, '-out', sig_f, tbs_f],
            check=True,
        )
        sig = sig_f.read_bytes()
        if len(sig) != 256:
            raise SystemExit(f'unexpected RSA signature length: {len(sig)}')
        subprocess.run(
            [
                'openssl',
                'dgst',
                '-sha256',
                '-verify',
                pub_f,
                *pss,
                '-signature',
                sig_f,
                tbs_f,
            ],
            check=True,
        )
    cert[sig_off : sig_off + 256] = sig
    img[CERT2 : CERT2 + CERT2_LEN] = cert

    a.out.write_bytes(img)
    print(f'wrote {a.out}: data hash {data_hash.hex()}')


if __name__ == '__main__':
    main()
