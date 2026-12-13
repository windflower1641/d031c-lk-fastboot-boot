# d031c-lk-fastboot-boot

Binary patch and cert2 re-signing script for the CUBOT KingKong Star (D031C, MT6833) stock V14 LK (`lk.img`) so `fastboot boot` works for RAM-booting custom kernels without flashing `boot`.

No vendor binaries or signing keys are included. Provide your own stock `lk.img` and the matching MediaTek test image private key (`img_prvk.pem`, e.g. from `TheGammaSqueeze/mtk-lk-tools`).

## Target image

- Firmware: `TF955_CQ_D031C_6833_T0_EEA_V2.8.0.1_S250106_201518` (V14)
- `lk.img` (1,088,480 bytes) SHA-256: `2c442911425891448b152f58c7c77812ee84b00cd103fcf853a4fb4a427bec41`
- 2 MiB partition dump (zero-padded) SHA-256: `5238c919c8266ad4fd96438238b1135984de744d5a366341c89eaa158268bee5`

Every patch checks the expected original bytes before modifying them and aborts on mismatch.

## Usage

Requires Python 3 and `openssl`.

```sh
./patch_lk_fastboot_boot.py lk.img img_prvk.pem lk-patched-signed.bin
```

All patches are required for booting full Android (Keymaster and `/data` decryption) without manually adding `androidboot.*` arguments. For non-Android Linux or recovery RAM boots that do not use Keymaster or `force_normal_boot=1`, pass `--no-avb-rot --no-keep-vbmeta`.

Flash to **one** slot only (keep the other LK slot stock) with an unlocked bootloader and verified BROM recovery (`mtkclient` write/read-back):

```sh
mtk w lk_a lk-patched-signed.bin --preloader preloader_tf955_cq_d031c_6833_t0_eea.bin
```

Then boot an image from RAM on that slot:

```sh
fastboot boot boot.img
```

Note:

- The RAM-booted `boot.img` must be at most 65 MiB (`0x4100000` bytes), because it is temporarily backed up to `0x4d000000..0x51100000` during AVB verification.
- Because AVB runs on the stock slot during `fastboot boot`, any dm-verity warning prompt (e.g. `veritymode=eio`) will appear as on normal boot; press power once to continue.

## What the patches do

1. **`0x482df8cc` (partition `0x0dfacc`)**: set the `boot` table buffer pointer from `0` to `0x49100000` (fastboot download buffer) so `bootimg` decapsulation finds the downloaded image.
2. **`0x4822932c..0x48229385`** (replaces header `printf` block): back up the downloaded image to `0x4d000000` (inside the 128 MiB MMU-mapped download buffer `0x49100000..0x51100000`, past the 40 MiB stock `boot_a`), run stock AVB verification (`FUN_4825c0e0(0)`) and `androidboot.verifiedbootstate` (`FUN_48247c04`), restore the downloaded image, then run decap (`FUN_4824706c`), `prepare_kernel_dtb` (`FUN_4822a91c`), `bootargs_init` (`FUN_48229c90`), and append `androidboot.force_normal_boot=1`.
3. **`0x482295e2..0x48229609`** (replaces address `printf` block): call `FUN_48222660` to send the Root of Trust to the TEE (`SMC 0x82000120`) before jumping to Linux.
4. **`0x4822961a..0x48229626`**: fix the 6-arg vs 5-arg ABI mismatch when calling `FUN_48226bc8` (`kernel, tags, machtype, ramdisk_addr, ramdisk_size`).
5. **`0x4825be5c`, `0x4825be62`**: NOP the branches in `FUN_4825bdb8` that strip `androidboot.vbmeta.{hash_alg,size,digest}` from cmdline and move them into the DTB `/firmware/android` node, so the second `prepare_kernel_dtb` for the RAM-booted DTB does not erase them.
6. **cert2 re-sign**: update the `lk` data SHA-256 (OID `2.16.886.2454.2.1`) and re-sign cert2 TBS with RSA-PSS (SHA-256, MGF1-SHA-256, salt 32).

## Verification

Tested on a D031C running stock V14 with patched `lk_a` and stock `lk_b`:

- Normal boot from storage works unchanged.
- `fastboot boot` of a stock `boot_a`-derived image with an extra `androidboot.ramboot_proof=<nonce>` cmdline argument boots Android completely (`sys.boot_completed=1`, Keymaster and `/data` decryption succeed) with `ro.boot.ramboot_proof` set to `<nonce>`.
- A subsequent normal `adb reboot` clears `ro.boot.ramboot_proof`, confirming `boot_a` on UFS is untouched.
