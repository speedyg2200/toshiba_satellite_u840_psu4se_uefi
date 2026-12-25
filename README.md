# Toshiba Satellite U840 PSU4SE BIOS patcher (untested on other U840 models that also shipped with Windows 7, but should work)
## ⚠️ Warning! I am not responsible for any bricks caused by using this patcher!

On the U840 models that shipped with Windows 7, like the **PSU4SE**, there's no boot mode option in the BIOS to switch to UEFI boot.
There is also no BIOS update for them. Only the models that shipped on Windows 8 can be updated.
After dumping the current BIOS with **fptw64** and loading it in **UEFITool**,
I discovered it actually has support for UEFI, just the toggle is hidden, since Windows 7
did not support UEFI. After a bit of digging, I found out UEFI can be toggled in a modified
grub shell with:

`setup_var 0x79 0x02` (UEFI Boot)

`setup_var 0x79 0x01` (Legacy CSM Boot)

However, after trying to boot a Windows 10 PE, I got hit with an ACPI BIOS Error BSOD. I discovered that the UEFI support
in this BIOS version (1.60) is unfinished and half-baked, after checking dmesg on Alpine Linux.
After fixing this, another problem came up, it would erase any boot entry at startup. Luckily this was fixed too.

# Patcher usage

`patch_bios.py` solves all the issues mentioned earlier, and unhides the "Boot Mode" selection in the BIOS.
First of all, download and unzip fptw64 from [here](https://github.com/speedyg2200/toshiba_satellite_u840_psu4se_uefi/raw/refs/heads/main/Flash%20Programming%20Tool.zip)
and dump your current BIOS with:

`fptw64.exe -bios -d bios.bin`

Put bios.bin in the same directory as patch_bios.bin and run:

`python patch_bios.py`

The script will output patched_bios.bin if it succeeds.
And finally, flash it with:

`fptw64.exe -bios -f patched_bios.bin`

Reboot, press F2 at startup to enter the BIOS, go to Advanced --> System Configuration and change the boot mode to UEFI and you're good to go.
