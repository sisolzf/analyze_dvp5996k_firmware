#!/usr/bin/env radare2 -i
# radare2 analysis script for Philips DVP5996K_93 firmware (MT1369)
# Usage: radare2 -a 8051 -b 8 -i analyze_firmware.r2 DVP5996K_93.bin

e anal.verbose = true
e asm.arch = 8051
e asm.bits = 8

# Analyze code banks
s 0
aa
aac
aar
aae

# Show vector table
echo ""
echo "=== Interrupt Vector Table ==="
pd 1 @ 0x0000
pd 1 @ 0x0003
pd 1 @ 0x000b
pd 1 @ 0x0013
pd 1 @ 0x001b
pd 1 @ 0x0023
pd 1 @ 0x002b

echo ""
echo "=== Code Banks ==="
# Each bank has identical vector table
pd 1 @ 0x00000
pd 1 @ 0x10000
pd 1 @ 0x20000
pd 1 @ 0x30000
pd 1 @ 0x40000
pd 1 @ 0x50000
pd 1 @ 0x60000

echo ""
echo "=== OSD Resource Table (0x19AA00) ==="
pf 23I @ 0x19AA00
echo ""
echo "=== MTKOSD Headers ==="
pf S @ 0x160E84
pf S @ 0x19AA64

echo ""
echo "=== Key Strings ==="
pf S @ 0x334BB
echo ""
echo "=== Upgrade-related strings ==="
psz @ 0x33F00
