#!/usr/bin/env python3
"""
MT1369/MTK DVD Firmware Unpacker for Philips DVP5996K_93
Handles:
  - 8051 code bank extraction
  - MTKOSD resource parsing
  - Firmware structure analysis
"""

import struct
import os
import sys

class MTKFirmware:
    def __init__(self, filepath):
        with open(filepath, 'rb') as f:
            self.data = f.read()
        self.size = len(self.data)
        
    def analyze(self):
        """Full firmware analysis"""
        print("=" * 70)
        print("  MEDIATEK MT1369 FIRMWARE ANALYSIS - Philips DVP5996K_93")
        print("=" * 70)
        print(f"  File size: {self.size} bytes (0x{self.size:X})")
        print(f"  Architecture: 8051 (MCS-51) + MediaTek MT1369 DVD SoC")
        
        # Identify code banks
        self.find_code_banks()
        
        # Find resource sections
        self.find_resources()
        
        # Find string tables
        self.find_string_tables()
        
        # OSD analysis
        self.analyze_osd()
        
        # Summary
        self.print_summary()
    
    def find_code_banks(self):
        """Identify 8051 code banks (each 64KB starting with LJMP)"""
        print(f"\n{'─' * 70}")
        print("  CODE BANKS (8051 Executable Code)")
        print(f"{'─' * 70}")
        
        self.code_banks = []
        bank_size = 0x10000  # 64KB
        
        for bank_num in range(32):
            offset = bank_num * bank_size
            if offset >= self.size:
                break
                
            # Check if this bank starts with LJMP (0x02) at reset vector
            if self.data[offset] == 0x02:
                ljmp_target = struct.unpack('>H', self.data[offset+1:offset+3])[0]
                
                # Also check INT0 vector (offset 3) for LJMP
                has_int0 = (offset + 3 < self.size and self.data[offset+3] == 0x02)
                
                bank_type = "CODE"
                self.code_banks.append({
                    'num': bank_num,
                    'offset': offset,
                    'reset_target': ljmp_target,
                    'has_int0': has_int0
                })
                
                print(f"  Bank {bank_num:2d} @ 0x{offset:07X}: {bank_type:6s} "
                      f"| Reset → 0x{ljmp_target:04X} | INT0={'✓' if has_int0 else '✗'}")
            elif bank_num <= 7:
                print(f"  Bank {bank_num:2d} @ 0x{offset:07X}: HYBRID (code+data)")
            else:
                # Just note the first data bank
                if bank_num == 8:
                    print(f"  Bank {bank_num:2d} @ 0x{offset:07X}: DATA   (resource area start)")
                elif bank_num == len([b for b in range(32) if b*0x10000 < self.size]) - 1:
                    print(f"  ...  (banks 9-{bank_num-1}: resource data)")
                    print(f"  Bank {bank_num:2d} @ 0x{offset:07X}: DATA   (end of firmware)")
        
        print(f"\n  Total code banks: {len(self.code_banks)} ({len(self.code_banks) * 64}KB)")
    
    def find_resources(self):
        """Find resource areas and MTKOSD headers"""
        print(f"\n{'─' * 70}")
        print("  RESOURCE SECTIONS")
        print(f"{'─' * 70}")
        
        # Find MTKOSD headers
        mtkosd_positions = []
        pos = 0
        while True:
            pos = self.data.find(b'MTKOSD', pos)
            if pos == -1:
                break
            mtkosd_positions.append(pos)
            pos += 1
        
        print(f"\n  MTKOSD Headers found: {len(mtkosd_positions)}")
        for i, addr in enumerate(mtkosd_positions):
            sig = self.data[addr:addr+12]
            # Read some context after the header
            ctx = self.data[addr+12:addr+24]
            print(f"    [{i}] @ 0x{addr:07X}: {sig} | context: {ctx.hex()[:32]}")
        
        # Analyze first MTKOSD header (FONT resources)
        if mtkosd_positions:
            self.analyze_mtkosd_header(mtkosd_positions[0], "FONT area")
            if len(mtkosd_positions) > 1:
                self.analyze_mtkosd_header(mtkosd_positions[1], "OSD Layout area")
    
    def analyze_mtkosd_header(self, addr, label):
        """Parse an MTKOSD header"""
        print(f"\n  --- {label} @ 0x{addr:07X} ---")
        
        # Skip "MTKOSD 0.1\0" (11 bytes)
        hdr_start = addr + 11
        remaining = self.data[hdr_start:hdr_start+32]
        
        # Try to find resource type markers
        for i in range(len(remaining) - 2):
            chunk = remaining[i:i+4]
            # Check for ASCII type identifiers
            if all(32 <= b < 127 or b == 0 for b in chunk[:3]):
                if chunk[0] != 0 and chunk[1] != 0:
                    text = chunk.rstrip(b'\x00').decode('ascii', errors='ignore')
                    if text.isalpha() and len(text) >= 3:
                        vals = struct.unpack_from('<BBH', remaining, i+3) if i+5 <= len(remaining) else None
                        print(f"    Resource type: '{text}' at +{i}")
    
    def find_string_tables(self):
        """Find major string table regions"""
        print(f"\n{'─' * 70}")
        print("  STRING TABLES & DATA REGIONS")
        print(f"{'─' * 70}")
        
        # Key regions identified from string analysis
        regions = [
            (0x000000, 0x008000, "Boot/Vector + early init code (bank 0 low)"),
            (0x008000, 0x010000, "Low-level I/O routines (bank 0 high)"),
            (0x033000, 0x034000, "System strings, debug messages, MT1369 info"),
            (0x075000, 0x076000, "Math/floating-point library strings"),
            (0x160E84, 0x162000, "FONT resources (MTKOSD 0.1)"),
            (0x180000, 0x190000, "OSD bitmap/pixmap data (high entropy, compressed)"),
            (0x198000, 0x1A2000, "OSD layout definitions & UI strings"),
            (0x19AA00, 0x19C000, "OSD resource table (MTKOSD 0.1)"),
        ]
        
        for start, end, desc in regions:
            print(f"  0x{start:07X}-0x{end:07X} ({end-start:>7,d} bytes): {desc}")
    
    def analyze_osd(self):
        """Analyze OSD resource table"""
        print(f"\n{'─' * 70}")
        print("  OSD RESOURCE TABLE ANALYSIS")
        print(f"{'─' * 70}")
        
        # The resource table at 0x19AA00
        table_addr = 0x19AA00
        if table_addr < self.size:
            entries = []
            for i in range(30):
                off = table_addr + i * 4
                if off + 4 > self.size:
                    break
                val = struct.unpack_from('<I', self.data, off)[0]
                if val > 0x1FF000 or val == 0x4F4B544D:  # beyond file or MTK magic
                    break
                entries.append(val)
            
            print(f"  Resource offset table at 0x{table_addr:07X}: {len(entries)} entries")
            for i, e in enumerate(entries):
                # Try to peek at what each entry points to
                content = ""
                if e < self.size:
                    chunk = self.data[e:e+16]
                    # Try ASCII
                    ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk[:12])
                    content = f" → {ascii_part}"
                print(f"    [{i:3d}] offset=0x{e:07X}{content}")
    
    def print_summary(self):
        """Print firmware summary"""
        print(f"\n{'═' * 70}")
        print("  FIRMWARE SUMMARY")
        print(f"{'═' * 70}")
        
        # Key features found in strings
        features = [
            "DivX VOD (Video on Demand) support",
            "HDMI/DVI output with HDCP",
            "SACD/DSD playback (Multi-channel & Stereo)",
            "Karaoke with scoring and vocal control",
            "USB mass storage + Memory Card support",
            "MP3 creation from CD/USB",
            "Progressive Scan (PAL/NTSC/Multi-standard)",
            "Dolby Digital / DTS decoding",
            "CD Upsampling (88.2kHz, 176.4kHz)",
            "Multi-language OSD (~12+ languages)",
            "JPEG playback / Picture CD (Kodak)",
            "EasyLink (Philips HDMI-CEC)",
            "DivX subtitles (Cyrillic support)",
        ]
        
        print("\n  Features identified:")
        for f in features:
            print(f"    • {f}")
        
        print(f"\n  Firmware Layout:")
        print(f"    ┌──────────────────────────────────────────┐")
        print(f"    │ 0x000000-0x06FFFF: 7×64KB 8051 Code Banks │")
        print(f"    │ 0x070000-0x07FFFF: Hybrid Code/Data        │")
        print(f"    │ 0x080000-0x17FFFF: Compressed Resources     │")
        print(f"    │ 0x180000-0x1AFFFF: OSD Layout + UI Strings  │")
        print(f"    │ 0x1B0000-0x1FDFFF: OSD Bitmaps/Graphics     │")
        print(f"    │ 0x1FE000-0x1FEFFF: Padding (0xFF)           │")
        print(f"    └──────────────────────────────────────────┘")
        print(f"\n  Total: {self.size:,} bytes ({self.size/(1024*1024):.1f} MB)")
        print(f"  Code: {len(self.code_banks) * 64}KB + ~40KB hybrid")
        print(f"  Resources: ~{((self.size - 0x80000) / 1024):.0f}KB")

    def extract_banks(self, output_dir="extracted"):
        """Extract code banks to individual files"""
        os.makedirs(output_dir, exist_ok=True)
        bank_size = 0x10000
        
        print(f"\nExtracting code banks to {output_dir}/")
        for bank in self.code_banks:
            start = bank['offset']
            end = min(start + bank_size, self.size)
            bank_data = self.data[start:end]
            
            filename = f"{output_dir}/bank_{bank['num']:02d}_0x{start:06X}.bin"
            with open(filename, 'wb') as f:
                f.write(bank_data)
            print(f"  {filename}: {len(bank_data)} bytes")
        
        # Extract resource area
        res_start = 0x80000
        res_data = self.data[res_start:]
        filename = f"{output_dir}/resources_0x{res_start:06X}.bin"
        with open(filename, 'wb') as f:
            f.write(res_data)
        print(f"  {filename}: {len(res_data)} bytes")
        
        # Extract OSD area
        osd_start = 0x180000
        osd_data = self.data[osd_start:0x1FE000]
        filename = f"{output_dir}/osd_data_0x{osd_start:06X}.bin"
        with open(filename, 'wb') as f:
            f.write(osd_data)
        print(f"  {filename}: {len(osd_data)} bytes")


if __name__ == '__main__':
    fw = MTKFirmware('DVP5996K_93.bin')
    fw.analyze()
    fw.extract_banks()
