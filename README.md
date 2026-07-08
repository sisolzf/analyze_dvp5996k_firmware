# Philips DVP5996K_93 固件分析

> DVD播放器固件逆向工程分析 — MediaTek MT1369 SoC (8051 架构)

---

## 目录

- [项目背景](#项目背景)
- [环境准备](#环境准备)
- [分析流程](#分析流程)
  - [第一步：文件识别与基础扫描](#第一步文件识别与基础扫描)
  - [第二步：架构确认与中断向量分析](#第二步架构确认与中断向量分析)
  - [第三步：代码Bank结构解析](#第三步代码bank结构解析)
  - [第四步：字符串表与功能识别](#第四步字符串表与功能识别)
  - [第五步：资源区与OSD格式分析](#第五步资源区与osd格式分析)
  - [第六步：解压尝试与XOR检测](#第六步解压尝试与xor检测)
  - [第七步：固件解包与提取](#第七步固件解包与提取)
- [固件内存布局](#固件内存布局)
- [中断向量表](#中断向量表)
- [MTKOSD 0.1 资源格式](#mtkosd-01-资源格式)
- [识别的主要功能特性](#识别的主要功能特性)
- [生成文件说明](#生成文件说明)
- [已知限制与后续工作](#已知限制与后续工作)
- [深度分析：SACD 光盘识别与播放决策流程](#深度分析sacd-光盘识别与播放决策流程)
- [深度分析：DVD-R 光盘内容类型识别流程](#深度分析dvd-r-光盘内容类型识别流程)
- [深度分析：DVD 区域码限制机制](#深度分析dvd-区域码限制机制)

---

## 项目背景

`DVP5996K_93.bin` 是飞利浦 DVP5996K_93 DVD播放器的固件镜像文件。该设备早已超过服务期，无官方售后支持。本项目的目标是使用 radare2 对该固件进行逆向分析，解析其结构并提取可执行代码与资源数据。

| 属性 | 值 |
|------|-----|
| **文件名** | DVP5996K_93.bin |
| **文件大小** | 2,093,056 字节 (0x1FF000 = ~2.0 MB) |
| **芯片** | MediaTek MT1369 DVD 解码 SoC |
| **CPU 架构** | 8051 (MCS-51) 8-bit 微控制器 |
| **OSD 格式** | MTKOSD 0.1 (MediaTek On-Screen Display) |
| **代码大小** | ~448 KB (7 个 64KB 代码 Bank) |
| **资源大小** | ~1,532 KB (字体、位图、UI 字符串等) |

---

## 环境准备

### 工具依赖

| 工具 | 用途 |
|------|------|
| `radare2` (v5.5.0) | 8051 反汇编与二进制分析 |
| `xxd` | 十六进制数据查看 |
| `strings` | 可打印字符串提取 |
| `file` | 文件类型识别 |
| `Python 3` | 自定义分析脚本 |

### radare2 基本用法

```bash
# 查看二进制信息
radare2 -a 8051 -b 8 -c "iI" DVP5996K_93.bin

# 反汇编指定地址
radare2 -a 8051 -b 8 -q -c "pd 10 @ 0x0000" DVP5996K_93.bin

# 完整分析模式
radare2 -A -a 8051 -b 8 DVP5996K_93.bin
```

---

## 分析流程

### 第一步：文件识别与基础扫描

**目标**：确定固件的基本属性 — 文件类型、大小、是否有可识别的签名。

```bash
# 1. 文件类型
file DVP5996K_93.bin
# 输出: data  （无标准 magic bytes，为原始固件镜像）

# 2. 文件大小
ls -lh DVP5996K_93.bin
# 输出: 2.0M  （2,093,056 字节 = 0x1FF000）

# 3. 十六进制头部
xxd DVP5996K_93.bin | head -80
# 首字节: 02 0e 2f 02 11 4c ...
# 0x02 = 8051 LJMP 指令 → 初步确认 8051 架构
```

**结论**：文件为原始固件镜像 (raw binary)，头部无标准文件系统签名，首字节 `0x02` 暗示 8051 架构。

---

### 第二步：架构确认与中断向量分析

**目标**：使用 radare2 以 8051 模式反汇编，确认中断向量表结构。

```bash
# 反汇编复位向量 (地址 0x0000)
radare2 -a 8051 -b 8 -c "pd 10" DVP5996K_93.bin
```

#### 反汇编输出

```asm
0x00000000    ljmp 0x0e2f       ; 复位向量 → 跳转到启动代码
0x00000003    ljmp 0x114c       ; INT0 外部中断0
0x00000006    nop
0x00000007    ljmp 0xf453       ; (未使用/特殊用途)
0x0000000a    ret
0x0000000b    ljmp 0x002e       ; Timer0 定时器0中断
0x0000000e    mov r7, #0x81     ; INT1 入口（内联处理）
...
0x0000002b    ljmp 0x12a0       ; Timer2 定时器2中断 (MT1369 扩展)
```

#### 完整中断向量表扫描

```bash
for addr in 0x0000 0x0003 0x000B 0x0013 0x001B 0x0023 0x002B 0x0033; do
  radare2 -a 8051 -b 8 -q -c "pd 1 @ $addr" DVP5996K_93.bin
done
```

**结论**：确认为标准 8051 中断向量表布局，共 8 个向量 (RESET, INT0, Timer0, INT1, Timer1, Serial, Timer2, 保留)。Timer2 向量 (`0x002B`) 使用 LJMP 表明使用了 MT1369 SoC 的扩展定时器。

---

### 第三步：代码 Bank 结构解析

**目标**：识别固件中的代码 Bank 边界。MT1369 按 64KB 为 Bank 单位组织代码空间，每个 Bank 以同样的 LJMP 向量表开头。

```bash
# 扫描每个 64KB 边界
for bank in $(seq 0 31); do
  offset=$((bank * 0x10000))
  first_byte=$(xxd -l 1 -s $offset DVP5996K_93.bin | awk '{print $2}')
  if [ "$first_byte" = "02" ]; then
    echo "Bank $bank @ $(printf '0x%07X' $offset): CODE"
  else
    echo "Bank $bank @ $(printf '0x%07X' $offset): DATA/RESOURCE"
  fi
done
```

#### 扫描结果

```
Bank  0 @ 0x0000000: CODE   ← 启动代码
Bank  1 @ 0x0010000: CODE   ← 系统控制
Bank  2 @ 0x0020000: CODE   ← 媒体播放控制
Bank  3 @ 0x0030000: CODE   ← OSD渲染 / 字符串表
Bank  4 @ 0x0040000: CODE   ← 音频/视频编解码
Bank  5 @ 0x0050000: CODE   ← USB/存储/卡拉OK
Bank  6 @ 0x0060000: CODE   ← DivX/DRM/系统管理
Bank  7 @ 0x0070000: HYBRID ← 混合代码+数据（含ARM Thumb）
Bank  8 @ 0x0080000: DATA   ← 资源区起始
...
Bank 31 @ 0x01F0000: DATA   ← 固件末尾（含0xFF填充）
```

每个代码 Bank 的向量表结构完全相同，表明使用 bank switching 机制共享同一套中断处理入口。

#### 使用 radare2 进行函数级分析

```bash
# 对 Bank 0 做完整分析并列出函数
radare2 -A -a 8051 -b 8 -q -c "aa; aac; aar; aae; afl~?; afl | head -50" DVP5996K_93.bin

# 输出:
# 349 个函数（Bank 0）
# fcn.00000000  → 复位处理 (210 B, 92个外部引用)
# fcn.00000a91  → 系统初始化 (3960 B)
# fcn.00000d53  → 主循环/调度器 (3200 B)
# fcn.000019c7  → 中断分发器 (1965 B)
# fcn.00007606  → 升级处理 (661 B)
# ...
```

---

### 第四步：字符串表与功能识别

**目标**：通过提取固件中的可打印字符串，识别设备功能特性。

```bash
# 提取所有长度 ≥ 8 的字符串
strings -n 8 DVP5996K_93.bin

# 带偏移量提取（用于定位字符串在固件中的位置）
strings -t x -n 10 DVP5996K_93.bin | head -60
```

#### 关键发现

| 偏移 | 字符串 | 说明 |
|------|--------|------|
| 0x334BB | `MT1369 RESET` | 芯片型号确认 |
| 0x334C3 | `DISC UPGRADE` | 光盘升级功能 |
| 0x160E87 | `MTKOSD 0.1` | OSD 资源格式签名 |
| 0x33BCD | `EXIT TEST MODE` | 工厂测试模式 |
| 0x33BEF | `TEST KEY1: STANDBY` | 测试按键检测 |
| 0x75B74 | `Invalid Operation` | 运行时错误处理 |
| 0x75B8C | `Divide By Zero` | 数学异常处理 |
| 0x75BC4 | `Heap memory corrupted` | 堆内存管理 |
| 0x1A0XXX | `HDMI/DVI`, `HDCP` | 高清数字输出 |
| 0x1A1XXX | `Dolby Digital`, `DTS` | 音频解码 |
| 0x1A2XXX | `DivX VOD`, `DRM` | 网络视频/版权保护 |
| 0x1A3XXX | `Karaoke`, `VOCAL` | 卡拉OK 功能 |
| 0x1A4XXX | `USB`, `Memory Card` | 外部存储支持 |
| 0x1A5XXX | `EasyLink` | Philips HDMI-CEC 协议 |

**结论**：设备支持 DVD/SACD/DTS CD 播放、DivX VOD 在线视频、HDMI 输出、USB 和记忆卡扩展、卡拉OK、多达 12+ 种 OSD 语言、Progressive Scan 逐行扫描、家长控制等功能。

---

### 第五步：资源区与 OSD 格式分析

**目标**：解析 MTKOSD 0.1 格式，理解 OSD 资源组织结构。

#### 寻找 MTKOSD 签名

```python
# Python 脚本片段
with open('DVP5996K_93.bin', 'rb') as f:
    data = f.read()
    for pos in range(len(data)):
        if data[pos:pos+6] == b'MTKOSD':
            print(f"Found MTKOSD at 0x{pos:07X}")
```

#### 发现两个 MTKOSD 头部

| 偏移 | 类型 | 说明 |
|------|------|------|
| 0x160E84 | FONT | 字体资源（2套字体，236KB） |
| 0x19AA64 | OSD Layout | OSD 屏幕布局定义表 |

#### FONT 资源结构 (0x160E84)

```
偏移      内容
0x160E84  "MTKOSD 0.1\0\0"  (12 bytes, 签名)
+0x0C     uint32: 0x00039ABC  (资源块大小 = 236,220 bytes)
+0x10     "FON"              (资源类型标识)
+0x13     0x01               (格式版本)
+0x14     0x06D3             (字体参数: 字符宽度相关)
+0x16     0x02               (字体数量: 2套)
+0x17     0x015A             (字体参数: 字符高度/间距)
+0x19     字体位图数据开始...
```

#### OSD Layout 资源结构 (0x19AA64)

```
偏移      内容
0x19AA5C  前导指针: 0x00034F80, 0x00037488 → 指向 Bank 3 的 OSD 渲染代码
0x19AA64  "MTKOSD 0.1\0\0"  (12 bytes)
+0x0C     uint32: 总资源表大小
+0x10     uint32: OSD 元素描述符总大小
+0x14     uint32: 0x00000000 (分隔符)
+0x18     uint32[254]: OSD 元素索引表 (递增序列)
          索引[0] = 0x04, 索引[1] = 0x0A, 索引[2] = 0x0E, ...
          这些索引指向 0x19AA00 处的资源偏移表
```

#### 资源偏移表 (0x19AA00)

23 个 32-bit 偏移量，指向 Bank 0-3 代码空间中的 OSD 渲染函数/数据块。

```python
# 解析资源偏移表
for i in range(23):
    target = struct.unpack_from('<I', data, 0x19AA00 + i * 4)[0]
    print(f"[{i:2d}] → 0x{target:07X}")
```

**结论**：MTKOSD 0.1 采用层次化索引结构 —— 顶层为资源偏移表，中层为 OSD 元素描述表（按页面/对话框组织），底层为具体的数据块（字符串表、位图、字体 glyph 等）。

---

### 第六步：解压尝试与 XOR 检测

**目标**：确定资源区 (0x80000+) 的压缩/编码方案。

#### 熵分析

```
区域                  熵值      特征
0x000000-0x070000     ~6.5     代码 (较低熵，结构化指令)
0x080000-0x180000     ~7.9     压缩数据 (高熵，接近随机)
0x180000-0x1A0000    ~6.4     OSD 布局 (中熵，结构化文本)
0x1A0000-0x1F0000    ~6.2     位图数据 (中熵)
```

0x80000 区域熵值接近 8.0，表明数据经过压缩。

#### XOR 混淆检测

```python
for xor_key in [0xFF, 0x5A, 0xA5, 0xAA, 0x55, 0x3C]:
    xored = bytes(b ^ xor_key for b in data[0x80000:0x80100])
    ascii_count = sum(1 for b in xored if 32 <= b < 127)
```

所有 XOR 密钥均未发现明显的明文结构，表明使用的是真正的压缩算法而非简单 XOR。

#### LZSS 解压尝试

尝试了多种 LZSS 参数组合（窗口大小 512/1024/2048、最小匹配长度 2-4、正向/反向标志位），均未能成功解压资源区数据。MediaTek 使用了自有的 LZSS 变种，其精确参数需要通过逆向 MT1369 解压代码获取。

---

### 第七步：固件解包与提取

**目标**：将固件按结构拆分为独立文件，方便后续分析。

创建了解包脚本 `unpack_mtk_firmware.py`：

```bash
python3 unpack_mtk_firmware.py
```

#### 运行输出

```
======================================================================
  MEDIATEK MT1369 FIRMWARE ANALYSIS - Philips DVP5996K_93
======================================================================
  File size: 2093056 bytes (0x1FF000)
  Architecture: 8051 (MCS-51) + MediaTek MT1369 DVD SoC

──────────────────────────────────────────────────────────────────────
  CODE BANKS (8051 Executable Code)
──────────────────────────────────────────────────────────────────────
  Bank  0 @ 0x0000000: CODE   | Reset → 0x0E2F | INT0=✓
  Bank  1 @ 0x0010000: CODE   | Reset → 0x0E2F | INT0=✓
  Bank  2 @ 0x0020000: CODE   | Reset → 0x0E2F | INT0=✓
  Bank  3 @ 0x0030000: CODE   | Reset → 0x0E2F | INT0=✓
  Bank  4 @ 0x0040000: CODE   | Reset → 0x0E2F | INT0=✓
  Bank  5 @ 0x0050000: CODE   | Reset → 0x0E2F | INT0=✓
  Bank  6 @ 0x0060000: CODE   | Reset → 0x0E2F | INT0=✓
  Bank  7 @ 0x0070000: HYBRID (code+data)
  Bank  8 @ 0x0080000: DATA   (resource area start)
  ...  (banks 9-30: resource data)
  Bank 31 @ 0x01F0000: DATA   (end of firmware)

  Total code banks: 7 (448KB)

══════════════════════════════════════════════════════════════════════
  FIRMWARE SUMMARY
══════════════════════════════════════════════════════════════════════

  Features identified:
    • DivX VOD (Video on Demand) support
    • HDMI/DVI output with HDCP
    • SACD/DSD playback (Multi-channel & Stereo)
    • Karaoke with scoring and vocal control
    • USB mass storage + Memory Card support
    • MP3 creation from CD/USB
    • Progressive Scan (PAL/NTSC/Multi-standard)
    • Dolby Digital / DTS decoding
    • CD Upsampling (88.2kHz, 176.4kHz)
    • Multi-language OSD (~12+ languages)
    • JPEG playback / Picture CD (Kodak)
    • EasyLink (Philips HDMI-CEC)
    • DivX subtitles (Cyrillic support)

Extracting code banks to extracted/
  extracted/bank_00_0x000000.bin: 65536 bytes
  extracted/bank_01_0x010000.bin: 65536 bytes
  extracted/bank_02_0x020000.bin: 65536 bytes
  extracted/bank_03_0x030000.bin: 65536 bytes
  extracted/bank_04_0x040000.bin: 65536 bytes
  extracted/bank_05_0x050000.bin: 65536 bytes
  extracted/bank_06_0x060000.bin: 65536 bytes
  extracted/resources_0x080000.bin: 1568768 bytes
  extracted/osd_data_0x180000.bin: 516096 bytes
```

---

## 固件内存布局

```
┌──────────────────────────────────────────────────┐
│ 0x000000 - 0x007FFF   Bank 0: 启动代码/中断向量   │
│                       复位入口: 0x0E2F             │
│                       INT0入口: 0x114C             │
│                       Timer0入口: 0x002E           │
│                       Timer2入口: 0x12A0           │
├──────────────────────────────────────────────────┤
│ 0x010000 - 0x017FFF   Bank 1: 系统控制代码         │
│                       电源管理、面板按键、遥控器    │
├──────────────────────────────────────────────────┤
│ 0x020000 - 0x027FFF   Bank 2: 媒体播放控制         │
│                       伺服控制、光盘读取/寻址       │
├──────────────────────────────────────────────────┤
│ 0x030000 - 0x037FFF   Bank 3: OSD渲染/设备控制     │
│                       含字符串表 (0x33000+)        │
│                       含 MT1369 调试/诊断信息       │
├──────────────────────────────────────────────────┤
│ 0x040000 - 0x047FFF   Bank 4: 音频/视频编解码控制  │
│                       Dolby/DTS/PCM 初始化         │
├──────────────────────────────────────────────────┤
│ 0x050000 - 0x057FFF   Bank 5: USB/存储/卡拉OK      │
│                       文件系统、MP3 创建、外设通信  │
├──────────────────────────────────────────────────┤
│ 0x060000 - 0x067FFF   Bank 6: DivX/DRM/系统管理    │
│                       VOD 注册、版权保护、区域码    │
├──────────────────────────────────────────────────┤
│ 0x070000 - 0x07FFFF   Bank 7: 混合代码/数据区      │
│                       含 ARM Thumb 协处理器代码     │
├──────────────────────────────────────────────────┤
│ 0x080000 - 0x17FFFF   压缩资源区                    │
│                       MTK 专有 LZSS 压缩格式        │
│                       字体 (FON)、图标、启动画面    │
├──────────────────────────────────────────────────┤
│ 0x180000 - 0x1AFFFF   OSD 布局定义 + UI 字符串     │
│                       MTKOSD 0.1 资源描述表         │
│                       12+ 语言 UI 文本              │
├──────────────────────────────────────────────────┤
│ 0x1B0000 - 0x1FDFFF   OSD 位图/像素图形数据         │
│                       菜单背景、图标、进度条等       │
│                       1bpp/4bpp/8bpp 位图            │
├──────────────────────────────────────────────────┤
│ 0x1FE000 - 0x1FEFFF   填充区域 (0xFF)               │
└──────────────────────────────────────────────────┘
```

---

## 中断向量表

8051 标准有 8 个中断向量，分布在地址 0x0000-0x0033。所有 7 个代码 Bank 共用相同的向量布局（bank switching 机制）。

| 向量地址 | 中断类型 | 指令 | 跳转目标 | 说明 |
|----------|---------|------|----------|------|
| 0x0000 | RESET | `ljmp 0x0e2f` | 0x0E2F | 上电/复位入口 |
| 0x0003 | INT0 | `ljmp 0x114c` | 0x114C | 外部中断0 (遥控器/前面板) |
| 0x000B | Timer0 | `ljmp 0x002e` | 0x002E | 定时器0 (系统 tick) |
| 0x0013 | INT1 | `dec r1` (内联) | — | 外部中断1 (伺服状态) |
| 0x001B | Timer1 | `mul ab` (内联) | — | 定时器1 (音频时钟) |
| 0x0023 | Serial | `mov r2, a` (内联) | — | 串口中断 (调试/升级) |
| 0x002B | Timer2 | `ljmp 0x12a0` | 0x12A0 | 定时器2 (MT1369 SoC 扩展) |
| 0x0033 | (保留) | — | — | 未使用 |

---

## MTKOSD 0.1 资源格式

### FONT 资源 (0x160E84)

```
+0x0000:  字节[12]   签名: "MTKOSD 0.1\0\0"
+0x000C:  uint32    资源块大小: 0x00039ABC (236,220 bytes)
+0x0010:  字节[3]    资源类型: "FON" (Font)
+0x0013:  uint8     格式版本: 0x01
+0x0014:  uint16    字体参数1: 0x06D3 (字符位图宽度/编码相关)
+0x0016:  uint8     字体数量: 0x02 (2套字体)
+0x0017:  uint16    字体参数2: 0x015A
+0x0019:  ...       字体 glyph 位图数据
```

### OSD Layout 资源 (0x19AA64)

```
+0x0000:   字节[12]   签名: "MTKOSD 0.1\0\0"
+0x000C:   uint32    资源表大小/版本信息
+0x0010:   uint32    OSD 元素描述符区域大小: 0x00000448
+0x0014:   uint32    分隔符: 0x00000000
+0x0018:   uint32[]  OSD 元素索引表 (254个条目, 递增序列)
           索引[0]  = 0x00000004
           索引[1]  = 0x0000000A
           索引[2]  = 0x0000000E
           索引[3]  = 0x00000013
           ...
           这些值用作 0x19AA00 处资源偏移表的索引
```

### 资源偏移表 (0x19AA00)

23 个 32-bit 偏移量，指向 Bank 0-3 代码空间内的 OSD 渲染函数/数据块。前导指针 (0x19AA5C) 处的值 `0x00034F80` 和 `0x00037488` 指向 Bank 3 中的实际 OSD 渲染器代码。

---

## 识别的主要功能特性

### 视频输出
- HDMI/DVI 数字输出 (含 HDCP 内容保护)
- 720p, 1080i, 1080p 高清分辨率
- Progressive Scan 逐行扫描 (PAL/NTSC/Multi 标准切换)
- 4:3 Letter Box / 4:3 Pan Scan / 16:9 Wide Screen
- 亮度、对比度、饱和度、锐度调节
- Smart Picture 预设画面模式

### 光盘格式
- DVD-Video, DVD-Audio
- SACD/DSD (多声道与立体声)
- DTS CD, Audio CD, HDCD
- VCD/SVCD
- Kodak Picture CD (JPEG 图片浏览)

### 音频解码
- Dolby Digital 解码
- DTS 解码
- LPCM 输出
- CD Upsampling (88.2kHz / 176.4kHz)
- Night Mode 夜间模式
- Super Bass 超重低音
- 扬声器延迟/音量独立调节
- Lip Sync 唇音同步

### 网络视频 (DivX)
- DivX VOD (Video on Demand) 在线视频租赁
- DivX DRM 数字版权管理
- DivX 字幕支持 (含 Cyrillic 西里尔字母)
- VOD 注册码管理

### 卡拉 OK
- MIC 评分系统
- 人声控制 (Left/Right VOCAL, BOTH VOCAL, NO VOCAL)
- 回声/混响效果
- MIC 音量独立控制

### USB / 存储
- USB 大容量存储设备
- Memory Card (记忆卡) 支持
- CD → MP3 转换创建
- 文件管理 (复制、删除、播放列表)
- 存储卡互拷

### 多语言 OSD (~14 种)
English (US), English (UK), 简体中文, Nederlands, Hungarian, Italiano, Polski, Croatian, Hebrew, Icelandic, Indonesian, Japanese, Korean, Norwegian, Portuguese

### 系统功能
- EasyLink (Philips HDMI-CEC 联动控制)
- 自动待机
- 屏保
- 家长控制 (含密码保护)
- 区域码管理
- 固件升级 (USB/CD)

---

## 生成文件说明

### 项目文件结构

```
DVP5996K_93/
├── DVP5996K_93.bin               # 原始固件文件 (~2.0 MB)
├── README.md                     # 本文档
├── FIRMWARE_ANALYSIS_REPORT.md   # 技术分析报告（英文版）
├── unpack_mtk_firmware.py        # 固件解包与结构分析脚本
├── analyze_firmware.r2           # radare2 交互式分析脚本
└── extracted/                    # 解包输出目录
    ├── bank_00_0x000000.bin      # Bank 0: 启动代码 (~64KB)
    ├── bank_01_0x010000.bin      # Bank 1: 系统控制 (~64KB)
    ├── bank_02_0x020000.bin      # Bank 2: 媒体控制 (~64KB)
    ├── bank_03_0x030000.bin      # Bank 3: OSD 渲染 (~64KB)
    ├── bank_04_0x040000.bin      # Bank 4: 编解码控制 (~64KB)
    ├── bank_05_0x050000.bin      # Bank 5: USB/存储 (~64KB)
    ├── bank_06_0x060000.bin      # Bank 6: DivX/DRM (~64KB)
    ├── resources_0x080000.bin    # 压缩资源区 (~1.5MB)
    └── osd_data_0x180000.bin     # OSD 布局数据 (~516KB)
```

### 工具脚本

#### `unpack_mtk_firmware.py`

固件分析和解包脚本。提供以下功能：

- 自动识别代码 Bank 和数据 Bank
- 解析 MTKOSD 0.1 资源头
- 提取各 Bank 到独立文件
- 生成固件结构概览报告

```bash
python3 unpack_mtk_firmware.py
```

#### `analyze_firmware.r2`

radare2 分析脚本，可被交互式加载：

```bash
# 直接加载运行
radare2 -a 8051 -b 8 -i analyze_firmware.r2 DVP5996K_93.bin

# 或在 r2 交互环境中
radare2 -a 8051 -b 8 DVP5996K_93.bin
> . analyze_firmware.r2
```

### 使用 radare2 单独分析 Bank

```bash
# 完整分析 Bank 0 (启动代码)
radare2 -A -a 8051 -b 8 extracted/bank_00_0x000000.bin

# 查看所有函数
> afl

# 查看特定函数的交叉引用
> axt @ fcn.00000e2f

# 导出反汇编文本
> pD $s > bank0_disasm.txt

# 分析 Bank 3 (OSD 渲染)
radare2 -A -a 8051 -b 8 extracted/bank_03_0x030000.bin
```

---

## 已知限制与后续工作

### 1. 资源解压 (高优先级)
资源区 (0x80000-0x17FFFF) 使用 MediaTek 专有 LZSS 变种压缩。要完整解压，需：

- 逆向 MT1369 解压代码（位于 Bank 3，OSD 渲染函数 0x34F80 / 0x37488 附近）
- 确定精确参数：窗口大小、最小匹配长度、标志位编码方案、niabble/byte 对齐方式

### 2. ARM Thumb 协处理器代码
Bank 7 (0x70000-0x7FFFF) 包含 ARM Thumb 指令序列，表明 MT1369 SoC 集成了 ARM 协处理器（可能用于音频 DSP 或视频解码加速）。需使用 ARM 反汇编器进一步分析。

### 3. 固件升级流程
字符串中包含 "Upgrade File Detected", "Cancel Upgrade", "UPGRADING" 等，表明支持 USB/CD 固件升级。引导加载程序 (Bootloader) 可能嵌入在 Bank 0 前几 KB 中，与主程序共享 Bank 空间。

### 4. DRM 密钥区域
DivX VOD 注册码 ("YOUR REGISTRATION CODE IS:" 提示) 和设备 DRM 密钥可能存储在固件的特定保留区域，与设备序列号绑定。篡改可能导致 VOD 功能不可用。

### 5. OSD 完整重建
虽然已解析 MTKOSD 0.1 的表结构，但将 OSD 布局数据还原为可视化的菜单界面截图，需要理解 MTK 的 OSD 元素描述符格式和屏幕坐标系统。

---

## 深度分析：SACD 光盘识别与播放决策流程

> 本章是逆向分析的实战案例，完整展示了从提出问题到定位代码、反汇编、还原逻辑的全过程。
> 通过追踪 SACD 光盘的识别机制，读者可以学习如何对闭源嵌入式固件进行系统性代码级分析。

### 分析动机

设备同时支持普通 CD、DVD-Video、DVD-Audio 和 SACD 等多种光盘格式。一个自然的问题是：**固件如何区分这些不同的光盘类型？** 特别是 SACD 在物理层面与标准 DVD 共享相同的 650nm 红色激光和 NA=0.60 物镜，仅凭光学参数无法区分——那么识别逻辑一定存在于固件代码中。

### 定位分析入口：字符串搜索

任何对 8051 固件的逆向分析，第一步始终应该从字符串表入手。8051 的字符串通常以零散的方式嵌入代码附近或集中在特定数据区域，通过对齐搜索可以定位到功能相关代码的地址范围。

```bash
# 搜索固件中所有与 SACD/光盘格式相关的字符串
strings -t x DVP5996K_93.bin | grep -iE "sacd|dsd|dvd-audio|disc.type|unknown.disc|disc.error"
```

关键发现：

```
0x19E3A9  SACD           ← OSD 菜单中显示的文本
0x19E3CF  SACD/DSD       ← SACD 输出格式选择
0x19E3EA  SACD Output    ← SACD 音频输出模式
0x19E3F8  SACD/PCM       ← SACD→PCM 转换选项
0x19E403  PCM Data Via SACD  ← 通过SACD的PCM数据
0x19E417  SACD Priority  ← SACD 优先级（多声道/立体声）
0x19E427  SACD Setup     ← SACD 设置菜单
```

这些字符串完全集中在 OSD 数据区域 (0x19E3A0-0x19E440)，告诉了我们 SACD 功能的界面表现，但并未直接揭示底层识别逻辑。真正的识别代码一定在 0x00000-0x7FFFF 的代码 Bank 中。然而所有字符串搜索在代码区均未命中 "SACD" ——这说明固件使用的是**数字类型码**而非字符串比较来识别光盘格式。

### 策略转变：搜索数字比较指令

既然无法通过字符串定位，下一步思路：SACD 的光盘类型一定被映射为一个**数字常量**，固件通过与该常量比较来分支。在 8051 指令集中，关键比较指令是：

```
CJNE A, #imm, rel   (机器码: B4 imm rel)
```

`CJNE` (Compare and Jump if Not Equal) 是 8051 中最常用的条件分支指令。我们扫描整个代码区，寻找对某些特定立即数的 `CJNE` 比较。为了覆盖所有可能的 SACD 相关比较，我们同时关注常见的比较值：

- `0x28` / `0x29` — 曾经在 Bank 2 中被注意到对 servo 端口 `0xFB00` 的比较，可能是 SACD 的 DSP 状态码
- `0x05` / `0x0A` / `0x0B` / `0x10` / `0x14` / `0x20` — 各种光盘格式的常见类型码
- `0x08` — 可能是 CD 或 VCD 类型

```bash
for bank in 0 1 2 3; do
  off=$((bank * 0x10000))
  python3 -c "
import struct
with open('DVP5996K_93.bin', 'rb') as f:
    f.seek($off)
    data = f.read(0x10000)
    pos = 0
    while pos < len(data) - 3:
        if data[pos] == 0xB4:  # CJNE A, #imm, rel
            imm = data[pos+1]
            if imm in [0x05, 0x08, 0x0A, 0x0B, 0x10, 0x14, 0x20, 0x28]:
                rel = data[pos+2]
                target = pos + 3 + (rel if rel < 128 else rel - 256)
                print(f'  0x{pos+$off:07X}: CJNE A, #0x{imm:02X} → 0x{target+$off:07X}  ctx={data[max(0,pos-2):pos+5].hex()}')
            pos += 3
        else:
            pos += 1
"
done
```

输出揭示了关键线索：

```
Bank 2 包含以下 SACD-relevant 比较:
  0x0021604: CJNE A, #0x28 → 0x21621   ← 比较值 0x28
  0x0025DA7: CJNE A, #0x28 → 0x25DBF   ← 比较值 0x28  
  0x0025E37: CJNE A, #0x28 → 0x25E4A   ← 比较值 0x28
  0x002A443: CJNE A, #0x28 → 0x2A44F   ← 比较值 0x28
```

**`0x28`（十进制 40）是最重要的发现** —— 它在 Bank 2 中被用作 `CJNE` 的比较操作数出现了多次，而 Bank 2 正是媒体播放控制代码所在的位置。这意味着 `0x28` 很可能是 SACD 的光盘类型标识码。

其他值得关注的比较值及其分布：

```
0x05: 在所有7个Bank中出现（常见的光盘初始化通用检查）
0x08: 在 Bank 0,2,3,4,5,6 中出现（可能是 CD 类型）
0x0A: 在 Bank 2,3,4,5,6 中出现（可能是 VCD 类型）
0x0B: 在 Bank 1,2,3,4,6 中出现（可能是 DVD 类型）
0x10: 在 Banks 1-6 中出现（可能是 DVD-Audio）
0x14: 在 Bank 1,3,4,5,6 中出现（可能是 DVD-R/RW）
```

### 追踪数据来源：识别光盘类型寄存器

知道比较值是 `0x28` 后，下一步需要确认 **A 累加器中的值从哪里来**。这是逆向分析的关键一步——我们不仅要找到比较点，还必须溯源到数据的源头，理解数据是如何产生和流动的。

回溯 `0x5DA7` 处 `CJNE A, #0x28` 的上下文：

```bash
radare2 -A -a 8051 -b 8 -q -c "s 0x5d30; pd 130" extracted/bank_02_0x020000.bin
```

反汇编结果揭示了一段非常清晰的逻辑：

```asm
; === 光盘类型分发例程 (fcn.00005730 的子部分, Bank 2) ===

; --- 非 SACD 路径的前置初始化 ---
0x5D30:  ORL  A, @R1
0x5D31:  MOVX A, @DPTR             ; 读取外设数据
0x5D32:  MOV  R3, A
0x5D33:  INC  DPTR
0x5D34:  MOVX A, @DPTR
0x5D35:  MOV  R2, A
0x5D36:  INC  DPTR
0x5D37:  MOVX A, @DPTR
0x5D38:  MOV  R1, A
0x5D39:  LCALL fcn.0000c4aa       ; 光盘信息初始化
0x5D3C:  LCALL fcn.0000c9b4       ; TOC/Lead-in 读取

0x5D3F:  MOV  DPTR, #0xFCD4       ; ← 读 SACD 状态寄存器
0x5D42:  MOVX A, @DPTR
0x5D43:  MOV  R7, A
0x5D44:  SWAP A                     ; 交换高低半字节
0x5D45:  ANL  A, #0x0F             ; 取高半字节 → SACD 模式标志
0x5D47:  JNB  ACC.0, 0x5D55       ; bit0=0 → 非 SACD, 跳到通用路径
; --- SACD 路径 ---
0x5D4A:  MOV  DPTR, #0xFCD5       ; SACD 配置寄存器
0x5D4D:  MOVX A, @DPTR
0x5D4E:  ANL  A, #0x80             ; 保留 bit7 (HD 层标志)
0x5D50:  ORL  A, #0x05             ; 设置为 SACD 解码模式
0x5D52:  MOVX @DPTR, A
0x5D53:  SJMP 0x5D5E

; --- 通用光盘路径 ---
0x5D55:  MOV  DPTR, #0xFCD5       ; 非 SACD 配置
0x5D58:  MOVX A, @DPTR
0x5D59:  ANL  A, #0x80
0x5D5B:  ORL  A, #0x04             ; 设置为通用解码模式
0x5D5D:  MOVX @DPTR, A

0x5D5E:  CLR  A
0x5D5F:  MOV  DPTR, #0xFB51       ; 清零伺服模式
0x5D62:  MOVX @DPTR, A
0x5D63:  LJMP 0x5A2D               ; 跳转到主流程

; ... (中间省略 0x5D6E-0x5D90 的辅助初始化代码) ...

; === 关键分支点: 读取光盘类型码 ===
0x5DA3:  MOV  DPTR, #0xFD70        ; ← ★ 光盘类型识别寄存器 ★
0x5DA6:  MOVX A, @DPTR             ; A = 光盘类型码
0x5DA7:  CJNE A, #0x28, 0x5DBF     ; ★ SACD 判断: A == 0x28 ? ★

; --- SACD 路径 (A == 0x28): 初始化 SACD 播放引擎 ---
0x5DAA:  CLR  A
0x5DAB:  MOV  R5, A               ; R5 = 0 (参数: SACD 模式)
0x5DAC:  MOV  R7, #0x0A           ; R7 = 10 (命令: 启动 SACD 播放)
0x5DAE:  LCALL fcn.00001ef5       ; 调用 SACD 播放参数设置
0x5DB1:  MOV  R7, #0x72           ; R7 = 114 (SACD DSD 音频流 ID)
0x5DB3:  MOV  R6, #0x01           ; R6 = 1  (通道配置: 立体声)
0x5DB5:  LCALL fcn.0000ee9b       ; 调用 SACD 音频路径初始化
0x5DB8:  CLR  A                   ; A = 0
0x5DB9:  MOV  R7, A               ; R7 = 0
0x5DBA:  LCALL fcn.000021e9       ; 启动 SACD 数字播放引擎
0x5DBD:  SJMP 0x5DF6              ; 跳到结束

; --- 非 SACD 路径 (A != 0x28): 通用光盘初始化 ---
0x5DBF:  LCALL fcn.0000edf8       ; 非 SACD 光盘初始化 (ISO/UDF/TOC)
0x5DC2:  LCALL fcn.0000f5bb       ; TOC 目录表解析
0x5DC5:  MOV  DPTR, #0xFD60       ; 读光盘信息块 (3字节)
0x5DC8:  MOVX A, @DPTR            ; 第1字节 → R3
0x5DC9:  MOV  R3, A
0x5DCA:  INC  DPTR
0x5DCB:  MOVX A, @DPTR            ; 第2字节 → R2
0x5DCC:  MOV  R2, A
0x5DCD:  INC  DPTR
0x5DCE:  MOVX A, @DPTR            ; 第3字节 → R1
0x5DCF:  MOV  R1, A
0x5DD0:  LCALL fcn.0000098c       ; 处理光盘元数据
0x5DD3:  MOV  DPTR, #0x0006       ; 光盘信息基地址
0x5DD6:  LCALL fcn.000009ac       ; 读取目录结构
0x5DD9:  MOV  DPTR, #0xFD73       ; 读曲目总数
0x5DDC:  MOVX A, @DPTR
0x5DDD:  DEC  A                   ; N = track_count - 1
0x5DDE:  MOV  B, #0x03            ; 每个曲目信息占 3 字节
0x5DE1:  MUL  AB                  ; DPTR = (N-1) * 3
0x5DE2:  MOV  DPL, A
0x5DE4:  MOV  DPH, B
0x5DE7:  LCALL fcn.000009ac       ; 读取曲目表
0x5DEA:  MOV  DPTR, #0x0006
0x5DED:  LCALL fcn.000006ee       ; 计算曲目信息大小
0x5DF0:  MOV  R7, A
0x5DF1:  MOV  R6, B
0x5DF3:  LCALL fcn.0000ee9b       ; 设置音频路径
```

### 核心发现：外设寄存器 `0xFD70` 是光盘类型码的存储位置

通过代码溯源，我们确定了一个关键事实：**8051 固件本身并不直接检测光盘类型，而是从外部数据存储器寄存器 `0xFD70` 读取由 MT1369 内置 DSP/伺服控制器硬件已经完成的光盘类型识别结果**。

### MT1369 外设寄存器映射（与光盘识别相关）

| 寄存器地址 | 访问方向 | 功能描述 |
|-----------|---------|---------|
| `0xFB00` | R/W | **DSP 指令/状态端口** — 发送伺服命令、读取 DSP 状态 |
| `0xFB03` | W | DSP 命令参数寄存器 — 写入 `0x50` 启动 SACD 解码 |
| `0xFB51` | W | **伺服模式选择** — 写入 0 清除之前的模式 |
| `0xFC23` | R/W | 激光头聚焦偏移调整 |
| `0xFC6C` | W | **SACD 解码使能** — 写入 `0x01` 开启 SACD DSD 数据路径 |
| `0xFC7C` | R | 光盘信息/状态寄存器 |
| `0xFCB0` | R | 伺服状态寄存器 (聚焦、跟踪、主轴等) |
| `0xFCD4` | R | **SACD 硬件状态** — 高半字节指示 SACD 模式，bit7 指示 HD/Stereo 层 |
| `0xFCD5` | R/W | **SACD 解码配置** — bit7=HD层标志, bit4-1=DSD解码参数 |
| `0xFD60-2` | R | **光盘信息块** — 3 字节：总时长/音轨/元数据 |
| `0xFD70` | R | **★ 光盘类型识别码 ★** — DSP 写入的光盘分类结果 |
| `0xFD73` | R | 光盘曲目/音轨总数 |
| `0xFE10` | W | **SACD 播放控制寄存器 1** — 启动时清零 |
| `0xFE12` | W | **SACD 播放控制寄存器 2** — 启动时清零 |
| `0xF966` | W | 外部中断/时钟配置 |
| `0xF976` | W | 系统时钟分频配置 |

### SACD 识别的三层代码结构

固件在 **三个不同位置** 检查 SACD 类型码 `0x28`，各自承担不同的初始化阶段职责：

#### 第一层：DSP/伺服初始化 (Bank 2, 偏移 `0x1604`)

**函数**: `fcn.00003004` 的子部分
**触发时机**: 光盘插入，托盘关闭 → DSP 完成物理识别 → 中断触发

```asm
; 从 DSP 读取光盘类型
0x15FE:  MOV  DPTR, #0xFB00       ; DSP 指令端口
0x1601:  MOVX A, @DPTR             ; 读取 DSP 返回码
0x1604:  CJNE A, #0x28, not_sacd   ; ★ 识别 SACD ★

; --- SACD 初始化序列 ---
0x1607:  CLR  A
0x1608:  MOV  DPTR, #0xFE10       ; SACD 播放控制1 ← 清零
0x160B:  MOVX @DPTR, A
0x160C:  MOV  DPTR, #0xFE12       ; SACD 播放控制2 ← 清零
0x160F:  MOVX @DPTR, A
0x1610:  LCALL fcn.0000205d        ; 调用 SACD 硬件初始化子程序
0x1613:  MOV  DPTR, #0xFC6C
0x1616:  MOV  A, #0x01
0x1618:  MOVX @DPTR, A             ; ★ 启用 SACD DSD 解码器 ★
0x1619:  MOV  DPTR, #0xFB00
0x161C:  MOV  A, #0xFF
0x161E:  MOVX @DPTR, A             ; 发送 DSP 命令 0xFF (启动)
0x161F:  SJMP done

; --- 混合 SACD (Hybrid SACD) 处理 ---
not_sacd:
0x1621:  MOV  DPTR, #0xFB00
0x1624:  MOVX A, @DPTR
0x1625:  CJNE A, #0x29, done      ; 0x29 = SACD CD 层 或 Hybrid SACD 的 CD 面?
0x1628:  MOV  R3, #0x10            ; (Hybrid SACD 层切换参数)
0x162A:  MOV  R5, #0x3D
0x162C:  MOV  R4, #0x04
0x162E:  MOV  R7, #0x0A
0x1630:  MOV  R6, #0x00
0x1632:  LCALL fcn.00001c37        ; Hybrid SACD 层初始化
0x1635:  MOV  DPTR, #0xFB03
0x1638:  MOV  A, #0x50             ; DSP 命令 0x50: 切换到 HD 层
0x163A:  MOVX @DPTR, A
0x163B:  CLR  A
0x163C:  MOV  R5, A
0x163D:  MOV  R7, #0x98            ; DSP 参数 0x98 (SACD 内部参数)
0x163F:  MOV  R6, #0x0F
0x1641:  LCALL fcn.00001a39        ; 发送 DSP 参数
0x1644:  CLR  A
0x1645:  MOV  R5, A
0x1646:  MOV  R7, #0x99            ; DSP 参数 0x99
0x1648:  MOV  R6, #0x0F
0x164A:  LCALL fcn.00001a39        ; 发送 DSP 参数
0x164D:  MOV  DPTR, #0xFB00
0x1650:  MOV  A, #0xFF
0x1652:  MOVX @DPTR, A             ; DSP 命令 0xFF: 执行
done:
0x1653:  CLR  A
```

**此阶段的职责**：在光盘插入的早期，立即设置 MT1369 硬件进入正确的解码模式。Hybrid SACD（同时包含 CD 层和 HD 层的混合 SACD）需要特殊处理，通过发送 DSP 命令 `0x50`/`0x98`/`0x99` 切换到高密度层。

#### 第二层：播放启动 (Bank 2, 偏移 `0x5DA7` 和 `0x5E37`)

**函数**: `fcn.00005730` 的子部分
**触发时机**: 用户按下 PLAY 键 → 播放管理器启动对应路径

这是之前详细分析过的**主分发路径**。`0x5DA7` 和 `0x5E37` 是两个几乎相同的 SACD 检测点，区别在于它们处理不同的调用上下文：

- `0x5DA7` — 从 "STOP" 状态启动播放时调用
- `0x5E37` — 从 "RESUME" 状态恢复播放时调用

两段代码逻辑相同：读 `0xFD70`，比较 `0x28`，SACD 路径调用 `fcn.00001ef5` → `fcn.0000ee9b` → `fcn.000021e9` (SACD 播放引擎)，非 SACD 路径调用 `fcn.0000edf8` → `fcn.0000f5bb` → TOC/曲目表读取。

#### 第三层：SACD 硬件参数精调 (Bank 2, 偏移 `0xA443`)

**函数**: `fcn.0000A403`
**触发时机**: 音频解码器启动前，对 DSD 数据路径做最后配置

```asm
0xA43E:  MOV  DPTR, #0xFD70       ; 再次确认光盘类型
0xA441:  MOVX A, @DPTR
0xA443:  CJNE A, #0x28, skip       ; ★ 第三次 SACD 判断 ★

; --- SACD 硬件参数微调 ---
0xA446:  MOV  DPTR, #0xFCD5        ; SACD 配置寄存器
0xA449:  MOVX A, @DPTR
0xA44A:  ANL  A, #0x80              ; 保留 bit7 (HD 层标志位)
0xA44C:  ORL  A, #0x12              ; 设置:
                                     ;   bit4 = 1: DSD 直通模式
                                     ;   bit1 = 1: 57KHz DSD 滤波器使能
0xA44E:  MOVX @DPTR, A              ; 写回配置

skip:
0xA44F:  MOV  DPTR, #0xFCD5
0xA452:  MOVX A, @DPTR
0xA453:  MOV  R1, A                 ; 保存配置副本到 R1
0xA454:  ANL  A, #0x7F              ; 清除 bit7
0xA456:  ADD  A, #0xFD              ; 计算校正值
0xA458:  ADD  A, #0xFD
0xA45A:  JNC  0xA472                ; 溢出则跳转
0xA45C:  JZ   0xA475                ; 为零则跳转
; ... (后续为根据 DSP 固件版本的分支处理) ...
0xA46F:  MOV  R7, #0x0B             ; 返回 SACD 模式码 0x0B
0xA471:  RET
```

### DSP 硬件层面如何物理识别 SACD

MT1369 的 DSP 芯片通过以下机制在物理层面区分 SACD 与其他光盘格式：

```
┌──────────────────────────────────────────────────────────────────┐
│                        光盘插入 → 托盘关闭                         │
└──────────────────────────────────────────────────────────────────┘
                                │
        ┌───────────────────────┴───────────────────────┐
        ▼                                               ▼
  DVD 红光激光 (650nm)                           CD 红外激光 (780nm)
  NA = 0.60 物镜                                NA = 0.45 物镜
        │                                               │
        ▼                                               ▼
  ┌──────────────────────────────────┐     ┌──────────────────────┐
  │ 步骤1: 聚焦搜索                    │     │ 检测为 CD/HDCD/VCD   │
  │ 激光头上下移动寻找焦点             │     │ → 非 SACD 路径       │
  │ 检测 S 曲线 (聚焦误差信号)         │     └──────────────────────┘
  └──────────────────────────────────┘
        │
        ▼
  ┌──────────────────────────────────┐
  │ 步骤2: 主轴电机启动                │
  │ CLV/CAV 恒线速/角速控制           │
  │ 读取物理扇区 Header               │
  └──────────────────────────────────┘
        │
        ▼
  ┌──────────────────────────────────┐
  │ 步骤3: HF 信号分析                 │
  │                                    │
  │ 判断调制类型:                      │
  │  EFM  (8-14调制)   → CD           │
  │  EFM+ (8-14+调制)  → DVD/SACD     │
  │  DSD  (1-bit ΣΔ调制) → SACD HD层  │
  └──────────────────────────────────┘
        │
        ▼  (EFM+ 检测到)
  ┌──────────────────────────────────┐
  │ 步骤4: PS2 扇区格式检测            │
  │                                    │
  │ DVD 扇区:                          │
  │   12 Bytes Sync + 4 Bytes ID      │
  │   + 2 Bytes IED + 6 Bytes CPR     │
  │   + 2048 Bytes User Data          │
  │                                    │
  │ SACD PS2 扇区:                     │
  │   不同于标准 DVD 扇区结构          │
  │   包含 SACD 特定标识 (PS2 header)  │
  └──────────────────────────────────┘
        │
        ▼  (PS2 检测到)
  ┌──────────────────────────────────┐
  │ 步骤5: PSP 水印检测 ★核心★         │
  │                                    │
  │ PSP (Pit Signal Processing):      │
  │   物理凹坑级别的防复制水印          │
  │   通过分析 RF 信号的 jitter 模式   │
  │   检测物理凹坑的微小调制           │
  │   肉眼不可见，无法通过拷贝复制      │
  │                                    │
  │ ┌─────────────────────────────┐    │
  │ │ CD 层 SACD (Hybrid):        │    │
  │ │  PSP 水印 + 常规 CD 扇区    │    │
  │ │  放入普通 CD 机 = 播放 CD 层│    │
  │ │  放入 SACD 机 = 播放 HD 层  │    │
  │ └─────────────────────────────┘    │
  └──────────────────────────────────┘
        │
        ▼
  ┌──────────────────────────────────┐
  │ 步骤6: 结果编码 → 写入 0xFD70     │
  │                                    │
  │  0x28 = SACD (检测到 PSP + PS2)   │
  │  其他值 = 根据调制/扇区格式映射    │
  │                                    │
  │  触发 8051 INT1 中断               │
  │  → 8051 固件读取 0xFD70           │
  │  → 执行上述三层 SACD 初始化代码    │
  └──────────────────────────────────┘
```

### 光盘类型码推测映射表

基于对所有 `CJNE` 比较指令的分析，以下是从 `0xFD70` 读取的可能光盘类型码：

| 类型码 (hex) | 十进制 | 光盘类型 | 证据 |
|-------------|--------|---------|------|
| `0x01` | 1 | CD-DA (Audio CD) | `CJNE A, #0x01` @ 0x22F9B (Bank 2) |
| `0x08` | 8 | VCD/SVCD? | 多个 `CJNE A, #0x08` 出现在 Bank 0,2,3,4,5,6 |
| `0x0A` | 10 | DVD-Video? | 多个 Bank 中 `CJNE A, #0x0A` |
| `0x0B` | 11 | DVD-Video (UDF)? | 多个 `CJNE A, #0x0B`, 通常与 `0x0A` 配对出现 |
| `0x0E` | 14 | DVD-ROM? | `CJNE A, #0x0E` @ 0x25965 (Bank 2) |
| `0x10` | 16 | DVD-Audio? | `CJNE A, #0x10` 频繁出现在 Banks 1-6 |
| `0x14` | 20 | DVD-R/RW? | `CJNE A, #0x14` 出现在 Bank 1,3,4,5,6 |
| `0x17` | 23 | 未知 DVD 格式? | `CJNE A, #0x17` @ 0xA47C (与 SACD 检测同一函数) |
| `0x1A` | 26 | 特殊 DVD 格式? | @ 0x2F11C (Bank 2) |
| `0x20` | 32 | 未知格式 | `CJNE A, #0x20` @ 0x8F47 (Bank 2) |
| `0x21` | 33 | 未知格式 | @ 0x2F32B (Bank 2) |
| `0x23` | 35 | 未知格式 | @ 0x2A4D9 (Bank 2) |
| `0x25` | 37 | 未知 DVD 变体? | @ 0x2CD64 (Bank 2) |
| `0x26` | 38 | 未知格式 | @ 0x25965 (Bank 2) |
| **`0x28`** | **40** | **★ SACD (HD层) ★** | **在 Bank 2 多次确认，SACD 专有初始化路径** |
| `0x29` | 41 | SACD CD 层 (Hybrid)? | 在 SACD 初始化代码中紧随 `0x28` 检查之后 |

> **注意**：除 `0x28` (SACD) 和 `0x01` (CD-DA) 可以确信外，其余类型码的推测基于代码上下文归纳，可能与实际有所不同。MT1369 的完整光盘类型码定义表需要查阅芯片数据手册或对伺服 DSP 固件进行进一步逆向。

### 播放决策树

```
                    读取寄存器 0xFD70
                          │
                          ▼
                    光盘类型码 = ?
                          │
        ┌─────────────────┼─────────────────┬──────────────┐
        │                 │                 │              │
     = 0x28             = 0x29            = 其他         = 0x01
     (SACD HD层)      (SACD CD层?)      (DVD/VCD等)   (CD-DA)
        │                 │                 │              │
        ▼                 ▼                 ▼              ▼
  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
  │ SACD DSD 路径│ │Hybrid 层切换 │ │ DVD/CD 路径  │ │  CD-DA 路径  │
  │              │ │              │ │              │ │              │
  │ ① 清零FE10,  │ │ ① DSP命令50, │ │ ① ISO/UDF解析│ │ ① 读TOC     │
  │   FE12寄存   │ │   98, 99    │ │ ② IFO/VOB   │ │ ② CD-TEXT   │
  │ ② 写FC6C=01 │ │ ② 切换到HD层 │ │   解析       │ │ ③ PCM回放   │
  │  使能SACD    │ │ ③ 重新识别  │ │ ③ CSS解密   │ │ ④ 可选升频  │
  │ ③ 写FCD5 OR │ │ ④ → 0x28   │ │ ④ MPEG/AC3  │ │   88.2/176.4│
  │   0x12 DSD   │ │   分支      │ │   解码       │ │   kHz       │
  │   参数       │ │              │ │ ⑤ DVD导航   │ │              │
  │ ④ DSD音频   │ │              │ │              │ │              │
  │   直通输出   │ │              │ │              │ │              │
  │ ⑤ 显示SACD  │ │              │ │              │ │              │
  │   设置菜单   │ │              │ │              │ │              │
  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘
        │                                                           
        ▼                                                           
  ┌──────────────────────────────────────┐                         
  │          SACD 音频输出选择             │                         
  │                                      │                         
  │  用户设置 (OSD SACD Setup Page):      │                         
  │  ┌──────────────────────────────┐    │                         
  │  │ SACD Output:                 │    │                         
  │  │  ○ Multi Channel (DSD直出)   │    │                         
  │  │  ○ SACD/PCM (DSD→PCM转换)   │    │                         
  │  └──────────────────────────────┘    │                         
  │                                      │                         
  │  SACD Priority:                      │                         
  │  ┌──────────────────────────────┐    │                         
  │  │  ○ Multi Channel (多声道优先) │    │                         
  │  │  ○ Stereo (立体声优先)       │    │                         
  │  └──────────────────────────────┘    │                         
  │                                      │                         
  │  PCM Data Via SACD:                  │                         
  │  ┌──────────────────────────────┐    │                         
  │  │  CD 层的 PCM 数据 (Hybrid)   │    │                         
  │  └──────────────────────────────┘    │                         
  └──────────────────────────────────────┘                         
```

### 逆向方法总结

此案例完整展示了嵌入式固件逆向分析的标准方法：

1. **字符串先行** — 从可打印字符串入手，定位功能相关区域（但数字型标识可能不出现）
2. **指令扫描** — 当字符串搜索无果时，搜索特征指令模式（`CJNE A, #imm`）定位比较逻辑
3. **数据溯源** — 从比较指令向上回溯（寄存器 → DPTR 加载 → 数据来源），确认数据的来源是外设寄存器还是内存变量
4. **上下文重建** — 将孤立的反汇编片段置于完整的函数上下文中理解，确认其在整个流程中的角色
5. **多位置交叉验证** — 同一光盘类型码在固件的多个位置被检查，每个位置承担不同的初始化阶段，交叉验证确保推断准确
6. **硬件知识补充** — 结合 MT1369 SoC 的硬件架构（DSP/伺服控制器 → 8051 主控的数据流）理解软硬件交互

这种方法的通用性很强，适用于分析大多数嵌入式设备的固件中与硬件状态检测相关的逻辑。

---

## 深度分析：DVD-R 光盘内容类型识别流程

> 本章继续对 SACD 识别分析的延伸，展示固件如何从物理光盘类型（0xFD70）进一步深入到文件系统级别，区分 DVD-Video、DVD-Audio、MP3/JPEG 数据盘等不同内容类型。本章也是理解 MT1369"两级类型码"架构的关键。

### 分析动机

在确认 SACD 通过 `0xFD70 = 0x28` 识别后，一个自然的问题是：DVD-R 光盘上的**内容类型**如何被区分？一张 DVD-R 可能包含：

- DVD-Video 镜像 (VIDEO_TS 目录结构)
- DVD-Audio 镜像 (AUDIO_TS 目录结构)
- MP3/JPEG 文件 (数据光盘)
- DivX/XviD 视频文件
- 无法识别的数据

物理层只能区分到"这是一张 DVD-R"，具体内容是视频、音频还是数据文件，需要进一步解析文件系统。

### 两级类型码架构

MT1369 固件使用**两级寄存器**完成从物理介质到播放模式的完整分类。分析中最关键的发现是 `0xFD70` **不仅是 DSP 硬件的只读寄存器**——8051 固件在初始化期间会**覆写它**，将其用作运行时可修改的状态变量。

```
┌─────────────────────────────────────────────────────────────────┐
│                        第 1 级: 物理类型                          │
│                                                                  │
│  DSP 硬件写入 0xFD70 初始值 ──→ 8051 固件读取 ──→ 精调覆写        │
│                                                                  │
│  物理判断依据:                                                    │
│   · 反射率 (压盘 vs 刻录盘)                                       │
│   · HF 信号调制度 (EFM vs EFM+)                                   │
│   · PSP 水印检测 (SACD 特有)                                      │
│   · 物理扇区格式 (PS2 vs 标准 DVD)                                │
│                                                                  │
│  初始值示例:                                                      │
│    0x01 = CD-DA   0x28 = SACD  0x0A/0x0B = DVD-R/DVD-Video      │
├─────────────────────────────────────────────────────────────────┤
│                        第 2 级: 内容类型                          │
│                                                                  │
│  8051 固件覆写 0xFD70 ──→ 固件写入 0xFD6F ──→ 播放路径选择        │
│                                                                  │
│  内容判断依据:                                                    │
│   · UDF/ISO 文件系统挂载                                          │
│   · 目录结构探测 (VIDEO_TS / AUDIO_TS 的存在性)                   │
│   · 文件扩展名或 FID 标识符匹配                                   │
│                                                                  │
│  写入值:                                                          │
│    0x01 = DVD-Video   0x02 = DVD-Audio   0x03 = 文件模式          │
│    0x07 = VCD/SVCD    其他 = MP3/JPEG/DivX 等                    │
└─────────────────────────────────────────────────────────────────┘
```

### 新增寄存器（完整的文件系统层寄存器）

在前文 SACD 分析中已列出的寄存器基础上，以下寄存器在内容类型识别中被发现：

| 寄存器 | 方向 | 用途 |
|--------|------|------|
| `0xFB48` | R | UDF/ISO 结构完整性检验字节 |
| `0xFB60-62` | R/W | 光盘元数据基地址（3 字节指针） |
| `0xFB6F` | R | 内容类型候补源 |
| `0xFB72` | R/W | 文件系统信息块传送缓冲区 |
| `0xFB75-77` | W | 内容处理器地址（3 字节跳转目标） |
| `0xFB87` | R/W | 分轨/分组信息表基址 |
| `0xFBB6-8` | W | DSP 读取参数组（LBA/长度/模式） |
| `0xFBB9` | R/W | 文件系统读取结果状态 |
| `0xFBBB` | W | 伺服控制器参数 |
| `0xFBC9` | W | 播放模式配置 |
| `0xFC18` | W | 扇区读取触发命令 |
| `0xFC57-58` | W | 扇区读取状态/模式 |
| `0xFC5A-5B` | W | 扇区数据长度 (LSB/MSB) |
| `0xFCC3` | R | 光盘完整性校验状态 |
| `0xFCD5` | R/W | **媒体解码器模式** — bit7=HD层标志, bit4-1=解码参数 |
| `0xFD5D` | W | 解码器模式选择 |
| `0xFD60-62` | R | 光盘信息块（3 字节：总扇区/容量/元数据） |
| **`0xFD6F`** | **R/W** | **★ 内容类型标识码 ★** |
| **`0xFD70`** | **R/W** | **物理光盘类型码（DSP 初始化后由固件覆写）** |
| `0xFD73` | R | 光盘曲目/音轨/文件总数 |
| `0xFD75` | W | 播放重置/状态清零 |
| `0xFD79` | W | 解码器状态复位 |

### 内容类型码 (0xFD6F) 完整映射

对 `0xFD6F` 的所有 `CJNE` 比较指令进行统计分析：

| 0xFD6F | 出现次数 | 对应内容 | 代码证据 |
|--------|---------|---------|---------|
| `0x01` | 4 次 | **DVD-Video** | 0x25407/0x2540B, 0x298A3/0x298C5 |
| `0x02` | 1 次 | **DVD-Audio** | 0x2AD06/0x2AD10 |
| `0x03` | 2 次 | 文件模式 (MP3/JPEG/DivX) | 0x2AD46/0x2AD4B |
| `0x07` | 1 次 | VCD/SVCD (MPEG1 节目流) | 0x2DE3A/0x2DE53 |
| `0x90` | 2 次 | 特殊测试/工厂模式 | 0x25F5F, 0x25FFD |
| `0xEB` | 1 次 | 错误/异常状态 | 0x2C9C5 |

### 0xFD70 覆写分析：固件如何精调物理类型码

在 USB、CD-R、DVD-R 等可记录介质上，`0xFD70` 不再仅由 DSP 硬件驱动，固件在文件系统分析后会覆写它：

```python
# 从反汇编中提取的 0xFD70 覆写位置及含义

# 位置 1: 0x2CD44 — DVD-Video 判定
0xFD70 ← 计算结果 (音轨数 * 3 表查得)
0xFD6F ← 0x01              # 内容类型 = DVD-Video
0xFCD5 ← (0xFCD5 & 0x80) | 0x02   # 解码器模式 = DVD-Video

# 位置 2: 0x2D30A — DVD-Video 判定 (第二入口)
0xFD70 ← 计算结果
0xFD6F ← 0x01              # DVD-Video
0xFCD5 ← (0xFCD5 & 0x80) | 0x02

# 位置 3: 0x2D5B3 — DVD-Audio 判定
0xFD70 ← 0x1D              # 覆写为 DVD-Audio 识别值
0xFD6F ← 0x02              # 内容类型 = DVD-Audio
0xFCD5 ← (0xFCD5 & 0x80) | 0x07   # 解码器模式 = DVD-Audio MLP
前置条件: R7 == 3          # 检测到 AUDIO_TS + AOB 结构

# 位置 4: 0x2EE67 — 通用 DVD 格式
0xFD70 ← 0x06
0xFD6F ← 0x01              # DVD-Video 默认

# 位置 5: 0x2EF7B — 另一种 DVD 格式  
0xFD70 ← 0x0E
0xFD6F ← 0x01              # DVD-Video

# 位置 6: 0x211F0 — 初始状态
0xFD70 ← 0xFF? (来自先前结果)
0xFD6F ← 0x01
0xFCD5 ← (0xFCD5 & 0x80) | (配置值)
```

关键发现：**`0xFD6F = 0x02` (DVD-Audio) 的判定条件是 `R7 == 3`**，而 R7 来自 UDF 文件系统中的**目录类型标识符**（AUDIO_TS 目录的数字 FID 值），而非字符串 "AUDIO_TS"。

### 光盘类型码 (0xFD70) 完整映射表

结合 SACD 分析与本章发现，完整的 `0xFD70` 映射：

| 类型码 | 十进制 | 光盘类型 | 识别依据 | 证据来源 |
|--------|--------|---------|---------|---------|
| `0x01` | 1 | **CD-DA (Audio CD)** | EFM 调制 + TOC 结构 | CJNE @ 0x22F9B (B2) |
| `0x06` | 6 | DVD 单层? | 由 fcn.0000cd59 计算后覆写 | 0x2EE64 (B2) |
| `0x08` | 8 | VCD/SVCD? | 多 Bank 出现 CJNE | B0/B2/B3/B4/B5/B6 |
| `0x0A` | 10 | DVD-Video (压盘) | 反射率 + EFM+ + ISO/UDF | 多 Bank |
| `0x0B` | 11 | **DVD-R / DVD-Video (刻录)** | EFM+ + 反射率偏低 + 无PSP | B1/B2/B3/B4/B6 |
| `0x0E` | 14 | DVD-ROM 数据 | @ 0x2EF78 (B2) 覆写 | 0x25965 (B2) |
| `0x10` | 16 | DVD-Audio 压盘? | B1-B6 多个 Bank | CJNE 统计 |
| `0x14` | 20 | DVD-RW/DVD+R? | B1/B3/B4/B5/B6 | CJNE 统计 |
| `0x1D` | 29 | **DVD-Audio (刻录/覆写)** | R7==3 检测到 AUDIO_TS | 0x2D5B0 (B2) |
| `0x20` | 32 | 未知 DVD 格式 | CJNE @ 0x8F47 (B2) | - |
| `0x21` | 33 | 未知 | CJNE @ 0x2F32B (B2) | - |
| `0x23` | 35 | 未知 | CJNE @ 0x2A4D9 (B2) | - |
| `0x25` | 37 | 未知 DVD 变体 | CJNE @ 0x2CD64 (B2) | - |
| `0x26` | 38 | DVD-Audio 候补 | CJNE @ 0x25965 (B2) | - |
| **`0x28`** | **40** | **★ SACD HD 层 ★** | **PSP 水印 + PS2 扇区** | **多处确认 (B2)** |
| `0x29` | 41 | SACD Hybrid CD 层? | SACD 代码紧随 0x28 检查 | 0x21625 (B2) |

### 内容类型判定的代码路径

#### 入口函数链

```
fcn.00005730 (主光盘控制)
  │
  ├─ CJNE 0xFD70, #0x28 → 非 SACD 路径
  │
  ├─ fcn.0000edf8 (非 SACD 光盘初始化)
  │   ├─ 读 0xFD60-62 → R3/R2/R1 (光盘信息块)
  │   ├─ 读 0xFD70 → A
  │   ├─ MUL AB, #3 → DPTR  (disc_type * 3)
  │   ├─ LCALL fcn.000009ac → 3 字节表查询
  │   └─ 验证查表结果:
  │       如果 0x01 或 0x02 → LJMP 0xF463 (不支持)
  │       否则 → fcn.00008447
  │
  └─ fcn.00008447 (内容处理器入口)
      ├─ 保存内容处理器地址到 0xFB75-77
      ├─ fcn.0000f60e: 清零 0xFC57/0xFC5A
      │   └─ 设置参数 R3=0x26, R2=1, R5=0x48, R4=2, R7=0x0A
      │   └─ LJMP 0x1E41: 发送 DSP 扇区读取命令
      │
      ├─ fcn.0000f5bb: 读取文件系统元数据
      │   └─ 0x1E41: DSP 读 UDF Anchor Volume Descriptor
      │
      ├─ 读 0xFD6F (DSP 返回的初始内容类型)
      │
      └─ 分支: 根据 0xFD6F 值进入内容处理器
```

#### 查表函数 fcn.000009ac (Bank 2, 0x09AC)

该函数是通用数据读取门，根据 R3 寄存器选择读取模式：

```asm
; fcn.000009ac — 参数化数据表读取
0x09AC:  CJNE R3, #0x01, 0x09BC   ; R3 == 1?
         ; R3 = 1 路径: 代码空间 (MOVC) 3 字节读取
0x09AF:  MOV  A, DPL
0x09B1:  ADD  A, R1                ; DPTR += R1
0x09B2:  MOV  DPL, A
0x09B4:  MOV  A, DPH
0x09B6:  ADDC A, R2                ; DPTR += R2 (with carry)
0x09B7:  MOV  DPH, A
0x09B9:  LJMP 0x0A56               ; 跳转到 MOVC A,@A+DPTR 读取

0x09BC:  JNC  0x09C5               ; R3 < 1?
         ; R3 < 1 路径: 内部 RAM 间接读取
0x09BE:  MOV  A, R1
0x09BF:  ADD  A, DPL
0x09C1:  MOV  R0, A
0x09C2:  LJMP 0x0A4D               ; MOV A,@R0

0x09C5:  CJNE R3, #0xFE, 0x09CF    ; R3 == 0xFE?
         ; R3 = 0xFE 路径: 外部 RAM 间接读取
0x09C8:  MOV  A, R1
0x09C9:  ADD  A, DPL
0x09CB:  MOV  R0, A
0x09CC:  LJMP 0x0A5F               ; MOVX A,@R0

0x09CF:  ; R3 > 1 且 R3 != 0xFE: 代码空间 (MOVC) 读取
0x09D1:  MOV  A, DPL
0x09D1:  ADD  A, R1                ; DPTR += R1
0x09D2:  MOV  DPL, A
0x09D4:  MOV  A, DPH
0x09D6:  ADDC A, R2                ; DPTR += R2 (with carry)
0x09D7:  MOV  DPH, A
0x09D9:  LJMP 0x0A68               ; MOVC A,@A+DPTR
```

#### 内容处理器入口 fcn.00008447 (Bank 2, 0x8447)

```asm
; 完整注释版
fcn.00008447:
    ; 保存 3 字节处理器地址
    MOV  DPTR, #0xFB75
    MOV  A, R3 → MOVX @DPTR, A    ; 处理器地址 [0]
    INC  DPTR
    MOV  A, R2 → MOVX @DPTR, A    ; 处理器地址 [1]
    INC  DPTR
    MOV  A, R1 → MOVX @DPTR, A    ; 处理器地址 [2]
    
    ; 初始化文件系统读取
    LCALL fcn.0000f60e             ; 清零 0xFC57/0xFC5A
    LCALL fcn.0000f5bb             ; DSP 读 UDF Anchor
    
    ; 读取并验证内容类型
    MOV  DPTR, #0xFD6F
    MOVX A, @DPTR
    MOV  DPTR, #0xFB7B
    MOVX @DPTR, A                  ; 保存副本
    
    MOV  DPTR, #0xFD65             ; 播放状态
    MOV  A, #0xFF
    MOVX @DPTR, A → INC DPTR → MOVX @DPTR, A
    CLR  A → INC DPTR → MOVX @DPTR, A
    
    ; 重新加载处理器地址
    MOV  DPTR, #0xFB75
    MOVX A, @DPTR → MOV R3, A
    INC  DPTR
    MOVX A, @DPTR → MOV R2, A
    INC  DPTR
    MOVX A, @DPTR → MOV R1, A
    
    ; 查表验证
    MOV  DPTR, #0x000A             ; 验证表基址
    LCALL fcn.000005af             ; 读取表项
    MOV  R7, A                     ; 验证码
    
    LCALL fcn.00002183             ; 发送 DSP 验证命令
    
    ; 检查播放状态
    MOV  DPTR, #0xFD65
    MOVX A, @DPTR
    JNZ  check_content             ; 状态非零 → 检查内容
    
    INC  DPTR
    MOVX A, @DPTR                  ; 确认状态
    
check_content:
    JNZ  content_valid             ; 内容有效
    LJMP 0x876C                   ; 内容无效 → 错误处理
    
content_valid:
    MOV  DPTR, #0xFD6F
    MOVX A, @DPTR
    DEC  A                         ; 减 1
    MOV  R7, A                     ; R7 = 内容类型 - 1
    MOV  A, #0x01
    MOV  R6, #0x00
    ; ... 循环，左移 R6:R7 ...
    ; 最终 R6:R7 形成内容类型的位掩码
```

### DVD-Video 检测分支 (0x2CD44)

```asm
; 从音轨表计算光盘结构 → 确认 DVD-Video
; 前置: DPTR 已加载音轨表数据

0xCD27:  MOV  DPTR, #0x0006       ; 音轨表基址
0xCD2A:  LCALL fcn.000009ac       ; 读取音轨信息
0xCD2D:  MOV  DPTR, #0xFD73       ; 曲目/音轨总数
0xCD30:  MOVX A, @DPTR
0xCD31:  DEC  A                    ; N-1
0xCD32:  MOV  B, #0x03            ; ×3 字节/音轨
0xCD35:  MUL  AB
0xCD36:  MOV  DPL, A
0xCD38:  MOV  DPH, B
0xCD3B:  LCALL fcn.000009ac       ; 读取最后一个音轨信息
0xCD3E:  MOV  DPTR, #0x0008       ; 计算结果指针
0xCD41:  LCALL fcn.000006ee       ; 计算音轨数据大小
                                     ; 返回值: A = 大小 LSB, B = 大小 MSB
0xCD44:  MOV  DPTR, #0xFD70       ; ★ 覆写物理类型码 ★
0xCD47:  MOVX @DPTR, A             ; 写入计算结果
0xCD48:  MOV  DPTR, #0xFD6F       ; ★ 写入内容类型 ★
0xCD4B:  MOV  A, #0x01
0xCD4D:  MOVX @DPTR, A             ; 0xFD6F = 0x01 (DVD-Video)
0xCD4E:  MOV  DPTR, #0xFCD5       ; 解码器配置
0xCD51:  MOVX A, @DPTR
0xCD52:  ANL  A, #0x80             ; 保留 bit7 (HD 层)
0xCD54:  ORL  A, #0x02             ; 设置 DVD-Video 解码模式
0xCD56:  MOVX @DPTR, A
0xCD57:  SETB C                    ; 成功标志
0xCD58:  RET
```

### DVD-Audio 检测分支 (0x2D5B3)

```asm
; fcn.0000d57e — DVD-Audio 专用检测
; 前置: R7 已被加载为目录结构标识符

0xD57E:  MOV  DPTR, #0xFBB6       ; DSP 参数
0xD581:  MOV  A, R6 → MOVX @DPTR, A
0xD583:  INC  DPTR
0xD584:  MOV  A, R7 → MOVX @DPTR, A
0xD586:  INC  DPTR
0xD587:  MOV  A, R5 → MOVX @DPTR, A
0xD589:  MOV  R7, #0x33            ; DSP 命令 0x33
0xD58B:  MOV  R6, #0x00
0xD58D:  LCALL fcn.00001adb        ; 发送 DSP 命令
0xD590:  MOV  DPTR, #0xFBB9       ; 读取结果
0xD593:  MOV  A, R7 → MOVX @DPTR, A
0xD595:  CJNE R7, #0x03, not_dvd_audio  ; ★ R7 == 3? ★
                                        ; R7 = 0x03 = 检测到 AUDIO_TS
; --- DVD-Audio 路径 ---
0xD598:  MOV  DPTR, #0xFD5D       ; 解码器模式
0xD59B:  MOV  A, #0x0F             ; DVD-Audio 模式  0x0F
0xD59D:  MOVX @DPTR, A
0xD59E:  MOV  DPTR, #0xFCD5
0xD5A1:  MOVX A, @DPTR
0xD5A2:  ANL  A, #0x80
0xD5A4:  ORL  A, #0x07             ; DVD-Audio MLP 解码模式 0x07
0xD5A6:  MOVX @DPTR, A
0xD5A7:  MOV  DPTR, #0xFD79       ; 解码器复位
0xD5AA:  MOV  A, #0xFF
0xD5AC:  MOVX @DPTR, A
0xD5AD:  MOV  DPTR, #0xFD70       ; ★ 覆写光 盘类型 ★
0xD5B0:  MOV  A, #0x1D             ; 0x1D = DVD-Audio 标记
0xD5B2:  MOVX @DPTR, A
0xD5B3:  MOV  DPTR, #0xFD6F       ; ★ 写入内容类型 ★
0xD5B6:  MOV  A, #0x02             ; 0x02 = DVD-Audio
0xD5B8:  MOVX @DPTR, A
0xD5B9:  LCALL fcn.0000f523        ; DVD-Audio 播放路径初始化
0xD5BC:  MOV  R7, #0x01            ; 成功标志
0xD5BE:  RET

; --- 非 DVD-Audio 路径 ---
not_dvd_audio:
0xD5BF:  MOV  DPTR, #0xFBB9
0xD5C2:  MOVX A, @DPTR
0xD5C3:  SETB C
0xD5C4:  SUBB A, #0x03
0xD5C6:  JC  0xD5D7                ; < 3 → 可能是 DVD-Video
0xD5C8:  CLR  A
0xD5C9:  MOVX @DPTR, A             ; 清零状态
0xD5CA:  MOV  DPTR, #0xFBB6       ; 重新初始化
0xD5CD:  MOVX A, @DPTR
0xD5CE:  MOV  R6, A
0xD5CF:  INC  DPTR
0xD5D0:  MOVX A, @DPTR → MOV R7, A
0xD5D2:  CLR  A → MOV R5, A
0xD5D4:  LCALL fcn.00001e3b        ; 通用 DVD 初始化
```

### 分支跳转表 (0xDE5F)

在内容分发函数 `fcn.0000ddad` 中，固件使用**跳转表** (jump table) 模式根据 `0xFD6F` 分派：

```asm
; Bank 2, 0xDE4F-0xDE71
0xDE4F:  JZ   0xDE9F                ; 内容类型 == 0 → 错误
0xDE51:  ADD  A, #0xB5              ; 调整偏移
0xDE53:  CJNE A, #0x07, 0xDE56     ; > 7? → 跳过
0xDE56:  JNC  0xDED1                ; > 7 → 错误处理
0xDE58:  MOV  DPTR, #0xDE5F         ; 跳转表基址
0xDE5B:  MOV  R0, A                 ; A = 调整后的类型索引
0xDE5C:  ADD  A, R0                 ; ×2
0xDE5D:  ADD  A, R0                 ; ×3 (每个条目 3 字节 = LJMP)
0xDE5E:  JMP  @A+DPTR               ; ★ 跳转到对应的处理器 ★

; --- 跳转表 (每条 LJMP = 3 字节) ---
0xDE5F:  LJMP 0xDE74                ; [0] 内容类型 1 = DVD-Video 处理器
0xDE62:  LJMP 0xDE7F                ; [1] 内容类型 2 = DVD-Audio 处理器
0xDE65:  LJMP 0xDE8A                ; [2] 内容类型 3 = 文件模式处理器
0xDE68:  LJMP 0xDE94                ; [3] 内容类型 4 = 未知处理器
0xDE6B:  LJMP 0xDEB2                ; [4] 内容类型 5 = 未知处理器
0xDE6E:  LJMP 0xDEBD                ; [5] 内容类型 6 = 未知处理器
0xDE71:  LJMP 0xDEC8                ; [6] 内容类型 7 = VCD/SVCD 处理器
```

### 完整执行流程 (DVD-R 刻录了 DVD-Video 镜像)

```
T=0ms     光盘插入 → 托盘关闭
T=50ms    激光聚焦 → 检测 DVD 介质
T=100ms   EFM+ 调制确认
T=150ms   DSP 写 0xFD70 = 0x0B (DVD-R 初步)
T=200ms   INT1 中断 → fcn.00005730
           CJNE A, #0x28 → 非 SACD → 继续

T=300ms   fcn.0000edf8: 读 0xFD60-62 → 光盘容量信息
T=350ms   fcn.0000ee13: disc_type×3 → 查表
           → fcn.00008447: 内容处理器入口

T=400ms   fcn.00008447 → fcn.0000f60e → 清零 0xFC57/0xFC5A
           → fcn.0000f5bb → 0x1E41: 发送 DSP 读扇区命令

T=500ms   DSP 读取 Anchor Volume Descriptor (UDF LBA 256)
T=600ms   解析 UDF 文件结构 → 遍历根目录
T=700ms   发现 VIDEO_TS 目录 → 读取 VIDEO_TS.IFO
           ↓
T=800ms   fcn.0000cd59 → 音轨计算 → 到达 0x2CD44:
           覆写 0xFD70 = 计算结果
           写入 0xFD6F = 0x01  ★ DVD-Video ★
           写入 0xFCD5 = (0xFCD5&0x80)|0x02  ★ DVD-Video 解码 ★

T=900ms   后续代码读 0xFD6F = 0x01 → 进入 DVD-Video 路径
           → 解析 VIDEO_TS.IFO
           → 构建 DVD 导航菜单
           → OSD 显示 "DVD-Video" (字符串 @ 0x19CC0C)
           → 等待用户操作 (播放/菜单/设置)
```

### DVD-R 不同内容的执行结果

```
                    DVD-R 插入 → 物理识别 0xFD70 = 0x0B
                                  │
                  fcn.00008447 → 挂载文件系统
                                  │
                  ┌───────────────┼───────────────┬──────────────┐
                  │               │               │              │
           找到 VIDEO_TS    找到 AUDIO_TS    找到 .mp3/.jpg   无支持格式
                  │           R7 == 3        / .avi 等         │
                  │               │               │              │
                  ▼               ▼               ▼              ▼
          0xFD6F ← 0x01   0xFD6F ← 0x02   0xFD6F ← 0x03   0xFD6F ← 无效
          0xFCD5 ← 0x82   0xFCD5 ← 0x87   0xFCD5 ← 0x8x   0xFCD5 ← 0x8x
                  │               │               │              │
                  ▼               ▼               ▼              ▼
          ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────────┐
          │DVD-Video │   │DVD-Audio │   │文件浏览器│   │"Disc Error"  │
          │播放路径  │   │播放路径  │   │          │   │"Disc NOT     │
          │          │   │          │   │.MP3→音乐 │   │ SUPPORT"     │
          │·读 IFO   │   │·读 AOB   │   │.JPG→图片 │   │"Unknown Disc"│
          │·CSS 解密 │   │·MLP 解码 │   │.AVI→DivX │   │              │
          │·VOB 解码 │   │·PCM 输出 │   │.MPG→VCD  │   │              │
          │·DVD 导航 │   │·分组播放 │   │          │   │              │
          └──────────┘   └──────────┘   └──────────┘   └──────────────┘
```

### 为什么没有 "VIDEO_TS" 字符串搜索？

在代码区 (0x00000-0x7FFFF) 中**未找到 "VIDEO_TS" 或 "AUDIO_TS" 等 ASCII 字符串**。这与 SACD 的情况完全一致：固件使用**数值标识符**而非字符串来判定内容类型。具体机制是：

1. **UDF FID (File Identifier Descriptor)** — UDF 文件系统中的每个目录和文件都有数字标识符，固件检查的是这些数字值
2. **探针式存在性检查** — 固件通过检查特定 LBA 是否存在预期扇区结构来判断（如 Anchor Volume Descriptor 在 LBA 256/512/`N-256`）
3. **目录 ID 数值匹配** — DVD-Audio 判定中的 `CJNE R7, #0x03` 表明 AUDIO_TS 目录被 UDF 驱动赋予的数值 ID 为 3
4. **扇区结构标识** — VIDEO_TS.IFO 有特定的扇区头部标识字节，固件通过匹配这些字节来确认

这种方法在资源极度受限的 8051 环境中有明显优势：一个字节的比较 (`CJNE R7, #0x03`) 比多字节字符串匹配节省大量代码空间和执行时间。

### 文件系统读取函数 fcn.0000f60e / fcn.0000f5bb

```asm
; fcn.0000f60e — 初始化光盘扇区读取
0xF60E:  CLR  A
0xF60F:  MOV  DPTR, #0xFC57        ; 扇区读取状态寄存器
0xF612:  MOVX @DPTR, A              ; 清零状态
0xF613:  INC  DPTR
0xF614:  MOVX @DPTR, A              ; 清零状态 [1]
0xF615:  MOV  DPTR, #0xFC5A        ; 扇区数据长度
0xF618:  MOVX @DPTR, A              ; LSB = 0
0xF619:  INC  DPTR
0xF61A:  MOVX @DPTR, A              ; MSB = 0
0xF61B:  MOV  R3, #0x26             ; 参数: 读取类型 0x26
0xF61D:  MOV  R2, #0x01             ; 参数: 扇区数 = 1
0xF61F:  MOV  R5, #0x48             ; 参数: 模式 0x48
0xF621:  MOV  R4, #0x02             ; 参数: 子模式 0x02
0xF623:  MOV  R7, #0x0A             ; DSP 命令: 扇区读取
0xF625:  LJMP 0x1E41                ; → DSP 命令发送器

; fcn.0000f5bb — 读取逻辑扇区/文件系统 Anchor
0xF5BB:  MOV  DPTR, #0xFC57
0xF5BE:  CLR  A → MOVX @DPTR, A    ; 清零状态
0xF5C0:  INC  DPTR
0xF5C1:  MOV  A, #0x11
0xF5C3:  MOVX @DPTR, A              ; 状态 = 0x11 (UDF 读取准备)
0xF5C4:  CLR  A
0xF5C5:  MOV  DPTR, #0xFC5A
0xF5C8:  MOVX @DPTR, A → INC DPTR → MOVX @DPTR, A  ; 数据长度 = 0
0xF5CB:  MOV  R3, #0x2C             ; UDF Anchor 读取模式
0xF5CD:  MOV  R2, A                  ; R2 = 0
0xF5CE:  MOV  R5, #0x26             ; LBA 参数
0xF5D0:  MOV  R4, #0x02
0xF5D2:  MOV  R7, #0x0B             ; DSP 命令 0x0B (读 Anchor)
0xF5D4:  LJMP 0x1E41                ; → DSP 命令发送器
```

### 逆向方法扩展

本章在 SACD 分析的六步方法基础上，展示了更深层的技巧：

1. **寄存器双用途识别** — `0xFD70` 既是 DSP 硬件输出，也是固件运行时的覆写目标。识别这种双用途寄存器需要对写操作的完整追踪
2. **多级查找表追踪** — 从 `disc_type * 3` 查表到内容处理器地址 (3 字节)，再到跳转表 (`JMP @A+DPTR`)，形成了三级间接分发
3. **写操作配对分析** — `0xFD70` 和 `0xFD6F` 经常成对被覆写，同时伴随 `0xFCD5` 解码器配置写，这种配对模式帮助确认了两者间的因果关系
4. **CJNE 统计归类** — 通过对所有 `CJNE` 的比较值做频率统计，可以聚类出哪些值是"信号"(出现少但有意义的类型码) 和哪些是"噪声"(出现多但只是循环/边界检查)
5. **R7 前置条件追踪** — DVD-Audio 检测的关键不是直接比较 `0xFD6F = 0x02`，而是追踪到 `CJNE R7, #0x03`——这需要逆着数据流从比较点回溯到 R7 的赋值源

---

## 深度分析：DVD 区域码限制机制

> 本章追溯 DVD 区域码的实现——从 EEPROM 中存储的播放器设置，到 VIDEO_TS.IFO 中的光盘区域掩码，再到 8051 中的位掩码与运算和错误显示。区域码是 DVD 版权保护体系中最经典的机制之一，理解它的固件级实现有助于理解嵌入式设备如何权衡安全性与实现成本。

### 分析动机

DVD 区域码 (Region Code) 是好莱坞电影公司为了控制全球发行窗口而制定的技术限制。从逆向工程角度，区域码机制是一个理想的分析目标：

- 它横跨**EEPROM 设置存储** → **8051 代码比较** → **OSD 界面交互**三大模块
- 使用经典的**位掩码与运算**算法，容易识别
- 通过了 **RPC2 标准**，引入了修改次数限制
- 与 SACD 识别、DVD-Video 内容检测等前序分析紧密关联

### 整体架构：RPC (Region Playback Control) 位掩码匹配

DVD 论坛的 RPC 规范定义了一个简单的 8 位位掩码方案：

```
播放器区域掩码 (8 bits)    光盘区域掩码 (8 bits)
      │                         │
      └─────────┬───────────────┘
                │
         按位与 (&)
                │
        ┌───────┴───────┐
        │               │
    结果 ≠ 0         结果 == 0
        │               │
        ▼               ▼
   ┌─────────┐    ┌─────────────┐
   │ 允许播放 │    │ "Wrong Region"│
   └─────────┘    └─────────────┘
```

每个 bit 代表一个区域。播放器制造时被设置为特定区域（通常是一个 bit），但可以设置为多种区域组合（如 R1+R2）或全区 (`0x80` 在播放器端的特殊含义)。

### 新增寄存器与存储地址

| 地址 | 类型 | 说明 |
|------|------|------|
| **`0x7A` (内部 RAM)** | R/W | **★ 播放器区域码掩码 ★** — 从 EEPROM 加载后存放于此 |
| `0x7B` (内部 RAM) | R | RPC2 区域修改剩余次数 |
| `0x84` (内部 RAM) | 指针 | EEPROM 设置数据块基址指针 |
| `0x85` (内部 RAM) | 指针 | EEPROM 备选设置数据块指针 |
| `0x3F-0x40` (内部 RAM) | W | 区域码相关状态标志 |
| `0x27.5` (位可寻址) | W | **区域错误标志位** — 置位时触发 "Wrong Region" |
| `0xFB00` | W | DSP 命令端口: `0x11`=区域错误, `0x12`=一般错误, `0x13`=碟片错误 |
| `0xFB47` | R/W | 播放器设置信息块（含区域掩码，用于与光盘比较） |
| `0xFB48` | R/W | 伺服/解码器状态返回值的低字节 |
| `0xFB49` | R/W | 伺服/解码器状态返回值的高字节 |
| `0xFB51` | W | 伺服模式清除寄存器 |
| `0xFCB0` | R | 伺服状态: `0x03`=正常, `0x04`=错误状态 |
| `0xFCD1` | R | 解码器硬件状态: `0xFF`=空闲/未初始化 |
| `0xFD77` | R | **★ 光盘区域码掩码 ★** — 从 VMGM_MAT[0x22] 读取 |
| `0xFE8F` | W | 硬件区域模式通知寄存器 |

### 区域码位掩码映射

| 区域 | 掩码 bit | 掩码值 (hex) | 典型国家/地区 |
|------|---------|-------------|-------------|
| 1 | bit0 | `0x01` | 美国、加拿大、美属领地 |
| 2 | bit1 | `0x02` | 西欧、日本、南非、中东 |
| 3 | bit2 | `0x04` | 东南亚、韩国、香港、台湾 |
| 4 | bit3 | `0x08` | 澳大利亚、新西兰、拉美、大洋洲 |
| 5 | bit4 | `0x10` | 俄罗斯、东欧、印度、非洲 |
| **6** | **bit5** | **`0x20`** | **★ 中国大陆 ★ (DVP5996K_93)** |
| 7 | bit6 | `0x40` | (DVD 论坛保留) |
| 8 | bit7 | `0x80` | 国际场合（飞机、邮轮等） |
| ALL | — | `0x80` | 播放器标记为"全区"（播放器端专用约定） |

> **关键区分**：`0x80` 在**播放器端**表示"全区可播放"(region-free)，在**光盘端** bit7 表示区域 8。这是 DVD 论坛 RPC 规范的一个不对称设计——`0x80` 作为播放器标记是一个行业约定而非硬标准，不同厂商实现可能不同（有些使用 `0xFF` 表示全区）。

### 播放器区域码的 EEPROM 存储与加载

播放器首次开机或恢复出厂设置时，区域码从 EEPROM 加载到内部 RAM `0x7A`：

```asm
; Bank 0, fcn.0000623c — 系统设置初始化
; 从 EEPROM 设置块加载区域码

0x62F4:  MOV  R0, #0x85            ; EEPROM 设置数据块在内部 RAM 的镜像
0x62F6:  MOV  A, @R0               ; 读取第 1 字节
0x62F7:  MOV  R7, A                ; → R7
0x62F8:  INC  R0
0x62F9:  MOV  A, @R0               ; 读取第 2 字节
0x62FA:  MOV  R4, A                ; → R4
0x62FB:  INC  R0
0x62FC:  MOV  A, @R0               ; 读取第 3 字节
0x62FD:  MOV  R5, A                ; → R5
0x62FE:  LCALL fcn.00001a33        ; 发送 EEPROM I²C 读取命令
0x6301:  MOV  R0, #0x7A            ; ★ 指向 0x7A — 播放器区域码存储位置 ★

; ... 中间处理读取结果 ...

; === 区域码初始化完成后的模式判断 ===
0x633B:  MOV  A, @R0               ; 从 0x7A 读取播放器区域掩码
0x633C:  CJNE A, #0x80, region_locked ; ★ 0x80 = 全区? ★

; --- 全区播放器路径 (0x7A == 0x80) ---
0x633F:  MOV  0x3F, #0x00          ; 清除区域限制标志
0x6342:  MOV  0x40, #0x04
0x6345:  CLR  A
0x6346:  MOV  0x38, A              ; 播放器内部状态 = 全区
0x6348:  MOV  0x39, A
0x634A:  MOV  DPTR, #0xFE8F        ; 通知硬件: 全区模式
0x634D:  INC  A                    ; A=1
0x634E:  MOVX @DPTR, A             ; 写 0xFE8F = 1 (全区)
0x634F:  SJMP init_done

; --- 区域锁定路径 (0x7A != 0x80) ---
region_locked:
0x6351:  MOV  R0, #0x84            ; 重新指向设置块
0x6353:  LCALL fcn.000008d4        ; 从 EEPROM 读取完整设置
0x6356:  MOV  A, R7                ; R7 = 区域掩码
0x6357:  ADD  A, #0x6C             ; 加上偏移 (用于后续索引)
0x6359:  MOV  R7, A
0x635A:  MOV  A, R6
0x635B:  ADDC A, #0x0B
0x635D:  MOV  R6, A
0x635E:  CLR  A
0x635F:  ADDC A, R5
0x6360:  MOV  R5, A
0x6361:  CLR  A
0x6362:  ADDC A, R4
0x6363:  MOV  R4, A                ; 计算 RPC 表偏移
0x6364:  MOV  R0, #0x84
0x6366:  LCALL fcn.0000090d        ; 初始化区域参数
```

### EEPROM 设置块结构

```
EEPROM 设置块 (内部 RAM 镜像基址由 0x85 给出):
  +0x00: 播放器区域掩码 (加载到 0x7A)
  +0x01: RPC2 区域修改剩余次数 (加载到 0x7B)
  +0x02: 制造商/型号标识码
  +0x03: 家长控制等级
  +0x04: 密码散列值 (2 字节)
  +0x06: 其他偏好设置 ...
```

RPC2 规范要求播放器支持**最多 5 次区域修改**。从 `0x7A = 0x20` (初始为中国区) 到 `0x7A = 0x01` (改为美国区) 即消耗 1 次修改机会。次数用尽后，OSD 中的 "Region Code" 菜单选项变为不可选或提示 "Password INCORRECT"（这里固件复用了密码错误字符串）。

### 光盘区域码的读取路径

区域检查的核心触发路径位于主光盘控制函数 `fcn.00005730` 的子分支中：

```asm
; Bank 2, 0x5AA1 — 区域码验证入口
; 触发条件: 0xFD70 == 0x0A (物理 DVD-Video) AND 0xFD6F == 0x01 (内容 DVD-Video)

0x5AA1:  MOV  DPTR, #0xFD70        ; ──┐
0x5AA4:  MOVX A, @DPTR             ;   │ 读取物理光盘类型
0x5AA5:  XRL  A, #0x0A             ;   │ 判断: 是 0x0A (DVD-Video)?
0x5AA7:  JNZ  check_other_type     ; ──┘ 不是 → 跳到其他类型检查

0x5AA9:  MOV  DPTR, #0xFD6F        ; ──┐
0x5AAC:  MOVX A, @DPTR             ;   │ 读取内容类型
0x5AAD:  MOV  R7, A                ;   │ R7 = 0x01 (DVD-Video)
0x5AAE:  XRL  A, #0x01             ;   │ 判断: 是 0x01?
0x5AB0:  JNZ  check_other_type     ; ──┘ 不是 → 跳到其他类型检查

; === ★ 核心: 读取 IFO 中的光盘区域码 ===
0x5AB2:  LCALL fcn.0000bceb        ; 读取 VMGM_MAT[0x22] → 0xFD77

; === ★ 区域码匹配检查 ===
0x5AB5:  MOV  DPTR, #0xFD77        ; 读光盘区域掩码
0x5AB8:  MOVX A, @DPTR             ; A = disc_region_mask
0x5AB9:  XRL  A, R7                ; ★ A XOR player_region (R7 在 fcn.0000bceb 中被更新) ★
0x5ABA:  JZ   region_matched       ; 相等 = 区域匹配 → 跳过错误处理

; --- 区域不匹配 → 错误流程 ---
0x5ABC:  MOV  DPTR, #0xFB47        ; 读取播放器/解码器状态信息块
0x5ABF:  MOVX A, @DPTR → MOV R3,A  ; 3 字节状态
0x5AC1:  INC  DPTR
0x5AC2:  MOVX A, @DPTR → MOV R2,A
0x5AC4:  INC  DPTR
0x5AC5:  MOVX A, @DPTR → MOV R1,A
0x5AC7:  MOV  DPTR, #0x0006
0x5ACA:  LCALL fcn.000009ac        ; 索引查询 — 二次验证

; === 二次验证 (防止误判) ===
0x5ACD:  MOV  DPTR, #0xFD6F
0x5AD0:  MOVX A, @DPTR             ; 再次确认 0xFD6F
0x5AD1:  DEC  A                    ; N-1
0x5AD2:  MOV  B, #0x03
0x5AD5:  MUL  AB                   ; (N-1) * 3
0x5AD6:  MOV  DPL, A               ; DPTR = (0xFD6F-1) * 3
0x5AD8:  MOV  DPH, B
0x5ADB:  LCALL fcn.000009ac        ; 查表获取预期验证码
0x5ADE:  MOV  DPTR, #0x0008
0x5AE1:  LCALL fcn.000006ee        ; 计算校验值
0x5AE4:  XRL  A, #0x0F             ; ★ 校验值 == 0x0F? ★
0x5AE6:  ORL  A, B                 ; 合并高低字节
0x5AE8:  JNZ  region_matched       ; 校验通过 → 区域匹配 (查表确认)

; === ★★★ 区域错误! ★★★
0x5AEA:  SETB 0x27.5               ; ★ 设置错误标志位 ★
0x5AEC:  LCALL fcn.00008a30        ; ★ 触发 OSD 显示 "Wrong Region" ★
0x5AEF:  CLR  A
0x5AF0:  MOV  DPTR, #0xFB51        ; 清零伺服模式 → 停止播放
0x5AF3:  MOVX @DPTR, A
0x5AF4:  SETB C                    ; 返回 C=1 表示错误
0x5AF5:  RET

; --- 区域匹配 → 继续播放 ---
region_matched:
0x5AF6:  MOV  DPTR, #0xFD70        ; 继续检查其他播放条件
; ... (后续处理 DVD-Video 的其他子类型和常规播放流程) ...
```

### fcn.0000bceb：从 IFO 读取光盘区域掩码

该函数是读取 DVD 光盘区域信息的核心：

```asm
; fcn.0000bceb — 读取 VIDEO_TS.IFO 的 VMGM_MAT 表
; VMGM_MAT (Video Manager Information Management Table)
;   位于 VIDEO_TS.IFO 文件的第一个扇区
;   偏移 0x0022: 1 字节 — Provider Region Mask (PRM)

; 此函数:
;   1. 通过 DSP 发送扇区读取命令
;   2. 读取 VIDEO_TS.IFO 的 LBA 0 扇区
;   3. 从扇区数据偏移 0x22 提取区域掩码字节
;   4. 存入 0xFD77
;   5. 同时将播放器区域码加载到 R7

; 注: 实际的 DSP 扇区读取通过 fcn.00001a33 等底层函数完成
; 区域掩码的提取和比较在上层由 0x5AB5-0x5AB9 完成
```

**VMGM_MAT 中区域相关字段** (VIDEO_TS.IFO 偏移):

```
+0x0022: VMG_PTL_MAIT — 1 byte — Regional Code mask
            bit0 = Region 1, bit1 = Region 2, ..., bit7 = Region 8
            0x00 = 光盘无区域限制 (但规范不推荐)
+0x0023: VMG_CAT — Parental Management mask (3 bytes)
```

### OSD 错误显示函数 (fcn.00008a30) 与错误跳转表

区域错误通过 `fcn.00008a30` 触发 OSD 错误显示。该函数被 `fcn.00005730` 中的跳转表 (0x5A50) 分派调用。跳转表列出了 `fcn.00005730` 中所有可能的错误/分支路径：

```asm
; Bank 2, 0x5A50 — fcn.00005730 的分支跳转表
; 每个条目 3 字节 (LJMP)

0x5A50:  LJMP 0x5A89     ; [0] 正常碟片 — 主播放路径
0x5A53:  LJMP 0x5CF5     ; [1] DVD-Video 特定处理
0x5A56:  LJMP 0x5EA4     ; [2] 碟片错误
0x5A59:  LJMP 0x5D66     ; [3] 停止状态
0x5A5C:  LJMP 0x5DFE     ; [4] 未知碟片
0x5A5F:  LJMP 0x5D6E     ; [5] 数据/文件碟片
0x5A62:  LJMP 0x6276     ; [6] VCD/SVCD 处理
0x5A65:  LJMP 0x5AA1     ; [7] ★ 区域码验证入口 ★
0x5A68:  LJMP 0x6367     ; [8] (保留)
0x5A6B:  LJMP 0x5A74     ; [9] 父控制检查
0x5A6E:  LJMP 0x608A     ; [10] 其他检查
0x5A71:  LJMP 0x6172     ; [11] 音频/字幕设置
```

### 实际区域检查示例 (DVP5996K_93 = 中国区)

以中国区 (R6) 播放器 (`0x7A = 0x20`) 为例：

```
┌─────────────────────────────────────────────────────────────────┐
│ 光盘 1: 中国大陆正版 DVD (R6, 0x20)                              │
│   disc_region = 0x20   player_region = 0x20                     │
│   0x20 & 0x20 = 0x20 ≠ 0  →  ✓ 正常播放                         │
├─────────────────────────────────────────────────────────────────┤
│ 光盘 2: 全区 DVD (R0, 0xFF 或全 0)                               │
│   disc_region = 0xFF   player_region = 0x20                     │
│   0x20 & 0xFF = 0x20 ≠ 0  →  ✓ 全区光盘在任何区域都能播放         │
├─────────────────────────────────────────────────────────────────┤
│ 光盘 3: 美国区 DVD (R1, 0x01)                                    │
│   disc_region = 0x01   player_region = 0x20                     │
│   0x20 & 0x01 = 0x00 == 0 →  ✗ "Wrong Region"                   │
├─────────────────────────────────────────────────────────────────┤
│ 光盘 4: 日版 DVD (R2, 0x02)                                      │
│   disc_region = 0x02   player_region = 0x20                     │
│   0x20 & 0x02 = 0x00 == 0 →  ✗ "Wrong Region"                   │
├─────────────────────────────────────────────────────────────────┤
│ 光盘 5: 香港版 DVD (R3, 0x04)                                    │
│   disc_region = 0x04   player_region = 0x20                     │
│   0x20 & 0x04 = 0x00 == 0 →  ✗ "Wrong Region"                   │
├─────────────────────────────────────────────────────────────────┤
│ 光盘 6: SACD                                                      │
│   0xFD70 = 0x28 → CJNE A,#0x28 → SACD 路径                      │
│   区域检查代码位于 0xFD70==0x0A 且 0xFD6F==0x01 分支中           │
│   → ★ SACD 完全不经过区域码检查 ★                                │
└─────────────────────────────────────────────────────────────────┘
```

### 完整执行流程

```
DVD 光盘插入 → 物理层识别
     │
     ├─ SACD (0xFD70=0x28) ──→ SACD DSD 路径 (绕过区域检查) ✓
     ├─ CD (0xFD70=0x01)  ──→ CD 音频路径 (无区域检查) ✓
     │
     └─ DVD-Video (0xFD70=0x0A) ──→
              │
    UDF 挂载 → 找到 VIDEO_TS → 0xFD6F=0x01
              │
    fcn.0000bceb: 发送 DSP 读扇区命令
    → 读取 VIDEO_TS.IFO, LBA 0 (VMGM_MAT sector)
    → 提取字节偏移 0x22 → 光盘区域掩码 → 存入 0xFD77
              │
    0x5AA1: 区域码验证入口
    检查: 0xFD70==0x0A ✓  0xFD6F==0x01 ✓
              │
    fcn.0000bceb: 读 IFO 区域掩码 → 0xFD77
              │
    加载播放器区域 (0xFB47, 源自 0x7A)
    disc_region vs player_region
              │
    ┌─────────┴──────────┐
    │                    │
  匹配                 不匹配
    │                    │
    ▼                    ▼
┌──────────────┐  ┌──────────────────────┐
│继续播放初始化│  │ SETB 0x27.5           │
│              │  │ LCALL fcn.00008a30    │
│IFO 解析      │  │  → OSD: "Wrong Region"│
│CSS 密钥协商  │  │  → 字符串 @ 0x19F191 │
│DVD 导航菜单  │  │                       │
│VOB 流读取    │  │ CLR FB51 (伺服停止)   │
│              │  │ SETB C → RET (错误)   │
│显示 DVD 菜单 │  │                       │
└──────────────┘  └──────────────────────┘
```

### RPC2 区域修改流程

用户通过 OSD 操作修改区域码时，固件执行：

```
用户进入 Preference Setup → "Region Code"
     │
     ├─ 显示当前区域和剩余修改次数
     │
     ├─ 用户选择新区域 → 提示输入密码
     │
     ├─ 验证密码
     │   ├─ 错误 → "Password INCORRECT" (@ 0x19E0A7)
     │   └─ 正确 ↓
     │
     ├─ 检查 RPC2 剩余次数 (0x7B)
     │   ├─ 次数 == 0 → 拒绝修改 (复用密码错误提示)
     │   └─ 次数 > 0  ↓
     │
     ├─ 写入 EEPROM:
     │   0x7A ← 新区域掩码
     │   0x7B ← 0x7B - 1 (剩余次数 -1)
     │
     └─ 提示: 重启生效
```

> **注**：OSD 字符串 "Password INCORRECT" 被复用于多种场景：实际密码错误、RPC 修改次数用尽、以及家长控制中的密码问题。这是嵌入式固件中典型的字符串复用策略，用模糊的提示来减少 OSD 资源消耗。

### 逆向关键点回顾

定位区域码机制的完整分析路径：

1. **字符串入口** → OSD 发现 "Region Code" (0x19E0F5)、"Wrong Region" (0x19F191)
2. **跳转表定位** → 0x5A50 处的跳转表，条目[7]指向 0x5AA1 (区域验证)
3. **条件限定** → `CJNE 0xFD70, #0x0A` + `CJNE 0xFD6F, #0x01` 确认仅在 DVD-Video 内容时检查
4. **IFO 读取追踪** → `fcn.0000bceb` → 读 VIDEO_TS.IFO → VMGM_MAT[0x22] → 0xFD77
5. **播放器区域溯源** → 内部 RAM 0x7A → Bank 0 `fcn.0000623c` → EEPROM I²C 加载
6. **比较算法识别** → `XRL A, R7; JZ` 实现位掩码等价性检查
7. **错误处理** → `SETB 0x27.5` + `fcn.00008a30` → OSD + 伺服停止
8. **全区模式识别** → `CJNE A, #0x80` 在 Bank 0 对播放器设置的特殊处理

### 与 SACD/DVD-Video 分析的联动关系

本章是前三章分析的自然延续，完整覆盖了 DVD 光盘在 MT1369 上的所有关键决策点：

```
光盘插入
    │
    ├── 1. 物理类型检查 (0xFD70)
    │      · 0x28 = SACD   → DSD 路径     (第 1 章)
    │      · 0x0A = DVD    → 继续
    │      · 0x01 = CD     → CD-DA 路径
    │
    ├── 2. 文件系统挂载 → 内容类型判定 (0xFD6F)   (第 2 章)
    │      · 0x01 = DVD-Video
    │      · 0x02 = DVD-Audio
    │      · 0x03 = 文件模式
    │
    └── 3. IFO 解析 → 区域码验证                  (本章)
           · disc_region & player_region != 0 → 播放
           · disc_region & player_region == 0 → "Wrong Region"
```

---

## 参考资料

- [MediaTek MT1369 数据手册 (非公开)]
- [8051 MCS-51 指令集参考](https://www.keil.com/support/man/docs/is51/)
- [radare2 官方文档](https://radare.gitbooks.io/radare2book/)
- [DivX VOD 技术规范](https://www.divx.com/)
- [HDMI-CEC / EasyLink 协议](https://en.wikipedia.org/wiki/Consumer_Electronics_Control)

---

*分析日期: 2026-07-07*
*工具: radare2 v5.5.0, Python 3*
