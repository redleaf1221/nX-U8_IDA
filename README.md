# nX-U8/100 与 nX-U16/100 的 IDA loader + processor

用 IDAPython 实现的 LAPIS nX-U8/100、nX-U16/100 固件加载器与处理器模块。
指令编码以 CasioEmuMsvc 的反汇编器为准（已对真实 ROM 验证），**地址空间 / 段 /
寄存器 / 向量表 / DSR 前缀 / ROM window 以 LAPIS 指令集手册为准**：

- `C:\LAPIS\LEXIDE\Doc\FEUZ0317A0-U8-INST-05.pdf`（nX-U8/100）
- `C:\LAPIS\LEXIDE\Doc\FEUL-U16-100-INST-03.pdf`（nX-U16/100）

## 1. 关键结论：两颗核共用同一套指令编码

逐条对比两本手册的 Instruction Format 表（`tools/extract_formats.py` 把表按
位域几何自动抽成 `tools/formats_u8.json` / `formats_u16.json`），两条核的
指令格式一致；差别在流水线、数据总线宽度与执行周期。因此：

- 解码表只有一份（`nxu8_core.py`）；
- `nxu8` / `nxu16` 两个 processor 只差 `psnames/plnames/id`；
- 固件选哪个 processor 由 loader 按大小决定（≤128 KB → `nxu8`，否则 `nxu16`）。

顺带纠正一个流传的错误映射：**fx-991CN X 属于 nX-U16/100**（ClassWiz 一代、
二代都是 U16），只有 ES PLUS 系列是 nX-U8/100。

## 2. 哈佛结构：两条总线、两个段

| 总线 | 手册 | IDA 地址 | 段 |
|---|---|---|---|
| program/code（取指、`B`/`BL` 目标、ROM window 读） | 1 MB，16 个 32 kiloword 物理段 | `0x000000 .. 0x0FFFFF` | `ROM`，class CODE，RX |
| data（`L`/`ST` 的数据、SFR） | 16 MB，256 个 64 KB 物理段 | `0x01000000 + 数据地址` | `RAM`，class DATA，RW |

loader 默认只建**数据物理段 #0**（`0x01000000-0x01010000`）——固件实际只访问
段 0，更大的段会让 .i64 暴涨（16 MB 段 → 72 MB 数据库）。需要时用环境变量
`NXU8_DATA_SIZE=0x1000000` 放大；段号 ≠0 的静态访问也会落到
`0x01000000+(段<<16)+偏移`，只是落在段外（xref 仍然存在）。

同一地址在两条总线上内容不同，所以段分开建，操作数按总线分别落到对应段：

- 取指/分支目标 → `ROM` 段，生成 code xref；
- `L`/`ST` 的静态地址（`Dadr` 形式）→ 先按设备的 **ROM window** 映射判定：
  命中 window 则指向 `ROM`（数据来自代码空间），否则指向 `RAM`；
- 寄存器间接/带位移形式（`[EA]`、`[ERm]`、`Disp16[ERm]`、`Disp6[BP/FP]`）地址
  是动态的，按手册语法原样打印，不造 xref。

ROM window 的边界是器件相关的，`nxu8_core.PROFILES` 按 CasioEmuMsvc 的
`Peripheral/ROMWindow.cpp` 给出三套：

| profile | ROM window（数据段 #0 内） | 适用 |
|---|---|---|
| `u8-esplus` | `0x0000-0x7FFF`，另 `0x10000-0x2FFFF` 直映射代码 | ES PLUS |
| `u16-classwiz` | `0x0000-0xCFFF`，另 `0x10000-0x3FFFF` | ClassWiz 一代（991CN X 等） |
| `u16-classwiz2` | `0x0000-0x8FFF`，另 `0x10000-0x6FFFF` | ClassWiz 二代（CW） |

loader 默认写 `auto`（按 ROM 大小选），processor 也可从 netnode
`$ nxu8 config` 读显式 profile。

## 3. 段别名、SEGCON 与“要不要模拟执行”

这是最容易搞错的地方,分三层说清楚。

### 3.1 取指 / 代码地址：静态可解，不需要模拟

- `B/BL Cadr` 直接给 20 位绝对地址（CSR:Cadr），`CSR` 只在异常入口被硬件清 0，
  用户代码没有写 CSR 的指令（手册里只有 `MOV ECSR,Rm`，那是备份寄存器）。
  所以 code xref 全是静态的。
- `B ERn` / `BL ERn` 的目标在寄存器里，天然是动态的——IDA 里只画寄存器操作数，
  不造 cref，这是正确行为，不是缺失。
- 注：`B/BL ERn`、`LEA [ERm]` 的寄存器号在**第 3 个 nibble**（`F 0 (2m) 2/3`、
  `F 0 (2m) A`），掩码写成 `nibble3==0` 会让 `B ER2`、`LEA [ER12]` 全部解不出来。
  这是本实现早期的一个真 bug，已修（0xF0CA → `LEA [ER12]`）。

### 3.2 数据访问：静态段号 + 静态 MMU 别名，仍不需要模拟

数据地址是 `DSR:offset`（24 位）。DSR 前缀是立即数（`E3pp`）时段号静态已知；
该地址再按**器件 MMU 的固定别名表**解析。别名表取自 CasioEmuMsvc
`Peripheral/ROMWindow.cpp`（作者按真机行为整理），与 `tags.json` 里
`SFR_SEGCON` 的注释一致：

| profile | 数据段 → 代码空间的固定别名 |
|---|---|
| `u8-esplus` | `0x00000-0x07FFF`→`0`；`0x10000`→`0x10000`；`0x20000`→`0x20000`；`0x80000`→`0` |
| `u16-classwiz` | `0x00000-0x0CFFF`→`0`；`0x10000/0x20000/0x30000`→同址；`0x50000`→`0` |
| `u16-classwiz2` | `0x00000-0x08FFF`→`0`；`0x10000..0x50000`→同址；`0x70000-0x71FFF`→`0x5E000`(test area)；`0x80000..0xD0000`→`0..0x50000`；`0xF0000-0xF1FFF`→`0x5E000` |

对应的**电池后备 RAM**（CasioEmuMsvc `Peripheral/BatteryBackedRAM.cpp`，
`GetRamBaseAddr/GetRamSize`）是：ES PLUS `0x8000+0x0E00`、ClassWiz 一代
`0xD000+0x2000`、ClassWiz II `0x9000+0x6000`；`0xF000` 以上是 SFR。这解释了
`tags.json` 里 `DAT_ram_d000`/`DAT_ram_f004` 的分布，也就是本插件把数据段建在
`0x01000000+` 的同一批地址。

实测（`tools/segcon_report.py`、`tools/alias_report.py`）：
- 991CN X VerC：**3535** 个静态数据访问全在段 0；`SEGCON`(0x00F004) 被写 2 次
  （`02239A`、`022412`），写法是 `MOV R0,#1` + `ST R0, 00h:F004h`。
- CW / 999CN CW / 880BTG：静态访问只有段 0 和**段 7**（26 / 13 / 26 处），段 7
  全部落到 test area `0x5E000`。IDA 里显示为
  `L R0, 07h:byte_5FFF1`，xref 直接进 ROM 段——这就是别名表在起作用。

  （`0x5E000` 与 `0x70000` 这两段 8 KB 在 CW 镜像里**逐字节相同**，是 ML620 的
  flash 镜像；所以"按真机映射到 `0x5E000`"还是"按模拟器映射到 `0x70000`"读到的
  内容一致，只影响显示地址。本插件取真机映射。）

### 3.3 需要模拟执行的部分（确实存在，但很局部）

`SEGCON`（一代在 `0x00F004`）把 **code segment 5 映射到 code segment 0**，
于是 data segment 5 可以读到 code `0:D000-0xFDFF`。这是运行时状态：

```
022396  MOV  ER8, #0
022398  MOV  R0, #1
02239A  ST   R0, 00h:F004h     ; SEGCON = 1
...
0223A6  05 E3 52 9A  L  ER10, 05h:[EA+]   ; 段 5 现在指向 code segment 0
```

这段是自检里的 checksum 循环，地址是 `[EA+]` 动态的——**任何静态反汇编都无法
把它变成 xref**，要跟就得模拟执行（或自己按 SEGCON 的取值写脚本）。同样地，
`DSR` 来自寄存器（`90dF`）或“当前 DSR”（`FE9F`）时段号也是运行时的，本实现
按段 0 处理并在 README 标注。

所以结论：

- **解码**：不需要模拟，指令编码与上下文无关；
- **静态地址映射**：器件 MMU 的别名是固定的，按 profile 建模即可，不需要模拟；
- **SEGCON / 动态 DSR**：需要模拟或人工假设，但影响范围仅限这类自检/校验代码，
  而且它们的地址本来就是动态的。

需要强制换一套映射时：`NXU8_PROFILE=flat`（全部当数据段）或
`NXU8_PROFILE=u16-classwiz2` 等。

## 3.6 代码/数据分离：让 IDA 自己判断，而不是把整片 ROM 当代码

这一颗核的指令非常规整，几乎任意两个字节都能解出一条“合法”指令，所以默认行为会
把字体、表格、字符串、填充图案全部变成指令。现在用 IDA 自己的机制解决：

1. **`ev_ana_insn` 拒绝非法编码**：`B/BL Cadr` 的目标若不在已加载的 ROM 内
   （例如 256 KB 镜像上的 `B 0F14F1h`），该字节串就是数据，直接解码失败。
2. **`ev_is_sane_insn` 按 IDA 文档实现**（`no_crefs=1` 表示“这条指令没有任何
   code ref，内核只是在尝试把未探索字节转成指令”）：对**无引用的投机转换**否决
   以下情况：未定义的条件码 `BC 0xF`、ROM 外分支目标、连续相同的字（填充/表）。
   返回 `>=0` 才是“像指令”，`<0` 是“不可能出现在程序里”。
   *（早期版本这里返回 0，按文档等于“ok”，等于给盲目转换开绿灯——这是数据被
   当代码的根因。）*
3. **向量表入口做有效性校验**：真实 ROM 的未使用中断向量常指向数据（例如
   991CN X 的 `vec 0x2C = 0x1B02` 指向字符串 `"1:d 2:h 3:b…"`）。loader 对每个
   向量目标做一次有限步校验（能解码、能走到 stop、无 ROM 外分支、无未定义条件）
   才 `add_entry`，否则只在向量字上加注释。
4. **关闭 `AF_MARKCODE`**（“mark typical code sequences as code”）：既然代码只
   应从入口/引用/流程产生，就不需要内核再猜。

效果（991CN X VerC，256 KB）：代码项从 98144 降到 **56185**，函数 1234 个，
`0x100-0xBDC`、`0x1B00` 等区域保持为数据（`.d512`/`.dd`），ROM 外分支目标
**0** 个；`tools/ida_cref_audit.py` 对全部 56185 条指令逐条核对 cref 模型，
零违规。CW/999CNCW/880BTG/ES PLUS 同样为零违规。



## 3.7 DSR 前缀：折叠进下一条指令

手册 1.3.4：DSR 前缀（`E3 pp` 立即数段 / `90 dF` 用 Rd / `FE 9F` 用当前 DSR）
只对紧随其后的一条内存访问有效。本实现把它与后一条内存指令**合并成一条指令**
（长度 4 或 6 字节），并把段信息带进操作数，这样：

- 反汇编显示 `L R0, 03h:[ER14]`（而不是单独一行 `DSR<- 003h`）；
- 段号已知时静态地址可以直接解析到 `0x03xxxx` 的数据段，xref 正确。

若前缀后面不是内存访问，则单独解码为 `DSR` 伪指令（`DSR #3` / `DSR R5`）。

> 注意 `90 dF` 形式的掩码是 `(w0 & 0xF00F) == 0x900F`（`d` 在 bit7..4）。
> 早期版本误写成 `0xF0FF`，只有 `d == 0` 能识别，导致 `AF 90`（`DSR←R10`）
> 被当成非法指令、复位入口的处理链断在 `0x9408`。此 bug 已修，并直接影响了
> `B/BL`、`LEA` 若干处向量目标的有效性判断。

## 4. 向量表

手册 1.3.2：`0x0000-0x00FE` 是 16 位向量表——`0x0000` 初始 SP、`0x0002` 复位、
`0x0004` BRK、`0x0006` NMICE、`0x0008` 起 NMI+MI、`0x0080` 起 SWI0-63。
loader 会把每个向量字定义成 word、命名（`sp_init`/`vec_reset`/`vec_mi3`/
`vec_swi12`…）、转成 offset 并 `add_entry`，所以向量表会直接产生 code xref
和函数。第三方 `_disas.txt` 在这 256 字节上做线性反汇编得到的是指令，那是
线性扫描的假象，不是真实代码。

## 5. 安装

```powershell
.\install.ps1                      # 装到 %APPDATA%\Hex-Rays\IDA Pro\{procs,loaders}
.\install.ps1 -UserDir D:\idausr   # 或指定的 IDA 用户目录
```

install.ps1 会复制：

- `procs\nxu8.py`、`procs\nxu16.py`（processor 入口）
- `procs\nxu8_ida.py`、`procs\nxu8_core.py`
- `loaders\nxu8_loader.py`

在 GUI 里 `File > Open` 选固件，格式列表里选 `nX-U8/100 firmware`（≤128 KB）
或 `nX-U16/100 firmware`（≥256 KB）。也可以在加载后手动
`Edit > Segments > Rebase`/`Options > Compiler` 里改处理器。

## 6. 命令行用法

`idat.exe` 是 **GUI 子系统**程序：它能正常加载数据库、能跑我们的 processor，但
stdout 不接控制台，所以看不到任何输出——必须用 `-L <log>` 把日志写文件，再用
`Select-String`/`tail` 看。授权和 GUI 完全一样，不需要额外 feature。

```powershell
# 标准用法（-L 必须给，否则什么都看不到）
& "C:\Program Files\IDA Professional 9.5\idat.exe" -A `
    -S"tools\ida_dump.py" -L"idat.log" "_fw\fx-991CNX_VerC.bin"
Get-Content idat.log -Tail 20
```

可用参数：

- `-T"nX-U16/100 firmware"` / `-T"nX-U8/100 firmware"`：强制用本 loader（否则
  IDA 会自己在格式列表里选，通常也能选中）；
- `-pnxu8` / `-pnxu16`：强制 processor（配合内置 binary loader 也能用）；
- `-S"<script.py> [args]"`：执行脚本，参数在 `idc.ARGV` 里；
- `-L <log>`：**日志输出，必给**。

`-A` 是自治模式（不弹对话框）。若上次中断留下了同名 `.i64`，`-A` 下会遇到
"overwrite?" 而失败，先删掉 `*.i64/*.id0/*.id1/*.nam/*.til` 再跑。

### 备选：idalib 驱动

`tools/run_ida.py` 直接走 idalib（`idapro.open_database`），把日志打到 stdout，
适合脚本化；参数透传给 IDA：

```powershell
$env:NXU8_DUMP="C:\path\out.txt"
python tools\run_ida.py _fw\fx-991CNX_VerC.bin tools\ida_dump.py

python tools\run_ida.py _fw\fx-991CNX_VerC.bin tools\ida_verify.py

$env:NXU8_TAGS="C:\UserData\projects\Casio\tags.json"
$env:NXU8_SAVE="1"     # 保存数据库，符号才会留下
python tools\run_ida.py _fw\fx-991CNX_VerC.bin tools\apply_tags.py
```

`NXU8_SWEEP=1` 会先做线性扫描；`NXU8_START`/`NXU8_END` 限定范围；
`NXU8_DATA_SIZE` 放大数据段（默认 `0x10000`）。

## 7. 文件

| 文件 | 作用 |
|---|---|
| `nxu8_core.py` | 指令编码 + 解码器 + 存储模型（无 IDA 依赖，可离线单测） |
| `nxu8_ida.py` | `processor_t` 实现：`ev_ana_insn` / `ev_out_insn` / `ev_out_operand` / `ev_out_mnem` / `ev_emu_insn`（xref）、操作数打印、DSR 前缀 |
| `procs/nxu8.py`、`procs/nxu16.py` | 两个 processor 入口（`PROCESSOR_ENTRY`） |
| `loaders/nxu8_loader.py` | `accept_file`/`load_file`：建 ROM/RAM 两段、拷数据、标向量表、发布 profile |
| `tools/run_ida.py` | idalib 无 GUI 驱动（`open_database(args=...)` + 执行脚本） |
| `tools/ida_dump.py` | 导出列表（`NXU8_DUMP`/`NXU8_START`/`NXU8_END`/`NXU8_SWEEP`） |
| `tools/ida_verify.py` | 打印段/函数/入口/xref/`[BP]`/`[FP]` 抽样 |
| `tools/apply_tags.py` | 导入 tags.json（RAM 变量名 + 注释） |
| `tools/check_core.py` | 离线解码覆盖率 + 与第三方 `_disas.txt` 的差异统计 |
| `tools/cmp_listing.py` | IDA 列表 vs 第三方 `_disas.txt` 的逐条对比 |
| `tools/disas_txt.py` | 第三方 `_disas.txt` 解析器 |
| `tools/extract_formats.py` | 从两本手册抽取 Instruction Format 位域表（交叉核对用） |
| `tools/formats_u8.json`、`formats_u16.json` | 上述抽取结果 |

## 7.5 已实现的 processor_t 钩子

| 钩子 | 作用 |
|---|---|
| `ev_ana_insn` | 解码；拒绝非法编码和 ROM 外分支目标 |
| `ev_emu_insn` | 建 cref/dref：`fl_F` 前驱流、`fl_JN`/`fl_CN` 分支与调用、`SWI` → 向量表里的处理函数、数据读写；顺便记 SP 变化点 |
| `ev_out_insn` / `ev_out_mnem` / `ev_out_operand` | 按手册语法打印（`[EA]`、`0x12[BP]`、`DSR:` 前缀、`BAL`/`BEQ`…） |
| `ev_is_sane_insn` | **关键**：`no_crefs=1` 的投机转换时否决数据样字节（见 §3.6） |
| `ev_may_be_func` | `PUSH` 视为函数开头（100） |
| `ev_is_call_insn` / `ev_is_ret_insn` / `ev_is_cond_insn` / `ev_is_indirect_jump` | 告诉 IDA 指令类别（`BL` / `RT`·`RTI`·`POP PC` / `BC` / `B ERn`） |
| `ev_is_basic_block_end` | 条件分支和停止指令结束基本块 |
| `ev_calc_spdelta` | 单条指令的 SP 变化（栈视图/反编译器） |
| `ev_get_function_retsize` / `ev_get_frame_retsize` | 返回地址不在栈上（LR），retsize = 0 |
| `ev_get_autocmt` | DSR 前缀指令的注释（`data segment 03h`） |
| `ev_set_proc_options` | 支持 `-pnxu16:profile=flat` 形式的处理器选项 |
| `notify_newprc` / `notify_newfile` / `notify_oldfile` | 换数据库时刷新设备映射缓存 |

暂未实现、但对逆向有增益（按收益排序）：

1. `ev_get_stkvar` + `ev_create_func_frame`：把 `Disp6[FP]`/`Disp16[ERm]` 的访问
   变成真正的栈变量（FP = ER14），列表里就会出现 `var_8` 之类；
2. `ev_calc_switch_cases` / `ev_create_switch_xrefs`：`B ERn` 跳转表（本核的
   switch 是“读表 + B ERn”，目前只能识别成间接跳转）；
3. `ev_calc_arglocs` / `ev_get_cc_regs`：把调用约定（参数/返回值寄存器）告诉
   反编译器——需要先确认 Casio 实际的 ABI（看 `BL` 前参数放在哪几个 ER）；
4. `ev_out_data`：数据段按 16 位字对齐、字符串/表的美化输出。

## 8. 测试结果

| 固件 | 核 | 大小 | 结果 |
|---|---|---|---|
| `_fw\fx-991ESPLUS.bin` | U8 | 128 KB | 39656 条指令，cref 审计零违规 |
| `_fw\fx-991CNX_VerC.bin` | U16 | 256 KB | 56185 条指令、1234 个函数，cref 审计零违规；RAM xref 正常（`0x0100D111` 126 处、`0x0100D137` 102 处） |
| `_fw\fx-991CNCW.bin` | U16 | 1 MB | 199051 条指令，cref 审计零违规 |
| `_fw\fx-999CNCW.bin` | U16 | 1 MB | 383808 条指令，零违规 |
| `_fw\fx-880BTG.bin` | U16 | 1 MB | 189280 条指令，零违规 |

与第三方 `_disas.txt` 的差异（991CN X VerC）都属于**第三方与手册不符**或纯格式
差异，按用户要求以手册为准：

- `#imm7`：手册 2.4 明确是 **signed 7-bit（-64..+63）**，本实现输出 `#-8`，
  第三方在同一处输出无符号 `#120`；
- `Disp6[BP]/[FP]`：本实现按手册写 `[BP]`/`[FP]`（= ER12/ER14），第三方写
  `[ER14]`；
- `B Cadr`：本实现写 20 位绝对地址，第三方写 `CSR:offset`；
- 向量表 256 字节：本实现按手册当数据，第三方按线性扫描当指令；
- DSR 前缀：本实现折叠进后续指令（`L ER0, R10:[EA+]`），第三方单独输出
  `DSR<- R10` 一行。

