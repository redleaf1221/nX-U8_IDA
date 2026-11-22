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

### 3.6.1 那些 `.dd` 大块是谁造的：IDA 自己，不是我们，也关不掉

`0x100` 处 `dword_100`（696 字节）、`0x3BC` 处 1316 字节、`0xAA84` 处 840 字节……
这些“把整块未探索字节变成一个 dword 数组”的项，一度被怀疑是 loader/processor
或 `ev_emu_insn` 造的。实测排除：

* 把 8 KB 全是 `0xFF`、**一条代码都没有**的镜像喂给本 loader，`0x100` 处照样出现
  `data dword size=2048`——与本固件的任何代码无关，是 IDA 的“未知字节 → 数据”通病；
* `NXU8_CLEAR_AF` 逐个试过 `AF_UNK`、`AF_FINAL`、`AF_JUMPTBL`、`AF_JFUNC`、
  `AF_PROCPTR`、`AF_MEMFUNC`、`AF_NULLSUB`：这些块**一个都没变**（`AF_FINAL` 关掉
  只会让 `ev_auto_queue_empty(AU_FINAL)` 不再触发，从而丢掉 §4.6 的跳转表 link）；
* `NXU8_NO_EMU=1`、关掉 `create_op_data`、关掉 `coagulate_data` 也都无效。

所以不要再为它跟 IDA 打架。它唯一的实际影响是：如果 IDA 先做了这一步、**之后**才
从跳转表 case 里发现某个 `B` 的目标落在这些块里（`0xA80A` 的 `B 0xAB92` 就是这样，
`0xAB92` 落在 `dword_AA84+0x10E`），那个目标就成不了代码。这与解码器无关，源头的
顺序由内核决定。

顺带记一笔排查方法上的坑：在 idalib 里用 `ida_idp.IDB_Hooks` 的
`adding_items`/`item_added` 去抓“谁创建的项”**收不到任何事件**（`create_data`
明明成功返回，钩子一次都不回调），所以那条路走不通；判断只能靠变量对照实验。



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

## 4. 向量表：槽位名字来自 LAPIS 的器件定义文件

手册 1.3.2：`0x0000-0x00FE` 是 16 位向量表——`0x0000` 初始 SP、`0x0002` 复位、
`0x0004` BRK、`0x0006` NMICE、`0x0008` 起 NMI+MI、`0x0080` 起 SWI0-63。

每个槽位对应哪个外设，工作区里的 **`.DCL` 器件定义文件**写了：`#DEFCODE` 块
的 `VECTOR AREA` 段就是 slot → 外设名的完整映射。用到的三份：

| 文件 | 器件 | 用于 |
|---|---|---|
| `U8DevTool\DTU8_tools\dtu8\DCL\ML610CASES.DCL` | ML610CASES | ES PLUS（U8） |
| `u8dev\Target_definitions\Dcl\ML620906.DCL` | ML620906 | ClassWiz I（991CN X 等） |
| `u8dev\Target_definitions\Dcl\ML620909.DCL` | ML620909 | ClassWiz II（CW / 999CNCW / 880BTG） |

配套的 `.TRG` 给出 `[TARGET] GROUP`：`ML620906.TRG` 是
`GROUP=Casio Classwiz I`，`ML620909.TRG` 是 `GROUP=Casio Classwiz II`——LAPIS
自己就是这么标注 Casio 的两代芯片。

> **`#CORE` 那一行不可信。** 三份 DCL 全都写着 `#CORE "nX-U8/100"`，连
> ML620906/ML620909 也是：LEXIDE-Omega 不认 `nX-U16` 这个架构名，所以厂商文件
> 只能这么写。权威标志是 `.TRG` 里的 `[CORE] FAMILY_ID`（ML610CASES = U8，
> ML620906/ML620909 = U16），以及 `#EXTEND 16, 16`（16 个代码段 = 1 MB 代码空间，
> 这正是 U16 的地址空间）。

于是 loader 给向量的命名是 `vec_exi0int`、`vec_tm0int`、`vec_swi12` 这种真名字。
由此可以直接读出“这个外设根本没用到”：991CN X VerC 的 127 个槽位里只有 **5 个**
是真的处理函数。

### 4.1 “垃圾向量”到底是什么

以 991CN X VerC 为例，按处理函数归类：

| 情况 | 槽位数 | 含义 |
|---|---|---|
| 真实处理函数 | **5** | `reset`、`brk`、`exi1int`、`swi1`、`unused_isr` |
| 全部指向同一个 `0x93EC` | 17 | 链接器给“未使用中断”填的公共桩，命名为 `unused_isr` |
| 指向数据/填充区 | 105 | `uaf0int → 0x1B02`（字符串表）、`swi0 → 0x49FC` 之类 |

关键点是**共用桩**：链接器把固件用不到的所有中断槽位都填成同一个地址，所以
“谁最后被标记就叫谁”会得到误导性的名字。loader 现在先统计每个目标被几个槽位
引用，≥3 个就认定是公共桩，命名 `unused_isr`，其余槽位只写注释。

## 4.5 调用约定与栈帧（实测，非猜测）

`tools/abi_probe.py` 在 991CN X 的 600 个函数、3366 个 `BL` 点上统计，得到：

| 项 | 结论 | 证据 |
|---|---|---|
| 参数寄存器 | `ER0`、`ER2` | `BL` 前 8 条指令里被写：`ER0` 488 次、`ER0,ER2` 468 次 |
| 返回值 | `R0` / `ER0` | `BL` 后 4 条指令里被读：`R0` 1064 次、`ER0` 753 次 |
| 被调用者保存 | `ER4`..`ER14` | 序言里 `PUSH XR4`（ER4-6）、`PUSH QR8`（ER8-14） |
| 帧指针 | **ER14**，`MOV ER14,SP` 建立 | 800 个函数里 43 次该序言、717 处 `[FP+disp]` 访问 |
| 局部变量 | `[FP-2]`、`[FP-4]`、`[FP-6]`… 负偏移 | 与 IDA 的栈变量约定一致 |
| `[BP]`（ER12） | 少见（66 处），不当帧基址用 | — |

`ev_create_func_frame` 据此建帧：`analyse_frame` 扫序言拿局部区大小（允许中间夹
一条 `BL`，例如 `0x9E4C` 是 `PUSH LR / BL sub_9D22 / ADD SP,#-2Ch`），
`frame_offsets` 扫函数体拿实际用到的 FP 偏移，然后 `add_frame` + `update_fpd(0)` +
`define_stkvar`。列表里于是变成 `L ER0, var_8` / `ST ER0, var_6`。

> 正偏移**不**当作参数：`PUSH ER14` 之后 FP = SP，`[FP+0]` 是被保存的 ER14、
> `[FP+2]` 是返回地址，参数在更后面，所以把它们叫 `arg_2` 会错。

> `udm_t::offset` 的单位是 **bit**，不是字节；FP 相对偏移映射成
> `soff = (off + frsize) * 8`。

## 4.6 switch：静态跳转表

本核的 switch 是“查表 + `B ERn`”，典型形态（`0x9FD0`）：

```
CMP  R0, #0Ah            ; 越界检查
BGT  loc_9FD2
SLL  R0, #1              ; 下标 -> 字节偏移
L    ER0, 0x5D4A[ER0]    ; 从表里取目标地址
B    ER0                 ; 派发
```

表基址就是那条 `L` 的位移，索引寄存器就是它加的那个寄存器。`ev_is_switch` 往前
最多 8 条指令找这条 `L`，`scan_switch_table` 用越界检查的立即数定表长（没有就
逐字扫描到非法地址为止）。结果：`B ER0` 显示成 `; switch 11 cases`，表被命名
`jpt_9FD0` 并建立 xref。991CN X 有 15 个间接跳转，其中这种静态表形态已经能认。

另一种形态（基址用 `MOV R12,#lo / MOV R13,#hi` 拼出来再 `L ERn,[ERn]`）需要常量
传播，暂时留给内核按普通间接跳转处理。

### 4.6.1 跳转表“没有引用”曾经是个真 bug

第一版实现里 `jpt_XXXX` 标签没有任何入引用，看起来像凭空造出来的表。原因不是
启发式过头，而是 `ev_emu_insn` **漏建了 `o_displ` 的 dref**：它只给 `o_mem` 建
dref、给 `o_near` 建 cref，而跳转表的基址是 `L ER0, 0x5D4A[ER0]` 里的**位移**，
属于 `o_displ`，不是 `o_mem`。于是表虽然是真表，却没有任何引用指向它。

**修法不是给所有 `[reg+disp]` 都建 dref。** 那样必须判断“位移是地址还是成员偏移”，
而 `L ER2, 0x20[ER0]` 的 `0x20` 和 `L ER0, 0x5D4A[ER0]` 的 `0x5D4A` 在指令层面没有
区别；我最初用 `disp ≥ 0x100` 这条经验阈值去分，它只是“实测量出来的数”，换一台
固件就可能不成立——正是“太 heur”的那种做法。

现在引用**只建在有证据的地方**：`ev_is_switch` 已经确认了这条 `L` 是跳转表的
索引读取（表项全部解得成代码、且有越界检查、直接喂给 `B ERn`），于是由它给
`si.jumps` 补一条 `dr_R`。其余 `[reg+disp]` 一律不建引用，§4.7 有说明。

### 4.6.2 计算跳转表的 dref 方向写反了（真 bug，已修）

第二种表形态（`CMP` 越界 + `SLL` + `MOV` 拼基址 + `L ER4,[ER4]` + `BL ER4`）由
`_resolve_call_table` 解析，解析成功后会给每个表项建 `op_plain_offset` + `dr_O`，
并从**取表那条指令**指向表基址补一条 `dr_R`。最后一句话一度写成了：

```python
ida_xref.add_dref(table, 0, ida_xref.dr_O)     # 反了，而且目标是地址 0
```

`add_dref(frm, to, type)` 的第一个参数是**从**、第二个是**到**。这一行实际做了两件
错事：表没有入引用（GUI 里 `calc_class_dispatch_table` 看起来没人用，导航栏里也
搜不到使用者），同时地址 0（向量表里的 `sp_init`）平白多了一条引用。表现非常像
“IDA 把我们的 dref 覆盖掉了”，但内核什么都没做——它压根没被创建过。写成
`add_dref(insn.ea, table, dr_R)` 之后，`XrefsTo(表基址, XREF_DATA)` 立刻有值，
并且**经过完整分析（含 `AF_FINAL`/`AF_JUMPTBL` 全开）和存盘重开都还在**。

`tools/dump_table.py` 可以逐项核对某张表：它应该是一串**独立的 2 字节项**、每项
`is_off` 且带 `dr_O`，而不是一个大的数组项：

```
002E46 data word size=2 off calc_class_dispatch_table val=709E
002E48 data word size=2 off                            val=70AE   ...
```

### 4.6.3 `link_switch_tables()` 还需要吗：需要，实测

这个 AU_FINAL 的后处理只做一件事——给每个已成型的 `switch_info` 补一条
`add_dref(load, si.jumps, dr_R)`。它和 `ev_create_switch_xrefs` 里那段代码**重复**，
所以一度怀疑是历史残留。关掉它（`NXU8_NO_LINK=1`）重建同一个固件，用
`tools/link_audit.py` 数一下：

| | 有入引用的表 |
|---|---|
| `link_switch_tables()` 跑 | **11/11** |
| `NXU8_NO_LINK=1` | **0/11** |

结论：`ev_create_switch_xrefs` 里补的 dref 会被内核随后重建跳转表时**清掉**，
只有 AU_FINAL 之后再补的能留下来。这个 pass 不是残留，删了表就重新变成“没人引用”。



这张表是 `ev_emu_insn` 的 contract，`tools/ida_cref_audit.py` 按同一份判定逐条核对
（判定函数从 `nxu8_ida` 导入，两边不可能各写一套）。

| 核心操作数种类 | IDA 操作数 | 产生的引用 | 备注 |
|---|---|---|---|
| `R`/`ER`/`XR`/`QR`/`CR`/`PSW`/`SP`/`LR`/`PC`… | `o_reg` | 无 | 寄存器 |
| `REG_BIT`（`Rn.bit`） | `o_reg`+bit | 无 | 寄存器位 |
| `IMM` | `o_imm` | 无 | 是值不是地址 |
| `MEM_EA` / `MEM_EA_INC`（`[EA]`/`[EA+]`） | `o_phrase` | 无 | 寄存器间接 |
| `MEM_ER`（`[ERn]`） | `o_phrase` | 无；**已确认的计算跳转表**由 `_resolve_call_table` 从取表指令指向表基址补 `dr_R` | 见 §4.6.2 |
| `MEM_DADR`（直接地址） | `o_mem` | `dr_R`/`dr_W`，`LEA` 时 `dr_O` | 走 `resolve_data_addr`，ROM 窗口内的落到代码段 |
| `MEM_BIT`（`Dadr.bit`） | `o_mem` | `dr_R`/`dr_W` | 同上 |
| `MEM_DISP16_ER`（`[ERn+disp]`） | `o_displ` | 一般不建；**已确认的 switch 表由 `ev_is_switch` 给 `si.jumps` 补 `dr_R`** | `0x20[ER0]` 是成员偏移、`0x5D4A[ER0]` 是表基址，指令层面分不出来，所以不做全局猜测（见 §4.6.1） |
| `MEM_DISP6_BP` / `MEM_DISP6_FP` | `o_displ` | 无 | −64..+63，是帧槽位偏移，不是地址 |
| `MEM_DISP16_ER` 且基址 = FP | `o_displ` | 无 | 保存寄存器/返回地址/入参，也是帧偏移 |
| `MEM_RADR` / `MEM_CADR` | `o_near` | `fl_CN`（`BL`） / `fl_JN`（`B`/`BAL`/`BC`） | 目标不在已加载 ROM 内则不建 |
| `SWI #n` | `o_imm` | `fl_CN` → `0x80+2n` 里的处理函数 | 顺带附加 |
| 任何非停止指令 | — | `fl_F` → 下一条 | 缺了它 IDA 会把每条指令当孤立块 |

### 4.7.1 自查：还有没有别的“忘了建 ref”

按上表逐类核对过，除了 `o_displ` 之外**没有第二处遗漏**。剩下的“没有引用”都是
正确的：

- `[ERn]` / `[EA]` / `[EA+]` 是寄存器间接，静态无法给出地址——这类访问本来就不该有 ref；
- `PUSH`/`POP` 走的是动态栈指针，不是静态地址；
- `MOV CRn,Rm` 是控制寄存器，不在存储空间里；
- `#imm`（包括 `MOV ER0,#imm` 之后再拿它当地址用的情形）是值不是地址；
- `DSR` 前缀给的是段号，不是地址；
- `[reg+disp]` 的位移在没有其它证据时**故意不建引用**：它可能是成员偏移。

`tools/ida_cref_audit.py` 现在会检查 `unreferenced_jumptable`（已确认的 switch 表
必须有入引用），`tools/check_jpt_xrefs.py` 可以逐个列出每个 `jpt_` 表的入引用数、
读它的那条 `L`、以及该 `L` 的 dref。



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
| `tools/ida_hooks_check.py` | 冒烟检查：向量名、函数/帧/switch 计数、栈变量与数据行渲染 |
| `tools/abi_probe.py` | 从真实调用点统计调用约定（`BL` 前后的读写寄存器） |
| `tools/abi_probe2.py` | 从真实代码统计帧指针用法（`[FP+disp]` 基址、序言形态） |
| `tools/ida_dump.py` | 导出列表（`NXU8_DUMP`/`NXU8_START`/`NXU8_END`/`NXU8_SWEEP`） |
| `tools/ida_verify.py` | 打印段/函数/入口/xref/`[BP]`/`[FP]` 抽样 |
| `tools/sym_sources.py` | 符号来源解析：`.DCL` / `.TRG` / `labels.txt` / `tags.json`（无 IDA 依赖） |
| `tools/sym_emu_sfr.py` | 从 CasioEmuMsvc 源码刮 `MMURegion::Setup` 的 SFR 表 |
| `tools/sfr_report.py` | 三种 SFR 命名来源与 ROM 实际访问的对账表 |
| `tools/sym_plan.py` | 合并四个来源、决定冲突优先级，产出 `symbols/plan-*.json` |
| `tools/apply_symbols.py` | 把 plan 写进 IDA（默认 dry-run，`--apply` 才动数据库） |
| `tools/check_core.py` | 离线解码覆盖率 + 与第三方 `_disas.txt` 的差异统计 |
| `tools/cmp_listing.py` | IDA 列表 vs 第三方 `_disas.txt` 的逐条对比 |
| `tools/disas_txt.py` | 第三方 `_disas.txt` 解析器 |
| `tools/extract_formats.py` | 从两本手册抽取 Instruction Format 位域表（交叉核对用） |
| `tools/formats_u8.json`、`formats_u16.json` | 上述抽取结果 |

## 7.4 符号填充（名字从哪来、冲突怎么定）

见 §8.5。


## 7.5 已实现的 processor_t 钩子

| 钩子 | 作用 |
|---|---|
| `ev_ana_insn` | 解码；拒绝非法编码和 ROM 外分支目标 |
| `ev_emu_insn` | 建 cref/dref：`fl_F` 前驱流、`fl_JN`/`fl_CN` 分支与调用、`SWI` → 向量表里的处理函数、数据读写；顺便记 SP 变化点 |
| `ev_out_insn` / `ev_out_mnem` / `ev_out_operand` | 按手册语法打印（`[EA]`、`0x12[BP]`、`DSR:` 前缀、`BAL`/`BEQ`…）；FP 相对访问直接打印栈变量名 |
| `ev_is_sane_insn` | **关键**：`no_crefs=1` 的投机转换时否决数据样字节（见 §3.6） |
| `ev_may_be_func` | `PUSH` 视为函数开头（100） |
| `ev_is_call_insn` / `ev_is_ret_insn` / `ev_is_cond_insn` / `ev_is_indirect_jump` | 告诉 IDA 指令类别（`BL` / `RT`·`RTI`·`POP PC` / `BC` / `B ERn`） |
| `ev_is_basic_block_end` | 条件分支和停止指令结束基本块 |
| `ev_calc_spdelta` | 单条指令的 SP 变化（栈视图/反编译器） |
| `ev_get_function_retsize` / `ev_get_frame_retsize` | 返回地址不在栈上（LR），retsize = 0 |
| `ev_create_func_frame` | 扫序言建帧（`analyse_frame`），把 `[FP-d]` 变成真栈变量（§4.5） |
| `ev_get_cc_regs` | 调用约定的寄存器分配：参数 `ER0`/`ER2`、返回 `ER0`、被调用者保存 `ER4`..`ER14` |
| `ev_calc_arglocs` / `ev_calc_retloc` | 前两个 word 参数放进 `ER0`/`ER2`，其余走栈；返回值在 `ER0` |
| `ev_is_switch` / `ev_calc_switch_cases` / `ev_create_switch_xrefs` | 静态跳转表识别（§4.6），生成 `jpt_XXXX` 和 `; switch N cases` |
| `ev_get_autocmt` | DSR 前缀指令的注释（`data segment 03h`） |
| `ev_set_proc_options` | 支持 `-pnxu16:profile=flat` 形式的处理器选项 |
| `notify_newprc` / `notify_newfile` / `notify_oldfile` | 换数据库时刷新设备映射缓存 |

### 7.5.1 明确不做的一项：`ev_out_data`

保留钩子但**恒返回 0**（交给内核默认输出）。这是一个有依据的决定，不是遗漏：

- `processor_t.out_data`（基类实现）在 IDA 9.5 的 Python 绑定里**不是可见属性**，所以无法
  “先让内核打印、再追加”；
- `outctx_t.gencmt` 在绑定里**完全不存在**（全量 grep 零命中），无法排队尾注释；
- 在 `ev_out_data` 里调 `ctx.out_line()` 并 `return 2`，数据行会变成**空行**——`out_line`
  写不到 item 缓冲区。

而这个核的默认输出本来就正确：item 类型给出 `.db`/`.dw`/`.dd`，`op_plain_offset` 让向量表
和跳转表输出 `.dw j_reset` / `.dw loc_9FEE` 并带 xref。定制它能多给的只有“给没有 xref 的
代码指针字补 `-> sub_XXXX`”，不值得为此冒险动列表生成。

## 8. 测试结果

| 固件 | 核 | 大小 | 结果 |
|---|---|---|---|
| `_fw\fx-991ESPLUS.bin` | U8 | 128 KB | 39656 条指令，cref 审计零违规 |
| `_fw\fx-991CNX_VerC.bin` | U16 | 256 KB | **56765** 条指令、**1235** 个函数、197 个带帧、11 个 switch，cref 审计零违规；RAM xref 正常（`0x0100D111` 126 处、`0x0100D137` 102 处） |
| `_fw\fx-991CNCW.bin` | U16 | 1 MB | **201322** 条指令，cref 审计零违规 |
| `_fw\fx-999CNCW.bin` | U16 | 1 MB | **383649** 条指令，零违规 |
| `_fw\fx-880BTG.bin` | U16 | 1 MB | **190151** 条指令，零违规 |

五台全部满足：`audited N instructions in ROM (0 branch targets outside the
loaded ROM)` + `OK: every instruction has exactly the expected references`。

### 8.1 这一轮修掉的真实 bug

**① `MOV SP,ERm` 解不出来（致命）。** 收尾序列是 `MOV SP,ER14` + `POP XR4` + `POP QR8` +
`POP LR`，而解码器把这一段写成：

```python
if lowb == 0x1A:          # lowb == 0x1A 把 m4 钉死成 1
    if n4 == 0x1 and (m4 & 1) == 0:   # 永远不可达（死代码）
        ...  MOV SP,ERm
```

`A n m A` 这个格式里**寄存器号 1 代表 SP**：

| 词 | 编码 | 含义 |
|---|---|---|
| `0xAE1A` = `A E 1 A` | `MOV ER14,SP`（序言，能解） |
| `0xA1EA` = `A 1 E A` | `MOV SP,ER14`（收尾，**解不出**） |

后果不只是“少一条指令”：**每个用 `MOV SP,ERm` 收尾的函数都在那里断掉**，函数体被截断，
IDA 算不出函数末尾，整个函数变成游离代码（`loc_18D16` 就是：有 `BL` 调用它，却不在任何
函数里）。修好后函数 1235 → 1305。

**② 跳转表项是 16 位段内偏移，不是 20 位绝对地址。** 这条影响最大。

`B ERn` 只有 16 位操作数，**目标的高 4 位来自 CSR**（和 `B Radr` 一样保留段）。所以段 2 的
`0x25E4C`：

```
CMP  R0, #0Dh            ; 14 个 case
SLL  R0, #1
L    ER0, 0x3724[ER0]    ; 表项 5F4Eh / 5E72h / 5F98h ...
B    ER0                 ; 目标 = CSR:ER0 = 0x25F4E / 0x25E72 / 0x25F98
```

我们按绝对地址处理，于是把代码建到了 `0x5F4E/0x5E72/0x5F98`（段 0），**真正的
`0x25E72/0x25F98` 反而成了没有任何引用的“死代码”**——看起来逻辑完整却没有入口，正是
“两个 `B` 连在一起”的来源（那些其实是 case 别名体）。

修法是 `si.elbase = CSR` **加上 `SWI_ELBASE` 标志**：

```python
if seg_base:
    si.elbase = seg_base
    si.flags |= ida_nalt.SWI_ELBASE   # 只设字段不设标志会被静默忽略
```

段 0 的 switch 因为 `CSR=0` 一直掩盖着这个 bug。修好后 `0x25E72` 拿到
`(19, 0x25E4C)` 的 `fl_JN` 并入函数 `0x25D7C..0x26002`。

**③ 表长被截断。** `CMP R0,#0Dh` 才是权威长度（14 项），我却写成
`n = min(扫描值, 越界值)`——扫描在第一个“看起来不像代码”的表项停下（第 3 项），于是
14 项被截成 2 项，其余 12 个 case 体全部失去引用。现在有越界检查时以它为准，扫描只做硬
有效性检查。另外回溯找越界检查时**不能因中间一个无关的 `B` 就停**（`0x25E40` 就是这种），
且 `CMP` 必须比较索引寄存器本身。

**④ 计算跳转表的 dref 写反了方向。** `add_dref(frm, to, type)` 被写成
`add_dref(table, 0, dr_O)`：表没有入引用，地址 0 反倒多一条。详见 §4.6.2。
**⑤ 符号填充把 33 项的表建成了一个 66 字节的数组项。**
`ida_bytes.create_data(0x303C, FF_WORD, 66)` 不是“建 33 个 word”，而是建**一个**
“33 元素的 word 数组”项：没有逐项偏移、没有逐项引用、GUI 里也点不进任何一项。
`apply_symbols.py` 现在对 `count`+`elem: u16` 的表**逐项**建 2 字节项，再逐项
`op_plain_offset(entry, 0, 0x10000)` + `dr_O`（本次重建：`entry items 44/44, offsets 44`）。


### 8.2 解码器必须用穷举测试，不能用线性扫描

线性扫描（`decode_buffer`）有个致命缺点：**一处解不出就整体错位 2 字节**，之后每条记录
都是拿错误地址去比的，所以它发现不了“漏掉某个编码”。而“解码器拒了一条指令”这件事
在任何基于 `is_code` 的审计里也是隐形的——那条指令直接变成数据，审计根本不看它。

现在有三层测试：

| 工具 | 层次 | 抓什么 |
|---|---|---|
| `tools/check_decode_matrix.py` | 穷举全部 65536 个半字 | 哪些词解不出、有没有 mnemonic 永远走不到；**位置无关** |
| `tools/check_core.py` | 与第三方 `_disas.txt` **按地址锚定**对比 | “厂商解得开、我们返回 None”= 漏编码；size/mnemonic 不一致 |
| `tools/ida_cref_audit.py` | IDA 内 | cref 模型 + **函数体内的洞**（`[start,end)` 里不是 code 的地址）+ 跳转表入引用 |

“函数体内的洞”这条最关键：它就是 `MOV SP,ERm` 这类 bug 的直接指纹。当前五台固件洞数
都是 **0**。

> `check_decode_matrix.py` 里原本还有一个“低半字节与同高半字节的定义指令相同就可疑”的
> 启发式，实测命中 11289 个（全是本来非法的寄存器组合），**没有用，已去掉**。

### 8.3 明确不做的事：没有“清理悬垂代码”的后处理

写过一个 `adopt_orphan_code`：给游离块建函数、把无引用的片段 `del_items` 还原成数据。
**它是错的，已删除。** 悬垂代码和“函数体内的洞”是解码器/引用模型缺陷的**症状**，一个
能建函数、能把代码改回数据的 pass 恰好会把这些症状抹掉——那是在掩盖致命问题，而不是修复。

现在的原则：**只修解码器**，症状全部交给 §8.2 的三个测试暴露。唯一保留的后处理是
`link_switch_tables()`，它**只加一条 dref**，不碰 code/data 分类、不建函数、不删条目，
因此不可能掩盖任何解码问题；它必须在 `AU_FINAL`（`type == 200`）时跑，因为 IDA 在分析
末期才建跳转表，之前 3000 多次 `ev_auto_queue_empty` 里都还没有 switch info。

还试过第二个：`promote_branch_targets()`，把“被 `B/BL/Bcond` 直接引用但仍不是代码”
的地址从数据块里解出来建指令。它确实修好了几个点（`0xAB92`），但**没有解决真问题**，
作者已注释掉。原因是那些看起来“没被发现”的地址大多不是分支目标，而是**未解析出来的
表的表项**（`0x16138` = 表 `0x317E` 的第 7 项，`0x166A8` 出现在 `0x329A`）；而剩下的
分支目标之所以不是代码，是 §3.6.1 的“IDA 先铺数据、后认跳转表 case”的顺序问题，不是
解码器漏了什么。用一个 pass 去补救它，等于把“表没解析出来”这件事藏起来。

### 8.4 与第三方 `_disas.txt` 的差异

都属于**第三方与手册不符**或纯格式差异，按用户要求以手册为准：

- `#imm7`：手册 2.4 明确是 **signed 7-bit（-64..+63）**，本实现输出 `#-8`，
  第三方在同一处输出无符号 `#120`；
- `Disp6[BP]/[FP]`：本实现按手册写 `[BP]`/`[FP]`（= ER12/ER14），第三方写
  `[ER14]`；
- `B Cadr`：本实现写 20 位绝对地址，第三方写 `CSR:offset`；
- 向量表 256 字节：本实现按手册当数据，第三方按线性扫描当指令；
- DSR 前缀：本实现折叠进后续指令（`L ER0, R10:[EA+]`），第三方单独输出
  `DSR<- R10` 一行。

### 8.5 符号填充：四个来源、一个优先级、版本陷阱

数据库里的名字来自四个**互不依赖**的来源，由 `tools/sym_plan.py` 合并成
`symbols/plan-fx-991CNX_VerC.json`（可审阅、可复现），再由
`tools/apply_symbols.py` 写入。优先级（高者胜）：

| 优先级 | 来源 | 内容 |
|---|---|---|
| 40 | `tags_new.json`（社区，`FUN_rom_*`/`LAB_rom_*`/`DAT_ram_*`） | 函数名 + 参数表 + 位级注释；**就是在这颗 ROM 上研究出来的** |
| 30 | `ML620906.DCL`（Casio 标注版） | SFR 寄存器名、位名、读写掩码、18 个中断槽名 |
| 25 | `labels.txt`（CasioEmuMsvc 工具链） | 代码标签 |
| 20 | CasioEmuMsvc `MMURegion::Setup(addr,size,"Peripheral/NAME")` | DCL 没写的寄存器：LCD 控制器 0xF030-0xF03F、显存 0xF800、BCD 0xF400、UART、Port1 |

两个坑，都是先踩到才发现：

1. **两个 `ML620906.DCL` 互相矛盾**。`u8dev/` 里那份是 LAPIS 原厂通用件（寄存器按字合并：
   `0xF004=FCON23`、`0xF00A=FSTAT`、`0xF040=EXICON01`，47 个向量）；工作区根目录那份是
   Casio 专用件（`0xF004=SEGCON`、`0xF00A=FCON`、`0xF040=KID`，18 个向量）。
   **判据是 ROM 自己的热度**：引用最多的两个 SFR 是 0xF040(8 次)/0xF046(9 次)，在 Casio
   版里是键盘 KID/KOD，在 LAPIS 版里是外部中断配置——键盘扫描寄存器才是计算器固件最热的。
   Emulator 也把 0xF040 叫 `Keyboard/KI`，两份独立证据一致 → **采用 Casio 版**。
   另外槽位 0x12 的处理函数内部调用 `System_TimerHandler`（tags 给的注释），也与 Casio 版
   “0x12 = TM0INT” 吻合。

2. **`labels.txt` 是 VerF 的，不是 VerC 的**。证据：它的 `_start` 在 0x946A，而 VerC 的复位
   向量是 0x93FE、**VerF 的复位向量正好是 0x946A**。直接套用会把 64 个标签里的 48 个落到
   函数中间。现在的做法是按**代码字节唯一匹配**把 VerF 地址翻译到 VerC（16 字节窗口，不行
   再退到 8），翻译不到或匹配不唯一的直接丢弃；翻译后仍落在函数中间、且离函数头 >4 字节的
   也丢弃（那只是“某个跳转目标”，不能证明它是函数入口）。结果 64 个用了 49 个，与 tags
   的 `strcpy_nn`/`memmove_nn`/`_memset_n` 等**逐个对上**，反过来验证了翻译是对的。

向量槽的处理也改了：**不再用 DCL 给“看起来像代码”的槽起外设名**。实测 128 个槽里只有 4 个
指向真代码（0x02 reset、0x04 brk、0x12、0x82 swi1），17 个共享 0x93EC 的 `RTI` 桩，
107 个指向数据。所以：

- 0x80-0xFF 按体系结构固定叫 `vec_swi0..63`（DCL `SWI_VECTOR 00080H,000FFH`）；
- 0x08-0x2A 这 18 个 DCL 有定义的槽按 Casio 表命名（`vec_wdtint`、`vec_xi0int`…），
  注释写明 “N slots share the stub 0x93EC”；
- 其余 42 个槽只叫 `vec_XX`，不再假装知道它是哪个外设；
- **处理函数一律不从向量槽取名**——17 个槽指向同一个桩，按哪个外设命名都是错的。

SFR 区（0x0100F000-0x0100FFFF）现在有 112 个名字，含 DCL 的位名与读写掩码注释：

```
100F00A SFR_FCON    bits: [0]XTM0 [1]XTM1 [4]SYSC0..2  access: --RW 0x73/0x73
100F031 SFR_ScreenDSPCON0   [0:1]LMD [2]BSON [4]SDR [5]CDR
100F400 BCDCMD      100F480 BCDREGA (96 bit BCD accumulator)
100F800 SFR_ScreenVRAM  .ds 800h        ← 一整块，不是 2048 行 db
```

显存（0xF800 起 0x800 字节）做成**一个数组**。依据：emulator 的
`RowBufferSize() = (N_ROW+1)*ROW_SIZE = 64*32`（HW_CLASSWIZ），tags 里也写
`uint8_t[0x800]`。代价是 **IDA 不允许给数组内部的地址起名字**，所以 5 个
`SFR_Screen{Alpha,STO,Down,Up,Pause}Sign` 只能折进数组注释：

```
Row 0 doubles as the status indicator row:
+0x00 S, +0x01 A, +0x03 STO, +0x11 down, +0x12 up, +0x15 pause
```

`apply_symbols.py` 会把这 5 个报成 “inside SFR_ScreenVRAM (+0x11), kept only in the
region comment”，而不是静默失败。试过用 struct（给每个指示灯一个成员）来两全，**放弃了：
弄个 type 出来比数组更丑**。

DCL `[MMAP]` 把 0x0FE00-0x0FFFF 标成 TEST，但它落在 2KB 显存内部（= 第 55..63 行），
既不能单独建区、也没有任何代码/名字指向“TEST”语义，**因此不单独建模**。

例外的那一个处理函数：槽 0x12 的目标 0x93EE 是**唯一**一个独占目标的槽（其余 17 个共享
0x93EC 的 `RTI` 桩），所以允许按槽命名 → `tm0int_handler`，注释写明“Casio DCL: slot 0x12
= TM0INT；body 调 System_TimerHandler；但它用 `POP PC` 收尾不是 `RTI`”。规则本身是通用的：
**只有 `targets[目标] == 1` 时才用槽名命名处理函数**。


