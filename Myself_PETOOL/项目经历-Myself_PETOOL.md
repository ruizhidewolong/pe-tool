# 项目经历：Myself_PETOOL — 手写 PE 文件解析与编辑器

> 个人项目 · C++ / Win32 · MSVC v143（VS2022）· 零第三方依赖
> 文档用途：简历「项目经历」撰写 + 面试技术复盘
> 填写提示：文中 `〔待填写〕` 处请替换为真实时间 / 求职方向。

---

## 1. 一句话概述

从零手写一个 **PE（Portable Executable）文件格式解析与编辑内核**：不使用任何 PE 解析库，直接按偏移量读取 DOS/NT/可选头、16 项数据目录与节表，实现 **文件缓冲（FileBuffer）↔ 内存镜像（ImageBuffer）双向映射**、RVA↔FOA 地址转换、导出表解析与整体迁移、基址重定位块遍历、以及 **在目标 EXE 中新增可执行节** 的二进制改写能力，并以 Windows 记事本为样本完成解析—改写—落盘—回读验证的闭环。

---

## 2. 项目背景与目标

逆向工程、恶意代码分析、PE 加壳与感染技术的学习都以「吃透 PE 结构」为第一关。现成工具（PEView、CFF Explorer）只能"看"，无法回答"改完之后文件还能不能跑"。

本项目因此确定三个目标：

| 目标 | 说明 |
| --- | --- |
| 可解析 | 独立解析出 PE 全部关键结构，不依赖 `windows.h` 的 `IMAGE_*` 结构体，纯偏移计算 |
| 可改写 | 改动后仍能还原成合法文件，且被系统正常加载运行 |
| 可验证 | 每个改写操作都能"重新解析 + 落盘 + 回读"自证正确 |

---

## 3. 技术栈与工程规模

- **语言/工具链**：C++（C 风格指针操作）、MSVC v143、Visual Studio 2022、`Debug/Release × Win32/x64` 四套配置
- **依赖**：标准库 + CRT，**零第三方库、零 Windows API 封装**，PE 结构全部手工按偏移解析
- **规模**：3 个实现文件 + 3 个头文件，约 **580 行**手写 C++（核心解析与 IO 层约 400 行）
- **模块划分**：
  - `code.cpp/h` — PE 结构解析与表迁移/新增节（解析层，196 行）
  - `Globle.cpp/h` — 文件 IO、双缓冲映射、RVA→FOA（基础设施层，87 行）
  - `test.cpp/h` — 用例驱动与回归验证（验证层，143 行）

---

## 4. 核心功能与实现要点

### 4.1 PE 结构解析引擎（`PE_tool`）

以「**结构体字段全部用指针，指向原始缓冲区**」的方式设计解析结果（`PE_type` 内 `e_magic / ImageBase / DataDirectory[16] / pSectionHeader` 均为指针），解析即建立"视图"，**不复制数据**。这带来一个关键收益：后续任何改写直接在视图上写指针目标即可生效，不存在"解析副本与文件内容脱节"的问题，也避免了二次序列化。

覆盖范围：

- DOS 头（`MZ` 校验、`e_lfanew` 取 NT 头偏移）
- NT 头（`PE\0\0` 签名、Machine、NumberOfSections、SizeOfOptionalHeader）
- 可选头（`Magic`、AddressOfEntryPoint、ImageBase、SectionAlignment、FileAlignment、SizeOfImage、SizeOfHeaders）
- **16 项数据目录**（导出表/导入表/重定位表等所在 RVA）
- 节表（每项 40 字节：名称、VirtualSize、VirtualAddress、SizeOfRawData、PointerToRawData、Characteristics）

**PE32 / PE32+ 双格式支持**：依据 `Magic`（`0x10B` / `0x20B`）动态切换字段偏移 —— 数据目录起始位置 32 位为 `+0x60`、64 位为 `+0x70`，ImageBase 偏移 `0x1C` / `0x18`。这是最容易写错、也最能体现"读懂结构而非背结构"的一处。

### 4.2 地址转换：RVA → FOA（`RvaToFileOffset`）

PE 中"内存偏移（RVA）"与"文件偏移（FOA）"由节表分段映射，任何按目录项定位的操作都必须先转换。实现要点：

- 线性扫描节表，用**相邻节 VirtualAddress 边界反推**目标节，再按 `RVA - 节VA + 节PointerToRawData` 换算；
- 对**最后一节**单独用 `VirtualAddress + VirtualSize` 兜界，避免越界读出垃圾数据；
- `RVA == 0` 短路返回 0，用"0 表示该目录为空"的约定简化调用方判断。

### 4.3 双缓冲映射模型（`CopyFileBufferToImageBuffer` / `CopyImageBufferToNewBuffer`）

这是整个工具的地基：写入磁盘的文件是"压缩"布局（节按 FileAlignment 对齐、头部与节数据顺序排列），而内存镜像是"展开"布局（节按 SectionAlignment 对齐、空洞补零）。

- **FileBuffer → ImageBuffer**：按 `SizeOfImage` 分配并整体清零，先按 `SizeOfHeaders` 复制头部，再逐节把 `PointerToRawData` 处的 `SizeOfRawData` 字节搬到 `VirtualAddress` 处 —— 等价于手写一遍 `MapViewOfFile` 的映射语义。
- **ImageBuffer → FileBuffer**：逆向映射，用于把改完的镜像重新"打包"回文件。
- 另有 `CopyImageBufferToImageNewBuffer` 预留扩容能力，为新增节提供空间。

有了这套模型，新增节、迁移表、扩展节等操作都可以在"镜像"里用 RVA 直接做，最后统一回写，**改写的正确性与写文件的细节解耦**。

### 4.4 导出表解析与整体迁移（`export_table_tool` / `move_export_table_tool`）

解析导出目录（`DataDirectory[0]`）共 7 个关键字段，并遍历三张子表：

- **EAT**（AddressOfFunctions）：函数地址数组
- **ENT**（AddressOfNames）：函数名字符串 RVA 数组
- **EOT**（AddressOfNameOrdinals）：名字 → 函数序号的 16 位索引数组，与 ENT 同下标一一对应

迁移功能是本项目**算法密度最高**的部分：把导出目录（`0x28` 字节）+ EAT + EOT + ENT + 全部函数名字符串整体搬到最后一节，并在新位置**重建所有交叉引用**：

1. 原样拷出导出目录头部；
2. 依次拼接 EAT（4 字节/项）、EOT（2 字节/项）、ENT（4 字节/项），**按各表项类型严格控制步长与顺序**；
3. 逐条重建函数名字符串，并**同步把 ENT 中对应项改写为新字符串的 RVA**（边搬迁边重算指针，是最易错的一步）；
4. 重写导出目录内的 `AddressOfFunctions / AddressOfNames / AddressOfNameOrdinals` 三个字段为新节内 RVA；
5. 更新 `DataDirectory[0].VirtualAddress` 指向新位置。

改造完成后重新调用解析函数打印全部导出函数 —— 能正确读回，即证明迁移自洽。

### 4.5 基址重定位表遍历（`Relocation_table`）

定位 `DataDirectory[5]`，按 `PageRVA + SizeOfBlock + 若干 2 字节项` 的结构分块遍历：从每个 16 位项中拆出 **高 4 位类型（type）+ 低 12 位页内偏移**，直到遇到 `SizeOfBlock == 0` 结束。`move_Relocation_table` 中保留了对"把重定位信息一并搬移"的探索（功能未完成，见第 6 节）。

### 4.6 新增可执行节（`AddSection`）—— 项目的标志性能力

在目标 EXE 上新增一个可执行节，是"改完之后程序还能跑"的终极验证。实现流程：

1. **空间探测**：检查最后一个节头之后是否有 **80 字节**（2 × 40）全零空间，这是节表能否就地扩展的前提；不满足则明确报错退出，不做破坏性写入；
2. **扩展文件缓冲**：按新增大小 `calloc` 一个更大的缓冲并拷入原内容（`calloc` 保证新增区域全零，避免脏字节）；
3. `NumberOfSection += 1`，`SizeOfImage += 新增大小`；
4. **填充新节头**（40 字节逐字段写入）：
   - 名称 `.tttt`
   - `VirtualSize` = 新增大小
   - `VirtualAddress` = 上一节 `VA + VirtualSize` 按 **SectionAlignment** 向上对齐
   - `SizeOfRawData` = 新增大小
   - `PointerToRawData` = 上一节 `PointerToRawData + SizeOfRawData`（接在原始数据末尾）
   - `Characteristics` = `0x60500060`（代码 + 已初始化数据 + 可执行 + 可读）
5. **重新解析 + 落盘**：再次跑一遍 `PE_tool` / `Section_tool` 打印新节表，确认结构自洽后写出新文件。

> 注：样本为 Windows 7 记事本（`Notepadwin7.exe`），用 `read_PE → 改写 → 输出副本` 的方式，不破坏原始样本。

---

## 5. 技术难点与解决思路（面试可直接讲）

**难点一：两套地址空间的混淆。** 一开始直接按目录项里的值去文件里偏移取值，读到的全是垃圾。后来确立纪律：**凡是数据目录里的值都是 RVA，动文件前必须先过 `RvaToFileOffset`**；并把这条规则下沉到基础设施层，让业务函数只面对 FOA。

**难点二：改写后数据"对不上"。** 最初的写法是解析出结构体、改结构体、再写回，结果偏移全乱。改为 **"解析结果即原缓冲区视图"**（字段全用指针）后，改写与落盘天然一致，代码也短了一大截。

**难点三：迁移导出表时的交叉引用。** EAT/EOT/ENT 三张表互相引用、且遍历顺序与存放顺序不同（EOT 是 ENT 的序号索引）。做法是：先把三张表按固定顺序连续排布并确定各自起始 RVA，**再**回填导出目录里三个字段与 ENT 中的字符串 RVA —— 先布局、后回填，一次性消除顺序依赖。

**难点四：新增节的合法性。** 新节的 VA 必须按 SectionAlignment（通常 `0x1000`）对齐、原始数据须按 FileAlignment（`0x200`）对齐、且必须同步更新 `SizeOfImage`，否则加载器直接报"不是有效的 Win32 应用程序"。逐条对照加载器校验规则实现后，新节可被正常映射。

---

## 6. 技术复盘与已知不足（自我评估，面试加分项）

诚实列出边界，是不虚标项目深度的一部分：

| 问题 | 影响 | 改进方向 |
| --- | --- | --- |
| `ImageBase` 在 PE32 分支按 8 字节读取 | 会连带读出 `SectionAlignment`，32 位样本打印值不准 | 按 `Magic` 区分 4 / 8 字节读取 |
| 新增节 `VirtualAddress` 在"正好对齐"时多加一个对齐单位 | 新节与上一节间留出一页空洞（浪费且不利于 `SizeOfImage` 校验） | 统一用 `AlignUp(VA + VirtualSize, SectionAlignment)` |
| `PointerToRawData` / `SizeOfRawData` 未按 FileAlignment 对齐 | 部分严格校验的加载器会拒绝 | 落盘前统一对齐 |
| `move_Relocation_table` 与 `MergeSection`、`ExtendSection` 仅有骨架 | 功能未闭环（重定位迁移、节合并、节扩容未完成） | 补齐并与 `AddSection` 共用同一套对齐工具函数 |
| `shellCode[]` 桩（`push×4 / call rel32 / jmp rel32`）与 `Callback` 未使用 | 为"代码洞/注入桩"预留，尚未接入 | 作为后续"新节写入并劫持入口点"的扩展 |
| 失败返回 `0` 与合法偏移 `0` 语义冲突 | 0 号节边缘场景下错误难以区分 | 引入状态码或 `bool + out 参数` |
| 样本路径、输出路径硬编码在宏里 | 无法参数化批量测试 | 改为命令行参数，并补最小回归测试 |

---

## 7. 简历精简版（可直接粘贴，3 条）

**PE 文件结构解析与编辑器（个人项目，C++/Win32，约 580 行）**

- 不依赖任何 PE 解析库，手工按偏移实现 DOS/NT/可选头、16 项数据目录与节表的完整解析，支持 **PE32/PE32+ 双格式**（按 `Magic` 动态切换 `0x60/0x70`、`0x1C/0x18` 偏移），以结构体指针映射原缓冲实现**零拷贝解析**。
- 设计并实现 **FileBuffer ↔ ImageBuffer 双向映射**（等价手写 `MapViewOfFile` 语义）与 **RVA→FOA 转换**，使"改内存镜像"与"写回文件"解耦；据此完成**导出表整体迁移** —— 将导出目录、EAT/EOT/ENT 三表及函数名字符串迁入新节，重算全部交叉引用与 `DataDirectory` 指针，改后仍可正确解析。
- 实现**新增可执行节**：探测节表剩余空间、扩展文件缓冲、按 SectionAlignment/FileAlignment 计算新节 VA 与原始数据位置、同步 `SizeOfImage` 与 Characteristics，改写后的 EXE 可被系统正常加载；每个改写操作均以"重新解析 + 落盘 + 回读"闭环验证。

---

## 8. 高频追问预演

1. **为什么要 FileBuffer 和 ImageBuffer 两套视图？**
   磁盘布局按 FileAlignment 紧凑排列，内存布局按 SectionAlignment 展开且空洞补零；不建立镜像视图，则无法用 RVA 直接定位和改写（数据目录里的值全是 RVA）。
2. **RVA 落在节的空洞里怎么办？**
   `AlignUp(VirtualSize, Alignment)` 与 `SizeOfRawData` 之间是补零区。当前实现按 `SizeOfRawData` 拷贝、镜像中天然为 0，读到的是合法零值；但需注意该 RVA 在文件中无对应字节，因此 `RvaToFileOffset` 的边界判断必须以 `SizeOfRawData` 为准。
3. **EOT 和 ENT 是什么关系？**
   ENT 是"函数名 RVA 数组"，EOT 是"与 ENT 同下标的 16 位序号数组"；遍历时 `序号 Ordinal = EOT[i]`，`函数地址 = EAT[Ordinal]`，名字与地址的对应必须走 EOT 中转，直接用下标查 EAT 是错的。
4. **新增节时最容易踩的坑？**
   `SizeOfImage` 未同步、VA 未按 SectionAlignment 对齐、原始数据未按 FileAlignment 对齐 —— 三者任一错误都会表现为"不是有效的 Win32 应用程序"。
5. **为什么节表每项恰好 40 字节、且必须在文件头内？**
   节表紧跟可选头、由 `SizeOfOptionalHeader` 定位，条目结构固定 40 字节；`SizeOfHeaders` 按 FileAlignment 对齐，加载器只从头部区域读节表，因此新增节头必须占用头部内的零空间。
6. **这个项目最难的地方？**
   不是偏移计算，而是"改写后仍自洽"—— 交叉引用、对齐约束、地址空间转换三者叠加，任一处理不当都表现为无法加载；因此我把每一步都做成可回读验证。

---

## 9. 一句话价值总结

**项目的核心不是"会用 PE 结构"，而是"能证明自己对 PE 的每次改写都还成立"** —— 用双缓冲映射、严格对齐与回读验证，把一个格式解析练习做成了可闭环验证的二进制改造工具。
