# Myself_PETOOL — 手写 PE 文件解析与编辑器

> 个人项目 · C++ / Win32 · MSVC v143（VS2022）· 零第三方依赖


---


## 1. 项目背景与目标

逆向工程、恶意代码分析、PE 加壳与感染技术的学习都以「吃透 PE 结构」为第一关。现成工具（PEView、CFF Explorer）只能"看"，无法回答"改完之后文件还能不能跑"。

本项目因此确定三个目标：

| 目标 | 说明 |
| --- | --- |
| 可解析 | 独立解析出 PE 全部关键结构，不依赖 `windows.h` 的 `IMAGE_*` 结构体，纯偏移计算 |
| 可改写 | 改动后仍能还原成合法文件，且被系统正常加载运行 |
| 可验证 | 每个改写操作都能"重新解析 + 落盘 + 回读"自证正确 |

---

## 2. 技术栈与工程规模

- **语言/工具链**：C++（C 风格指针操作）、MSVC v143、Visual Studio 2022、`Debug/Release × Win32/x64` 四套配置
- **依赖**：标准库 + CRT，**零第三方库、零 Windows API 封装**，PE 结构全部手工按偏移解析
- **规模**：3 个实现文件 + 3 个头文件，约 **580 行**手写 C++（核心解析与 IO 层约 400 行）
- **模块划分**：
  - `code.cpp/h` — PE 结构解析与表迁移/新增节（解析层，196 行）
  - `Globle.cpp/h` — 文件 IO、双缓冲映射、RVA→FOA（基础设施层，87 行）
  - `test.cpp/h` — 用例驱动与回归验证（验证层，143 行）

---

## 3. 核心功能与实现要点

### 3.1 PE 结构解析引擎（`PE_tool`）

以「**结构体字段全部用指针，指向原始缓冲区**」的方式设计解析结果（`PE_type` 内 `e_magic / ImageBase / DataDirectory[16] / pSectionHeader` 均为指针），解析即建立"视图"，**不复制数据**。这带来一个关键收益：后续任何改写直接在视图上写指针目标即可生效，不存在"解析副本与文件内容脱节"的问题，也避免了二次序列化。

覆盖范围：

- DOS 头（`MZ` 校验、`e_lfanew` 取 NT 头偏移）
- NT 头（`PE\0\0` 签名、Machine、NumberOfSections、SizeOfOptionalHeader）
- 可选头（`Magic`、AddressOfEntryPoint、ImageBase、SectionAlignment、FileAlignment、SizeOfImage、SizeOfHeaders）
- **16 项数据目录**（导出表/导入表/重定位表等所在 RVA）
- 节表（每项 40 字节：名称、VirtualSize、VirtualAddress、SizeOfRawData、PointerToRawData、Characteristics）

**PE32 / PE32+ 双格式支持**：依据 `Magic`（`0x10B` / `0x20B`）动态切换字段偏移 —— 数据目录起始位置 32 位为 `+0x60`、64 位为 `+0x70`，ImageBase 偏移 `0x1C` / `0x18`。这是最容易写错、也最能体现"读懂结构而非背结构"的一处。

### 3.2 地址转换：RVA → FOA（`RvaToFileOffset`）

PE 中"内存偏移（RVA）"与"文件偏移（FOA）"由节表分段映射，任何按目录项定位的操作都必须先转换。实现要点：

- 线性扫描节表，用**相邻节 VirtualAddress 边界反推**目标节，再按 `RVA - 节VA + 节PointerToRawData` 换算；
- 对**最后一节**单独用 `VirtualAddress + VirtualSize` 兜界，避免越界读出垃圾数据；
- `RVA == 0` 短路返回 0，用"0 表示该目录为空"的约定简化调用方判断。

### 3.3 双缓冲映射模型（`CopyFileBufferToImageBuffer` / `CopyImageBufferToNewBuffer`）

这是整个工具的地基：写入磁盘的文件是"压缩"布局（节按 FileAlignment 对齐、头部与节数据顺序排列），而内存镜像是"展开"布局（节按 SectionAlignment 对齐、空洞补零）。

- **FileBuffer → ImageBuffer**：按 `SizeOfImage` 分配并整体清零，先按 `SizeOfHeaders` 复制头部，再逐节把 `PointerToRawData` 处的 `SizeOfRawData` 字节搬到 `VirtualAddress` 处 —— 等价于手写一遍 `MapViewOfFile` 的映射语义。
- **ImageBuffer → FileBuffer**：逆向映射，用于把改完的镜像重新"打包"回文件。
- 另有 `CopyImageBufferToImageNewBuffer` 预留扩容能力，为新增节提供空间。

有了这套模型，新增节、迁移表、扩展节等操作都可以在"镜像"里用 RVA 直接做，最后统一回写，**改写的正确性与写文件的细节解耦**。

### 3.4 导出表解析与整体迁移（`export_table_tool` / `move_export_table_tool`）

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

### 3.5 基址重定位表遍历（`Relocation_table`）

定位 `DataDirectory[5]`，按 `PageRVA + SizeOfBlock + 若干 2 字节项` 的结构分块遍历：从每个 16 位项中拆出 **高 4 位类型（type）+ 低 12 位页内偏移**，直到遇到 `SizeOfBlock == 0` 结束。`move_Relocation_table` 中保留了对"把重定位信息一并搬移"的探索（功能未完成，见第 6 节）。

### 3.6 新增可执行节（`AddSection`）—— 项目的标志性能力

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



