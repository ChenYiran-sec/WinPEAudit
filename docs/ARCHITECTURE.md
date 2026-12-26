# WinPEAudit Technical Architecture & Detection Principles

本文档系统阐述 `WinPEAudit` 的核心数据结构、跨进程取证链路、Hook 完整性比对算法及已知检测边界。设计原则是**纯 C++17 + Win32 API 零第三方依赖**、**100% 只读访问**、**每一条告警均可回溯到明确的内存/文件字节证据**。

---

## 1. 安全与权限模型

- **最小只读权限**：对目标进程仅调用 `OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid)`，绝不申请 `PROCESS_VM_WRITE`、`PROCESS_VM_OPERATION` 或 `PROCESS_CREATE_THREAD`。
- **架构保护**：启动扫描前通过 `IsWow64Process2`（降级回退至 `IsWow64Process`）识别 WOW64 32 位目标进程，避免将 32 位 PEB/指针布局误按 64 位读取。
- **句柄安全**：通过 `UniqueHandle`（`src/common/win32_raii.hpp`）封装全部 Win32 `HANDLE`，统一处理 `INVALID_HANDLE_VALUE` 与 `nullptr`，杜绝异常分支下的句柄泄漏。

---

## 2. 静态 PE32 / PE32+ 解析引擎 (`src/pe/`)

### 2.1 越界防护与 RVA → FOA 映射
相比教学级简易解析器，`PeImage` 对任意输入文件实施全链路边界检查：
1. 校验 `IMAGE_DOS_HEADER.e_magic == 0x5A4D` 与 `e_lfanew` 合法范围，防止畸形偏移导致越界读。
2. 根据 `OptionalHeader.Magic` 自动分支 `0x10B`（PE32）与 `0x20B`（PE32+），统一内部表示，正确处理 32 位/64 位导入序号标志位（`0x80000000` vs `0x8000000000000000`）。
3. `rva_to_foa()` 先判断头部区间（`rva < SizeOfHeaders`），再遍历节区表比对 `[VirtualAddress, VirtualAddress + max(VirtualSize, RawSize))`，且严格校验节内偏移小于 `SizeOfRawData`（正确识别未落盘的 `.bss` 零初始化区域）。
4. 导入表解析支持 `OriginalFirstThunk == 0` 时自动回退至 `FirstThunk`，兼容省略 INT 的链接器/加壳样本。

### 2.2 静态异常检测规则
| Rule ID | 严重级别 | 底层判定依据 |
| :--- | :---: | :--- |
| `PE-SEC-WX` | `HIGH` | 节区同时具备 `IMAGE_SCN_MEM_WRITE` 与 `IMAGE_SCN_MEM_EXECUTE`（违背 `W^X`） |
| `PE-EP-OUTSIDE-SECTIONS` / `PE-EP-WRITABLE` | `HIGH` | `AddressOfEntryPoint` 不在任何节区内，或落在可写节区内 |
| `PE-SEC-ANOMALY` | `MEDIUM` | 非常规节区名（已白名单兼容 MSVC 与 MinGW COFF 字符串表 `/digits` 长节名） |
| `PE-HIGH-ENTROPY` | `LOW` / `MEDIUM` | 节区大小 ≥ 512B 且字节 Shannon 熵 $H = -\sum p_i \log_2 p_i \ge 7.0$ |
| `PE-TLS-CALLBACK` | `MEDIUM` | 解析 `IMAGE_DIRECTORY_ENTRY_TLS` 并在 `AddressOfCallBacks` 中发现非空回调指针数组 |
| `PE-MINIMAL-IAT-DYNLOAD` | `MEDIUM` | 静态导入函数极少（≤ 6）且包含 `LoadLibrary*` / `GetProcAddress` 动态解析原语 |
| `PE-OVERLAY-DATA` | `INFO` / `LOW` | 文件末尾存在超出最后一个节区原始数据范围的附加数据（Overlay） |

---

## 3. 跨进程模块与内存“三层漏斗”取证 (`src/process/`, `src/auditors/`)

### 3.1 编译器无关的远程 `PEB->Ldr` 遍历 (`module_auditor`)
为同时兼容 MSVC x64 与 MinGW-w64 x64 头文件差异，`ProcessReader` 显式定义经 `static_assert(offsetof(...))` 锁定的 Windows x64 ABI 结构体：
1. 动态解析 `ntdll.dll!NtQueryInformationProcess`，查询 `ProcessBasicInformation` 获取目标进程 `PebBaseAddress`。
2. 跨进程读取 `PEB` (`+0x18 -> Ldr`) 与 `PEB_LDR_DATA`（`+0x10` / `+0x20` / `+0x30` 分别对应 Load / Memory / Initialization 三条双向循环链表头）。
3. 遍历每条链表时按 `CONTAINING_RECORD` 偏移量回退（如 `InMemoryOrderLinks` 回退 `0x10` 字节）定位 `LDR_DATA_TABLE_ENTRY` 起始地址，附带 `visited` 环路保护与步数上限。
4. 与 `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)` 快照做交叉核验，识别 `PEB->Ldr` 断链隐藏（`MOD-PEB-UNLINKED` / `MOD-PEB-LIST-MISMATCH`）。

### 3.2 `VirtualQueryEx` 全用户态空间三层漏斗 (`memory_auditor`)
从地址 `0` 遍历至 `SYSTEM_INFO.lpMaximumApplicationAddress`，逐区域检查：
1. **第一层 — 未登记可执行映像 (`MEM-UNLISTED-IMAGE`) & 映像页 RWX (`MEM-IMAGE-RWX`)**：
   - 检查 `MEM_IMAGE` 且具执行权限的区域，核对其 `AllocationBase` 是否登记在 `PEB->Ldr` 中；同时捕获被改为 `PAGE_EXECUTE_READWRITE` 的模块代码页。
2. **第二层 — 无磁盘映像背书的可执行页 (`MEM-UNBACKED-EXEC`) & 权限漂移 (`MEM-PROT-DRIFT`)**：
   - 捕获 `State == MEM_COMMIT`、`Type ∈ {MEM_PRIVATE, MEM_MAPPED}` 且当前具有可执行权限的页面。
   - 重点识别两种典型内存加载特征：
     - **持续 RWX**：`Protect == PAGE_EXECUTE_READWRITE`；
     - **W^X 权限收敛漂移**：`AllocationProtect == PAGE_READWRITE` → `Protect == PAGE_EXECUTE_READ`（手动 PE 加载器写入节区后再 `VirtualProtect` 为 `RX` 的典型足迹）。
3. **第三层 — 远程 `AllocationBase` 残留 `MZ/PE` 头部与导出名取证 (`MEM-PE-HEADER`)**：
   - 对每个无背书可执行页，远程读取其 `AllocationBase` 首部 `0x1000` 字节，验证 `MZ` + `e_lfanew` + `PE\0\0` 结构完整性，并进一步解析其 `ExportDirectory->Name` 以直接定位反射/手工映射 DLL 的名称。

---

## 4. 全量 IAT 与磁盘-内存函数序言 Hook 审计 (`hook_auditor`)

### 4.1 IAT 完整性与 Forwarder / ApiSet 消误报
1. 从磁盘加载目标主模块 PE 文件，解析全部静态导入表条目及其 `IAT RVA`。
2. 逐条读取目标进程内存中 `MainBase + iat_rva` 处的 8 字节运行时函数指针，反查该指针落入哪个已加载模块。
3. **合法重定向判定（消除 Windows 10/11 常见误报）**：
   - **ApiSet 虚拟 DLL**：`api-ms-win-*` / `ext-ms-win-*` 重定向至 `C:\Windows\System32\` 宿主 DLL（如 `kernelbase.dll`、`ucrtbase.dll`、`ntdll.dll`）视为合法。
   - **Export Forwarder 链跟踪**：加载被导入 DLL 的磁盘 PE，解析其导出表转发字符串（如 `NTDLL.RtlEnterCriticalSection`、`KERNELBASE.CreateFileW`），最多递归 4 跳校验目标归属。
   - 指针指向**非预期模块**或**无模块背书的私有内存**时，触发 `HIGH` 级 `HOOK-IAT-REDIRECT`。

### 4.2 磁盘 vs 内存 x64 函数序言比对
对主模块全部已解析的导入函数，以及非系统目录应用 DLL 的导出函数（单 DLL 上限 512 个）：
1. 同时读取磁盘干净 PE 在 `func_rva` 处的 16 字节与目标进程内存中 `ModuleBase + func_rva` 处的 16 字节。
2. 结合磁盘 PE 的 `.reloc` 重定位表过滤因基址重定位导致的合法字节变化。
3. 若存在非重定位字节差异，使用 `decode_x64_branch()` 解码主流 x64 跳板模式：
   - `E9 <rel32>` (`jmp rel32`)
   - `EB <rel8>` (`jmp rel8`)
   - `FF 25 <disp32>` / `48 FF 25 <disp32>` (`jmp qword ptr [rip + disp32]`，进一步读取槽位目标地址)
   - `48 B8 <imm64> FF E0` / `48 B8 <imm64> 50 C3` (`mov rax, imm64; jmp rax` / `push rax; ret`)
   - `49 BA/BB <imm64> 41 FF E2/E3` (`mov r10/r11, imm64; jmp r10/r11`)
   - `68 <lo32> C7 44 24 04 <hi32> C3` (`push/mov [rsp+4]/ret`)
4. 同时识别典型返回桩补丁（`C3`、`33 C0 C3`、`31 C0 C3`、`B8 ... C3`），触发 `HOOK-INLINE-RET-PATCH`。
5. **系统 DLL 内部 ISA 动态分派降噪 (`HOOK-INTRA-DISPATCH`)**：实测发现 Windows 11 下 MSVC 运行库 `VCRUNTIME140.dll!memcpy` 在加载时会依据 CPUID（AVX2/ERMS）原地改写自身的 `E9` 跳转桩，目标仍落在 `VCRUNTIME140.dll` 内部。工具自动识别此类“系统 DLL 内部跳转桩自调整”，将其降级为 `INFO` 级 `HOOK-INTRA-DISPATCH` 而非误报 `MEDIUM`/`HIGH` Hook。

---

## 5. 已知局限与误报边界（诚实工程说明）

1. **合法 JIT 进程**：浏览器（V8）、.NET CLR、JVM、Python 扩展等进程会合法分配 `MEM_PRIVATE` 可执行页，因此本工具将无 `MZ/PE` 头且非 RWX 的私有可执行页定级为 `MEDIUM` 并标注 JIT 可能性，避免将其误判为确定恶意。
2. **抹除 PE 头的反射式加载**：若加载器映射后主动覆写 `AllocationBase` 的 `MZ/PE` 头，`MEM-PE-HEADER` 不会命中，但 `MEM-UNBACKED-EXEC` 与 `MEM-PROT-DRIFT` 仍能捕获该可执行区域。
3. **系统保护进程与 WOW64**：对 PPL（Protected Process Light）或高权限 SYSTEM 进程，普通用户权限下 `OpenProcess` 会返回拒绝访问；32 位 WOW64 进程的远程 PEB/IAT 审计当前仅输出提示并跳过。
4. **用户态可见性边界**：本工具纯工作在用户态只读视角，不替代内核回调/ETW/Sysmon 对短生命周期进程或内核级隐藏的观测能力。
