# WinPEAudit

> **Lightweight, zero-dependency C++17 read-only Windows x64 PE static analyzer & cross-process memory/hook integrity auditor.**

`WinPEAudit` 是一款基于纯 **C++17 + 原生 Win32 API（零第三方依赖）** 实现的 Windows x64 静态 PE 解析与跨进程内存完整性只读审计工具。它面向二进制安全分析、终端检测（EDR）原理研究与取证验证场景，将 **静态 PE 结构检查**、**远程 `PEB->Ldr` 与 `VirtualQueryEx` 三层漏斗内存取证** 以及 **全量 IAT / 磁盘-内存 x64 函数序言 Hook 校验** 整合进统一的命令行工具与机器可读证据模型。

---

## 核心特性

1. **安全边界检查的 PE32 / PE32+ 静态审计 (`pe`)**
   - 完整边界校验（防止畸形 `e_lfanew` / 节表越界读），同时支持 32 位 PE32 与 64 位 PE32+。
   - 节区属性与 **Shannon 熵值**分析（检测 `W+X` 违背 `W^X` 节区、非常规节名、高熵加密/压缩段、可写入口点）。
   - 解析 `IMAGE_DIRECTORY_ENTRY_TLS` 枚举入口点前执行的 **TLS 回调函数**；支持 `OriginalFirstThunk == 0` 兜底导入表解析、导出转发器（Forwarder）识别、附加数据（Overlay）检测与高关注 Win32 API 能力画像。

2. **跨进程模块交叉核验与“三层漏斗”内存取证 (`proc`)**
   - **纯只读权限**：仅使用 `OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)`，绝不修改目标进程。
   - **远程 `PEB->Ldr` 三链交叉比对**：通过 `NtQueryInformationProcess` 跨进程读取目标进程 `PEB->Ldr`（`InLoadOrder` / `InMemoryOrder` / `InInitializationOrder`），与 `Toolhelp32` 快照核对断链隐藏模块。
   - **`VirtualQueryEx` 全用户态空间三层漏斗**：
     1. `MEM-UNBACKED-EXEC`：捕获无磁盘 `MEM_IMAGE` 背书的 `MEM_PRIVATE` / `MEM_MAPPED` 可执行区域；
     2. `MEM-PROT-DRIFT` / `MEM-IMAGE-RWX`：捕获 `PAGE_READWRITE -> PAGE_EXECUTE_READ`（`W^X` 权限收敛漂移）与持续 `RWX` 页；
     3. `MEM-PE-HEADER`：远程扫描 `AllocationBase` 残留 `MZ/PE` 头部并提取 `ExportDirectory->Name`，直接定位手工映射 / 反射式加载的模块名。

3. **原生 x64 全量 IAT 与磁盘-内存函数序言 Hook 审计 (`proc --check-hooks`)**
   - 遍历主模块全部 IAT 槽位，内置 **ApiSet (`api-ms-win-*`) 宿主判定** 与 **4 跳 Export Forwarder 链解析**，在 Windows 10/11 环境下消除常规系统转发误报。
   - 对照磁盘干净 PE 与内存运行时前 16 字节（结合 `.reloc` 过滤合法重定位字节），解码主流 x64 Inline Hook 跳板（`E9`、`EB`、`FF 25`、`48 B8 ... FF E0`、`49 BA/BB ... 41 FF E2/E3`、`push/mov [rsp+4]/ret`）与返回桩补丁（`ret` / `xor eax,eax; ret`）。
   - 自动识别 Windows 系统 DLL 内部合法 ISA 动态分派桩（例如 Windows 11 下 `VCRUNTIME140.dll!memcpy` 基于 CPUID 的 `E9` 内部自调整），将其降级为 `INFO` 级 `HOOK-INTRA-DISPATCH` 以保持极低误报率。

4. **多格式取证输出 + 端到端自动化自测闭环**
   - 支持终端对齐报告、结构化 **JSON**（`--json`）与 **Markdown** 取证报告（`--md`）。
   - 内置 4 组 100% 无害受控靶标与 Python 自动化验收脚本，覆盖干净基线、静态异常 PE、同进程 `LoadLibraryW` vs 手工 PE 映射、同进程 IAT + x64 Inline Hook。

---

## 系统架构

```mermaid
flowchart LR
    CLI["CLI (main.cpp)"] --> SA["static_auditor"]
    CLI --> MA["module_auditor"]
    CLI --> MEM["memory_auditor"]
    CLI --> HA["hook_auditor"]
    SA --> PE["pe_image / pe_utils"]
    MA --> PR["process_reader (Read-Only)"]
    MEM --> PR
    HA --> PR
    HA --> PE
    SA & MA & MEM & HA --> RPT["AuditReport + Finding"]
    RPT --> OUT["Console / JSON / Markdown"]
```

详细数据结构、偏移校验与误报边界请参阅 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 编译构建（同时兼容 MSVC x64 与 MinGW-w64 x64）

环境要求：Windows 10/11 x64、CMake ≥ 3.20、C++17 编译器（Visual Studio MSVC x64 或 MinGW-w64 UCRT64 x64）、Python 3.10+（仅运行端到端测试时需要）。

### 方式 A：MSVC x64（Visual Studio Developer Command Prompt / PowerShell）
```powershell
cmake -S . -B build-msvc -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=cl
cmake --build build-msvc
```
*(若使用 Visual Studio IDE，亦可直接运行 `cmake -S . -B build-vs -A x64` 生成 `.sln` 工程。)*

### 方式 B：MinGW-w64 x64 (`g++` + Ninja)
```powershell
cmake -S . -B build-mingw -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++
cmake --build build-mingw
```

---

## 快速上手

```powershell
# 1. 静态审计指定 PE 文件，并导出 JSON 与 Markdown 报告
.\build-msvc\winpeaudit.exe pe .\build-msvc\fixture_static_pe.exe --json static.json --md static.md

# 2. 列出当前用户态可只读访问的进程 PID
.\build-msvc\winpeaudit.exe list-procs --filter fixture

# 3. 审计指定进程（模块交叉核验 + 三层漏斗内存扫描 + 全量 IAT/Inline Hook 检查）
.\build-msvc\winpeaudit.exe proc <PID> --check-hooks --verbose --json proc.json
```

---

## 实测输出示例

### 1. 手工 PE 映射三层漏斗取证 (`fixture_manual_map.exe`)
同进程同时用 `LoadLibraryW` 与手工映射加载 `calc_plugin.dll`，扫描器对标准加载副本零误报，精准捕获无文件背书的手工映射副本及其导出 DLL 名称：

```text
================================================================================
  WinPEAudit v1.0.0  |  Mode: proc  |  Arch: x64 (Native)
================================================================================
  Target    : E:\WinPEAudit\build-msvc\fixture_manual_map.exe
  PID       : 32500
  Findings  : Total=3 (HIGH=3, MEDIUM=0, LOW=0, INFO=0)

[Findings]
  #1 [HIGH] MEM-UNBACKED-EXEC (Memory Forensics)
      Location : 0x000001B481FD1000 (size 0x001000)
      Summary  : Executable MEM_PRIVATE memory without standard MEM_IMAGE backing.
      - allocation_protect: PAGE_READWRITE (RW-)
      - current_protect: PAGE_EXECUTE_READ (R-X)
  #2 [HIGH] MEM-PROT-DRIFT (Memory Forensics)
      Location : 0x000001B481FD1000
      Summary  : Memory protection transitioned from PAGE_READWRITE (Alloc) to PAGE_EXECUTE_READ (Current).
  #3 [HIGH] MEM-PE-HEADER (Memory Forensics)
      Location : AllocationBase 0x000001B481FD0000
      Summary  : Valid MZ/PE header found in unbacked MEM_PRIVATE memory (export name: calc_plugin.dll).
      - pe_arch: PE32+ (x64)
      - sections: 6
      - export_dll_name: calc_plugin.dll
================================================================================
```

### 2. IAT + x64 Inline Hook 精准定位 (`fixture_hook_host.exe --check-hooks`)
```text
  #1 [HIGH] HOOK-INLINE-PROLOGUE (Hook Integrity)
      Location : calc_plugin.dll!PluginHelper @ 0x00007FFE573B1040
      Summary  : Inline prologue modification detected (mov rax, imm64; jmp rax) redirecting execution outside owning module.
      - disk_bytes: 40 53 48 83 EC 20 8B D9 FF 15 B2 0F 00 00 0F B6
      - memory_bytes: 48 B8 10 10 F2 1E F6 7F 00 00 FF E0 00 00 0F B6
      - target_owner: fixture_hook_host.exe (0x00007FF61EF20000)
  #2 [HIGH] HOOK-IAT-REDIRECT (Hook Integrity)
      Location : fixture_hook_host.exe IAT[calc_plugin.dll!PluginCompute]
      Summary  : IAT entry points to unexpected module 'fixture_hook_host.exe' instead of 'calc_plugin.dll'.
      - actual_owner: fixture_hook_host.exe (0x00007FF61EF20000)
```

---

## 端到端自动化验收测试

一键运行全部 4 个受控无害验收场景（在 MSVC x64 与 MinGW-w64 x64 下均已通过零告警编译与全量断言）：

```powershell
python tests/run_e2e_tests.py --bin-dir build-msvc
python tests/run_e2e_tests.py --bin-dir build-mingw
```

| 场景 | 目标说明 | MSVC x64 结果 | MinGW-w64 x64 结果 |
| :--- | :--- | :---: | :---: |
| **Case 1** | 静态异常 PE（`.bench` RWX + 高熵 7.96 + TLS 回调） | PASS（4/4 核心规则命中） | PASS（4/4 核心规则命中） |
| **Case 2** | 干净宿主进程全量检查（含 `--check-hooks`） | PASS（`HIGH=0, MEDIUM=0`） | PASS（`HIGH=0, MEDIUM=0`） |
| **Case 3** | 同进程标准加载 vs 手工 PE 映射对照 | PASS（精准识别 `calc_plugin.dll`） | PASS（精准识别 `calc_plugin.dll`） |
| **Case 4** | 同进程 IAT Redirect + x64 Inline Hook 对照 | PASS（精准定位 1 IAT + 1 Inline） | PASS（精准定位 1 IAT + 1 Inline） |

---

## 合规声明

本项目仅用于 Windows 系统底层机制学习、二进制安全研究与受控环境下的完整性取证验证。工具本体采用纯只读权限，所有测试靶标均为无害自编程序，不包含任何真实恶意代码或安全防护绕过组件。
