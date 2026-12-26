#include "auditors/hook_auditor.hpp"
#include "auditors/memory_auditor.hpp"
#include "auditors/module_auditor.hpp"
#include "auditors/static_auditor.hpp"
#include "common/finding.hpp"
#include "common/format_utils.hpp"
#include "common/json_writer.hpp"
#include "process/process_reader.hpp"
#include "report/console_renderer.hpp"
#include "report/markdown_renderer.hpp"

#include <windows.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cout
        << "WinPEAudit v1.0.0 - Read-Only Windows x64 PE & Process Memory Integrity Auditor\n\n"
        << "Usage:\n"
        << "  winpeaudit pe <file_path> [--json <out.json>] [--md <out.md>] [--verbose]\n"
        << "  winpeaudit proc <pid> [--check-hooks] [--json <out.json>] [--md <out.md>] [--verbose]\n"
        << "  winpeaudit list-procs [--filter <substr>]\n"
        << "  winpeaudit --help\n\n"
        << "Options:\n"
        << "  --check-hooks       Run full IAT & disk-vs-memory x64 function prologue integrity audit\n"
        << "  --json <path>       Write machine-readable JSON report to file\n"
        << "  --md <path>         Write Markdown forensic report to file\n"
        << "  --verbose           Include full module listing in console output\n"
        << "  --filter <substr>   Filter processes by substring (case-insensitive)\n";
}

bool write_text_file(const std::wstring& path, const std::string& content, std::string& out_error) {
    std::ofstream ofs(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
    if (!ofs) {
        out_error = "Failed to open output file for writing: " + winpeaudit::wide_to_utf8(path);
        return false;
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!ofs) {
        out_error = "Failed while writing output file: " + winpeaudit::wide_to_utf8(path);
        return false;
    }
    return true;
}

bool export_reports(
    const winpeaudit::AuditReport& report,
    const std::wstring& json_path,
    const std::wstring& md_path,
    bool verbose) {
    winpeaudit::render_report_console(report, std::cout, verbose);

    std::string io_err;
    if (!json_path.empty()) {
        if (!write_text_file(json_path, winpeaudit::render_report_json(report), io_err)) {
            std::cerr << "[ERROR] " << io_err << "\n";
            return false;
        }
        std::cout << "[+] JSON report written to: " << winpeaudit::wide_to_utf8(json_path) << "\n";
    }
    if (!md_path.empty()) {
        if (!write_text_file(md_path, winpeaudit::render_report_markdown(report), io_err)) {
            std::cerr << "[ERROR] " << io_err << "\n";
            return false;
        }
        std::cout << "[+] Markdown report written to: " << winpeaudit::wide_to_utf8(md_path) << "\n";
    }
    return true;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    ::SetConsoleOutputCP(CP_UTF8);
    ::SetConsoleCP(CP_UTF8);

    if (argc < 2) {
        print_usage();
        return 1;
    }

    const std::wstring cmd = argv[1];
    if (cmd == L"--help" || cmd == L"-h" || cmd == L"help") {
        print_usage();
        return 0;
    }

    if (cmd == L"list-procs") {
        std::string filter;
        for (int i = 2; i < argc; ++i) {
            if (std::wstring(argv[i]) == L"--filter" && i + 1 < argc) {
                filter = winpeaudit::wide_to_utf8(argv[++i]);
            }
        }
        auto procs = winpeaudit::ProcessReader::list_processes(filter);
        winpeaudit::render_process_list_console(procs, std::cout);
        return 0;
    }

    if (cmd == L"pe") {
        if (argc < 3) {
            std::cerr << "[ERROR] Missing PE file path.\n";
            print_usage();
            return 1;
        }
        const std::wstring file_path = argv[2];
        std::wstring json_path;
        std::wstring md_path;
        bool verbose = false;

        for (int i = 3; i < argc; ++i) {
            const std::wstring arg = argv[i];
            if (arg == L"--json" && i + 1 < argc) {
                json_path = argv[++i];
            } else if (arg == L"--md" && i + 1 < argc) {
                md_path = argv[++i];
            } else if (arg == L"--verbose" || arg == L"-v") {
                verbose = true;
            } else {
                std::cerr << "[ERROR] Unknown option: " << winpeaudit::wide_to_utf8(arg) << "\n";
                return 1;
            }
        }

        winpeaudit::AuditReport report;
        std::string err;
        if (!winpeaudit::run_static_pe_audit(file_path, report, err)) {
            std::cerr << "[ERROR] Static PE audit failed: " << err << "\n";
            return 2;
        }
        return export_reports(report, json_path, md_path, verbose) ? 0 : 2;
    }

    if (cmd == L"proc") {
        if (argc < 3) {
            std::cerr << "[ERROR] Missing target PID.\n";
            print_usage();
            return 1;
        }
        uint32_t pid = 0;
        try {
            unsigned long parsed = std::stoul(argv[2], nullptr, 0);
            pid = static_cast<uint32_t>(parsed);
        } catch (...) {
            std::cerr << "[ERROR] Invalid PID: " << winpeaudit::wide_to_utf8(argv[2]) << "\n";
            return 1;
        }

        bool check_hooks = false;
        bool verbose = false;
        std::wstring json_path;
        std::wstring md_path;

        for (int i = 3; i < argc; ++i) {
            const std::wstring arg = argv[i];
            if (arg == L"--check-hooks") {
                check_hooks = true;
            } else if (arg == L"--json" && i + 1 < argc) {
                json_path = argv[++i];
            } else if (arg == L"--md" && i + 1 < argc) {
                md_path = argv[++i];
            } else if (arg == L"--verbose" || arg == L"-v") {
                verbose = true;
            } else {
                std::cerr << "[ERROR] Unknown option: " << winpeaudit::wide_to_utf8(arg) << "\n";
                return 1;
            }
        }

        winpeaudit::ProcessReader reader;
        std::string err;
        if (!reader.open(pid, err)) {
            std::cerr << "[ERROR] " << err << "\n";
            return 2;
        }

        winpeaudit::AuditReport report;
        report.mode = "proc";
        report.pid = pid;
        report.target = reader.image_path();
        report.architecture = reader.is_wow64() ? "WOW64 (x86 on x64)" : "x64 (Native)";
        report.timestamp_utc = winpeaudit::current_utc_iso8601();

        if (reader.is_wow64()) {
            report.warnings.push_back(
                "Target PID is a 32-bit WOW64 process; 64-bit remote PEB/IAT auditing is designed for native x64 processes.");
        }

        std::vector<winpeaudit::RemoteModuleRecord> modules;
        winpeaudit::run_module_audit(reader, report, modules);
        winpeaudit::run_memory_audit(reader, modules, report);

        if (check_hooks) {
            if (reader.is_wow64()) {
                report.warnings.push_back("Hook audit skipped for WOW64 32-bit target.");
            } else {
                winpeaudit::run_hook_audit(reader, modules, report);
            }
        }

        return export_reports(report, json_path, md_path, verbose) ? 0 : 2;
    }

    std::cerr << "[ERROR] Unknown command: " << winpeaudit::wide_to_utf8(cmd) << "\n";
    print_usage();
    return 1;
}
