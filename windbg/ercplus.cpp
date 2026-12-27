// ercplus.cpp — WinDbg extension (port of erc++ x64dbg plugin)
//
// Build (x64):
//   cl /EHsc /O2 /LD /MT /DUNICODE /D_UNICODE ercplus.cpp /Fe:ercplus.dll ^
//      /I"C:\vcpkg\installed\x64-windows-static\include" ^
//      /link /DEF:ercplus.def ^
//      /LIBPATH:"C:\vcpkg\installed\x64-windows-static\lib" ^
//      dbgeng.lib psapi.lib Zydis.lib
//
// Load in WinDbg:
//   .load ercplus
//   !ercplus -help

#define ZYDIS_STATIC_BUILD

#include <dbgeng.h>
#include <windows.h>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cctype>
#include <string>
#include <vector>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <unordered_map>
#include <regex>

#include <Zydis/Zydis.h>

#pragma comment(lib, "dbgeng.lib")
#pragma comment(lib, "psapi.lib")

// ═══════════════════════════════════════════════════════════════════════════
//  Globals / debugger interfaces
// ═══════════════════════════════════════════════════════════════════════════
static IDebugClient*         g_Client     = nullptr;
static IDebugControl*        g_Control    = nullptr;
static IDebugSymbols*        g_Symbols    = nullptr;
static IDebugSymbols3*       g_Symbols3   = nullptr;   // GetModuleNameString
static IDebugSystemObjects*  g_SysObj     = nullptr;   // GetCurrentProcessSystemId
static IDebugDataSpaces*     g_DataSpaces = nullptr;
static ULONG                 g_Pid        = 0;
static HANDLE                g_hProcess   = nullptr;

using duint = ULONG64;

// ═══════════════════════════════════════════════════════════════════════════
//  Logging / output helpers
// ═══════════════════════════════════════════════════════════════════════════
static void outPrintf(const char* fmt, ...) {
    if (!g_Control) return;
    char buf[16384];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    g_Control->Output(DEBUG_OUTPUT_NORMAL, "%s", buf);
}

static void outPrintfErr(const char* fmt, ...) {
    if (!g_Control) return;
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    g_Control->Output(DEBUG_OUTPUT_ERROR, "%s", buf);
}

static void log(const std::string& msg)    { outPrintf("[erc++] %s\n", msg.c_str()); }
static void logOk(const std::string& msg)  { outPrintf("[erc++] %s\n", msg.c_str()); }
static void logErr(const std::string& msg) { outPrintfErr("[erc++] Error: %s\n", msg.c_str()); }

// ═══════════════════════════════════════════════════════════════════════════
//  Debugger access helpers
// ═══════════════════════════════════════════════════════════════════════════
static bool ReadMem(ULONG64 addr, void* buf, ULONG len, ULONG* got = nullptr) {
    if (!g_DataSpaces) return false;
    ULONG read = 0;
    HRESULT hr = g_DataSpaces->ReadVirtual(addr, buf, len, &read);
    if (got) *got = read;
    return SUCCEEDED(hr) && read > 0;
}

static ULONG64 Eval(const char* expr) {
    if (!g_Control) return 0;
    DEBUG_VALUE v;
    ZeroMemory(&v, sizeof(v));
    if (SUCCEEDED(g_Control->Evaluate(expr, DEBUG_VALUE_INT64, &v, nullptr)))
        return (ULONG64)v.I64;
    return 0;
}

static ULONG64 getRegisterValue(const char* regName) { return Eval(regName); }

static bool isTarget64Bit() {
    return g_Control && g_Control->IsPointer64Bit() == S_OK;
}

static int ptrSize() { return isTarget64Bit() ? 8 : 4; }

static HANDLE getProcessHandle() {
    if (g_hProcess) return g_hProcess;
    if (!g_Pid) return nullptr;
    g_hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, g_Pid);
    return g_hProcess;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Zydis
// ═══════════════════════════════════════════════════════════════════════════
static ZydisDecoder   g_decoder;
static ZydisFormatter g_formatter;
static bool           g_zydisReady = false;

static void initZydis() {
    if (g_zydisReady) return;
#ifdef _WIN64
    ZydisDecoderInit(&g_decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
#else
    ZydisDecoderInit(&g_decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
#endif
    ZydisFormatterInit(&g_formatter, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&g_formatter,
        ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_TRUE);
    g_zydisReady = true;
}

static bool zydisDisasm(duint addr, const uint8_t* data, size_t dataLen,
                        std::string& outText, size_t& outLen)
{
    initZydis();
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&g_decoder, data, dataLen, &insn, ops)))
        return false;
    char buffer[256];
    ZydisFormatterFormatInstruction(&g_formatter, &insn, ops,
                                    insn.operand_count_visible,
                                    buffer, sizeof(buffer), addr, nullptr);
    outText = buffer;
    outLen  = insn.length;
    return true;
}

// Disassemble directly from debuggee memory
static bool zydisDisasmAt(duint addr, std::string& outText, ULONG& outLen) {
    uint8_t buf[16];
    if (!ReadMem(addr, buf, sizeof(buf))) return false;
    size_t len = 0;
    if (!zydisDisasm(addr, buf, sizeof(buf), outText, len)) return false;
    outLen = (ULONG)len;
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Misc helpers
// ═══════════════════════════════════════════════════════════════════════════
static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c){ return (char)std::tolower(c); });
    return s;
}
static std::string toUpper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c){ return (char)std::toupper(c); });
    return s;
}

static std::string fmtAddr(duint addr) {
    std::ostringstream ss;
    ss << "0x" << std::uppercase << std::hex
       << std::setw(isTarget64Bit() ? 16 : 8) << std::setfill('0') << addr;
    return ss.str();
}

// Disassemble N instructions from memory and join with "; "
static std::string disassembleAt(duint addr, size_t maxInsns) {
    std::string out;
    duint cur = addr;
    for (size_t i = 0; i < maxInsns; ++i) {
        std::string text; ULONG len = 0;
        if (!zydisDisasmAt(cur, text, len) || len == 0) break;
        size_t a = text.find_first_not_of(" \t");
        size_t b = text.find_last_not_of(" \t");
        if (a != std::string::npos) text = text.substr(a, b - a + 1);
        if (!out.empty()) out += "; ";
        out += text;
        cur += len;
    }
    return out;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Instruction → opcode map
// ═══════════════════════════════════════════════════════════════════════════
static const std::unordered_map<std::string, std::vector<uint8_t>> INSN_MAP = {
    {"jmp esp",  {0xFF, 0xE4}}, {"jmp eax",  {0xFF, 0xE0}},
    {"jmp ebx",  {0xFF, 0xE3}}, {"jmp ecx",  {0xFF, 0xE1}},
    {"jmp edx",  {0xFF, 0xE2}}, {"jmp esi",  {0xFF, 0xE6}},
    {"jmp edi",  {0xFF, 0xE7}}, {"jmp ebp",  {0xFF, 0xE5}},
    {"jmp rsp",  {0xFF, 0xE4}}, {"jmp rax",  {0xFF, 0xE0}},
    {"jmp rbx",  {0xFF, 0xE3}}, {"jmp rcx",  {0xFF, 0xE1}},
    {"jmp rdx",  {0xFF, 0xE2}}, {"jmp rsi",  {0xFF, 0xE6}},
    {"jmp rdi",  {0xFF, 0xE7}}, {"jmp rbp",  {0xFF, 0xE5}},
    {"call esp", {0xFF, 0xD4}}, {"call eax", {0xFF, 0xD0}},
    {"call ebx", {0xFF, 0xD3}}, {"call ecx", {0xFF, 0xD1}},
    {"call edx", {0xFF, 0xD2}}, {"call esi", {0xFF, 0xD6}},
    {"call edi", {0xFF, 0xD7}}, {"call rsp", {0xFF, 0xD4}},
    {"call rax", {0xFF, 0xD0}}, {"push esp", {0x54}},
    {"push eax", {0x50}}, {"pop eax",  {0x58}}, {"pop ebx",  {0x5B}},
    {"pop ecx",  {0x59}}, {"pop edx",  {0x5A}}, {"pop esi",  {0x5E}},
    {"pop edi",  {0x5F}}, {"pop ebp",  {0x5D}}, {"ret",      {0xC3}},
    {"nop",      {0x90}},
};

// ═══════════════════════════════════════════════════════════════════════════
//  Cyclic pattern + global state
// ═══════════════════════════════════════════════════════════════════════════
static std::string g_lastPattern;
static int         g_lastPatternSize = 0;

struct SearchArgs {
    std::string              pattern;
    bool                     filterASLR    = false;
    bool                     filterSafeSEH = false;
    bool                     filterDEP     = false;
    bool                     filterRebase  = false;
    std::vector<std::string> modules;
    std::vector<uint8_t>     badChars;
    bool                     valid         = false;
    std::vector<std::string> permFilters;
    std::string              filterRegex;
    bool                     hasFilterRegex = false;
    std::string              queryFile;
    bool                     hasQuery      = false;
    bool                     badCharsAddrOnly = false;
    std::string              filterFunction;
    bool                     hasFilterFunction = false;
};

struct ModInfo {
    duint       base;
    duint       size;
    std::string name;
    std::string path;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Pattern helpers
// ═══════════════════════════════════════════════════════════════════════════
static int findOffsetOfDword(duint dwordValue) {
    if (g_lastPattern.size() < 4) return -1;
    uint8_t b[4] = {
        (uint8_t)(dwordValue & 0xFF),
        (uint8_t)((dwordValue >> 8) & 0xFF),
        (uint8_t)((dwordValue >> 16) & 0xFF),
        (uint8_t)((dwordValue >> 24) & 0xFF)
    };
    for (size_t i = 0; i <= g_lastPattern.size() - 4; ++i)
        if ((uint8_t)g_lastPattern[i]     == b[0] &&
            (uint8_t)g_lastPattern[i + 1] == b[1] &&
            (uint8_t)g_lastPattern[i + 2] == b[2] &&
            (uint8_t)g_lastPattern[i + 3] == b[3])
            return (int)i;
    return -1;
}

static int findPatternOffsetAt(duint addr, size_t probe = 16) {
    if (g_lastPattern.size() < probe) return -1;
    std::vector<uint8_t> buf(probe);
    ULONG got = 0;
    if (!ReadMem(addr, buf.data(), (ULONG)probe, &got) || got < probe)
        return -1;
    for (size_t off = 0; off + probe <= g_lastPattern.size(); ++off)
        if (memcmp(buf.data(), g_lastPattern.data() + off, probe) == 0)
            return (int)off;
    return -1;
}

static std::string generatePattern(int size) {
    const char sets[3][40] = {
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789"
    };
    std::string out;
    out.reserve(size);
    for (int i = 0; i < size; ++i) {
        out += sets[0][(i / (26 * 10)) % 26];
        out += sets[1][(i / 10) % 26];
        out += sets[2][i % 10];
    }
    out.resize(size);
    return out;
}

static bool hexValueToLeString(const std::string& rawHex, std::string& out) {
    std::string clean;
    for (size_t i = 0; i < rawHex.size(); ++i) {
        char c = rawHex[i];
        if (c == ' ' || c == '\t') continue;
        if (c == '\\' && i+1 < rawHex.size() &&
            (rawHex[i+1] == 'x' || rawHex[i+1] == 'X')) { ++i; continue; }
        if (c == '0' && i+1 < rawHex.size() &&
            (rawHex[i+1] == 'x' || rawHex[i+1] == 'X')) { ++i; continue; }
        if (!isxdigit((unsigned char)c)) return false;
        clean += c;
    }
    if (clean.empty() || clean.size() % 2 != 0) return false;
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < clean.size(); i += 2)
        bytes.push_back((uint8_t)std::stoul(clean.substr(i, 2), nullptr, 16));
    std::reverse(bytes.begin(), bytes.end());
    out.assign(bytes.begin(), bytes.end());
    return !out.empty();
}

static bool resolveOffsetValue(const std::string& raw,
                               const std::string& pattern,
                               std::string& needle,
                               std::string& display)
{
    auto toHexDisplay = [](const std::string& s) {
        std::string d;
        for (unsigned char c : s) { char b[8]; sprintf_s(b, "\\x%02X", c); d += b; }
        return d;
    };
    bool explicitHex = false;
    if (raw.size() >= 2 &&
        (raw[0] == '0' || raw[0] == '\\') &&
        (raw[1] == 'x' || raw[1] == 'X'))
        explicitHex = true;
    if (explicitHex) {
        if (!hexValueToLeString(raw, needle)) return false;
        display = toHexDisplay(needle);
        return true;
    }
    if (pattern.find(raw) != std::string::npos) {
        needle  = raw;
        display = raw + "  (ASCII)";
        return true;
    }
    if (hexValueToLeString(raw, needle)) {
        display = toHexDisplay(needle) + "  (hex)";
        return true;
    }
    return false;
}

// ═══════════════════════════════════════════════════════════════════════════
//  -Pattern command
// ═══════════════════════════════════════════════════════════════════════════
static void doPatternCommand(const std::vector<std::string>& tokens) {
    std::string mode = toLower(tokens[0]);

    if (mode == "c") {
        if (tokens.size() < 2) {
            logErr("Uso: !ercplus --Pattern, c, <tamano>");
            return;
        }
        int size = 0;
        try { size = std::stoi(tokens[1]); } catch (...) {
            logErr("Tamano invalido.");
            return;
        }
        if (size <= 0 || size > 1000000) {
            logErr("Tamano fuera de rango (1..1000000).");
            return;
        }

        std::string pattern = generatePattern(size);
        g_lastPattern     = pattern;
        g_lastPatternSize = size;

        outPrintf("[erc++] Pattern creado (%d bytes):\n", size);
        outPrintf("[erc++] ASCII:\n");
        for (size_t i = 0; i < pattern.size(); i += 512) {
            std::string chunk = pattern.substr(i, 512);
            g_Control->Output(DEBUG_OUTPUT_NORMAL, "%s", chunk.c_str());
        }
        outPrintf("\n");

        std::string hexOut;
        hexOut.reserve(pattern.size() * 4);
        for (unsigned char c : pattern) {
            char buf[8]; sprintf_s(buf, "\\x%02X", c);
            hexOut += buf;
        }
        outPrintf("[erc++] HEX:\n");
        for (size_t i = 0; i < hexOut.size(); i += 512) {
            std::string chunk = hexOut.substr(i, 512);
            g_Control->Output(DEBUG_OUTPUT_NORMAL, "%s", chunk.c_str());
        }
        outPrintf("\n");

        logOk("Pattern almacenado. Usa '!ercplus --Pattern, o, 0xXXXXXXXX' para buscar offset.");
        return;
    }

    if (mode == "o") {
        if (tokens.size() < 2) {
            logErr("Uso: !ercplus --Pattern, o, <0xVALOR | CADENA_ASCII>");
            return;
        }
        if (g_lastPattern.empty()) {
            logErr("No hay patron en memoria. Ejecuta primero '!ercplus --Pattern, c, <tamano>'.");
            return;
        }

        std::string needle, display;
        if (!resolveOffsetValue(tokens[1], g_lastPattern, needle, display)) {
            logErr("Valor invalido: " + tokens[1]);
            return;
        }

        size_t pos = g_lastPattern.find(needle);
        if (pos == std::string::npos) {
            logErr("Offset no encontrado para " + tokens[1] +
                   " (interpretado como: " + display + ")");
            return;
        }

        outPrintf("[erc++] Valor: %s\n", tokens[1].c_str());
        outPrintf("[erc++] Interpretado: %s\n", display.c_str());
        outPrintf("[erc++] Offset en posicion: %llu (0x%llX)\n",
                  (unsigned long long)pos, (unsigned long long)pos);
        return;
    }

    logErr("Subcomando desconocido '" + tokens[0] + "'. Usa 'c' o 'o'.");
}

// ═══════════════════════════════════════════════════════════════════════════
//  -Analyze (crash analysis)
// ═══════════════════════════════════════════════════════════════════════════
static void doAnalyze(const std::vector<uint8_t>& badChars) {
    if (g_lastPattern.empty()) {
        logErr("No hay patron. Ejecuta '!ercplus --Pattern, c, <tamano>' primero.");
        return;
    }

    outPrintf("[erc++] === Crash Analysis (patron %llu bytes) ===\n",
              (unsigned long long)g_lastPattern.size());

    std::vector<const char*> regs;
    if (isTarget64Bit())
        regs = {"RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP","RIP"};
    else
        regs = {"EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP","EIP"};

    struct RegInfo { const char* name; duint val; int inOffset; int toOffset; };
    std::vector<RegInfo> info;

    for (auto rn : regs) {
        RegInfo ri{ rn, getRegisterValue(rn), -1, -1 };
        ri.inOffset = findOffsetOfDword(ri.val);
        if (ri.inOffset < 0 && ri.val != 0)
            ri.toOffset = findPatternOffsetAt(ri.val);
        info.push_back(ri);

        if (ri.inOffset >= 0)
            outPrintf("[erc++]   %s = 0x%llX  contains pattern @ offset %d\n",
                      rn, (unsigned long long)ri.val, ri.inOffset);
        else if (ri.toOffset >= 0)
            outPrintf("[erc++]   %s = 0x%llX  points to pattern @ offset %d\n",
                      rn, (unsigned long long)ri.val, ri.toOffset);
        else
            outPrintf("[erc++]   %s = 0x%llX\n",
                      rn, (unsigned long long)ri.val);
    }

    RegInfo* eip = nullptr;
    RegInfo* esp = nullptr;
    const char* ipName = isTarget64Bit() ? "RIP" : "EIP";
    const char* spName = isTarget64Bit() ? "RSP" : "ESP";
    for (auto& r : info) {
        if (strcmp(r.name, ipName) == 0) eip = &r;
        if (strcmp(r.name, spName) == 0) esp = &r;
    }

    outPrintf("[erc++] \n");

    int  eipOff = eip ? eip->inOffset : -1;
    int  espOff = esp ? esp->toOffset : -1;
    std::string explType;

    if (eipOff >= 0) {
        if (espOff >= 0 && espOff == eipOff + 4) {
            explType = "direct ret overwrite (stack pivot to ESP)";
            outPrintf("[erc++] type of exploit: %s (offset %d)\n",
                      explType.c_str(), eipOff);
            outPrintf("[erc++] ESP @ offset %d  ==  EIP_off + 4  -> 'jmp esp' viable\n",
                      espOff);
        }
        else if (espOff >= 0) {
            explType = "direct ret overwrite (frame offset mismatch)";
            outPrintf("[erc++] type of exploit: %s (offset %d)\n",
                      explType.c_str(), eipOff);
            outPrintf("[erc++] ESP @ offset %d  !=  EIP_off + 4 (%d)\n",
                      espOff, eipOff + 4);
        }
        else {
            explType = "direct ret overwrite (EIP only)";
            outPrintf("[erc++] type of exploit: %s (offset %d)\n",
                      explType.c_str(), eipOff);
            for (auto& r : info) {
                if (strcmp(r.name, spName) == 0) continue;
                if (r.toOffset >= 0) {
                    outPrintf("[erc++]   pivot candidate: %s @ offset %d\n",
                              r.name, r.toOffset);
                }
            }
        }
    }
    else {
        int nsehOff = esp ? findPatternOffsetAt(esp->val)     : -1;
        int sehOff  = esp ? findPatternOffsetAt(esp->val + 4) : -1;
        if (nsehOff >= 0 || sehOff >= 0) {
            explType = "SEH overwrite";
            outPrintf("[erc++] type of exploit: %s (nSEH off %d, SEH off %d)\n",
                      explType.c_str(), nsehOff, sehOff);
        } else {
            explType = "unknown (EIP not pattern, SEH not pattern)";
            outPrintf("[erc++] type of exploit: %s\n", explType.c_str());
        }
    }

    if (eipOff >= 0) {
        std::string badchars = "b'";
        if (badChars.empty()) badchars += "\\x00\\x0A\\x0D\\x1A";
        else for (uint8_t b : badChars) {
            char t[8]; sprintf_s(t, "\\x%02X", b); badchars += t;
        }
        badchars += "'";

        outPrintf("[erc++] \n");
        outPrintf("[erc++] Suggested Python exploit skeleton:\n");
        outPrintf("[erc++] -------------------------------------------------\n");
        outPrintf("[erc++] #!/usr/bin/env python3\n");
        outPrintf("[erc++] from struct import pack\n");
        outPrintf("[erc++] \n");
        outPrintf("[erc++] badchars = %s\n", badchars.c_str());
        outPrintf("[erc++] offset   = %d            # EIP offset\n", eipOff);
        outPrintf("[erc++] \n");
        outPrintf("[erc++] # Find a usable jump with:\n");
        outPrintf("[erc++] #   !ercplus -SearchMemory, \"jmp esp\", -ASLR, -RX, -b\n");
        outPrintf("[erc++] jmp_esp  = 0xDEADBEEF  # <- replace\n");
        outPrintf("[erc++] \n");
        outPrintf("[erc++] shellcode = b\"\"       # <- your shellcode\n");
        outPrintf("[erc++] \n");
        outPrintf("[erc++] payload  = b'A' * offset\n");
        outPrintf("[erc++] payload += pack('<I', jmp_esp)\n");
        outPrintf("[erc++] payload += shellcode\n");
        outPrintf("[erc++] \n");
        outPrintf("[erc++] # send(payload) ...\n");
        outPrintf("[erc++] -------------------------------------------------\n");
    }

    outPrintf("[erc++] === End Analysis ===\n");
}

// ═══════════════════════════════════════════════════════════════════════════
//  Permissions / wildcard helpers
// ═══════════════════════════════════════════════════════════════════════════
static bool parsePermSpec(const std::string& raw, std::string& outSpec) {
    bool r = false, w = false, x = false, any = false;
    for (char c : raw) {
        char u = (char)toupper((unsigned char)c);
        if      (u == 'R') { r = true; any = true; }
        else if (u == 'W') { w = true; any = true; }
        else if (u == 'X') { x = true; any = true; }
        else if (u == '-' || u == ' ' || u == '\t') continue;
        else return false;
    }
    if (!any) return false;
    outSpec.clear();
    outSpec += r ? 'R' : '-';
    outSpec += w ? 'W' : '-';
    outSpec += x ? 'X' : '-';
    return true;
}

static bool wildcardMatch(const char* pat, const char* str) {
    const char* star = nullptr;
    const char* mark = nullptr;
    while (*str) {
        if (*pat == '?' || *pat == *str) { ++pat; ++str; }
        else if (*pat == '*') { star = pat++; mark = str; }
        else if (star) { pat = star + 1; str = ++mark; }
        else return false;
    }
    while (*pat == '*') ++pat;
    return *pat == '\0';
}

static bool matchModulePattern(const ModInfo& mod, const std::string& pattern) {
    bool hasWild = pattern.find('*') != std::string::npos ||
                   pattern.find('?') != std::string::npos;
    if (hasWild) {
        if (wildcardMatch(pattern.c_str(), mod.name.c_str())) return true;
        std::string pathLo = toLower(mod.path);
        return wildcardMatch(pattern.c_str(), pathLo.c_str());
    }
    if (mod.name == pattern) return true;
    std::string pathLo = toLower(mod.path);
    return pathLo.find(pattern) != std::string::npos;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Module enumeration (WinDbg version — uses IDebugSymbols3)
// ═══════════════════════════════════════════════════════════════════════════
static std::vector<ModInfo> getLoadedModules() {
    std::vector<ModInfo> mods;
    if (!g_Symbols || !g_Symbols3) return mods;

    ULONG loaded = 0, unloaded = 0;
    g_Symbols->GetNumberModules(&loaded, &unloaded);

    for (ULONG i = 0; i < loaded; ++i) {
        ULONG64 base = 0;
        if (FAILED(g_Symbols->GetModuleByIndex(i, &base))) continue;

        DEBUG_MODULE_PARAMETERS p;
        ZeroMemory(&p, sizeof(p));
        if (FAILED(g_Symbols->GetModuleParameters(1, &base, 0, &p))) continue;

        char nameBuf[256] = {0}, pathBuf[512] = {0};
        g_Symbols3->GetModuleNameString(DEBUG_MODNAME_MODULE, i, base,
                                        nameBuf, sizeof(nameBuf), nullptr);
        g_Symbols3->GetModuleNameString(DEBUG_MODNAME_LOADED_IMAGE, i, base,
                                        pathBuf, sizeof(pathBuf), nullptr);

        std::string n = nameBuf;
        size_t sl = n.find_last_of("\\/");
        if (sl != std::string::npos) n = n.substr(sl + 1);

        ModInfo mi;
        mi.base = base;
        mi.size = p.Size;
        mi.name = toLower(n);
        mi.path = pathBuf;
        mods.push_back(mi);
    }
    return mods;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Page permissions
// ═══════════════════════════════════════════════════════════════════════════
static std::string getPagePermissions(duint address) {
    HANDLE h = getProcessHandle();
    if (!h) return "???";
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQueryEx(h, (LPCVOID)address, &mbi, sizeof(mbi)) == 0)
        return "???";
    if (mbi.State != MEM_COMMIT) return "---";
    std::string perms = "---";
    DWORD prot = mbi.Protect;
    if (prot & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
        perms[0] = 'R';
    if (prot & (PAGE_READWRITE | PAGE_WRITECOPY |
                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
        perms[1] = 'W';
    if (prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
        perms[2] = 'X';
    return perms;
}

// ═══════════════════════════════════════════════════════════════════════════
//  PE flags (via ReadVirtual — works for remote debugging too)
// ═══════════════════════════════════════════════════════════════════════════
struct ModuleFlags {
    bool aslr = false, safeseh = false, dep = false, rebase = false;
};

static ModuleFlags getModuleFlags(const ModInfo& mod) {
    ModuleFlags f;
    IMAGE_DOS_HEADER dos;
    ZeroMemory(&dos, sizeof(dos));
    if (!ReadMem(mod.base, &dos, sizeof(dos))) return f;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return f;

    IMAGE_NT_HEADERS nt;
    ZeroMemory(&nt, sizeof(nt));
    if (!ReadMem(mod.base + dos.e_lfanew, &nt, sizeof(nt))) return f;
    if (nt.Signature != IMAGE_NT_SIGNATURE) return f;

    WORD ch = nt.OptionalHeader.DllCharacteristics;
    f.aslr   = (ch & 0x0040) != 0;  // DLLCHAR_DYNAMIC_BASE
    f.dep    = (ch & 0x0100) != 0;  // DLLCHAR_NX_COMPAT
    f.rebase = f.aslr;

    if (nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
        auto& lcDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        if (lcDir.VirtualAddress && lcDir.Size) {
            if (isTarget64Bit()) {
                IMAGE_LOAD_CONFIG_DIRECTORY64 lc;
                ZeroMemory(&lc, sizeof(lc));
                if (ReadMem(mod.base + lcDir.VirtualAddress, &lc, sizeof(lc)))
                    f.safeseh = (lc.SEHandlerCount > 0);
            } else {
                IMAGE_LOAD_CONFIG_DIRECTORY32 lc;
                ZeroMemory(&lc, sizeof(lc));
                if (ReadMem(mod.base + lcDir.VirtualAddress, &lc, sizeof(lc)))
                    f.safeseh = (lc.SEHandlerCount > 0);
            }
        }
    }
    return f;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Badchar helpers
// ═══════════════════════════════════════════════════════════════════════════
static bool containsBadChars(const uint8_t* buf, size_t len,
                             const std::vector<uint8_t>& bad)
{
    if (bad.empty()) return false;
    for (size_t i = 0; i < len; ++i)
        if (std::find(bad.begin(), bad.end(), buf[i]) != bad.end())
            return true;
    return false;
}

static bool addrContainsBadChars(duint addr, const std::vector<uint8_t>& bad) {
    if (bad.empty()) return false;
    const size_t n = (size_t)ptrSize();
    uint8_t bytes[8] = {0};
    for (size_t k = 0; k < n; ++k)
        bytes[k] = (uint8_t)((addr >> (8 * k)) & 0xFF);
    return containsBadChars(bytes, n, bad);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Pattern / gadget parsing
// ═══════════════════════════════════════════════════════════════════════════
struct PatternByte {
    uint8_t value    = 0;
    bool    wildcard = false;
    bool    hasRange = false;
    uint8_t rangeMin = 0x00;
    uint8_t rangeMax = 0xFF;
};

enum class MatchType { Exact, MnemOnly, MnemWithOps, AnyInsn };

struct GadgetPart {
    MatchType   type;
    std::string mnemonic;
    std::string fixedOps;
};

static GadgetPart parseGadgetPart(const std::string& partLo) {
    GadgetPart gp{};
    if (partLo == "?" || partLo == "??") {
        gp.type = MatchType::AnyInsn;
        return gp;
    }
    size_t commaWild = partLo.rfind(", ?");
    if (commaWild != std::string::npos && commaWild == partLo.size() - 3) {
        size_t sp = partLo.find(' ');
        gp.type     = MatchType::MnemWithOps;
        gp.mnemonic = partLo.substr(0, sp);
        std::string ops = partLo.substr(sp + 1, commaWild - sp - 1);
        size_t a = ops.find_first_not_of(" \t");
        size_t b = ops.find_last_not_of(" \t");
        gp.fixedOps = (a != std::string::npos) ? ops.substr(a, b - a + 1) : "";
        return gp;
    }
    size_t spaceWild = partLo.rfind(' ');
    if (spaceWild != std::string::npos) {
        std::string afterSpace = partLo.substr(spaceWild + 1);
        if (afterSpace == "?") {
            gp.type     = MatchType::MnemOnly;
            gp.mnemonic = partLo.substr(0, spaceWild);
            gp.fixedOps = "";
            return gp;
        }
    }
    gp.type     = MatchType::Exact;
    gp.mnemonic = partLo;
    gp.fixedOps = "";
    return gp;
}

static std::string normalizeInsn(const std::string& insn) {
    std::string s = toLower(insn);
    std::string out;
    size_t i = 0;
    while (i < s.size()) {
        if (i + 3 <= s.size()) {
            std::string pfx = s.substr(i, 3);
            if (pfx == "ds:" || pfx == "cs:" || pfx == "es:" ||
                pfx == "ss:" || pfx == "fs:" || pfx == "gs:") {
                i += 3;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
                continue;
            }
        }
        out += s[i];
        ++i;
    }
    std::string clean;
    bool prevSpace = false;
    for (size_t k = 0; k < out.size(); ++k) {
        char c = out[k];
        if (c == ' ' || c == '\t') {
            size_t j = k + 1;
            while (j < out.size() && (out[j] == ' ' || out[j] == '\t')) ++j;
            if (j < out.size() && out[j] == ',') continue;
            if (!clean.empty() && clean.back() == ',') continue;
            if (!prevSpace) { clean += ' '; prevSpace = true; }
        } else {
            clean += c;
            prevSpace = false;
        }
    }
    // 0x00..0x09 → 0..9
    {
        std::string n;
        n.reserve(clean.size());
        size_t idx = 0;
        while (idx < clean.size()) {
            if (idx + 2 < clean.size() &&
                clean[idx] == '0' &&
                (clean[idx+1] == 'x' || clean[idx+1] == 'X')) {
                size_t j = idx + 2;
                while (j < clean.size() && isxdigit((unsigned char)clean[j])) ++j;
                std::string hex = clean.substr(idx + 2, j - idx - 2);
                if (!hex.empty() && hex.size() <= 2) {
                    unsigned long val = strtoul(hex.c_str(), nullptr, 16);
                    if (val < 10) {
                        char buf[8]; sprintf_s(buf, "%lu", val);
                        n += buf;
                        idx = j;
                        continue;
                    }
                }
                n += clean.substr(idx, j - idx);
                idx = j;
                continue;
            }
            n += clean[idx];
            ++idx;
        }
        clean = std::move(n);
    }
    size_t a = clean.find_first_not_of(' ');
    size_t b = clean.find_last_not_of(' ');
    if (a == std::string::npos) return "";
    return clean.substr(a, b - a + 1);
}

static void splitInstruction(const std::string& insn,
                             std::string& base,
                             std::string& ops)
{
    size_t sp = insn.find(' ');
    if (sp == std::string::npos) {
        base = insn; ops = "";
    } else {
        base = insn.substr(0, sp);
        ops  = insn.substr(sp + 1);
        size_t a = ops.find_first_not_of(" \t");
        size_t b = ops.find_last_not_of(" \t");
        ops = (a != std::string::npos) ? ops.substr(a, b - a + 1) : "";
    }
}

static bool validateGadget(duint address, const std::vector<GadgetPart>& parts,
                           size_t* outLen = nullptr)
{
    duint cursor = address;
    for (size_t i = 0; i < parts.size(); ++i) {
        const GadgetPart& gp = parts[i];
        std::string text; ULONG size = 0;
        if (!zydisDisasmAt(cursor, text, size) || size == 0)
            return false;

        std::string actual = toLower(text);
        size_t a = actual.find_first_not_of(" \t");
        size_t b = actual.find_last_not_of(" \t");
        if (a == std::string::npos) return false;
        actual = actual.substr(a, b - a + 1);

        std::string actualBase, actualOps;
        splitInstruction(actual, actualBase, actualOps);

        switch (gp.type) {
        case MatchType::Exact:
            if (normalizeInsn(actual) != normalizeInsn(gp.mnemonic)) return false;
            break;
        case MatchType::MnemOnly:
            if (normalizeInsn(actualBase) != normalizeInsn(gp.mnemonic)) return false;
            break;
        case MatchType::MnemWithOps: {
            if (normalizeInsn(actualBase) != normalizeInsn(gp.mnemonic)) return false;
            std::string expectedPrefix = normalizeInsn(gp.fixedOps) + ",";
            std::string actualOpsNorm  = normalizeInsn(actualOps);
            if (actualOpsNorm.size() < expectedPrefix.size()) return false;
            if (actualOpsNorm.substr(0, expectedPrefix.size()) != expectedPrefix)
                return false;
            break;
        }
        case MatchType::AnyInsn:
            break;
        }
        cursor += size;
    }
    if (outLen) *outLen = (size_t)(cursor - address);
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Hex helpers / pattern resolution
// ═══════════════════════════════════════════════════════════════════════════
static bool hexToBytes(const std::string& hex, std::vector<uint8_t>& out) {
    std::string clean;
    for (size_t i = 0; i < hex.size(); ++i) {
        char c = hex[i];
        if (c == ' ' || c == '\t') continue;
        if (c == '\\' && i+1 < hex.size() && (hex[i+1] == 'x' || hex[i+1] == 'X')) {
            i++; continue;
        }
        if (c == '0' && i+1 < hex.size() && (hex[i+1] == 'x' || hex[i+1] == 'X')) {
            i++; continue;
        }
        if (!isxdigit((unsigned char)c)) return false;
        clean += c;
    }
    if (clean.empty() || clean.size() % 2 != 0) return false;
    for (size_t i = 0; i < clean.size(); i += 2)
        out.push_back((uint8_t)std::stoul(clean.substr(i, 2), nullptr, 16));
    return !out.empty();
}

static bool resolvePattern(const std::string& raw,
                           std::vector<PatternByte>& out,
                           std::vector<GadgetPart>& gadgetParts)
{
    out.clear();
    gadgetParts.clear();
    std::string lo = toLower(raw);

    std::string s;
    s.reserve(raw.size());
    int depth = 0;
    for (char c : raw) {
        if (c == '[') ++depth;
        else if (c == ']' && depth > 0) --depth;
        if (c == '+' && depth == 0) s += ';';
        else s += c;
    }

    auto pushExact = [&](uint8_t b) { out.push_back({b, false, false, 0x00, 0xFF}); };
    auto pushWildAny = [&]()       { out.push_back({0x00, true, false, 0x00, 0xFF}); };

    // Multi-instruction gadget
    if (s.find(';') != std::string::npos) {
        std::vector<GadgetPart> parts;
        std::istringstream iss(s);
        std::string part;
        while (std::getline(iss, part, ';')) {
            size_t a = part.find_first_not_of(" \t");
            size_t b = part.find_last_not_of(" \t");
            if (a == std::string::npos) continue;
            part = part.substr(a, b - a + 1);
            parts.push_back(parseGadgetPart(toLower(part)));
        }
        if (parts.empty()) {
            logErr("Empty gadget '" + raw + "'."); return false;
        }
        if (parts[0].type == MatchType::AnyInsn) {
            logErr("Gadget cannot start with '?': a concrete anchor is required.");
            return false;
        }
        gadgetParts = std::move(parts);
        return true;
    }

    // Mnemonic in INSN_MAP → byte-scan
    auto it = INSN_MAP.find(lo);
    if (it != INSN_MAP.end()) {
        for (uint8_t b : it->second) pushExact(b);
        return true;
    }

    // Hex with wildcards
    {
        std::istringstream iss(raw);
        std::string token;
        bool looksHex = false, valid = true;
        while (iss >> token) {
            looksHex = true;
            if (token.size() >= 2 && token[0] == '\\' &&
                (token[1] == 'x' || token[1] == 'X')) token = token.substr(2);
            else if (token.size() >= 2 && token[0] == '0' &&
                     (token[1] == 'x' || token[1] == 'X')) token = token.substr(2);
            if (token == "??" || token == "?") {
                pushWildAny();
            } else if (token.size() == 2 &&
                       isxdigit((unsigned char)token[0]) &&
                       isxdigit((unsigned char)token[1])) {
                pushExact((uint8_t)std::stoul(token, nullptr, 16));
            } else { valid = false; break; }
        }
        if (looksHex && valid && !out.empty()) return true;
        out.clear();
    }

    // Hex without spaces
    {
        std::vector<uint8_t> raw8;
        if (hexToBytes(raw, raw8)) {
            for (uint8_t b : raw8) pushExact(b);
            return true;
        }
    }

    // Fallback: single instruction not in INSN_MAP → 1-part gadget (Zydis)
    {
        GadgetPart gp = parseGadgetPart(lo);
        if (gp.type != MatchType::AnyInsn && !gp.mnemonic.empty()) {
            gadgetParts.push_back(gp);
            return true;
        }
    }

    logErr("Unknown pattern '" + raw + "'. "
           "Use hex (FF E4 | FF ?? C3), a mnemonic (jmp esp), "
           "or a gadget (pop ?; pop ?; ret).");
    return false;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Search functions
// ═══════════════════════════════════════════════════════════════════════════
static std::vector<duint> searchInBuffer(
    const uint8_t* buf, size_t bufLen, duint baseAddr,
    const std::vector<PatternByte>& pattern)
{
    std::vector<duint> hits;
    if (pattern.empty() || bufLen < pattern.size()) return hits;
    for (size_t i = 0; i <= bufLen - pattern.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < pattern.size(); ++j) {
            const PatternByte& pb = pattern[j];
            uint8_t b = buf[i + j];
            if (pb.wildcard) {
                if (pb.hasRange && (b < pb.rangeMin || b > pb.rangeMax)) {
                    match = false; break;
                }
            } else if (b != pb.value) { match = false; break; }
        }
        if (match) hits.push_back(baseAddr + (duint)i);
    }
    return hits;
}

static bool matchesGadgetPart(const std::string& normText, const GadgetPart& gp) {
    std::string actualBase, actualOps;
    splitInstruction(normText, actualBase, actualOps);
    switch (gp.type) {
    case MatchType::Exact:
        return normText == normalizeInsn(gp.mnemonic);
    case MatchType::MnemOnly:
        return actualBase == normalizeInsn(gp.mnemonic);
    case MatchType::MnemWithOps: {
        if (actualBase != normalizeInsn(gp.mnemonic)) return false;
        std::string prefix = normalizeInsn(gp.fixedOps) + ",";
        return actualOps.compare(0, prefix.size(), prefix) == 0;
    }
    case MatchType::AnyInsn:
        return true;
    }
    return false;
}

struct ZydisHit { duint addr; std::string perms; };

static std::vector<ZydisHit> zydisSearchHits(
    const uint8_t* buf, size_t bufLen, duint baseAddr,
    const std::vector<GadgetPart>&  parts,
    const std::vector<uint8_t>&     badChars,
    bool                            badCharsAddrOnly,
    const std::vector<std::string>& permFilters,
    size_t                          maxHits = (size_t)-1)
{
    std::vector<ZydisHit> result;
    if (parts.empty() || bufLen == 0) return result;
    for (size_t i = 0; i < bufLen && result.size() < maxHits; ++i) {
        duint addr = baseAddr + (duint)i;
        size_t off = i;
        bool match = true;
        for (const auto& gp : parts) {
            if (off >= bufLen) { match = false; break; }
            std::string text; size_t insnLen;
            if (!zydisDisasm(baseAddr + off, buf + off, bufLen - off, text, insnLen)) {
                match = false; break;
            }
            if (!matchesGadgetPart(normalizeInsn(text), gp)) {
                match = false; break;
            }
            off += insnLen;
        }
        if (!match) continue;
        size_t matchLen = off - i;

        if (!badChars.empty()) {
            if (!badCharsAddrOnly && containsBadChars(buf + i, matchLen, badChars))
                continue;
            if (addrContainsBadChars(addr, badChars))
                continue;
        }
        std::string perms = getPagePermissions(addr);
        if (!permFilters.empty()) {
            bool ok = false;
            for (auto& p : permFilters) if (perms == p) { ok = true; break; }
            if (!ok) continue;
        }
        result.push_back({ addr, perms });
    }
    return result;
}

static duint zydisSearchFirstHit(
    const uint8_t* buf, size_t bufLen, duint baseAddr,
    const std::vector<GadgetPart>&  parts,
    const std::vector<uint8_t>&     badChars,
    bool                            badCharsAddrOnly,
    const std::vector<std::string>& permFilters,
    std::string& outPerms, bool& found)
{
    found = false;
    outPerms.clear();
    auto hits = zydisSearchHits(buf, bufLen, baseAddr, parts, badChars,
                                badCharsAddrOnly, permFilters, 1);
    if (hits.empty()) return 0;
    found = true;
    outPerms = hits[0].perms;
    return hits[0].addr;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Help text
// ═══════════════════════════════════════════════════════════════════════════
static void printBanner() {
    outPrintf(
        "  ___  ____   ___   __    _\n"
        " / _ \\|  _ \\ / __| /  \\  | |\n"
        "| |_| | |_) | |__ | /\\ | | |\n"
        " \\___/|____/ \\___||_||_| |_|\n"
        "                  ++ v1 (WinDbg port)\n"
        "------------------------------------\n");
}

static void printHelp() {
    printBanner();
    outPrintf(
        "Commands are CASE-INSENSITIVE. Arguments separated by COMMAS or SPACES.\n"
        "Quote arguments that contain spaces (e.g. \"FF E4\", \"00 0A 0D 1A\").\n\n"
        "  !ercplus -SearchMemory <pattern> [flag...]\n"
        "  !ercplus -SearchModules <pattern> -Modules <list> [flag...]\n"
        "    <list> accepts wildcards: 'ep*.dll', '*user*', 'nt?ll.dll'\n\n"
        "  !ercplus -Query <file> [flag...]\n"
        "  !ercplus -SearchMemory -Query <file> [flag...]\n"
        "  !ercplus -SearchModules -Query <file> -Modules <list> [flag...]\n"
        "    One pattern per line, '#' comments. Returns FIRST hit per line.\n\n"
        "  !ercplus -ListModules [flag...]\n"
        "    List loaded modules + PE flags + page permissions.\n\n"
        "  !ercplus --Pattern c <length>\n"
        "    Generate a cyclic pattern (ASCII + hex).\n\n"
        "  !ercplus --Pattern o <value>\n"
        "    Find offset of <value> in the last pattern.\n\n"
        "  !ercplus -Analyze [-b \"00 0A\"]\n"
        "    Analyze crash: registers vs pattern, EIP/ESP offsets, exploit type.\n\n"
        "  !ercplus -F <symbol>\n"
        "    Resolve symbol and search for its address bytes.\n"
        "    Uses WinDbg expression syntax: 'nt!NtCreateFile' or 'kernel32!VirtualAlloc'.\n\n"
        "  !ercplus -help\n\n"
        "Filters (apply to -SearchMemory, -SearchModules, -Query, -ListModules):\n"
        "  -ASLR     exclude ASLR-enabled modules\n"
        "  -SafeSEH  exclude SafeSEH-enabled modules\n"
        "  -DEP      exclude DEP/NXCompat-enabled modules\n"
        "  -Rebase   exclude Rebase-enabled modules\n"
        "  -Modules  restrict to module list (glob patterns)\n"
        "  -RX -RWX  filter by page permissions (OR-combined)\n"
        "  -b        exclude hits whose instruction bytes OR address bytes\n"
        "            contain a badchar. Default: 00 0A 0D 1A.\n"
        "  -b \"...\"  custom badchar list (space-separated hex, quoted)\n"
        "  -baddr    apply badchar filter to the ADDRESS ONLY\n"
        "  -baddr \"...\"  custom list for -baddr\n"
        "  -FilterRegex <pat>   keep hits whose text matches <pat> (case-insensitive)\n\n"
        "Patterns:\n"
        "  Hex bytes     : FF E4  |  FFE4  |  \\xFF\\xE4\n"
        "  Wildcards     : FF ?? C3\n"
        "  Mnemonics     : jmp esp, call eax, ret, nop\n"
        "  Gadgets       : \"pop ?; pop ?; ret\"\n"
        "                  \"pop ?; add ?; ret\"\n"
        "                  \"pop ?; add eax, ?; ret\"\n\n"
        "Examples:\n"
        "  !ercplus --Pattern c 1000\n"
        "  !ercplus --Pattern o 0xAABBCCDD\n"
        "  !ercplus -SearchMemory \"jmp esp\"\n"
        "  !ercplus -SearchMemory \"FF E4\" -ASLR\n"
        "  !ercplus -SearchMemory \"pop ?; pop ?; ret\" -ASLR -RX -b \"00 0A\"\n"
        "  !ercplus -SearchModules \"jmp esp\" -Modules \"ep*.dll,user32.dll\"\n"
        "  !ercplus -SearchModules \"FF E4\" -Modules ep*.dll -FilterRegex \"^epg\"\n"
        "  !ercplus -ListModules -Modules \"*user*\"\n"
        "  !ercplus -Query gadgets.txt -Modules epg.dll -b -RX\n"
        "  !ercplus -F nt!NtCreateFile\n"
        "  !ercplus -Analyze\n"
        "  !ercplus -Analyze -b \"00 0A\"\n"
    );
}

// ═══════════════════════════════════════════════════════════════════════════
//  Tokenizer (splits on commas AND whitespace, respects quotes)
// ═══════════════════════════════════════════════════════════════════════════
static std::vector<std::string> tokenizeArgs(const std::string& s) {
    std::vector<std::string> tokens;
    std::string cur;
    char quote = 0;
    for (char c : s) {
        if (quote) {
            if (c == quote) quote = 0;
            else cur += c;
        } else if (c == '"' || c == '\'') {
            quote = c;
        } else if (c == ',' || c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (!cur.empty()) { tokens.push_back(cur); cur.clear(); }
        } else {
            cur += c;
        }
    }
    if (!cur.empty()) tokens.push_back(cur);
    return tokens;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Flag parsing
// ═══════════════════════════════════════════════════════════════════════════
static bool parseFlags(SearchArgs& sa, int argc, char* argv[], int start) {
    for (int i = start; i < argc; ++i) {
        std::string lo = toLower(std::string(argv[i]));
        if      (lo == "-aslr")    sa.filterASLR    = true;
        else if (lo == "-safeseh") sa.filterSafeSEH = true;
        else if (lo == "-dep")     sa.filterDEP     = true;
        else if (lo == "-rebase")  sa.filterRebase  = true;
        else if (lo == "-modules") {
            std::string modList;
            ++i;
            for (; i < argc; ++i) {
                std::string m(argv[i]);
                if (!m.empty() && m[0] == '-') { --i; break; }
                if (!modList.empty()) modList += ',';
                modList += m;
            }
            if (modList.empty()) {
                logErr("-Modules requires a module list."); return false;
            }
            std::istringstream mss(modList);
            std::string m;
            while (std::getline(mss, m, ',')) {
                size_t a = m.find_first_not_of(" \t'\"");
                size_t b = m.find_last_not_of(" \t'\"");
                if (a == std::string::npos) continue;
                m = m.substr(a, b - a + 1);
                if (!m.empty()) sa.modules.push_back(toLower(m));
            }
        }
        else if (lo == "-b" || lo == "-badchars") {
            std::vector<uint8_t> badBytes;
            if (i + 1 < argc) {
                std::string next(argv[i + 1]);
                size_t a = next.find_first_not_of(" \t'\"");
                size_t b = next.find_last_not_of(" \t'\"");
                if (a != std::string::npos)
                    next = next.substr(a, b - a + 1);
                if (!next.empty() && next[0] != '-') {
                    ++i;
                    if (!hexToBytes(next, badBytes)) {
                        logErr("-b invalid byte list: " + next); return false;
                    }
                }
            }
            if (badBytes.empty()) badBytes = { 0x00, 0x0A, 0x0D, 0x1A };
            sa.badChars = badBytes;
        }
        else if (lo == "-baddr" || lo == "-badcharsaddr") {
            sa.badCharsAddrOnly = true;
            std::vector<uint8_t> badBytes;
            if (i + 1 < argc) {
                std::string next(argv[i + 1]);
                size_t a = next.find_first_not_of(" \t'\"");
                size_t b = next.find_last_not_of(" \t'\"");
                if (a != std::string::npos)
                    next = next.substr(a, b - a + 1);
                if (!next.empty() && next[0] != '-') {
                    ++i;
                    if (!hexToBytes(next, badBytes)) {
                        logErr("-baddr invalid byte list: " + next); return false;
                    }
                }
            }
            if (!badBytes.empty())        sa.badChars = badBytes;
            else if (sa.badChars.empty()) sa.badChars = { 0x00, 0x0A, 0x0D, 0x1A };
        }
        else if (lo == "-filterregex" || lo == "-regex") {
            if (i + 1 >= argc) { logErr("-FilterRegex requires a pattern"); return false; }
            ++i;
            std::string next(argv[i]);
            size_t a = next.find_first_not_of(" \t'\"");
            size_t b = next.find_last_not_of(" \t'\"");
            if (a != std::string::npos) next = next.substr(a, b - a + 1);
            if (next.empty()) { logErr("-FilterRegex pattern is empty"); return false; }
            sa.filterRegex    = next;
            sa.hasFilterRegex = true;
        }
        else if (lo == "-query" || lo == "-q") {
            if (i + 1 >= argc) { logErr("-Query requires a file path"); return false; }
            ++i;
            std::string next(argv[i]);
            size_t a = next.find_first_not_of(" \t'\"");
            size_t b = next.find_last_not_of(" \t'\"");
            if (a != std::string::npos) next = next.substr(a, b - a + 1);
            if (next.empty()) { logErr("-Query file path is empty"); return false; }
            sa.queryFile = next;
            sa.hasQuery  = true;
        }
        else if (lo == "-f" || lo == "-function") {
            if (i + 1 >= argc) { logErr("-F requires a symbol name"); return false; }
            ++i;
            std::string next(argv[i]);
            size_t a = next.find_first_not_of(" \t'\"");
            size_t b = next.find_last_not_of(" \t'\"");
            if (a != std::string::npos) next = next.substr(a, b - a + 1);
            if (next.empty()) { logErr("-F symbol is empty"); return false; }
            sa.filterFunction    = next;
            sa.hasFilterFunction = true;
        }
        else {
            std::string permSpec;
            bool isPerm = false;
            if (lo.size() >= 2 && lo[0] == '-')
                isPerm = parsePermSpec(lo.substr(1), permSpec);
            if (!isPerm) {
                logErr("Unknown flag '" + std::string(argv[i]) + "'. Try !ercplus -help.");
                return false;
            }
            sa.permFilters.push_back(permSpec);
        }
    }
    return true;
}

static SearchArgs parseArgv(int argc, char* argv[], int start) {
    SearchArgs sa;
    if (start >= argc) return sa;
    std::string pat;
    int i = start;
    for (; i < argc; ++i) {
        std::string tok(argv[i]);
        if (!tok.empty() && tok[0] == '-') break;
        if (!pat.empty()) pat += ' ';
        pat += tok;
    }
    sa.pattern = pat;
    if (!parseFlags(sa, argc, argv, i)) return sa;
    if (sa.pattern.empty() && !sa.hasQuery && !sa.hasFilterFunction) {
        logErr("No pattern specified and no -Query/-F provided.");
        return sa;
    }
    sa.valid = true;
    return sa;
}

// ═══════════════════════════════════════════════════════════════════════════
//  -ListModules
// ═══════════════════════════════════════════════════════════════════════════
static void doListModules(const SearchArgs& sa) {
    if (!g_Pid) { logErr("No process attached."); return; }

    std::regex regexFilter;
    bool useRegex = false;
    if (sa.hasFilterRegex) {
        try {
            regexFilter = std::regex(sa.filterRegex, std::regex::icase);
            useRegex = true;
        } catch (const std::regex_error& e) {
            logErr("Invalid regex '" + sa.filterRegex + "': " + e.what());
            return;
        }
    }

    auto mods = getLoadedModules();
    if (mods.empty()) {
        logErr("Could not enumerate modules. Is a process attached?");
        return;
    }

    outPrintf("[erc++] %-18s  %-10s  %-24s  %-5s  %-4s %-4s %-4s %-4s\n",
        "ADDRESS", "SIZE", "MODULE", "PERM", "ASLR", "SSEH", "DEP", "RBR");
    outPrintf("[erc++] "
        "--------------------------------------------------------------------\n");

    int shown = 0, filtered = 0;
    for (auto& mod : mods) {
        if (!sa.modules.empty()) {
            bool found = false;
            for (auto& wanted : sa.modules)
                if (matchModulePattern(mod, wanted)) { found = true; break; }
            if (!found) { ++filtered; continue; }
        }
        ModuleFlags flags = getModuleFlags(mod);
        if (sa.filterASLR    && flags.aslr)    { ++filtered; continue; }
        if (sa.filterSafeSEH && flags.safeseh) { ++filtered; continue; }
        if (sa.filterDEP     && flags.dep)     { ++filtered; continue; }
        if (sa.filterRebase  && flags.rebase)  { ++filtered; continue; }

        std::string perms = getPagePermissions(mod.base);
        if (!sa.permFilters.empty()) {
            bool match = false;
            for (auto& p : sa.permFilters)
                if (perms == p) { match = true; break; }
            if (!match) { ++filtered; continue; }
        }
        if (useRegex) {
            std::string hay = mod.name + " " + mod.path;
            if (!std::regex_search(hay, regexFilter)) { ++filtered; continue; }
        }

        char sizeBuf[32];
        sprintf_s(sizeBuf, "0x%08llX", (unsigned long long)mod.size);
        std::string nm = mod.name;
        if (nm.size() > 24) nm = nm.substr(0, 21) + "...";

        outPrintf("[erc++] %-18s  %-10s  %-24s  [%s]  %-4s %-4s %-4s %-4s\n",
            fmtAddr(mod.base).c_str(), sizeBuf, nm.c_str(), perms.c_str(),
            flags.aslr ? "yes" : "no",
            flags.safeseh ? "yes" : "no",
            flags.dep ? "yes" : "no",
            flags.rebase ? "yes" : "no");
        ++shown;
    }
    outPrintf("[erc++] "
        "--------------------------------------------------------------------\n");
    outPrintf("[erc++] %d module(s) shown  |  %d filtered out\n", shown, filtered);
}

// ═══════════════════════════════════════════════════════════════════════════
//  -Query
// ═══════════════════════════════════════════════════════════════════════════
static ULONG64 resolveSymbol(const std::string& expr) {
    ULONG64 val = Eval(expr.c_str());
    if (val == 0 && expr.find('!') == std::string::npos) {
        size_t dot = expr.rfind('.');
        if (dot != std::string::npos && dot + 1 < expr.size()) {
            std::string rest = toLower(expr.substr(dot + 1));
            if (rest != "dll" && rest != "exe" && rest != "sys" && rest != "ocx") {
                std::string alt = expr;
                alt[dot] = '!';
                val = Eval(alt.c_str());
            }
        }
    }
    return val;
}

static void doQuerySearch(const SearchArgs& sa) {
    if (!g_Pid) { logErr("No process attached."); return; }

    std::ifstream f(sa.queryFile);
    if (!f.is_open()) {
        logErr("Cannot open query file: " + sa.queryFile);
        return;
    }

    std::regex regexFilter;
    bool useRegex = false;
    if (sa.hasFilterRegex) {
        try {
            regexFilter = std::regex(sa.filterRegex, std::regex::icase);
            useRegex = true;
        } catch (const std::regex_error& e) {
            logErr("Invalid regex '" + sa.filterRegex + "': " + e.what());
            return;
        }
    }

    auto allMods = getLoadedModules();
    if (allMods.empty()) { logErr("Could not enumerate modules."); return; }

    std::vector<ModInfo> mods;
    for (auto& m : allMods) {
        if (!sa.modules.empty()) {
            bool found = false;
            for (auto& w : sa.modules)
                if (matchModulePattern(m, w)) { found = true; break; }
            if (!found) continue;
        }
        mods.push_back(m);
    }
    if (mods.empty()) { logErr("No modules match the -Modules filter."); return; }

    outPrintf("[erc++] Query search: %s\n", sa.queryFile.c_str());

    struct ModCache {
        ModInfo info;
        std::vector<uint8_t> buf;
        ULONG bytesRead = 0;
        bool active = true;
    };
    std::vector<ModCache> caches;
    caches.reserve(mods.size());

    for (auto& m : mods) {
        ModCache c;
        c.info = m;
        ModuleFlags flags = getModuleFlags(m);
        if (sa.filterASLR    && flags.aslr)    c.active = false;
        if (sa.filterSafeSEH && flags.safeseh) c.active = false;
        if (sa.filterDEP     && flags.dep)     c.active = false;
        if (sa.filterRebase  && flags.rebase)  c.active = false;
        if (c.active) {
            c.buf.resize((size_t)m.size);
            if (!ReadMem(m.base, c.buf.data(), (ULONG)m.size, &c.bytesRead)
                || c.bytesRead == 0)
                c.active = false;
        }
        caches.push_back(std::move(c));
    }

    std::string line;
    int total = 0, foundCount = 0, skippedCount = 0, invalidCount = 0;
    bool firstLine = true;

    while (std::getline(f, line)) {
        if (firstLine && line.size() >= 3 &&
            (unsigned char)line[0] == 0xEF &&
            (unsigned char)line[1] == 0xBB &&
            (unsigned char)line[2] == 0xBF)
            line = line.substr(3);
        firstLine = false;

        size_t a = line.find_first_not_of(" \t\r\n");
        size_t b = line.find_last_not_of(" \t\r\n");
        if (a == std::string::npos) continue;
        line = line.substr(a, b - a + 1);
        if (line.empty() || line[0] == '#') continue;

        ++total;

        if (useRegex && !std::regex_search(line, regexFilter)) {
            ++skippedCount; continue;
        }

        if (sa.hasFilterFunction) {
            ULONG64 fn = resolveSymbol(sa.filterFunction);
            if (fn == 0) {
                outPrintf("[erc++] \"%s\": -F cannot resolve '%s'\n",
                          line.c_str(), sa.filterFunction.c_str());
                ++invalidCount; continue;
            }
            std::ostringstream oss;
            for (int k = (int)ptrSize() - 1; k >= 0; --k) {
                char bb[4];
                sprintf_s(bb, "%02X ", (uint8_t)((fn >> (8 * k)) & 0xFF));
                oss << bb;
            }
            line = oss.str();
        }

        std::vector<PatternByte> pat;
        std::vector<GadgetPart>  gadgetParts;
        if (!resolvePattern(line, pat, gadgetParts) ||
            (pat.empty() && gadgetParts.empty())) {
            outPrintf("[erc++] \"%s\": INVALID PATTERN\n", line.c_str());
            ++invalidCount; continue;
        }

        const bool zydisMode = pat.empty() && !gadgetParts.empty();
        duint foundAddr = 0;
        std::string foundMod, foundPerms;

        for (auto& c : caches) {
            if (!c.active) continue;
            if (zydisMode) {
                bool hit = false;
                duint addr = zydisSearchFirstHit(
                    c.buf.data(), c.bytesRead, c.info.base,
                    gadgetParts, sa.badChars, sa.badCharsAddrOnly,
                    sa.permFilters, foundPerms, hit);
                if (hit) { foundAddr = addr; foundMod = c.info.name; }
            } else {
                auto hits = searchInBuffer(c.buf.data(), c.bytesRead,
                                           c.info.base, pat);
                for (duint addr : hits) {
                    size_t matchLen = pat.size();
                    if (!sa.badChars.empty()) {
                        size_t off = (size_t)(addr - c.info.base);
                        if (off + matchLen > c.bytesRead) continue;
                        if (!sa.badCharsAddrOnly &&
                            containsBadChars(c.buf.data() + off, matchLen, sa.badChars))
                            continue;
                        if (addrContainsBadChars(addr, sa.badChars)) continue;
                    }
                    std::string perms = getPagePermissions(addr);
                    if (!sa.permFilters.empty()) {
                        bool ok = false;
                        for (auto& p : sa.permFilters)
                            if (perms == p) { ok = true; break; }
                        if (!ok) continue;
                    }
                    foundAddr = addr;
                    foundMod = c.info.name;
                    foundPerms = perms;
                    break;
                }
            }
            if (foundAddr) break;
        }

        if (foundAddr) {
            outPrintf("[erc++] \"%s\": %s  [%s %s]\n",
                      line.c_str(), fmtAddr(foundAddr).c_str(),
                      foundMod.c_str(), foundPerms.c_str());
            ++foundCount;
        } else {
            outPrintf("[erc++] \"%s\": NOT FOUND\n", line.c_str());
        }
    }

    outPrintf("[erc++] --------------------------------\n");
    outPrintf("[erc++] Query done: %d line(s), %d found, %d not-found, "
              "%d invalid, %d skipped by regex\n",
              total, foundCount,
              total - foundCount - invalidCount - skippedCount,
              invalidCount, skippedCount);
}

// ═══════════════════════════════════════════════════════════════════════════
//  -SearchMemory / -SearchModules
// ═══════════════════════════════════════════════════════════════════════════
static void doSearch(const SearchArgs& sa, bool modulesOnly) {
    (void)modulesOnly;
    if (!g_Pid) { logErr("No process attached."); return; }

    std::vector<PatternByte> pat;
    std::vector<GadgetPart>  gadgetParts;

    std::regex regexFilter;
    bool useRegex = false;
    if (sa.hasFilterRegex) {
        try {
            regexFilter = std::regex(sa.filterRegex, std::regex::icase);
            useRegex = true;
        } catch (const std::regex_error& e) {
            logErr("Invalid regex '" + sa.filterRegex + "': " + e.what());
            return;
        }
    }

    if (sa.hasFilterFunction && sa.pattern.empty()) {
        ULONG64 fn = resolveSymbol(sa.filterFunction);
        if (fn == 0) {
            logErr("Cannot resolve symbol '" + sa.filterFunction + "'");
            return;
        }
        outPrintf("[erc++] -F '%s' -> 0x%llX\n",
                  sa.filterFunction.c_str(), (unsigned long long)fn);
        int n = ptrSize();
        for (int k = 0; k < n; ++k) {
            uint8_t b = (uint8_t)((fn >> (8 * k)) & 0xFF);
            pat.push_back({b, false, false, 0x00, 0xFF});
        }
    }
    else if (!sa.pattern.empty()) {
        if (!resolvePattern(sa.pattern, pat, gadgetParts)) return;
    }
    else {
        logErr("No pattern and no -F symbol provided.");
        return;
    }

    const bool zydisMode = pat.empty() && !gadgetParts.empty();
    if (pat.empty() && gadgetParts.empty()) {
        logErr("Pattern resolved to nothing."); return;
    }

    if (zydisMode) {
        outPrintf("[erc++] Searching for: %s [Zydis scan, %llu insn]\n",
                  sa.pattern.c_str(), (unsigned long long)gadgetParts.size());
    } else {
        std::string patHex;
        for (auto& pb : pat) {
            if (pb.wildcard) patHex += "?? ";
            else { char b[4]; sprintf_s(b, "%02X ", pb.value); patHex += b; }
        }
        outPrintf("[erc++] Searching for: %s [%s]\n",
                  sa.pattern.c_str(), patHex.c_str());
    }

    auto mods = getLoadedModules();
    if (mods.empty()) { logErr("Could not enumerate modules."); return; }

    int totalHits = 0, skipped = 0;

    for (auto& mod : mods) {
        if (!sa.modules.empty()) {
            bool found = false;
            for (auto& wantedMod : sa.modules)
                if (matchModulePattern(mod, wantedMod)) { found = true; break; }
            if (!found) continue;
        }
        ModuleFlags flags = getModuleFlags(mod);
        if (sa.filterASLR    && flags.aslr)    { ++skipped; continue; }
        if (sa.filterSafeSEH && flags.safeseh) { ++skipped; continue; }
        if (sa.filterDEP     && flags.dep)     { ++skipped; continue; }
        if (sa.filterRebase  && flags.rebase)  { ++skipped; continue; }

        std::vector<uint8_t> buf((size_t)mod.size);
        ULONG bytesRead = 0;
        if (!ReadMem(mod.base, buf.data(), (ULONG)mod.size, &bytesRead)
            || bytesRead == 0)
            continue;

        std::vector<ZydisHit> candidates;
        if (zydisMode) {
            candidates = zydisSearchHits(
                buf.data(), bytesRead, mod.base,
                gadgetParts, sa.badChars, sa.badCharsAddrOnly, sa.permFilters);
        } else {
            auto hits = searchInBuffer(buf.data(), bytesRead, mod.base, pat);
            for (duint addr : hits) {
                size_t matchLen = pat.size();
                if (!sa.badChars.empty()) {
                    size_t off = (size_t)(addr - mod.base);
                    if (off + matchLen > bytesRead) continue;
                    if (!sa.badCharsAddrOnly &&
                        containsBadChars(buf.data() + off, matchLen, sa.badChars))
                        continue;
                    if (addrContainsBadChars(addr, sa.badChars)) continue;
                }
                std::string perms = getPagePermissions(addr);
                if (!sa.permFilters.empty()) {
                    bool ok = false;
                    for (auto& p : sa.permFilters)
                        if (perms == p) { ok = true; break; }
                    if (!ok) continue;
                }
                candidates.push_back({ addr, perms });
            }
        }

        struct FinalHit { duint addr; std::string perms; };
        std::vector<FinalHit> finalHits;
        for (auto& h : candidates) {
            if (useRegex) {
                size_t insnCount = gadgetParts.empty() ? 1 : gadgetParts.size();
                std::string disasm = disassembleAt(h.addr, insnCount);
                std::string formatted =
                    std::string("[erc++]    ") + fmtAddr(h.addr) +
                    "  " + mod.name + "  [" + h.perms + "]";
                std::string haystack = mod.name + ": " + disasm + " | " + formatted;
                if (!std::regex_search(haystack, regexFilter)) continue;
            }
            finalHits.push_back({ h.addr, h.perms });
        }

        if (!finalHits.empty()) {
            outPrintf("[erc++] -- %s --\n", mod.name.c_str());
            outPrintf("[erc++]    ASLR:%-4s SafeSEH:%-4s DEP:%-4s Rebase:%-4s\n",
                flags.aslr ? "yes" : "no",
                flags.safeseh ? "yes" : "no",
                flags.dep ? "yes" : "no",
                flags.rebase ? "yes" : "no");
            for (auto& h : finalHits) {
                outPrintf("[erc++]    %s  %s  [%s]\n",
                    fmtAddr(h.addr).c_str(), mod.name.c_str(), h.perms.c_str());
                ++totalHits;
            }
        }
    }

    outPrintf("[erc++] --------------------------------\n");
    outPrintf("[erc++] Found %d result(s)  |  %d module(s) skipped by filters\n",
              totalHits, skipped);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Command dispatcher
// ═══════════════════════════════════════════════════════════════════════════
static void dispatchCommand(const std::vector<std::string>& tokens) {
    if (tokens.empty()) { printHelp(); return; }
    std::string subcmd = toLower(tokens[0]);

    if (subcmd == "-help" || subcmd == "--help" || subcmd == "help") {
        printHelp(); return;
    }

    if (subcmd == "-searchmemory" || subcmd == "-searchmodules") {
        bool modulesOnly = (subcmd == "-searchmodules");
        std::vector<const char*> targv;
        for (size_t i = 1; i < tokens.size(); ++i)
            targv.push_back(tokens[i].c_str());
        SearchArgs sa = parseArgv((int)targv.size(), (char**)targv.data(), 0);
        if (!sa.valid) return;
        if (sa.hasQuery) {
            if (modulesOnly && sa.modules.empty()) {
                logErr("-SearchModules -Query requires -Modules \"...\"");
                return;
            }
            doQuerySearch(sa);
            return;
        }
        if (sa.pattern.empty() && !sa.hasFilterFunction) {
            logErr("No pattern specified."); return;
        }
        if (modulesOnly && sa.modules.empty()) {
            logErr("-SearchModules requires -Modules \"mod1.dll,mod2.dll,...\"");
            return;
        }
        doSearch(sa, modulesOnly);
        return;
    }

    if (subcmd == "-query" || subcmd == "--query") {
        SearchArgs sa;
        std::vector<const char*> targv;
        targv.push_back("-Query");
        for (size_t i = 1; i < tokens.size(); ++i)
            targv.push_back(tokens[i].c_str());
        if (!parseFlags(sa, (int)targv.size(), (char**)targv.data(), 0)) return;
        if (!sa.hasQuery || sa.queryFile.empty()) {
            logErr("-Query requires a file path"); return;
        }
        doQuerySearch(sa);
        return;
    }

    if (subcmd == "-listmodules" || subcmd == "--listmodules") {
        SearchArgs sa;
        std::vector<const char*> targv;
        for (size_t i = 1; i < tokens.size(); ++i)
            targv.push_back(tokens[i].c_str());
        if (!parseFlags(sa, (int)targv.size(), (char**)targv.data(), 0)) return;
        doListModules(sa);
        return;
    }

    if (subcmd == "--pattern" || subcmd == "-pattern") {
        if (tokens.size() < 2) {
            logErr("Uso: !ercplus --Pattern, c, <tamano>  |  "
                   "!ercplus --Pattern, o, <hex>");
            return;
        }
        doPatternCommand(std::vector<std::string>(tokens.begin() + 1, tokens.end()));
        return;
    }

    if (subcmd == "-analyze" || subcmd == "--analyze") {
        std::vector<uint8_t> badChars = { 0x00, 0x0A, 0x0D, 0x1A };
        for (size_t k = 1; k < tokens.size(); ++k) {
            std::string lo = toLower(tokens[k]);
            if (lo == "-b" || lo == "-badchars") {
                if (k + 1 < tokens.size()) {
                    std::string next = tokens[k + 1];
                    size_t a = next.find_first_not_of(" \t'\"");
                    size_t b = next.find_last_not_of(" \t'\"");
                    if (a != std::string::npos) next = next.substr(a, b - a + 1);
                    if (!next.empty() && next[0] != '-') {
                        ++k;
                        std::vector<uint8_t> custom;
                        if (hexToBytes(next, custom)) badChars = custom;
                    }
                }
            }
        }
        doAnalyze(badChars);
        return;
    }

    logErr("Unknown command '" + tokens[0] + "'. Try: !ercplus -help");
}

// ═══════════════════════════════════════════════════════════════════════════
//  WinDbg extension entry points
// ═══════════════════════════════════════════════════════════════════════════
extern "C" HRESULT CALLBACK DebugExtensionInitialize(PULONG Version, PULONG Flags) {
    *Version = DEBUG_EXTENSION_VERSION(1, 0);
    *Flags   = 0;

    if (FAILED(DebugCreate(__uuidof(IDebugClient), (PVOID*)&g_Client)))
        return E_FAIL;
    if (FAILED(g_Client->QueryInterface(__uuidof(IDebugControl), (PVOID*)&g_Control)))
        return E_FAIL;
    if (FAILED(g_Client->QueryInterface(__uuidof(IDebugSymbols), (PVOID*)&g_Symbols)))
        return E_FAIL;
    if (FAILED(g_Client->QueryInterface(__uuidof(IDebugSymbols3), (PVOID*)&g_Symbols3)))
        return E_FAIL;
    if (FAILED(g_Client->QueryInterface(__uuidof(IDebugSystemObjects), (PVOID*)&g_SysObj)))
        return E_FAIL;
    if (FAILED(g_Client->QueryInterface(__uuidof(IDebugDataSpaces), (PVOID*)&g_DataSpaces)))
        return E_FAIL;

    if (g_SysObj) {
        ULONG pid = 0;
        if (SUCCEEDED(g_SysObj->GetCurrentProcessSystemId(&pid)))
            g_Pid = pid;
    }
    initZydis();

    outPrintf("[erc++] loaded. Type '!ercplus -help' to get started.\n");
    return S_OK;
}

extern "C" VOID CALLBACK DebugExtensionUninitialize(VOID) {
    if (g_hProcess)   { CloseHandle(g_hProcess); g_hProcess = nullptr; }
    if (g_DataSpaces) { g_DataSpaces->Release(); g_DataSpaces = nullptr; }
    if (g_SysObj)     { g_SysObj->Release();     g_SysObj     = nullptr; }
    if (g_Symbols3)   { g_Symbols3->Release();   g_Symbols3   = nullptr; }
    if (g_Symbols)    { g_Symbols->Release();    g_Symbols    = nullptr; }
    if (g_Control)    { g_Control->Release();    g_Control    = nullptr; }
    if (g_Client)     { g_Client->Release();     g_Client     = nullptr; }
}

extern "C" VOID CALLBACK DebugExtensionNotify(ULONG Reason, ULONG64 Argument) {
    (void)Argument;
    switch (Reason) {
    case DEBUG_NOTIFY_SESSION_ACTIVE:
    case DEBUG_NOTIFY_SESSION_ACCESSIBLE: {
        ULONG pid = 0;
        if (g_SysObj && SUCCEEDED(g_SysObj->GetCurrentProcessSystemId(&pid)))
            g_Pid = pid;
        if (g_hProcess) { CloseHandle(g_hProcess); g_hProcess = nullptr; }
        break;
    }
    case DEBUG_NOTIFY_SESSION_INACTIVE:
    case DEBUG_NOTIFY_SESSION_INACCESSIBLE:
        g_Pid = 0;
        if (g_hProcess) { CloseHandle(g_hProcess); g_hProcess = nullptr; }
        break;
    }
}

extern "C" HRESULT CALLBACK ercplus(PDEBUG_CLIENT Client, PCSTR Args) {
    (void)Client;

    // Refresh PID (user might have attached after .load)
    ULONG pid = 0;
    if (g_SysObj && SUCCEEDED(g_SysObj->GetCurrentProcessSystemId(&pid)))
        g_Pid = pid;
    if (g_hProcess) { CloseHandle(g_hProcess); g_hProcess = nullptr; }

    if (!Args || !*Args) { printHelp(); return S_OK; }

    auto tokens = tokenizeArgs(Args);
    dispatchCommand(tokens);
    return S_OK;
}