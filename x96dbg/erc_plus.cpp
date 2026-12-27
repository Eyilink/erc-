/*
 * erc++ - x64dbg plugin
 * SearchMemory / SearchModules with ASLR, SafeSEH, DEP, Rebase filters
 *
 * Build (x64):
 *   cl /EHsc /W3 /O2 /LD /DWIN32 /D_WINDOWS /D_USRDLL /DUNICODE /D_UNICODE
 *      erc_plus.cpp /Fe:erc_plus.dp64 /link /DEF:erc_plus.def
 *      pluginsdk\x64dbg.lib pluginsdk\x64bridge.lib
 *
 * Build (x86):
 *   cl /EHsc /W3 /O2 /LD /DWIN32 /D_WINDOWS /D_USRDLL /DUNICODE /D_UNICODE
 *      erc_plus.cpp /Fe:erc_plus.dp32 /link /DEF:erc_plus.def
 *      pluginsdk\x32dbg.lib pluginsdk\x32bridge.lib
 */
#define ZYDIS_STATIC_BUILD
#include "pluginsdk/_plugins.h"
#include "pluginsdk/_scriptapi_module.h"
#include "pluginsdk/_scriptapi_memory.h"
#include "pluginsdk/_scriptapi_misc.h"
#include "pluginsdk/bridgemain.h"
#include <fstream>
#include "pluginsdk/_scriptapi_assembler.h"
#include <cstdio>
#include <cstdarg>
#include <windows.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <cctype>
#include <unordered_map>
#include <regex>


#include <Zydis/Zydis.h>

#pragma comment(lib, "psapi.lib")

// ─── plugin metadata ────────────────────────────────────────────────────────
#define PLUGIN_NAME    "erc++"
#define PLUGIN_VERSION 1
static int g_pluginHandle = 0;

// ─── Debug ──────────────────────────────────────────────────────────────
#define ERC_DEBUG 0   // 1 = logging a %TEMP%\erc_debug.log, 0 = off

// ─── helpers ────────────────────────────────────────────────────────────────
static std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}
static std::string toUpper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::toupper);
    return s;
}
static void log(const std::string& msg) {
    _plugin_logprintf("[erc++] %s\n", msg.c_str());
}
static void logOk(const std::string& msg) {
    _plugin_logprintf("[erc++] \033[92m%s\033[0m\n", msg.c_str());
}
static void logErr(const std::string& msg) {
    _plugin_logprintf("[erc++] \033[91mError: %s\033[0m\n", msg.c_str());
}

// ─── instruction → opcode map ────────────────────────────────────────────────
static const std::unordered_map<std::string, std::vector<uint8_t>> INSN_MAP = {
    {"jmp esp",  {0xFF, 0xE4}},
    {"jmp eax",  {0xFF, 0xE0}},
    {"jmp ebx",  {0xFF, 0xE3}},
    {"jmp ecx",  {0xFF, 0xE1}},
    {"jmp edx",  {0xFF, 0xE2}},
    {"jmp esi",  {0xFF, 0xE6}},
    {"jmp edi",  {0xFF, 0xE7}},
    {"jmp ebp",  {0xFF, 0xE5}},
    {"jmp rsp",  {0xFF, 0xE4}},
    {"jmp rax",  {0xFF, 0xE0}},
    {"jmp rbx",  {0xFF, 0xE3}},
    {"jmp rcx",  {0xFF, 0xE1}},
    {"jmp rdx",  {0xFF, 0xE2}},
    {"jmp rsi",  {0xFF, 0xE6}},
    {"jmp rdi",  {0xFF, 0xE7}},
    {"jmp rbp",  {0xFF, 0xE5}},
    {"call esp", {0xFF, 0xD4}},
    {"call eax", {0xFF, 0xD0}},
    {"call ebx", {0xFF, 0xD3}},
    {"call ecx", {0xFF, 0xD1}},
    {"call edx", {0xFF, 0xD2}},
    {"call esi", {0xFF, 0xD6}},
    {"call edi", {0xFF, 0xD7}},
    {"call rsp", {0xFF, 0xD4}},
    {"call rax", {0xFF, 0xD0}},
    {"push esp", {0x54}},
    {"push eax", {0x50}},
    {"pop eax",  {0x58}},
    {"pop ebx",  {0x5B}},
    {"pop ecx",  {0x59}},
    {"pop edx",  {0x5A}},
    {"pop esi",  {0x5E}},
    {"pop edi",  {0x5F}},
    {"pop ebp",  {0x5D}},
    {"ret",      {0xC3}},
    {"nop",      {0x90}},
};

// ─── cyclic pattern ──────────────────────────────────────────────────────────
static std::string g_lastPattern;
static int         g_lastPatternSize = 0;

static int g_zydisDbgCount = 0;

struct SearchArgs {
    std::string              pattern;
    bool                     filterASLR    = false;
    bool                     filterSafeSEH = false;
    bool                     filterDEP     = false;
    bool                     filterRebase  = false;
    std::vector<std::string> modules;
    std::vector<uint8_t>     badChars;     // ← nuevo
    bool                     valid         = false;
    std::vector<std::string> permFilters;   // ← nuevo: "R--", "RW-", etc.
    std::string              filterRegex;      // ← patrón raw
    bool                     hasFilterRegex = false;
    std::string              queryFile;
    bool                     hasQuery      = false;
    bool badCharsAddrOnly = false;   // -baddr
    std::string              filterFunction;
    bool                     hasFilterFunction = false;
};

// ─── get loaded modules ───────────────────────────────────────────────────────
struct ModInfo {
    duint       base;
    duint       size;
    std::string name;
    std::string path;
};


static ZydisDecoder    g_decoder;
static ZydisFormatter  g_formatter;
static bool            g_zydisReady = false;
// ─── Debug file logging ─────────────────────────────────────────────────────
#if ERC_DEBUG
static FILE* g_dbgFile  = nullptr;
static int   g_dbgCount = 0;
static const int kDbgMaxLines = 100000;  // tope de seguridad

static void dbgOpen() {
    if (g_dbgFile) return;
    char path[MAX_PATH];
    GetTempPathA(MAX_PATH, path);
    strcat_s(path, "erc_debug.log");
    fopen_s(&g_dbgFile, path, "w");        // trunca el fichero
    g_dbgCount = 0;
    if (g_dbgFile)
        fprintf(g_dbgFile, "# erc++ debug log (offset | part | raw | norm | pat)\n");
}

static void dbgClose() {
    if (!g_dbgFile) return;
    fprintf(g_dbgFile, "# total mismatches: %d\n", g_dbgCount);
    fclose(g_dbgFile);
    g_dbgFile = nullptr;
}

static void dbgLog(const char* fmt, ...) {
    if (!g_dbgFile) return;
    if (g_dbgCount >= kDbgMaxLines) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_dbgFile, fmt, ap);
    va_end(ap);
    ++g_dbgCount;
}
#else
static void dbgOpen()  {}
static void dbgClose() {}
static void dbgLog(const char*, ...) {}
#endif

static void initZydis() {
    if (g_zydisReady) return;
#ifdef _WIN64
    ZydisDecoderInit(&g_decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
#else
    ZydisDecoderInit(&g_decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
#endif
    ZydisFormatterInit(&g_formatter, ZYDIS_FORMATTER_STYLE_INTEL);

    // ★ Igualar el formato al de x64dbg: siempre mostrar "dword ptr"
    //   (sin esto, Zydis omite el size cuando es deducible del operando)
    ZydisFormatterSetProperty(&g_formatter,
        ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_TRUE);    // ✅ v4

    g_zydisReady = true;
}

static bool zydisDisasm(duint addr, const uint8_t* data, size_t dataLen,
                        std::string& outText, size_t& outLen)
{
    initZydis();

    ZydisDecodedInstruction insn;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

    // Zydis v4: ZydisDecoderDecodeFull NO tiene parámetro de flags
    // (ZydisDecodingFlags fue eliminado antes de 4.0)
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
            &g_decoder, data, dataLen,
            &insn, operands)))
        return false;

    char buffer[256];
    // Zydis v4: FormatInstruction requiere operandos y operand_count
    ZydisFormatterFormatInstruction(
        &g_formatter, &insn,
        operands, insn.operand_count_visible,
        buffer, sizeof(buffer), addr, nullptr);

    outText = buffer;
    outLen  = insn.length;
    return true;
}

// ─── format address ───────────────────────────────────────────────────────────
static std::string fmtAddr(duint addr) {
    std::ostringstream ss;
#ifdef _WIN64
    ss << "0x" << std::uppercase << std::hex << std::setw(16) << std::setfill('0') << addr;
#else
    ss << "0x" << std::uppercase << std::hex << std::setw(8)  << std::setfill('0') << addr;
#endif
    return ss.str();
}

// ─── Devuelve hasta 'maxInsns' instrucciones desde 'addr' como texto ────────
static std::string disassembleAt(duint addr, size_t maxInsns) {
    std::string out;
    duint cur = addr;
    for (size_t i = 0; i < maxInsns; ++i) {
        BASIC_INSTRUCTION_INFO info;
        memset(&info, 0, sizeof(info));
        DbgDisasmFastAt(cur, &info);
        if (info.size == 0) break;

        // trim por si x64dbg añade espacios
        std::string ins = info.instruction;
        size_t a = ins.find_first_not_of(" \t");
        size_t b = ins.find_last_not_of(" \t");
        if (a == std::string::npos) break;
        ins = ins.substr(a, b - a + 1);

        if (!out.empty()) out += "; ";
        out += ins;
        cur += info.size;
    }
    return out;
}

// ─── Obtener un registro vía DbgValFromString ───────────────────────────────
static duint getRegisterValue(const char* regName) {
    // DbgValFromString evalúa una expresión del depurador y devuelve duint.
    // Acepta nombres de registro en minúsculas ("eax", "esp", "eip", …)
    // y también los alias architecture-independent ("cax", "csp", "cip", …).
    return DbgValFromString(regName);
}

// ─── findOffsetOfDword (sin cambios) ────────────────────────────────────────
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

// ★ NUEVO: devuelve qué offset del PATRÓN corresponde a la memoria en 'addr'
// (no "dónde empieza el patrón en el buffer", sino "qué trozo del patrón hay aquí")
static int findPatternOffsetAt(duint addr, size_t probe = 16) {
    if (g_lastPattern.size() < probe) return -1;
    std::vector<uint8_t> buf(probe);
    SIZE_T got = 0;
    if (!ReadProcessMemory(DbgGetProcessHandle(), (LPCVOID)addr,
                           buf.data(), probe, &got) || got < probe)
        return -1;
    for (size_t off = 0; off + probe <= g_lastPattern.size(); ++off)
        if (memcmp(buf.data(), g_lastPattern.data() + off, probe) == 0)
            return (int)off;
    return -1;
}

// ★ REESCRITA: clasifica el crash
static void doAnalyze(const std::vector<uint8_t>& badChars) {
    if (g_lastPattern.empty()) {
        logErr("No hay patrón. Ejecuta 'erc++ --Pattern, c, <tamaño>' primero.");
        return;
    }

    _plugin_logprintf("[erc++] === Crash Analysis (patrón %zu bytes) ===\n",
                      g_lastPattern.size());

    // ── 1) Volcar registros con su rol en el patrón ─────────────────────────
    const char* regs[] = {"EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP","EIP"};
    struct RegInfo { const char* name; duint val; int inOffset; int toOffset; };
    std::vector<RegInfo> info;

    for (auto rn : regs) {
        RegInfo ri{ rn, getRegisterValue(rn), -1, -1 };
        ri.inOffset = findOffsetOfDword(ri.val);       // contiene patrón?
        if (ri.inOffset < 0 && ri.val != 0)
            ri.toOffset = findPatternOffsetAt(ri.val); // apunta al patrón?
        info.push_back(ri);

        if (ri.inOffset >= 0)
            _plugin_logprintf("[erc++]   %s = 0x%p  contains pattern @ offset %d\n",
                              rn, (void*)ri.val, ri.inOffset);
        else if (ri.toOffset >= 0)
            _plugin_logprintf("[erc++]   %s = 0x%p  points to pattern @ offset %d\n",
                              rn, (void*)ri.val, ri.toOffset);
        else
            _plugin_logprintf("[erc++]   %s = 0x%p\n", rn, (void*)ri.val);
    }

    // ── 2) Localizar EIP y ESP en la tabla ──────────────────────────────────
    RegInfo* eip = nullptr;
    RegInfo* esp = nullptr;
    for (auto& r : info) {
        if (strcmp(r.name, "EIP") == 0) eip = &r;
        if (strcmp(r.name, "ESP") == 0) esp = &r;
    }

    // ── 3) ★ CLASIFICACIÓN ──────────────────────────────────────────────────
    _plugin_logprintf("[erc++] \n");

    int  eipOff = eip ? eip->inOffset  : -1;   // EIP contiene patrón
    int  espOff = esp ? esp->toOffset  : -1;   // ESP apunta al patrón
    std::string explType;

    if (eipOff >= 0) {
        // ── Caso A: EIP está directamente sobrescrito con patrón ───────────
        if (espOff >= 0 && espOff == eipOff + 4) {
            // Caso A1: ESP apunta exactamente al byte justo después de EIP
            explType = "direct ret overwrite (stack pivot to ESP)";
            _plugin_logprintf("[erc++] type of exploit: %s (offset %d)\n",
                              explType.c_str(), eipOff);
            _plugin_logprintf("[erc++] ESP @ offset %d  ==  EIP_off + 4  → 'jmp esp' viable\n",
                              espOff);
        }
        else if (espOff >= 0) {
            // Caso A2: EIP sobrescrito, pero ESP apunta a otra zona del patrón
            explType = "direct ret overwrite (frame offset mismatch)";
            _plugin_logprintf("[erc++] type of exploit: %s (offset %d)\n",
                              explType.c_str(), eipOff);
            _plugin_logprintf("[erc++] ESP @ offset %d  !=  EIP_off + 4 (%d)\n",
                              espOff, eipOff + 4);
        }
        else {
            // Caso A3: EIP sobrescrito pero ESP no apunta al patrón
            explType = "direct ret overwrite (EIP only)";
            _plugin_logprintf("[erc++] type of exploit: %s (offset %d)\n",
                              explType.c_str(), eipOff);

            // Buscar pivots alternativos
            for (auto& r : info) {
                if (strcmp(r.name, "ESP") == 0) continue;
                if (r.toOffset >= 0) {
                    _plugin_logprintf("[erc++]   pivot candidate: %s @ offset %d\n",
                                      r.name, r.toOffset);
                }
            }
        }
    }
    else {
        // ── Caso B: EIP NO es patrón → posible SEH overwrite ───────────────
        // En SEH, tras la excepción, [ESP] = nSEH y [ESP+4] = SEH handler
        int nsehOff = esp ? findPatternOffsetAt(esp->val)     : -1;
        int sehOff  = esp ? findPatternOffsetAt(esp->val + 4) : -1;

        if (nsehOff >= 0 || sehOff >= 0) {
            explType = "SEH overwrite";
            _plugin_logprintf("[erc++] type of exploit: %s (nSEH off %d, SEH off %d)\n",
                              explType.c_str(), nsehOff, sehOff);
        } else {
            explType = "unknown (EIP not pattern, SEH not pattern)";
            _plugin_logprintf("[erc++] type of exploit: %s\n", explType.c_str());
        }
    }

    // ── 4) ★ Esqueleto Python, ahora con el offset correcto ─────────────────
    if (eipOff >= 0) {
        std::string badchars = "b'";
        if (badChars.empty()) badchars += "\\x00\\x0A\\x0D\\x1A";
        else for (uint8_t b : badChars) {
            char t[8]; sprintf_s(t, "\\x%02X", b); badchars += t;
        }
        badchars += "'";

        _plugin_logprintf("[erc++] \n");
        _plugin_logprintf("[erc++] Suggested Python exploit skeleton:\n");
        _plugin_logprintf("[erc++] -------------------------------------------------\n");
        _plugin_logprintf("[erc++] #!/usr/bin/env python3\n");
        _plugin_logprintf("[erc++] from struct import pack\n");
        _plugin_logprintf("[erc++] \n");
        _plugin_logprintf("[erc++] badchars = %s\n", badchars.c_str());
        _plugin_logprintf("[erc++] offset   = %d            # EIP offset\n", eipOff);
        _plugin_logprintf("[erc++] \n");
        _plugin_logprintf("[erc++] # Find a usable jump with:\n");
        _plugin_logprintf("[erc++] #   erc++ -SearchMemory, \"jmp esp\", -ASLR, -RX, -b\n");
        _plugin_logprintf("[erc++] jmp_esp  = 0xDEADBEEF  # ← replace\n");
        _plugin_logprintf("[erc++] \n");
        _plugin_logprintf("[erc++] shellcode = b\"\"       # ← your shellcode\n");
        _plugin_logprintf("[erc++] \n");
        _plugin_logprintf("[erc++] payload  = b'A' * offset\n");
        _plugin_logprintf("[erc++] payload += pack('<I', jmp_esp)\n");
        _plugin_logprintf("[erc++] payload += shellcode\n");
        _plugin_logprintf("[erc++] \n");
        _plugin_logprintf("[erc++] # send(payload) ...\n");
        _plugin_logprintf("[erc++] -------------------------------------------------\n");
    }

    _plugin_logprintf("[erc++] === End Analysis ===\n");
}

// ─── Parse permission spec "rw", "R-X", "x", etc. → "RW-", "R-X", "--X" ─────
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

// ─── Wildcard match (glob): soporta '*' y '?' ────────────────────────────────
// '*' = cero o más caracteres
// '?' = exactamente un carácter
// Ambos argumentos deben venir ya en lowercase.
static bool wildcardMatch(const char* pat, const char* str) {
    const char* star   = nullptr;   // último '*' visto en el patrón
    const char* mark   = nullptr;   // posición en 'str' cuando vimos ese '*'
    while (*str) {
        if (*pat == '?' || *pat == *str) {
            ++pat; ++str;
        } else if (*pat == '*') {
            star = pat++;
            mark = str;
        } else if (star) {
            pat = star + 1;
            str = ++mark;
        } else {
            return false;
        }
    }
    while (*pat == '*') ++pat;
    return *pat == '\0';
}


// ─── ¿el módulo matchea con un patrón de -Modules? ───────────────────────────
static bool matchModulePattern(const ModInfo& mod, const std::string& pattern) {
    bool hasWild = pattern.find('*') != std::string::npos ||
                   pattern.find('?') != std::string::npos;

    if (hasWild) {
        // Wildcard contra el nombre (lowercased) …
        if (wildcardMatch(pattern.c_str(), mod.name.c_str())) return true;
        // … y también contra la ruta completa (lowercased on-the-fly)
        std::string pathLo = toLower(mod.path);
        return wildcardMatch(pattern.c_str(), pathLo.c_str());
    }

    // Sin wildcards: comportamiento original
    if (mod.name == pattern) return true;
    std::string pathLo = toLower(mod.path);
    return pathLo.find(pattern) != std::string::npos;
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

static void doPatternCommand(const std::vector<std::string>& tokens) {
    std::string mode = toLower(tokens[0]);

    if (mode == "c") {
        if (tokens.size() < 2) {
            logErr("Uso: erc++ --Pattern, c, <tamaño>");
            return;
        }
        int size = 0;
        try { size = std::stoi(tokens[1]); } catch (...) {
            logErr("Tamaño inválido.");
            return;
        }
        if (size <= 0 || size > 1000000) {
            logErr("Tamaño fuera de rango (1..1000000).");
            return;
        }

        std::string pattern = generatePattern(size);
        g_lastPattern     = pattern;
        g_lastPatternSize = size;

        _plugin_logprintf("[erc++] Pattern creado (%d bytes):\n", size);
        _plugin_logprintf("[erc++] ASCII:\n%s\n", pattern.c_str());

        std::string hexOut;
        hexOut.reserve(pattern.size() * 4);
        for (unsigned char c : pattern) {
            char buf[8];
            sprintf_s(buf, "\\x%02X", c);
            hexOut += buf;
        }
        _plugin_logprintf("[erc++] HEX:\n%s\n", hexOut.c_str());
        logOk("Pattern almacenado. Usa 'erc++ --Pattern, o, 0xXXXXXXXX' para buscar offset.");
        return;
    }

    if (mode == "o") {
        if (tokens.size() < 2) {
            logErr("Uso: erc++ --Pattern, o, <0xVALOR | CADENA_ASCII>");
            return;
        }
        if (g_lastPattern.empty()) {
            logErr("No hay patrón en memoria. Ejecuta primero 'erc++ --Pattern, c, <tamaño>'.");
            return;
        }

        std::string needle, display;
        if (!resolveOffsetValue(tokens[1], g_lastPattern, needle, display)) {
            logErr("Valor inválido: " + tokens[1]);
            return;
        }

        size_t pos = g_lastPattern.find(needle);
        if (pos == std::string::npos) {
            logErr("Offset no encontrado para " + tokens[1] +
                   " (interpretado como: " + display + ")");
            return;
        }

        _plugin_logprintf("[erc++] Valor: %s\n", tokens[1].c_str());
        _plugin_logprintf("[erc++] Interpretado: %s\n", display.c_str());
        _plugin_logprintf("[erc++] Offset en posición: %zu (0x%zX)\n", pos, pos);
        return;
    }

    logErr("Subcomando desconocido '" + tokens[0] + "'. Usa 'c' o 'o'.");
}

// ─── hex string → bytes ──────────────────────────────────────────────────────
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

// ─── page permissions ────────────────────────────────────────────────────────
static std::string getPagePermissions(duint address) {
    HANDLE hProcess = DbgGetProcessHandle();
    if (!hProcess) return "???";

    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQueryEx(hProcess, (LPCVOID)address, &mbi, sizeof(mbi)) == 0)
        return "???";
    if (mbi.State != MEM_COMMIT)
        return "---";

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

// ─── wildcard-aware pattern byte ─────────────────────────────────────────────
struct PatternByte {
    uint8_t value    = 0;
    bool    wildcard = false;
    bool    hasRange = false;
    uint8_t rangeMin = 0x00;
    uint8_t rangeMax = 0xFF;
};

// ─── gadget part ─────────────────────────────────────────────────────────────
enum class MatchType {
    Exact,       // "ret", "jmp esp"       → instrucción completa exacta
    MnemOnly,    // "pop ?", "add ?"       → mnemónico base, cualquier operando
    MnemWithOps, // "add eax, ?"           → mnemónico + destino fijo, src wildcard
    AnyInsn,     // "?"   ← nuevo
};

struct GadgetPart {
    MatchType   type;
    std::string mnemonic;  // mnemónico base lowercase
    std::string fixedOps;  // para MnemWithOps: parte fija de operandos ("eax")
};

// ─── parser de una parte del gadget ──────────────────────────────────────────
static GadgetPart parseGadgetPart(const std::string& partLo) {
    GadgetPart gp{};

  // "?" o "??" → cualquier instrucción
    if (partLo == "?" || partLo == "??") {
        gp.type     = MatchType::AnyInsn;
        gp.mnemonic = "";
        gp.fixedOps = "";
        return gp;
    }

    // "add eax, ?" → MnemWithOps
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

    // "pop ?", "add ?" → MnemOnly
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

    // instrucción exacta: "ret", "nop", "jmp esp"
    gp.type     = MatchType::Exact;
    gp.mnemonic = partLo;
    gp.fixedOps = "";
    return gp;
}

// ─── Normaliza texto de instrucción para comparación ────────────────────────
// - lowercases
// - quita prefijos de segmento redundantes (ds:, cs:, es:, ss:, fs:, gs:)
// - elimina TODOS los espacios alrededor de comas (", " == ",")
// - colapsa espacios múltiples, trimea
static std::string normalizeInsn(const std::string& insn) {
    std::string s = toLower(insn);

    // 1) Quitar prefijos de segmento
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

    // 2) Colapsar espacios Y eliminar los que rodean comas
    std::string clean;
    bool prevSpace = false;
    for (size_t k = 0; k < out.size(); ++k) {
        char c = out[k];
        if (c == ' ' || c == '\t') {
            // ¿espacio antes de coma? → saltar
            size_t j = k + 1;
            while (j < out.size() && (out[j] == ' ' || out[j] == '\t')) ++j;
            if (j < out.size() && out[j] == ',') continue;

            // ¿espacio justo después de coma? → saltar
            if (!clean.empty() && clean.back() == ',') continue;

            if (!prevSpace) { clean += ' '; prevSpace = true; }
        } else {
            clean += c;
            prevSpace = false;
        }
    }

    // Convertir 0xN (N = 0-9) a N; 0xa-0xf se quedan como hex
    std::string n;
    n.reserve(clean.size());
    for (size_t i = 0; i < clean.size(); ++i) {
        if (clean[i] == '0' && i + 2 < clean.size() &&
            (clean[i+1] == 'x' || clean[i+1] == 'X') &&
            isxdigit((unsigned char)clean[i+2]) &&
            (i + 3 >= clean.size() || !isxdigit((unsigned char)clean[i+3]))) {
            char d = (char)tolower((unsigned char)clean[i+2]);
            if (d >= '0' && d <= '9') { n += d; i += 2; continue; }
        }
        n += clean[i];
    }
    clean = n;

    // 3) Normalizar hexadecimales pequeños a decimal, igual que hace x32dbg
    //    0x00 → 0   0x01 → 1   ...   0x09 → 9
    //    0x0A → 0x0A (sigue hex, ambiguo)   0x10 → 0x10   0x100 → 0x100
    {
        std::string n;
        n.reserve(clean.size());
        size_t i = 0;
        while (i < clean.size()) {
            if (i + 2 < clean.size() &&
                clean[i] == '0' &&
                (clean[i+1] == 'x' || clean[i+1] == 'X')) {
                // Encontrar el final de los dígitos hex
                size_t j = i + 2;
                while (j < clean.size() && isxdigit((unsigned char)clean[j])) ++j;
                std::string hex = clean.substr(i + 2, j - i - 2);
                if (!hex.empty() && hex.size() <= 2) {
                    unsigned long val = strtoul(hex.c_str(), nullptr, 16);
                    if (val < 10) {
                        // 0x00..0x09 → dígito decimal 0..9
                        char buf[8];
                        sprintf_s(buf, "%lu", val);
                        n += buf;
                        i = j;
                        continue;
                    }
                }
                // Cualquier otro valor: dejarlo tal cual (0x0A, 0x10, 0x100, ...)
                n += clean.substr(i, j - i);
                i = j;
                continue;
            }
            n += clean[i];
            ++i;
        }
        clean = std::move(n);
    }

    // 4) Trim
    size_t a = clean.find_first_not_of(' ');
    size_t b = clean.find_last_not_of(' ');
    if (a == std::string::npos) return "";
    return clean.substr(a, b - a + 1);
}

// ─── split instrucción en base + operandos ───────────────────────────────────
static void splitInstruction(const std::string& insn,
                             std::string& base,
                             std::string& ops)
{
    size_t sp = insn.find(' ');
    if (sp == std::string::npos) {
        base = insn;
        ops  = "";
    } else {
        base = insn.substr(0, sp);
        ops  = insn.substr(sp + 1);
        size_t a = ops.find_first_not_of(" \t");
        size_t b = ops.find_last_not_of(" \t");
        ops = (a != std::string::npos) ? ops.substr(a, b - a + 1) : "";
    }
}

// ─── validación de gadget instrucción por instrucción ────────────────────────
// Desensambla EXACTAMENTE parts.size() instrucciones desde address.
// Cada una debe coincidir con su GadgetPart. Ni una instrucción extra.
static bool validateGadget(duint address, const std::vector<GadgetPart>& parts, size_t* outLen = nullptr) {
    duint cursor = address;

    for (size_t i = 0; i < parts.size(); ++i) {
        const GadgetPart& gp = parts[i];

        BASIC_INSTRUCTION_INFO info;
        memset(&info, 0, sizeof(info));

	DbgDisasmFastAt(cursor, &info);
        if (info.size == 0)
            return false;

        // Mnemónico real, lowercase y trimmed
        std::string actual = toLower(std::string(info.instruction));
        size_t a = actual.find_first_not_of(" \t");
        size_t b = actual.find_last_not_of(" \t");
        if (a == std::string::npos) return false;
        actual = actual.substr(a, b - a + 1);

        std::string actualBase, actualOps;
        splitInstruction(actual, actualBase, actualOps);

        switch (gp.type) {

        case MatchType::Exact:
            if (normalizeInsn(actual) != normalizeInsn(gp.mnemonic))
                return false;
            break;

        case MatchType::MnemOnly:
            if (normalizeInsn(actualBase) != normalizeInsn(gp.mnemonic))
                return false;
            break;

        case MatchType::MnemWithOps:
            if (normalizeInsn(actualBase) != normalizeInsn(gp.mnemonic))
                return false;
            {
                std::string expectedPrefix = normalizeInsn(gp.fixedOps) + ",";
                std::string actualOpsNorm  = normalizeInsn(actualOps);
                if (actualOpsNorm.size() < expectedPrefix.size())
                    return false;
                if (actualOpsNorm.substr(0, expectedPrefix.size()) != expectedPrefix)
                    return false;
            }
            break;

        case MatchType::AnyInsn:
            // acepta cualquier instrucción, sea cual sea su mnemónico y tamaño
            break;
        }

        // Avanza por el tamaño REAL de la instrucción
        cursor += info.size;
    }

    if (outLen) *outLen = (size_t)(cursor - address); 
    return true;
}

// ─── resolve pattern ─────────────────────────────────────────────────────────
// Contrato:
//   • Hex (FF E4 | FF ?? C3 | FFE4)      → llena `out`,            deja `gadgetParts` vacío
//   • Mnemónico simple en INSN_MAP       → llena `out`,            deja `gadgetParts` vacío
//   • Gadget multi-instrucción           → deja `out` VACÍO,       llena `gadgetParts`
//   • Instrucción única NO en INSN_MAP   → deja `out` VACÍO,       llena `gadgetParts` (1 parte)
// El caller DEBE distinguir out.empty() para elegir byte-scan vs Zydis scan.
static bool resolvePattern(const std::string& raw,
                           std::vector<PatternByte>& out,
                           std::vector<GadgetPart>& gadgetParts)
{
    out.clear();
    gadgetParts.clear();

    std::string lo = toLower(raw);

    // ';' siempre separa. '+' separa solo FUERA de corchetes,
    // para no romper [ebp+5], [esp+8], [eax+ecx*4+0x10], etc.
    std::string s;
    s.reserve(raw.size());
    int depth = 0;
    for (char c : raw) {
        if (c == '[') ++depth;
        else if (c == ']' && depth > 0) --depth;

        if (c == '+' && depth == 0) s += ';';
        else                        s += c;
    }

    auto pushExact = [&](uint8_t b) {
        out.push_back({b, false, false, 0x00, 0xFF});
    };
    auto pushWildAny = [&]() {
        out.push_back({0x00, true, false, 0x00, 0xFF});
    };
    // pushWildRange ELIMINADO: solo lo usaba "pop ?" al emitir bytes.

    // ── Gadget multi-instrucción ─────────────────────────────────────────────
    // Solo parseamos las partes; NO emitimos bytes.
    // El caller detectará out.empty() && !gadgetParts.empty() → Zydis scan.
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
            logErr("Empty gadget '" + raw + "'.");
            return false;
        }
        if (parts[0].type == MatchType::AnyInsn) {
            logErr("Gadget cannot start with '?': a concrete anchor is required.");
            return false;
        }

        gadgetParts = std::move(parts);
        return true;   // out queda vacío intencionadamente
    }

    // ── Mnemónico simple conocido → byte-scan ────────────────────────────────
    {
        auto it = INSN_MAP.find(lo);
        if (it != INSN_MAP.end()) {
            for (uint8_t b : it->second) pushExact(b);
            return true;
        }
    }

    // ── Hex con wildcards (tokens separados por espacios) ────────────────────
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
            } else {
                valid = false; break;
            }
        }

        if (looksHex && valid && !out.empty()) {
            return true;
        }
        out.clear();
    }

    // ── Hex sin espacios ─────────────────────────────────────────────────────
    {
        std::vector<uint8_t> raw8;
        if (hexToBytes(raw, raw8)) {
            for (uint8_t b : raw8) pushExact(b);
            return true;
        }
    }

    // ── Fallback: instrucción única no listada → 1-part gadget (Zydis) ───────
    // Cubre: "inc ecx", "fpatan", "mov eax, dword ptr [eax]", "ret 10", etc.
    // Zydis decidirá si es válido; nosotros confiamos en él.
    {
        GadgetPart gp = parseGadgetPart(lo);
        if (gp.type != MatchType::AnyInsn && !gp.mnemonic.empty()) {
            gadgetParts.push_back(gp);
            return true;   // out vacío → Zydis scan
        }
    }

    logErr("Unknown pattern '" + raw + "'. "
           "Use hex (FF E4 | FF ?? C3), a mnemonic (jmp esp), "
           "or a gadget (pop ?; pop ?; ret).");
    return false;
}

// ─── PE flags ────────────────────────────────────────────────────────────────
struct ModuleFlags {
    bool aslr    = false;
    bool safeseh = false;
    bool dep     = false;
    bool rebase  = false;
};

#define DLLCHAR_DYNAMIC_BASE 0x0040
#define DLLCHAR_NX_COMPAT    0x0100

static ModuleFlags getModuleFlags(const std::string& modPath) {
    ModuleFlags f;
    HMODULE hMod = LoadLibraryExA(modPath.c_str(), NULL,
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!hMod) return f;

    auto base = reinterpret_cast<BYTE*>((ULONG_PTR)hMod & ~(ULONG_PTR)3);

    __try {
        auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) { FreeLibrary(hMod); return f; }
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) { FreeLibrary(hMod); return f; }

        WORD ch   = nt->OptionalHeader.DllCharacteristics;
        f.aslr    = (ch & DLLCHAR_DYNAMIC_BASE) != 0;
        f.dep     = (ch & DLLCHAR_NX_COMPAT)    != 0;
        f.rebase  = f.aslr;

        if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
            auto& lcDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
            if (lcDir.VirtualAddress && lcDir.Size) {
#ifdef _WIN64
                auto lc = reinterpret_cast<IMAGE_LOAD_CONFIG_DIRECTORY64*>(
                    base + lcDir.VirtualAddress);
                f.safeseh = (lc->SEHandlerCount > 0);
#else
                auto lc = reinterpret_cast<IMAGE_LOAD_CONFIG_DIRECTORY32*>(
                    base + lcDir.VirtualAddress);
                f.safeseh = (lc->SEHandlerCount > 0);
#endif
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}

    FreeLibrary(hMod);
    return f;
}

// ─── Badchars detection ───────────────────────────────────────────────────
static bool containsBadChars(const uint8_t* buf, size_t len,
                             const std::vector<uint8_t>& bad)
{
    if (bad.empty()) return false;
    for (size_t i = 0; i < len; ++i)
        if (std::find(bad.begin(), bad.end(), buf[i]) != bad.end())
            return true;
    return false;
}

// ─── Address badchars check (arch-aware) ────────────────────────────────────
// Comprueba los bytes little-endian de 'addr' que acaban en el payload al
// escribir la dirección de retorno:
//   .dp32 (x86): sizeof(duint)=4  →  pack('<I', addr)
//   .dp64 (x64): sizeof(duint)=8  →  pack('<Q', addr)
// El tamaño se fija al compilar: no hay flag, no hay configuración.
static bool addrContainsBadChars(duint addr, const std::vector<uint8_t>& bad) {
    if (bad.empty()) return false;

    const size_t n = sizeof(duint);
    uint8_t bytes[sizeof(duint)] = {0};
    for (size_t k = 0; k < n; ++k)
        bytes[k] = (uint8_t)((addr >> (8 * k)) & 0xFF);

    return containsBadChars(bytes, n, bad);
}

// ─── search bytes in buffer ───────────────────────────────────────────────────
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
                    match = false;
                    break;
                }
            } else {
                if (b != pb.value) {
                    match = false;
                    break;
                }
            }
        }
        if (match)
            hits.push_back(baseAddr + (duint)i);
    }
    return hits;
}

// ─── Zydis helpers: matchesGadgetPart + zydisSearchHits ──────────────────────

// Compara el texto normalizado de una instrucción con un GadgetPart.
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

// Hit de la búsqueda Zydis: dirección + permisos de página.
struct ZydisHit {
    duint       addr;
    std::string perms;
};

// Escanea el buffer byte-a-byte desensamblando con Zydis hasta 'maxHits' coincidencias.
// Aplica los filtros de badchars y permisos.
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
        duint  addr  = baseAddr + (duint)i;
        size_t off   = i;
        bool   match = true;

        size_t gpIdx = 0;
        for (const auto& gp : parts) {
            if (off >= bufLen) { match = false; break; }
            std::string text; size_t insnLen;
            if (!zydisDisasm(baseAddr + off, buf + off, bufLen - off, text, insnLen)) {
                match = false; break;
            }
            std::string norm = normalizeInsn(text);
            std::string pat  = normalizeInsn(gp.mnemonic);
            if (!matchesGadgetPart(norm, gp)) {
#if ERC_DEBUG
                // ★ Solo loguear si el anchor ya matcheó (gpIdx >= 1)
                if (gpIdx >= 1) {
                    dbgLog("0x%08X | part[%zu] | raw='%s' | norm='%s' | pat='%s'\n",
                           (unsigned)(baseAddr + off), gpIdx,
                           text.c_str(), norm.c_str(), pat.c_str());
                }
#endif
                match = false; break;
            }
            off += insnLen;
            ++gpIdx;
        }
        if (!match) continue;

        size_t matchLen = off - i;

        // Filtro badchars (instrucción y/o dirección)
        if (!badChars.empty()) {
            if (!badCharsAddrOnly && containsBadChars(buf + i, matchLen, badChars))
                continue;
            if (addrContainsBadChars(addr, badChars))
                continue;
        }

        // Filtro permisos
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

// Variante que devuelve sólo el primer hit (uso en -Query).
static duint zydisSearchFirstHit(
    const uint8_t* buf, size_t bufLen, duint baseAddr,
    const std::vector<GadgetPart>&  parts,
    const std::vector<uint8_t>&     badChars,
    bool                            badCharsAddrOnly,
    const std::vector<std::string>& permFilters,
    std::string& outPerms,
    bool& found)
{
    found = false;
    outPerms.clear();

    auto hits = zydisSearchHits(buf, bufLen, baseAddr, parts,
                                badChars, badCharsAddrOnly,
                                permFilters, /*maxHits=*/1);
    if (hits.empty()) return 0;

    found    = true;
    outPerms = hits[0].perms;
    return hits[0].addr;
}

static duint searchFirstValidHit(
    const uint8_t* buf, size_t bufLen, duint baseAddr,
    const std::vector<PatternByte>& pattern,
    const std::vector<GadgetPart>&  gadgetParts,
    const std::vector<uint8_t>&     badChars,
    bool                            badCharsAddrOnly,   // ← nuevo
    const std::vector<std::string>& permFilters,
    std::string& outPerms,
    bool& found)
{
    found = false;
    outPerms.clear();
    if (pattern.empty() || bufLen < pattern.size()) return 0;

    for (size_t i = 0; i <= bufLen - pattern.size(); ++i) {
        // 1) byte-match con wildcards
        bool match = true;
        for (size_t j = 0; j < pattern.size(); ++j) {
            const PatternByte& pb = pattern[j];
            uint8_t b = buf[i + j];
            if (pb.wildcard) {
                if (pb.hasRange && (b < pb.rangeMin || b > pb.rangeMax)) { match = false; break; }
            } else if (b != pb.value) { match = false; break; }
        }
        if (!match) continue;

        duint addr = baseAddr + (duint)i;
        size_t matchLen = 0;

        // 2) validación gadget
        if (!gadgetParts.empty()) {
            if (!validateGadget(addr, gadgetParts, &matchLen)) continue;
        } else {
            matchLen = pattern.size();
        }

        // 3) badchars — instrucción (opcional) Y dirección
        if (!badChars.empty()) {
            if (!badCharsAddrOnly) {
                if (containsBadChars(buf + i, matchLen, badChars))
                    continue;
            }
            if (addrContainsBadChars(addr, badChars))
                continue;
        }

        // 4) permisos
        std::string perms = getPagePermissions(addr);
        if (!permFilters.empty()) {
            bool ok = false;
            for (auto& p : permFilters) if (perms == p) { ok = true; break; }
            if (!ok) continue;
        }

        found    = true;
        outPerms = perms;
        return addr;
    }
    return 0;
}



static std::vector<ModInfo> getLoadedModules() {
    std::vector<ModInfo> mods;
    BridgeList<Script::Module::ModuleInfo> list;
    if (!Script::Module::GetList(&list)) return mods;

    int count = list.Count();
    Script::Module::ModuleInfo* data = list.Data();
    for (int i = 0; i < count; ++i) {
        ModInfo info;
        info.base = data[i].base;
        info.size = data[i].size;
        info.path = data[i].path;
        std::string p(data[i].path);
        size_t sl = p.find_last_of("\\/ ");
        info.name = toLower(sl == std::string::npos ? p : p.substr(sl + 1));
        mods.push_back(info);
    }
    return mods;
}

// ─── print banner ─────────────────────────────────────────────────────────────
static void printBanner() {
    _plugin_logprintf(
        "  ___  ____   ___   __    _\n"
        " / _ \\|  _ \\ / __| /  \\  | |\n"
        "| |_| | |_) | |__ | /\\ | | |\n"
        " \\___/|____/ \\___||_||_| |_|\n"
        "                  ++ v%d\n"
        "------------------------------------\n",
        PLUGIN_VERSION);
}

// ─── print help ───────────────────────────────────────────────────────────────
static void printHelp() {
    printBanner();
    _plugin_logprintf(
        "Commands are CASE-INSENSITIVE. Arguments separated by COMMAS.\n\n"
        "  erc++ -SearchMemory, <pattern>[, <flag>...]\n"
        "    Search all process memory for a byte pattern or mnemonic.\n"
        "    Filters:\n"
        "      -ASLR     exclude ASLR-enabled modules\n"
        "      -SafeSEH  exclude SafeSEH-enabled modules\n"
        "      -DEP      exclude DEP/NXCompat-enabled modules\n"
        "      -Rebase   exclude Rebase-enabled modules\n\n"
        "      -b        exclude hits whose instruction bytes OR whose\n"
        "                address bytes contain a bad character.\n"
        "                Address size follows the build automatically:\n"
        "                   .dp32 (x86): 4 bytes  pack('<I', addr)\n"
        "                   .dp64 (x64): 8 bytes  pack('<Q', addr)\n"
        "                Default badchars: 00 0A 0D 1A.\n"
        "      -b, <hex> custom badchar list\n"
        "                e.g. \"00 0A 0D 1A\" or \"\\x00\\x0A\\x0D\\x1A\"\n\n"
        "      -baddr    apply the badchar filter to the ADDRESS ONLY,\n"
        "                ignoring the instruction bytes (they are already\n"
        "                in memory and never go through the payload).\n"
        "                Optional custom list:  -baddr, \"00 0A\"\n\n"
        "      -RWX      filtrar las paginas por permissiones\n"
        "      Combine with OR:  -RX -RWX  →  (R-X) or (RWX)\n\n"
        "      -FilterRegex <pat>  keep hits against <module>: <disasm> | <formatted_line>\n"
        "                          matches the regex (case-insensitive).\n"
        "                          Example: -FilterRegex \"jmp|call\"\n"
        "                                   -FilterRegex \"^epg\\\\.dll:.*ret\"\n\n"
        "  erc++ -SearchModules, <pattern>, -Modules, <list>[, <flag>...]\n"
        "    Same as SearchMemory but restricted to specific modules.\n"
        "    <list> accepts wildcards: 'ep*.dll', '*user*', 'nt?ll.dll'\n\n"
        "  erc++ -SearchMemory,  -Query, <file>[, <flag>...]\n"
        "  erc++ -SearchModules, -Query, <file>, -Modules, <list>[, <flag>...]\n"
        "    One pattern per line; '#' for comments. For each line, returns\n"
        "    the FIRST hit (or NOT FOUND), one result per input line.\n"
        "    All filters apply: -Modules (glob), -ASLR/-SafeSEH/-DEP/-Rebase,\n"
        "    -b, -RX/-RWX/..., -FilterRegex (filters the PATTERN LINES).\n\n"
        "    erc++ -SearchMemory, -F, kernel32.VirtualAlloc\n"
        "    erc++ -SearchModules, -F, kernel32.VirtualAlloc, -Modules, msrmfilter03.dll\n"
        "  erc++ --Pattern, c, <length>\n"
        "    Generate a unique cyclic pattern (ASCII + hex).\n\n"
        "  erc++ --Pattern, o, <value>\n"
        "    Find offset of <value> in the last generated pattern.\n\n"
        "  erc++ -ListModules[, <flag>...]\n"
        "    List loaded modules with PE flags and current page permissions.\n"
        "    Accepts: -Modules (glob), -ASLR/-SafeSEH/-DEP/-Rebase,\n"
        "             -FilterRegex <pat>, and page-perm filters (-RX, -RWX, …).\n\n"
        "  erc++ -help\n"
        "    Show this message.\n\n"
        "Patterns:\n"
        "  Hex bytes     : FF E4  |  FFE4  |  \\xFF\\xE4\n"
        "  Wildcards     : FF ?? C3  (?? = any byte)\n"
        "  Mnemonics     : jmp esp, call eax, ret, nop ...\n"
        "  Gadgets       : \"pop ?; pop ?; ret\"\n"
        "                  \"pop ?; add ?; ret\"\n"
        "                  \"pop ?; add eax, ?; ret\"\n"
        "                  (separator: ';' or '+')\n\n"
        "Gadget wildcards:\n"
        "  pop ?         matches any single pop-reg instruction\n"
        "  add ?         matches any add instruction (any operands)\n"
        "  add eax, ?    matches add eax with any source operand\n\n"
        "Examples:\n"
        "  erc++ --Pattern, c, 1000\n"
        "  erc++ --Pattern, o, 0xAABBCCDD\n"
        "  erc++ -SearchMemory, \"jmp esp\"\n"
        "  erc++ -SearchMemory, \"FF E4\", -ASLR\n"
        "  erc++ -SearchMemory, \"pop ?; pop ?; ret\"\n"
        "  erc++ -SearchMemory, \"pop ?; add ?; ret\", -ASLR\n"
        "  erc++ -SearchMemory, \"pop ?; add eax, ?; ret\"\n"
        "  erc++ -SearchModules, \"jmp esp\", -Modules, \"kernel32.dll,user32.dll\"\n"
        "  erc++ -SearchModules, \"jmp esp\", -Modules, \"ep*.dll\"\n"
        "  erc++ -SearchModules, \"pop ?; pop ?; ret\", -Modules, \"*user*\"\n"
        "  erc++ -SearchMemory, \"pop ?; pop ?; ret\", -b\n"
        "  erc++ -SearchMemory, \"pop ?; pop ?; ret\", -b, \"00 0A 0D 1A\", -ASLR\n"
	"  erc++ --Pattern, c, 1000\n"
	"  erc++ -analyze\n"
	"  erc++ -analyze, -b, \"00 0A\"\n"
        "  erc++ -SearchMemory, \"pop ?; pop ?; ret\", -FilterRegex, \"jmp\"\n"
        "  erc++ -SearchModules, \"FF E4\", -Modules, ep*.dll, -FilterRegex, \"^epg\"\n"
	"  erc++ -ListModules\n"
        "  erc++ -SearchModules, -Query, gadgets.txt, -Modules, epg.dll, -b, -RX\n"
        "  erc++ -SearchMemory, -Query, gadgets.txt, -ASLR, -SafeSEH\n"
        "  erc++ -Query, gadgets.txt, -Modules, ep*.dll\n"
	"\n"
    );
}


// ─── parsea SOLO los flags (a partir de argv[start]) ────────────────────────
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
                logErr("-Modules requires a module list.");
                return false;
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
                        logErr("-b invalid byte list: " + next);
                        return false;
                    }
                }
            }
            if (badBytes.empty())
                badBytes = { 0x00, 0x0A, 0x0D, 0x1A };
            sa.badChars = badBytes;
        }
        else if (lo == "-baddr" || lo == "-badcharsaddr") {
            sa.badCharsAddrOnly = true;

            // Lista custom opcional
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
                        logErr("-baddr invalid byte list: " + next);
                        return false;
                    }
                }
            }
            if (!badBytes.empty())         sa.badChars = badBytes;
            else if (sa.badChars.empty())  sa.badChars = { 0x00, 0x0A, 0x0D, 0x1A };
        }
        else if (lo == "-filterregex" || lo == "-regex") {
            if (i + 1 >= argc) {
                logErr("-FilterRegex requires a pattern");
                return false;
            }
            ++i;
            std::string next(argv[i]);
            size_t a = next.find_first_not_of(" \t'\"");
            size_t b = next.find_last_not_of(" \t'\"");
            if (a != std::string::npos)
                next = next.substr(a, b - a + 1);
            if (next.empty()) {
                logErr("-FilterRegex pattern is empty");
                return false;
            }
            sa.filterRegex    = next;
            sa.hasFilterRegex = true;
        }
        else if (lo == "-query" || lo == "-q") {
            if (i + 1 >= argc) {
                logErr("-Query requires a file path");
                return false;
            }
            ++i;
            std::string next(argv[i]);
            size_t a = next.find_first_not_of(" \t'\"");
            size_t b = next.find_last_not_of(" \t'\"");
            if (a != std::string::npos)
                next = next.substr(a, b - a + 1);
            if (next.empty()) {
                logErr("-Query file path is empty");
                return false;
            }
            sa.queryFile = next;
            sa.hasQuery  = true;
        }
        else if (lo == "-f" || lo == "-function") {
            if (i + 1 >= argc) {
                logErr("-F requires a symbol name");
                return false;
            }
            ++i;
            std::string next(argv[i]);
            size_t a = next.find_first_not_of(" \t'\"");
            size_t b = next.find_last_not_of(" \t'\"");
            if (a != std::string::npos) next = next.substr(a, b - a + 1);
            if (next.empty()) {
                logErr("-F symbol is empty");
                return false;
            }
            sa.filterFunction    = next;
            sa.hasFilterFunction = true;
        }
        else {
            // Filtro de permisos: -R, -RW, -RX, -RWX, -X, -W, ...
            std::string permSpec;
            bool isPerm = false;
            if (lo.size() >= 2 && lo[0] == '-')
                isPerm = parsePermSpec(lo.substr(1), permSpec);
            if (!isPerm) {
                logErr("Unknown flag '" + std::string(argv[i]) + "'. Try erc++ -help.");
                return false;
            }
            sa.permFilters.push_back(permSpec);
        }
    }
    return true;
}

// ─── parsea patrón + flags (SearchMemory / SearchModules) ───────────────────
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
    sa.pattern = pat;   // puede quedar vacío si hay -Query

    if (!parseFlags(sa, argc, argv, i)) return sa;

    // Se necesita al menos uno de: patrón, -Query, o -F
    if (sa.pattern.empty() && !sa.hasQuery && !sa.hasFilterFunction) {
        logErr("No pattern specified and no -Query/-F provided.");
        return sa;
    }

    sa.valid = true;
    return sa;
}

// ─── -ListModules ───────────────────────────────────────────────────────────
static void doListModules(const SearchArgs& sa) {
    // Regex opcional (útil para filtrar por nombre/path)
    std::regex regexFilter;
    bool useRegex = false;
    if (sa.hasFilterRegex) {
        try {
            regexFilter = std::regex(sa.filterRegex, std::regex::icase);
            useRegex    = true;
        } catch (const std::regex_error& e) {
            logErr("Invalid regex '" + sa.filterRegex + "': " + e.what());
            return;
        }
    }

    // Descripción de filtros (mismo formato que en doSearch)
    std::string filterDesc;
    if (sa.filterASLR)    filterDesc += " -ASLR";
    if (sa.filterSafeSEH) filterDesc += " -SafeSEH";
    if (sa.filterDEP)     filterDesc += " -DEP";
    if (sa.filterRebase)  filterDesc += " -Rebase";
    if (useRegex)         filterDesc += " -Regex[" + sa.filterRegex + "]";
    if (!sa.permFilters.empty()) {
        std::string disp;
        for (size_t i = 0; i < sa.permFilters.size(); ++i) {
            if (i > 0) disp += ",";
            std::string d = sa.permFilters[i];
            while (!d.empty() && d.front() == '-') d.erase(0, 1);
            while (!d.empty() && d.back()  == '-') d.pop_back();
            if (d.empty()) d = "---";
            disp += d;
        }
        filterDesc += " -Perms[" + disp + "]";
    }
    if (filterDesc.empty()) filterDesc = " (no filters)";

    _plugin_logprintf("[erc++] Listing modules%s\n", filterDesc.c_str());

    auto mods = getLoadedModules();
    if (mods.empty()) {
        logErr("Could not enumerate modules. Is a process attached?");
        return;
    }

    // Cabecera de columnas
    _plugin_logprintf("[erc++] %-18s  %-10s  %-24s  %-5s  %-4s %-4s %-4s %-4s\n",
        "ADDRESS", "SIZE", "MODULE", "PERM", "ASLR", "SSEH", "DEP", "RBR");
    _plugin_logprintf("[erc++] "
        "──────────────────────────────────────────────────────────────────────────\n");

    int shown    = 0;
    int filtered = 0;

    for (auto& mod : mods) {
        // 1) Filtro por lista de módulos (glob)
        if (!sa.modules.empty()) {
            bool found = false;
            for (auto& wanted : sa.modules)
                if (matchModulePattern(mod, wanted)) { found = true; break; }
            if (!found) { ++filtered; continue; }
        }

        // 2) Filtros PE
        ModuleFlags flags = getModuleFlags(mod.path);
        if (sa.filterASLR    && flags.aslr)    { ++filtered; continue; }
        if (sa.filterSafeSEH && flags.safeseh) { ++filtered; continue; }
        if (sa.filterDEP     && flags.dep)     { ++filtered; continue; }
        if (sa.filterRebase  && flags.rebase)  { ++filtered; continue; }

        // 3) Filtro por permisos de la primera página
        std::string perms = getPagePermissions(mod.base);
        if (!sa.permFilters.empty()) {
            bool match = false;
            for (auto& p : sa.permFilters)
                if (perms == p) { match = true; break; }
            if (!match) { ++filtered; continue; }
        }

        // 4) Filtro regex sobre "name path"
        if (useRegex) {
            std::string hay = mod.name + " " + mod.path;
            if (!std::regex_search(hay, regexFilter)) { ++filtered; continue; }
        }

        // Formateo
        char sizeBuf[32];
        sprintf_s(sizeBuf, "0x%08llX", (unsigned long long)mod.size);

        std::string nm = mod.name;
        if (nm.size() > 24) nm = nm.substr(0, 21) + "...";

        _plugin_logprintf("[erc++] %-18s  %-10s  %-24s  [%s]  %-4s %-4s %-4s %-4s\n",
            fmtAddr(mod.base).c_str(),
            sizeBuf,
            nm.c_str(),
            perms.c_str(),
            flags.aslr     ? "yes" : "no",
            flags.safeseh  ? "yes" : "no",
            flags.dep      ? "yes" : "no",
            flags.rebase   ? "yes" : "no");
        ++shown;
    }

    _plugin_logprintf("[erc++] "
        "──────────────────────────────────────────────────────────────────────────\n");
    _plugin_logprintf("[erc++] %d module(s) shown  |  %d filtered out\n",
        shown, filtered);
}


static void doQuerySearch(const SearchArgs& sa) {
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
            useRegex    = true;
        } catch (const std::regex_error& e) {
            logErr("Invalid regex '" + sa.filterRegex + "': " + e.what());
            return;
        }
    }

    auto allMods = getLoadedModules();
    if (allMods.empty()) {
        logErr("Could not enumerate modules. Is a process attached?");
        return;
    }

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
    if (mods.empty()) {
        logErr("No modules match the -Modules filter.");
        return;
    }

    // Cabecera
    std::string filterDesc;
    if (!sa.modules.empty()) {
        filterDesc += " -Modules[";
        for (size_t i = 0; i < sa.modules.size(); ++i) {
            if (i > 0) filterDesc += ",";
            filterDesc += sa.modules[i];
        }
        filterDesc += "]";
    }
    if (sa.filterASLR)    filterDesc += " -ASLR";
    if (sa.filterSafeSEH) filterDesc += " -SafeSEH";
    if (sa.filterDEP)     filterDesc += " -DEP";
    if (sa.filterRebase)  filterDesc += " -Rebase";
    if (useRegex)         filterDesc += " -Regex[" + sa.filterRegex + "]";
    if (!sa.permFilters.empty()) {
        filterDesc += " -Perms[";
        for (size_t i = 0; i < sa.permFilters.size(); ++i) {
            if (i > 0) filterDesc += ",";
            std::string d = sa.permFilters[i];
            while (!d.empty() && d.front() == '-') d.erase(0, 1);
            while (!d.empty() && d.back()  == '-') d.pop_back();
            if (d.empty()) d = "---";
            filterDesc += d;
        }
        filterDesc += "]";
    }
    if (!sa.badChars.empty()) {
        filterDesc += sa.badCharsAddrOnly ? " -baddr[" : " -b[";
        for (uint8_t bc : sa.badChars) {
            char bb[4]; sprintf_s(bb, "%02X ", bc); filterDesc += bb;
        }
        filterDesc.pop_back();
        filterDesc += "]";
    }
    if (filterDesc.empty()) filterDesc = " (no filters)";

    _plugin_logprintf("[erc++] Query search: %s%s\n",
                      sa.queryFile.c_str(), filterDesc.c_str());

    // Cache módulos
    struct ModCache {
        ModInfo              info;
        std::vector<uint8_t> buf;
        SIZE_T               bytesRead = 0;
        bool                 active    = true;
    };
    std::vector<ModCache> caches;
    caches.reserve(mods.size());
    for (auto& m : mods) {
        ModCache c;
        c.info  = m;
        ModuleFlags flags = getModuleFlags(m.path);

        if (sa.filterASLR    && flags.aslr)    c.active = false;
        if (sa.filterSafeSEH && flags.safeseh) c.active = false;
        if (sa.filterDEP     && flags.dep)     c.active = false;
        if (sa.filterRebase  && flags.rebase)  c.active = false;

        if (c.active) {
            c.buf.resize(m.size);
            if (!ReadProcessMemory(DbgGetProcessHandle(),
                                   reinterpret_cast<LPCVOID>(m.base),
                                   c.buf.data(), m.size, &c.bytesRead)
                || c.bytesRead == 0) {
                c.active = false;
            }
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
            ++skippedCount;
            continue;
        }

    	if (sa.hasFilterFunction) {
            duint fn = DbgValFromString(sa.filterFunction.c_str());
            if (fn == 0) {
                _plugin_logprintf("[erc++] \"%s\": -F cannot resolve '%s'\n",
                    line.c_str(), sa.filterFunction.c_str());
                ++invalidCount;
                continue;
            }
            std::ostringstream oss;
            for (int k = (int)sizeof(duint) - 1; k >= 0; --k) {
                char bb[4];
                sprintf_s(bb, "%02X ", (uint8_t)((fn >> (8 * k)) & 0xFF));
                oss << bb;
            }
            line = oss.str();   // sobrescribe la línea con los bytes
        }

        std::vector<PatternByte> pat;
        std::vector<GadgetPart>  gadgetParts;
        if (!resolvePattern(line, pat, gadgetParts) ||
            (pat.empty() && gadgetParts.empty())) {
            _plugin_logprintf("[erc++] \"%s\": INVALID PATTERN\n", line.c_str());
            ++invalidCount;
            continue;
        }

        // ★ Distinguir modo
        const bool zydisMode = pat.empty() && !gadgetParts.empty();

        duint       foundAddr  = 0;
        std::string foundMod, foundPerms;

        for (auto& c : caches) {
            if (!c.active) continue;

            if (zydisMode) {
                // ── Zydis path (primer hit) ─────────────────────────────
                bool hit = false;
                duint addr = zydisSearchFirstHit(
                    c.buf.data(), c.bytesRead, c.info.base,
                    gadgetParts,
                    sa.badChars, sa.badCharsAddrOnly,
                    sa.permFilters,
                    foundPerms, hit);
                if (hit) {
                    foundAddr = addr;
                    foundMod  = c.info.name;
                }
            } else {
                // ── Byte-scan path ──────────────────────────────────────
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
                        for (auto& p : sa.permFilters) if (perms == p) { ok = true; break; }
                        if (!ok) continue;
                    }

                    foundAddr  = addr;
                    foundMod   = c.info.name;
                    foundPerms = perms;
                    break;
                }
            }

            if (foundAddr) break;
        }

        if (foundAddr) {
            _plugin_logprintf("[erc++] \"%s\": %s  [%s %s]\n",
                              line.c_str(),
                              fmtAddr(foundAddr).c_str(),
                              foundMod.c_str(),
                              foundPerms.c_str());
            ++foundCount;
        } else {
            _plugin_logprintf("[erc++] \"%s\": NOT FOUND\n", line.c_str());
        }
    }

    _plugin_logprintf("[erc++] ────────────────────────────────\n");
    _plugin_logprintf("[erc++] Query done: %d line(s), %d found, %d not-found, %d invalid, %d skipped by regex\n",
                      total, foundCount, total - foundCount - invalidCount - skippedCount,
                      invalidCount, skippedCount);
}

// ─── core search ──────────────────────────────────────────────────────────────
static void doSearch(const SearchArgs& sa, bool modulesOnly) {
    (void)modulesOnly;
    dbgOpen();

    std::vector<PatternByte> pat;
    std::vector<GadgetPart>  gadgetParts;

    std::regex regexFilter;
    bool       useRegex = false;
    if (sa.hasFilterRegex) {
        try {
            regexFilter = std::regex(sa.filterRegex, std::regex::icase);
            useRegex    = true;
        } catch (const std::regex_error& e) {
            logErr("Invalid regex '" + sa.filterRegex + "': " + e.what());
            return;
        }
    }

    // Si hay -F sin patrón explícito, resolver el símbolo y usar sus bytes
    if (sa.hasFilterFunction && sa.pattern.empty()) {
        duint fn = DbgValFromString(sa.filterFunction.c_str());
        if (fn == 0) {
            logErr("Cannot resolve symbol '" + sa.filterFunction + "'");
            return;
        }
        _plugin_logprintf("[erc++] -F '%s' -> 0x%p\n",
            sa.filterFunction.c_str(), (void*)fn);

        for (int k = 0; k < (int)sizeof(duint); ++k) {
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

    // ★ Distinguir: pat.empty() + gadgetParts NO vacío → Zydis scan
    const bool zydisMode = pat.empty() && !gadgetParts.empty();
    if (pat.empty() && gadgetParts.empty()) {
        logErr("Pattern resolved to nothing.");
        return;
    }

    // Cabecera
    std::string filterDesc;
    if (sa.filterASLR)    filterDesc += " -ASLR";
    if (sa.filterSafeSEH) filterDesc += " -SafeSEH";
    if (sa.filterDEP)     filterDesc += " -DEP";
    if (sa.filterRebase)  filterDesc += " -Rebase";
    if (useRegex)         filterDesc += " -Regex[" + sa.filterRegex + "]";
    if (!sa.permFilters.empty()) {
        std::string disp;
        for (size_t i = 0; i < sa.permFilters.size(); ++i) {
            if (i > 0) disp += ",";
            std::string d = sa.permFilters[i];
            while (!d.empty() && d.front() == '-') d.erase(0, 1);
            while (!d.empty() && d.back()  == '-') d.pop_back();
            if (d.empty()) d = "---";
            disp += d;
        }
        filterDesc += " -Perms[" + disp + "]";
    }
    if (filterDesc.empty()) filterDesc = " (no filters)";

    if (!sa.badChars.empty()) {
        std::string bstr;
        for (uint8_t b : sa.badChars) {
            char bb[4]; sprintf_s(bb, "%02X ", b); bstr += bb;
        }
        _plugin_logprintf("[erc++] BadChars%s: %s\n",
            sa.badCharsAddrOnly ? " (addr only)" : "", bstr.c_str());
    }

    if (zydisMode) {
        // ★ Cabecera modo Zydis
        _plugin_logprintf("[erc++] Searching for: %s [Zydis scan, %zu insn]%s\n",
            sa.pattern.c_str(), gadgetParts.size(), filterDesc.c_str());
    } else {
        // ★ Cabecera modo byte-scan
        std::string patHex;
        for (auto& pb : pat) {
            if (pb.wildcard) {
                if (pb.hasRange) {
                    char b[16]; sprintf_s(b, "[%02X-%02X] ", pb.rangeMin, pb.rangeMax);
                    patHex += b;
                } else patHex += "?? ";
            } else {
                char b[4]; sprintf_s(b, "%02X ", pb.value); patHex += b;
            }
        }
        _plugin_logprintf("[erc++] Searching for: %s [%s]%s\n",
            sa.pattern.c_str(), patHex.c_str(), filterDesc.c_str());
    }

    auto mods = getLoadedModules();
    if (mods.empty()) {
        logErr("Could not enumerate modules. Is a process attached?");
        return;
    }

    int totalHits = 0;
    int skipped   = 0;

    for (auto& mod : mods) {
        if (!sa.modules.empty()) {
            bool found = false;
            for (auto& wantedMod : sa.modules) {
                if (matchModulePattern(mod, wantedMod)) { found = true; break; }
            }
            if (!found) continue;
        }

        ModuleFlags flags = getModuleFlags(mod.path);

        if (sa.filterASLR    && flags.aslr)    { ++skipped; continue; }
        if (sa.filterSafeSEH && flags.safeseh) { ++skipped; continue; }
        if (sa.filterDEP     && flags.dep)     { ++skipped; continue; }
        if (sa.filterRebase  && flags.rebase)  { ++skipped; continue; }

        std::vector<uint8_t> buf(mod.size);
        SIZE_T bytesRead = 0;
        if (!ReadProcessMemory(DbgGetProcessHandle(),
                               reinterpret_cast<LPCVOID>(mod.base),
                               buf.data(), mod.size, &bytesRead) || bytesRead == 0)
            continue;

        // ★ Recolectar candidatos según modo
        std::vector<ZydisHit> candidates;

        if (zydisMode) {
            // ── Zydis scan ─────────────────────────────────────────────
            candidates = zydisSearchHits(
                buf.data(), bytesRead, mod.base,
                gadgetParts,
                sa.badChars, sa.badCharsAddrOnly,
                sa.permFilters);
        } else {
            // ── Byte-scan + validate ───────────────────────────────────
            auto hits = searchInBuffer(buf.data(), bytesRead, mod.base, pat);
            for (duint addr : hits) {
                size_t matchLen = pat.size();

                if (!sa.badChars.empty()) {
                    size_t off = (size_t)(addr - mod.base);
                    if (off + matchLen > bytesRead) continue;
                    if (!sa.badCharsAddrOnly &&
                        containsBadChars(buf.data() + off, matchLen, sa.badChars))
                        continue;
                    if (addrContainsBadChars(addr, sa.badChars))
                        continue;
                }

                std::string perms = getPagePermissions(addr);
                if (!sa.permFilters.empty()) {
                    bool ok = false;
                    for (auto& p : sa.permFilters) if (perms == p) { ok = true; break; }
                    if (!ok) continue;
                }

                candidates.push_back({ addr, perms });
            }
        }

        // Aplicar regex por hit y volcar resultados
        struct FinalHit { duint addr; std::string perms; };
        std::vector<FinalHit> finalHits;

        for (auto& h : candidates) {
            if (useRegex) {
                size_t insnCount = gadgetParts.empty() ? 1 : gadgetParts.size();
                std::string disasm = disassembleAt(h.addr, insnCount);

                std::string formatted =
                    std::string("[erc++]    ") + fmtAddr(h.addr) +
                    "  " + mod.name + "  [" + h.perms + "]";

                std::string haystack =
                    mod.name + ": " + disasm + " | " + formatted;

                if (!std::regex_search(haystack, regexFilter))
                    continue;
            }
            finalHits.push_back({ h.addr, h.perms });
        }

        if (!finalHits.empty()) {
            _plugin_logprintf("[erc++] ── %s ──\n", mod.name.c_str());
            _plugin_logprintf("[erc++]    ASLR:%-4s SafeSEH:%-4s DEP:%-4s Rebase:%-4s\n",
                flags.aslr?"yes":"no", flags.safeseh?"yes":"no",
                flags.dep?"yes":"no",  flags.rebase?"yes":"no");
            for (auto& h : finalHits) {
                _plugin_logprintf("[erc++]    %s  %s  [%s]\n",
                    fmtAddr(h.addr).c_str(), mod.name.c_str(), h.perms.c_str());
                ++totalHits;
            }
        }
    }

    dbgClose();
    _plugin_logprintf("[erc++] ────────────────────────────────\n");
    _plugin_logprintf("[erc++] Found %d result(s)  |  %d module(s) skipped by filters\n",
        totalHits, skipped);
}

// ─── comma-aware tokenizer ────────────────────────────────────────────────────
static std::vector<std::string> splitByCommas(const std::string& s) {
    std::vector<std::string> tokens;
    std::string cur;
    char quote = 0;
    for (char c : s) {
        if (quote) {
            if (c == quote) quote = 0;
            else            cur += c;
        } else if (c == '"' || c == '\'') {
            quote = c;
        } else if (c == ',') {
            size_t a = cur.find_first_not_of(" \t");
            size_t b = cur.find_last_not_of(" \t");
            if (a != std::string::npos)
                tokens.push_back(cur.substr(a, b - a + 1));
            cur.clear();
        } else {
            cur += c;
        }
    }
    size_t a = cur.find_first_not_of(" \t");
    size_t b = cur.find_last_not_of(" \t");
    if (a != std::string::npos)
        tokens.push_back(cur.substr(a, b - a + 1));
    return tokens;
}

// ─── command handler ──────────────────────────────────────────────────────────
static bool cbCommand(int argc, char* argv[]) {
    if (argc < 2) { printHelp(); return true; }

    std::vector<std::string> tokens;
    if (argc == 2) {
        tokens = splitByCommas(argv[1]);
    } else {
        for (int i = 1; i < argc; ++i) {
            std::string t(argv[i]);
            size_t a = t.find_first_not_of(" \t");
            size_t b = t.find_last_not_of(" \t");
            if (a != std::string::npos)
                tokens.push_back(t.substr(a, b - a + 1));
        }
    }
    if (tokens.empty()) { printHelp(); return true; }

    std::string subcmd = toLower(tokens[0]);

    if (subcmd == "-help" || subcmd == "--help" || subcmd == "help") {
        printHelp();
        return true;
    }

    if (subcmd == "-searchmemory" || subcmd == "-searchmodules") {
        bool modulesOnly = (subcmd == "-searchmodules");

        std::vector<const char*> targv;
        for (size_t i = 1; i < tokens.size(); ++i)
            targv.push_back(tokens[i].c_str());

        SearchArgs sa = parseArgv((int)targv.size(), (char**)targv.data(), 0);
        if (!sa.valid) return true;

        if (sa.hasQuery) {
            if (modulesOnly && sa.modules.empty()) {
                logErr("-SearchModules -Query requires -Modules \"...\"");
                return true;
            }
            doQuerySearch(sa);
            return true;
        }

        if (sa.pattern.empty() && !sa.hasFilterFunction) {
            logErr("No pattern specified.");
            return true;
        }

        if (modulesOnly && sa.modules.empty()) {
            logErr("-SearchModules requires -Modules \"mod1.dll,mod2.dll,...\"");
            return true;
        }

        doSearch(sa, modulesOnly);
        return true;
    }

    if (subcmd == "-query" || subcmd == "--query") {
        SearchArgs sa;

        // Re-inyectamos "-Query" delante para que parseFlags lo procese
        // como un flag normal y trate el siguiente token como la ruta.
        std::vector<const char*> targv;
        targv.push_back("-Query");
        for (size_t i = 1; i < tokens.size(); ++i)
            targv.push_back(tokens[i].c_str());

        if (!parseFlags(sa, (int)targv.size(), (char**)targv.data(), 0))
            return true;

        if (!sa.hasQuery || sa.queryFile.empty()) {
            logErr("-Query requires a file path");
            return true;
        }

        doQuerySearch(sa);
        return true;
    }

    if (subcmd == "-listmodules" || subcmd == "--listmodules") {
        SearchArgs sa;

        // Reutilizamos parseFlags a partir de tokens[1..]
        std::vector<const char*> targv;
        for (size_t i = 1; i < tokens.size(); ++i)
            targv.push_back(tokens[i].c_str());

        if (!parseFlags(sa, (int)targv.size(), (char**)targv.data(), 0))
            return true;

        doListModules(sa);
        return true;
    }

    if (subcmd == "--pattern" || subcmd == "-pattern") {
        if (tokens.size() < 2) {
            logErr("Uso: erc++ --Pattern, c, <tamaño>  |  erc++ --Pattern, o, <hex>");
            return true;
        }
        doPatternCommand(std::vector<std::string>(tokens.begin() + 1, tokens.end()));
        return true;
    }

    if (subcmd == "-analyze" || subcmd == "--analyze") {
        std::vector<uint8_t> badChars = { 0x00, 0x0A, 0x0D, 0x1A };

        // Args opcionales tras -analyze (sólo -b por ahora)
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
        return true;
    }

    logErr("Unknown command '" + tokens[0] + "'. Try: erc++ -help");
    return true;
}

// ─── plugin entry points ──────────────────────────────────────────────────────
extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct) {
    initStruct->pluginVersion = PLUGIN_VERSION;
    initStruct->sdkVersion    = PLUG_SDKVERSION;
    strncpy_s(initStruct->pluginName, PLUGIN_NAME, _TRUNCATE);
    g_pluginHandle = initStruct->pluginHandle;
    return true;
}

extern "C" __declspec(dllexport) void plugstop() {}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct) {
    _plugin_registercommand(g_pluginHandle, "erc++", cbCommand, false);
    log("loaded. Type 'erc++ -help' to get started.");
}
