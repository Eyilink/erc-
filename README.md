# erc++ — x64dbg plugin

Plugin para x64dbg: búsqueda en memoria, patrones cíclicos, análisis de crash
y ROP gadget hunting con desensamblado Zydis.

Toda la documentación de comandos y flags está integrada:

```
erc++ -help
```

---

## Instalación

### 1. Prerequisitos

- Windows 10 / 11
- Visual Studio 2022 (o Build Tools for VS) con la carga de trabajo
  **"Desktop development with C++"**
- x64dbg instalado
- **vcpkg** con **Zydis** instalado para x86 y x64

### 2. Instalar vcpkg + Zydis (una sola vez)

```powershell
# Clona vcpkg si no lo tienes
git clone https://github.com/microsoft/vcpkg.git C:\vcpkg
cd C:\vcpkg
.\bootstrap-vcpkg.bat
.\vcpkg integrate install

# Instala Zydis para ambas arquitecturas
.\vcpkg install zydis:x86-windows zydis:x64-windows
```

> Si instalas vcpkg en otra ruta, edita la variable `$VcpkgRoot` al inicio
> de `build.ps1`.

### 3. Descargar el SDK de x64dbg

Descarga el SDK desde las releases oficiales:

```
https://github.com/x64dbg/x64dbg/releases
```

Extrae `pluginsdk\` al lado de `build.ps1`:

```
erc_plus\
├── erc_plus.cpp
├── erc_plus.def
├── build.ps1
├── README.md
└── pluginsdk\
    ├── x32\
    │   ├── x32dbg.lib
    │   └── x32bridge.lib
    └── x64\
        ├── x64dbg.lib
        └── x64bridge.lib
```

### 4. Compilar

```powershell
# Ambas arquitecturas (default)
.\build.ps1

# Solo x64
.\build.ps1 -Platform x64

# Solo x86
.\build.ps1 -Platform x86

# Si x64dbg no está en C:\x64dbg
.\build.ps1 -X64dbgRoot "D:\Tools\x64dbg\release"
```

El script:

- Localiza `cl.exe` con `vswhere` (no requiere Developer Command Prompt)
- Enlaza Zydis desde `%VcpkgRoot%\installed\<triplet>\`
- Verifica la arquitectura del `.dpXX` producido
- Copia el `.dp32` / `.dp64` a `plugins\` de x64dbg

### 5. Cargar

Reinicia x64dbg. En la consola:

```
[erc++] loaded. Type 'erc++ -help' to get started.
```

---

## Uso

El plugin expone un único comando, `erc++`. Para ver todos los comandos,
patrones, flags y ejemplos:

```
erc++ -help
```

Cubre:

- `-SearchMemory` / `-SearchModules` — búsqueda por bytes, mnemonic o gadget
- `-Query <file>` — búsqueda masiva desde fichero (una línea = un patrón)
- `-ListModules` — enumerar módulos con flags PE y permisos de página
- `--Pattern c|o` — generar pattern cíclico / buscar offset
- `-analyze` — clasificación del crash + esqueleto Python
- Filtros: `-ASLR`, `-SafeSEH`, `-DEP`, `-Rebase`, `-b`, `-baddr`,
  `-RX` / `-RWX` / …, `-FilterRegex`

---

## Compilación manual (sin PowerShell)

Desde el **Developer Command Prompt de VS2022**:

```bat
rem Ajusta esta ruta si instalaste vcpkg en otro sitio
set VCPKG=C:\vcpkg\installed

rem ── x64 ──────────────────────────────────────────────────────────
cl /EHsc /W3 /O2 /LD /DWIN32 /D_WINDOWS /D_USRDLL /DUNICODE /D_UNICODE ^
   /DZYDIS_STATIC_BUILD ^
   /I"pluginsdk" /I"%VCPKG%\x64-windows\include" ^
   erc_plus.cpp ^
   /Fe:erc_plus.dp64 ^
   /link /DEF:erc_plus.def ^
   pluginsdk\x64\x64dbg.lib ^
   pluginsdk\x64\x64bridge.lib ^
   "%VCPKG%\x64-windows\lib\zydis.lib" ^
   psapi.lib

rem ── x86 ──────────────────────────────────────────────────────────
cl /EHsc /W3 /O2 /LD /DWIN32 /D_WINDOWS /D_USRDLL /DUNICODE /D_UNICODE ^
   /DZYDIS_STATIC_BUILD ^
   /I"pluginsdk" /I"%VCPKG%\x86-windows\include" ^
   erc_plus.cpp ^
   /Fe:erc_plus.dp32 ^
   /link /DEF:erc_plus.def ^
   pluginsdk\x32\x32dbg.lib ^
   pluginsdk\x32\x32bridge.lib ^
   "%VCPKG%\x86-windows\lib\zydis.lib" ^
   psapi.lib
```

---

## Solución de problemas

| Síntoma | Causa probable | Fix |
|---|---|---|
| `ZydisDecoderDecodeFull` no encontrado | vcpkg instaló Zydis v3 | `.\vcpkg upgrade` o `.\vcpkg install zydis --recurse` |
| `__declspec(dllimport)` en símbolos Zydis | falta `ZYDIS_STATIC_BUILD` | revisa `/DZYDIS_STATIC_BUILD` en `clArgs` |
| `pluginsdk\...\*.lib not found` | SDK no extraído junto a `build.ps1` | ver paso 3 |
| Plugin no aparece tras reiniciar | arquitectura incorrecta del `.dpXX` | recompila con `-Platform both` |
