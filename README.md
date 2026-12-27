# erc++ — x64dbg plugin

Plugin para x64dbg: búsqueda en memoria, patrones cíclicos, análisis de crash
y ROP gadget hunting con desensamblado Zydis.

Toda la documentación de comandos y flags está integrada:

```
erc++ -help
```
Ademas, si hay un punto de interrupcion en una direccion objetiva, erc++ no sera capable de encontrar la busqueda porque el punto de interrupcion altera el codigo para anadir 0xCC lo que rompe la busqueda en esta dirreccion.

---

## Instalación

### 1. Prerequisitos

- Windows 10 / 11
- Visual Studio 2022 (o Build Tools for VS) con la carga de trabajo
  **"Desktop development with C++"**
- x64dbg instalado
- **vcpkg** con **Zydis (static)** instalado para x86 y x64

### 2. Instalar vcpkg + Zydis estático (una sola vez)

> **Importante:** el plugin enlaza Zydis de forma **estática** para que el
> `.dp32` / `.dp64` sea autocontenido y no requiera `zydis.dll` en runtime.
> Si instalas los triplets dinámicos (`x86-windows` / `x64-windows`),
> x64dbg fallará al cargar el plugin con
> `ERROR_MOD_NOT_FOUND: The specified module could not be found`.

```powershell
# Clona vcpkg si no lo tienes
git clone https://github.com/microsoft/vcpkg.git C:\vcpkg
cd C:\vcpkg
.\bootstrap-vcpkg.bat
.\vcpkg integrate install

# Instala Zydis ESTÁTICO para ambas arquitecturas
.\vcpkg install zydis:x86-windows-static zydis:x64-windows-static
```

Si ya tenías instalados los triplets dinámicos y quieres liberar espacio:

```powershell
.\vcpkg remove zydis:x86-windows zydis:x64-windows
```

> Si instalas vcpkg en otra ruta, edita la variable `$VcpkgRoot` al inicio
> de `build.ps1`.

### 3. Para x96dbg, descargar el SDK de x64dbg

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

#### A. Para x96dbg:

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
- Enlaza Zydis estático desde `%VcpkgRoot%\installed\<triplet>-static\`
- Verifica la arquitectura del `.dpXX` producido
- Copia el `.dp32` / `.dp64` a `plugins\` de x64dbg


#### B. Para WinDbg:

```powershell
cl /EHsc /O2 /LD /MT /DUNICODE /D_UNICODE ercplus.cpp /Fe:ercplus.dll /I"C:\vcpkg\installed\x64-windows-static\include" /link /DEF:ercplus.def  /LIBPATH:"C:\vcpkg\installed\x64-windows-static\lib" dbgeng.lib psapi.lib Zydis.lib
```
Para cargar, la extension en WinDbg:
```
.load C:\ruta\ercplus.dll
!ercplus -help
```


### 5. Verificar el enlazado estático (recomendado)

Antes de reiniciar x64dbg, confirma que el plugin no depende de `zydis.dll`:

```cmd
dumpbin /dependents erc_plus.dp32
dumpbin /dependents erc_plus.dp64
```

Deben aparecer solo DLLs del sistema (`KERNEL32.dll`, `PSAPI.dll`, y las de
la CRT). Si ves `zydis.dll`, estás enlazando el `.lib` dinámico — revisa el
paso 2 y el `$vcpkgTriplet` del `build.ps1`.

### 6. Cargar

#### A. Para x96dbg:

Reinicia x64dbg. En la consola (pestaña **Log**):

```
[erc++] loaded. Type 'erc++ -help' to get started.
```

Si en su lugar ves `Invalid value: 'erc'`, el plugin no cargó — mira la
sección de troubleshooting.

#### B. Para WinDbg:

Para cargar, la extension en WinDbg, ejecutar estos commandos en la consola WinDbg:
```
.load C:\ruta\ercplus.dll
!ercplus -help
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
   /I"pluginsdk" /I"%VCPKG%\x64-windows-static\include" ^
   erc_plus.cpp ^
   /Fe:erc_plus.dp64 ^
   /link /DEF:erc_plus.def ^
   pluginsdk\x64\x64dbg.lib ^
   pluginsdk\x64\x64bridge.lib ^
   "%VCPKG%\x64-windows-static\lib\zydis.lib" ^
   psapi.lib

rem ── x86 ──────────────────────────────────────────────────────────
cl /EHsc /W3 /O2 /LD /DWIN32 /D_WINDOWS /D_USRDLL /DUNICODE /D_UNICODE ^
   /DZYDIS_STATIC_BUILD ^
   /I"pluginsdk" /I"%VCPKG%\x86-windows-static\include" ^
   erc_plus.cpp ^
   /Fe:erc_plus.dp32 ^
   /link /DEF:erc_plus.def ^
   pluginsdk\x32\x32dbg.lib ^
   pluginsdk\x32\x32bridge.lib ^
   "%VCPKG%\x86-windows-static\lib\zydis.lib" ^
   psapi.lib
```

Verifica con `dumpbin /dependents` que no aparece `zydis.dll`.

---

## Solución de problemas

| Síntoma | Causa | Fix |
|---|---|---|
| `Failed to load plugin: erc_plus (ERROR_MOD_NOT_FOUND)` | enlazado contra Zydis dinámico | instala `zydis:x86-windows-static` / `x64-windows-static` y cambia `$vcpkgTriplet` en `build.ps1` |
| `Invalid value: 'erc'` en la consola | el plugin no cargó (ver fila anterior) | revisa `dumpbin /dependents` y la pestaña Log |
| `ZydisDecoderDecodeBuffer` no encontrado | vcpkg instaló Zydis v3, el código usa v4 | `.\vcpkg upgrade zydis` |
| `ZydisDecoderDecodeFull` con 6 args (error C2660) | el código usa API v3 sobre v4 | usar la firma v4 (sin flag de decoding) |
| `__declspec(dllimport)` en símbolos Zydis | falta `ZYDIS_STATIC_BUILD` | asegúrate de que `/DZYDIS_STATIC_BUILD` está en `clArgs` y `#define` al inicio del `.cpp` |
| `pluginsdk\...\*.lib not found` | SDK no extraído junto a `build.ps1` | ver paso 3 |
| Arquitectura incorrecta del `.dpXX` | compilado para target equivocado | recompila con `-Platform both` |
