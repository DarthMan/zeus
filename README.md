# Zeus

Zeus is a 32-bit AMX Mod X + Metamod module for GoldSrc servers (HLDS, ReHLDS, Xash3D, and Svengine / Sven Co-op 5.0+). It provides runtime function calling and hooking, gamedata-driven memory/struct/pdata access, map-scoped struct allocation and packing, entity callback assignment, and standalone BSP/entity ray and hull tracing.

Target version: `0.1.0` (alpha)  
Repository: https://github.com/DarthMan/zeus

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Engine Detection & Early Configuration](#engine-detection--early-configuration)
- [Gamedata Directory Layout](#gamedata-directory-layout)
- [Gamedata Formats & Rules](#gamedata-formats--rules)
  - [types.json](#typesjson)
  - [long/ (Enums)](#long-enums)
  - [class_derivatives/](#class_derivatives)
  - [functions/ & vfuncs/](#functions--vfuncs)
  - [memory/ (Global Variables)](#memory-global-variables)
  - [pdata/](#pdata)
  - [structs/](#structs)
  - [entity_bounds/](#entity_bounds)
- [Identifier & Sigil Resolution](#identifier--sigil-resolution)
- [Server Console Commands](#server-console-commands)
- [IDA Pro Companion (sigil.py)](#ida-pro-companion-sigilpy)
- [Pawn API Reference](#pawn-api-reference)
  - [Engine & Class Info](#engine--class-info)
  - [Function Lookup & Calling](#function-lookup--calling)
  - [Struct Function Pointers & `pmove` Support](#struct-function-pointers--pmove-support)
  - [Hooking & Hook Context](#hooking--hook-context)
  - [Entvars, Globals, Memory & Private Data](#entvars-globals-memory--private-data)
  - [Structures (Read, Write, Allocate, Pack)](#structures-read-write-allocate-pack)
  - [Entity Member Callbacks](#entity-member-callbacks)
  - [Standalone TraceRay & TraceHull](#standalone-traceray--tracehull)
- [Examples](#examples)
- [Building from Source](#building-from-source)

---

## Features

- **Function calling & trampoline hooking**: Resolve non-virtual, virtual, `g_engfuncs` / `dllapi_table` / `newapi_table`, Metamod plugin, third-party AMXX module, and live struct function-pointer slots (e.g. `playermove_t::PM_PlaySound`, `enginefuncs_t`, `DLL_FUNCTIONS`); call functions bypassing or triggering hooks, inspect or override return values (including x86 struct-by-value `sret` returns like `pmtrace_t` and 64-bit `double`), inspect or modify pre-hook parameters, and support `cdecl`, `stdcall`, `thiscall`, and `fastcall`.
- **Full `pmove` (`playermove_t`) support**: Includes gamedata definitions for GameDLL PM exports (`pfnPM_Move`, `pfnPM_Init`, `pfnPM_FindTextureType`), all 29 `playermove_t` callback functions (`PM_PlaySound`, `PM_TraceTexture`, `PM_PlayerTrace`, `PM_TraceLine`, `PM_PlaybackEventFull`, etc.), and nested structs (`playermove_t`, `physent_t`, `usercmd_t`, `pmtrace_t`, `pmplane_t`, `movevars_s`, `trace_t`, `plane_t`, `hull_t`, `model_t`).
- **Signature, symbol, offset, & Sigil lookup**: Supports `@symbol` exports, byte patterns (`\x55\x8B\xEC` or `55 8B EC ?? ??`), hex/decimal RVAs (auto-rebasing Windows IDA `0x10000000` addresses), vtable indexes, and Base-86 Zeus Sigils (v2/v3 compiler-invariant structural fingerprints) with zero-reboot generation via console or IDA Pro (`sigil.py`).
- **Typed struct & memory access**: Read and write fields inside `entvars_t`, `globalvars_t`, `pvPrivateData` (`pdata`), global variables (`memory/`), raw pointers, and nested C++ structs/arrays without duplicate pointer JSONs.
- **Runtime struct allocation & packing**: Zero-allocate single structs or contiguous struct arrays, clone memory structs, pack scattered instances into contiguous arrays (e.g. `Task_t[]` for `Schedule_t::pTasklist`), and intern string pointers in a map-scoped pool cleared automatically on map change.
- **Entity member callbacks**: Assign Pawn forwards directly to `CBaseEntity::m_pfnThink`, `m_pfnTouch`, and `m_pfnUse` with automatic cleanup when an entity's private data is freed.
- **Standalone TraceRay / TraceHull**: Ray and bounding-box hull sweeps against GoldSrc v30 BSP clipnodes/worldspawn and solid/brush/point entities (including studio hitboxes when available, surface normals, 360-degree surface angles, content flags, and texture names) without calling engine `TraceLine`.
- **Early engine limit patching**: Optionally override `maxplayers` (1-32) before map activation via `zeus_config.ini`.

---

## Requirements

- **Server**: 32-bit GoldSrc dedicated or listen server (Windows x86 or Linux i386)
- **Frameworks**: Metamod + AMX Mod X
- **Companion plugin (optional)**: IDA Pro 9.5+ for [sigil.py](sigil.py)

Supported engines (detected automatically at load time):
- Vanilla HLDS (`hlds`)
- ReHLDS (`rehlds`)
- Xash3D (`xash3d`)
- Svengine / Sven Co-op 5.0+ (`sven`)

---

## Installation

1. Copy the compiled module binary into your server's AMX Mod X modules folder:
   - Windows: `addons/amxmodx/modules/zeus_amxx.dll`
   - Linux: `addons/amxmodx/modules/zeus_amxx_i386.so`
2. Place your gamedata tree in `<amxx_datadir>/gamedata/zeus/` (default: `addons/amxmodx/data/gamedata/zeus/`). Zeus reads `amxx_datadir` and `amxx_logs` from `addons/amxmodx/configs/core.ini`.
3. Copy [amxx/scripting/include/zeus.inc](amxx/scripting/include/zeus.inc) and [amxx/scripting/include/zeus_traceray.inc](amxx/scripting/include/zeus_traceray.inc) into `addons/amxmodx/scripting/include/`.
4. Any plugin using `#include <zeus>` or `#include <zeus_traceray>` auto-loads the module via `#pragma reqlib zeus`, or you can add `zeus` to `addons/amxmodx/configs/modules.ini`.

---

## Engine Detection & Early Configuration

At load time Zeus probes `CreateInterface("VREHLDS_HLDS_API_VERSION001")`, `sv_version`, `mp_banana`, and engine `.rdata` signatures to classify the active engine (`hlds`, `rehlds`, `xash3d`, `sven`).

Logs are written to `<amxx_logs>/zeus_YYYYMMDD.log`.

### `zeus_config.ini`

Optional configuration file located at `addons/amxmodx/data/gamedata/zeus/zeus_config.ini`. Uses the same syntax as `core.ini` (whitespace-separated key and value, `;` for comments — do **not** put an `=` sign):

```ini
; Override server slot limit cleanly (clamped to 1..32)
maxplayers 32
```

Zeus locates internal engine `maxClients` storage heuristically in `OnMetaAttach` on Windows and on the first `ServerActivate` on Linux, updating `gpGlobals->maxClients`, `sv_visiblemaxplayers`, and `maxplayers`.

---

## Gamedata Directory Layout

All paths below are relative to `<amxx_datadir>/gamedata/zeus/`:

```text
gamedata/zeus/
├── types.json
├── zeus_config.ini                     (optional)
├── long/                               (enum names -> signed 4-byte ints)
│   └── *.json
├── class_derivatives/
│   ├── all/*.json
│   └── <mod>/*.json
├── functions/
│   ├── mod/{all,<mod>}/[ClassName/]*.json
│   ├── engine/{all,<engine>}/[ClassName/]*.json
│   ├── metamod/{all,<plugin>}/[ClassName/]*.json
│   └── amxx/{all,<module>}/[ClassName/]*.json
├── vfuncs/
│   ├── mod/{all,<mod>}/<ClassName>/*.json
│   ├── engine/{all,<engine>}/<ClassName>/*.json
│   ├── metamod/{all,<plugin>}/<ClassName>/*.json
│   └── amxx/{all,<module>}/<ClassName>/*.json
├── memory/
│   ├── mod/{all,<mod>}/*.json
│   ├── engine/{all,<engine>}/*.json
│   ├── metamod/{all,<plugin>}/*.json
│   └── amxx/{all,<module>}/*.json
├── pdata/
│   └── mod/{all,<mod>}/*.json
├── structs/                            (loaded in increasing override priority)
│   ├── engine/any/**/*.json
│   ├── engine/all/**/*.json
│   ├── engine/<engine>/**/*.json
│   ├── engine/custom/**/*.json
│   ├── mod/all/**/*.json
│   └── mod/<mod>/**/*.json
└── entity_bounds/
    ├── all/*.json
    └── <mod>/*.json
```

Zeus uses its own JSON parser (`ZeusJson`), which supports C/C++ style `//` and `/* */` comments, trailing commas before `}` or `]`, UTF-8 BOMs, and unescaped backslashes inside byte signature strings (`"\x55\x8B\xEC"`).

---

## Gamedata Formats & Rules

### Strict Type & Array Rules

- **No inline array syntax**: Types like `"char[64]"`, `"float*[3]"`, or `"int[10][2]"` are intentionally rejected in `functions/`, `vfuncs/`, `memory/`, `pdata/`, and `structs/`. Always specify the element/base type in `"type"` (or `"return_type"`) alongside `"array_size"`:
  - 1D array: `"array_size": 64`
  - Multi-dimensional array: `"array_size": [3, 4]`
  - OS-specific size: `"array_size": { "windows": 64, "linux": 128 }`
- **Automatic struct & base-type pointers**: If `Foo` exists in `types.json` or `structs/Foo.json`, referencing `Foo*` or `Foo&` resolves automatically. Do not create duplicate `Foo*.json` files.

### `types.json`

Defines primitive, pointer, string, handle, and ABI-special types (such as `Vector`, `Vector2D`, `ehandle`, `string_t`):

```json
{
    "int": { "baseType": "integer", "size": 4, "pass": "value" },
    "unsigned short": { "baseType": "integer", "size": 2, "pass": "value", "unsigned": true },
    "float*": { "baseType": "float", "pass": "pointer", "array_dynamic": true },
    "bool": { "baseType": "integer", "size": 1, "pass": "value", "is_boolean": true },
    "Vector": {
        "baseType": "float",
        "size": 12,
        "elements": 3,
        "pass": "value",
        "handler": "VectorHandler",
        "is_complex_struct_windows": true
    },
    "ehandle": { "baseType": "integer", "size": 4, "pass": "value", "handler": "EhandleHandler" }
}
```

Supported keys per type entry:
- `baseType`: `"integer"`, `"float"`, `"string"`, `"class"`, `"void"`
- `size`, `elements`, `element_size`
- `pass` (or OS-specific `pass_windows` / `pass_linux`): `"value"`, `"pointer"`, `"reference"`
- `is_complex_struct` (or `is_complex_struct_windows` / `is_complex_struct_linux`)
- `handler`: `"none"`, `"VectorHandler"`, `"StringTHandler"`, `"EhandleHandler"`
- `array_dynamic`, `is_boolean`, `unsigned`

### `long/` (Enums)

Each JSON file defines an enum type mapped to a signed 4-byte integer. The single string inside the root array must match the filename stem:

`long/USE_TYPE.json`:
```json
[
    "USE_TYPE"
]
```

### `class_derivatives/`

Maps C++ entity/edict/entvars inheritance hierarchies and Windows/Linux `CBaseEntity` sub-object and `pev` offsets (`base_class` defaults to the filename stem if omitted):

`class_derivatives/cstrike/CBasePlayer.json`:
```json
{
    "base_class": "CBaseEntity",
    "derivatives": [
        "CBaseDelay",
        "CBaseAnimating",
        "CBaseToggle",
        "CBaseMonster",
        "CBasePlayer"
    ],
    "base": { "windows": 0, "linux": 0 },
    "pev": { "windows": 4, "linux": 4 }
}
```

### `functions/` & `vfuncs/`

File stem determines the lookup name (e.g. `GiveNamedItemEx.json` registers `GiveNamedItemEx`). When placed in a class subfolder such as `functions/mod/cstrike/CBasePlayer/GiveNamedItemEx.json`, the parent folder sets the class (`CBasePlayer`), which can also be explicitly specified with `"class"`.

```json
{
    "class": "CBasePlayer",
    "callconv_windows": "thiscall",
    "callconv_linux": "cdecl",
    "return_type": "CBaseEntity*",
    "arguments": [
        { "type": "const char*" },
        { "type": "float*", "array_size": 3 }
    ],
    "sigil": {
        // Generate per-binary values with `zeus sigilscan` or `sigil.py`
        "windows": "mG4:.WS):.o*D<.5>d9.sB3",
        "linux": "@_ZN11CBasePlayer15GiveNamedItemExEPKc"
    }
}
```

Virtual function (`vfuncs/...`) using vtable index fallback:

```json
{
    "class": "CBasePlayer",
    "return_type": "void",
    "indexes": {
        "windows": 0,
        "linux": 2
    }
}
```

Supported JSON keys:
- `class`: Overrides the folder-derived C++ class name (`""` if global).
- `callconv` / `callconv_windows` / `callconv_linux`: `"cdecl"`, `"thiscall"`, `"stdcall"`, `"fastcall"`. Defaults to `thiscall` for class methods on Windows, `cdecl` elsewhere.
- `return_type`: Type string, or `{ "type": "...", "array_size": ... }`. Defaults to `"void"`.
- `array_size`: Optional at root or inside `return_type` object.
- `arguments` / `arguments_windows` / `arguments_linux`: Array of type strings or `{ "type": "...", "array_size": ... }` objects.
- `sigil`: String, per-OS object (`"windows"` / `"linux"`), or object `{ "value"|"sigil"|"signature"|"pattern": "...", "offset": ..., "global": true|false }`.
- `identifiers`: String or per-OS object holding `"0x..."` RVA, integer offset, `@symbol`, or byte pattern. Checked when `sigil` is absent or unresolved.
- `offset` / `sigil_offset`: Signed byte offset (`-4`, `"+0x10"`) applied to resolved matches.
- `global` / `extract_global`: Boolean; if `true`, extracts the referenced global operand from the matched instruction.
- `indexes` (`vfuncs/` only): Vtable slot integer or `{ "windows": N, "linux": M }`.

Metamod and other AMXX modules use subfolders under `functions/metamod/`, `vfuncs/metamod/`, `functions/amxx/`, and `vfuncs/amxx/`:
- `functions/amxx/all/Foo.json` targets AMX Mod X itself (`amxx`).
- `functions/amxx/reapi/CBasePlayer/Foo.json` targets the loaded `reapi` module (`reapi_amxx` -> `reapi_amxx.dll` / `reapi_amxx_i386.so`).
- `functions/metamod/reunion/Foo.json` targets `reunion` (`reunion_metamod`).

### `memory/` (Global Variables)

Defines global variables resolved in module data sections or via code cross-references. Same directory targeting (`mod/`, `engine/`, `metamod/`, `amxx/`) applies. `arguments` is invalid in `memory/`.

```json
{
    "return_type": "float",
    "array_size": 3,
    "sigil": {
        "windows": "...",
        "linux": "@g_vecZero"
    }
}
```

Supported keys:
- `return_type`: Defaults to `"int"`. Can be a string or `{ "type": "...", "array_size": ... }`.
- `array_size`: Supported at root or inside `return_type`.
- `sigil`, `offset` / `sigil_offset`, `identifiers`: Same target resolution rules as `functions/`.

### `pdata/`

Loaded from `pdata/mod/all/` first, then `pdata/mod/<mod>/` (mod overrides `all`).

```json
{
    "class": "CBasePlayer",
    "offsets": {
        "m_pActiveItem": {
            "type": "CBasePlayerItem*",
            "windows": 1492,
            "linux": 1512
        },
        "m_rgAmmo": {
            "type": "int",
            "array_size": 32,
            "windows": 1504,
            "linux": 1524
        },
        "m_pfnThink": {
            "windows": 12,
            "linux": 16
        }
    }
}
```

- Offsets in `pdata/` are **byte offsets** (`windows` / `linux`). Use `-1` to mark an OS as unsupported.
- Any entry starting with `m_pfn` without `"type"` defaults to `"void*"`.
- Special types `"class_value"` and `"class_pointer"` return the sub-object address (`pvPrivateData + offset + byteShift`) or dereferenced 4-byte pointer respectively.
- Inheritance lookup follows `class_derivatives/` and automatically falls back to `"cbase"`.

### `structs/`

Loaded recursively across 6 layers in ascending priority:
`engine/any` -> `engine/all` -> `engine/<engine>` -> `engine/custom` -> `mod/all` -> `mod/<mod>`

Each file's root key (trailing `*` stripped) must match the filename stem:

`structs/mod/all/Task_t.json`:
```json
{
    "Task_t": [
        { "name": "iTask", "type": "int" },
        { "name": "flData", "type": "float" }
    ]
}
```

`structs/mod/all/Schedule_t.json`:
```json
{
    "Schedule_t": [
        { "name": "pTasklist", "type": "Task_t*" },
        { "name": "cTasks", "type": "int" },
        { "name": "iInterruptMask", "type": "int" },
        { "name": "iSoundMask", "type": "int" },
        { "name": "pName", "type": "const char*" }
    ]
}
```

Multi-dimensional / fixed-array example:
```json
{
    "TraceResult": [
        { "name": "fAllSolid", "type": "int" },
        { "name": "fStartSolid", "type": "int" },
        { "name": "fInOpen", "type": "int" },
        { "name": "fInWater", "type": "int" },
        { "name": "flFraction", "type": "float" },
        { "name": "vecEndPos", "type": "Vector" },
        { "name": "flPlaneDist", "type": "float" },
        { "name": "vecPlaneNormal", "type": "Vector" },
        { "name": "pHit", "type": "edict_t*" },
        { "name": "iHitgroup", "type": "int" }
    ]
}
```

Zeus resolves forward-referenced nested structs in multiple passes and computes x86 field alignment and trailing struct padding (`Zeus_GetStructSize`).

### `entity_bounds/`

Optional custom hitboxes (`mins` and `maxs`) for point entities used by `Zeus_TraceRay` and `Zeus_TraceHull`:

```json
{
    "info_player_start": {
        "mins": [-16.0, -16.0, -36.0],
        "maxs": [16.0, 16.0, 36.0]
    }
}
```

---

## Identifier & Sigil Resolution

For each function or variable entry, Zeus attempts resolution in order:

1. **Built-in tables (`ResolveFromTables`)**: Engine functions matching `g_engfuncs` members (`pfn*`), GameDLL functions matching `dllapi_table` (`pfn*`), and `newapi_table` (`pfn*`) resolve directly without requiring patterns.
2. **Sigil (`sigil`)**: Supports Base-86 Sigils (with optional inline `/offset`, `@offset`, or `|offset`), `@symbol` lookups, and byte patterns.
3. **Fallback identifiers (`identifiers`)**: Supports integer/hex offsets (`"0x1234"`, auto-rebasing Windows IDA `0x10000000` addresses), `@symbol`, or `\x` / IDA hex+wildcard patterns.
4. **Virtual index fallback (`vfuncs/`)**: Resolves via vtable index once interrogated through a class, entity, or object pointer.

---

## Server Console Commands

Run in the server console via `zeus <command>`:

| Command | Description |
| :--- | :--- |
| `zeus version` | Prints module version, author, URL, and compile timestamp. |
| `zeus game` | Prints active mod name and GameDLL filename. |
| `zeus engine` | Prints detected GoldSrc engine variant (`hlds`, `rehlds`, `xash3d`, `sven`). |
| `zeus basecount` | Prints number of registered C++ entity classes from `class_derivatives/`. |
| `zeus sigilscan [lib] <hex_addr> [filter]` | Generates a function, mid-function, or global-variable Sigil at the target address/RVA and copies it to the Windows clipboard. |
| `zeus sigscan [lib] <hex_addr>` | Generates a minimal unique byte signature (`\x...` and IDA format) and copies it to the clipboard. |
| `zeus search [pattern_or_sigil] [lib]` | Checks match uniqueness in the target library (`mod`, `engine`, `metamod`, `amxx`, `<name>_metamod`, `<name>_amxx`). With no arguments, validates the last scanned buffer. |
| `zeus reload` | Hot-reloads `class_derivatives/`, `pdata/`, `structs/`, `functions/`, `vfuncs/`, `memory/`, and `entity_bounds/` without destroying live `Zeus_CreateStruct` allocations. |

`<lib>` defaults to `mod` (or auto-detects from raw live address). When a library is specified, `<hex_addr>` can be an RVA, live virtual address, or default `0x10000000` Windows IDA imagebase address.

---

## IDA Pro Companion (`sigil.py`)

[sigil.py](sigil.py) (`Sigil Maker v2.0`) is an IDAPython plugin for **IDA Pro 9.5+** (32-bit x86 binaries). It implements the same disassembly, Base-86 codec, mid-function, global-operand, and Sigil v3 canonical feature-set algorithm as Zeus.

### Setup & Usage in IDA

1. Copy [sigil.py](sigil.py) into your IDA Pro `plugins/` directory (or run it directly inside IDA via `File -> Script file...`).
2. Open the Disassembly or Pseudocode view and right-click -> **Sigil Maker** (or press `Ctrl-Alt-G`):
   - **Create Sigil**: Generate a Sigil from function start, current cursor/selection (mid-function), cross-references (xref), or best available method, with options to target the global variable operand at the cursor or rebuild the binary Sigil cache. The resulting Sigil is copied to the clipboard.
   - **Find sigil address**: Paste a Zeus Sigil and jump directly to its matching function, offset, or global variable in the IDB.

---

## Pawn API Reference

Includes: [amxx/scripting/include/zeus.inc](amxx/scripting/include/zeus.inc) and [amxx/scripting/include/zeus_traceray.inc](amxx/scripting/include/zeus_traceray.inc).

### Engine & Class Info

- `native ZeusEngine: Zeus_GetEngineType();` — Returns `Zeus_Engine_HLDS` (0), `Zeus_Engine_ReHLDS` (1), `Zeus_Engine_Xash3d` (2), or `Zeus_Engine_Sven` (3).
- `native Zeus_GetEngineName(szEngineName[], const iLen);` — Copies `"hlds"`, `"rehlds"`, `"xash3d"`, or `"sven"`.
- `native Zeus_GetClassCount();` — Returns number of valid entity classnames exported by the GameDLL.
- `native Zeus_GetEntityClassName(const iIndex, szClassName[], const iLen);` — Retrieves exported entity classname at 0-based `iIndex`.
- `native bool: Zeus_IsNullPointer();` — Checks whether the last resolved pointer/result was null.

### Function Lookup & Calling

- `native ZeusFunction: Zeus_GetFunction(const szName[], const szClass[] = "");`
- `native ZeusFunction: Zeus_GetFunctionFromClass(const szEntityClass[], const szName[], const szClass[] = "");` — Spawns a temporary entity to resolve a virtual slot.
- `native ZeusFunction: Zeus_GetFunctionFromEntity(const iEntId, const szName[], const szClass[] = "");`
- `native ZeusFunction: Zeus_GetFunctionFromObject(const any: pObject, const szName[], const szClass[] = "");` — For non-entity vtable objects such as `CGameRules`.
- `native ZeusFunction: Zeus_CreateFunctionFromStruct(const any: pBaseAddress, const szStructName[], const szMemberName[], const szFuncName[] = "");` — Resolves a function-pointer member from a live struct (e.g. `pmove->PM_PlaySound`) into a `ZeusFunction` handle supporting both hooking and calling.
- `native Zeus_GetFunctionAddress(ZeusFunction: hFunc);`
- `native any: Zeus_CallFunction(ZeusFunction: iFuncHandle, any: ...);` — Temporarily disarms any active Zeus hook on the target so hooks are not triggered.
- `native any: Zeus_CallFunctionEx(ZeusFunction: iFuncHandle, any: ...);` — Calls through active Zeus hooks (`super` / normal entry point).
- `native any: Zeus_CallFunctionFromStruct(const any: pBaseAddress, const szStructName[], const szMemberName[], any: ...);` — Calls a struct function-pointer slot directly while bypassing active Zeus hooks.
- `native any: Zeus_CallFunctionExFromStruct(const any: pBaseAddress, const szStructName[], const szMemberName[], any: ...);` — Calls a struct function-pointer slot and triggers any active Zeus hooks.
- `native Zeus_GetVectorResult(Float: fVecOutput[3]);`
- `native Zeus_GetArrayResult(any: arrOutput[]);` — Copies 1D or N-D return arrays when `return_type` uses `array_size`.
- `native Zeus_GetStringResult(szOutput[], iLen);`

For class methods, the first variadic argument after `iFuncHandle` is always the `this` pointer / entity ID.

### Struct Function Pointers & `pmove` Support

Zeus supports reading, modifying, calling, and hooking `playermove_t` (`pmove`) data and callbacks across HLDS, ReHLDS, Xash3D, and Sven Co-op:

- **Structs (`structs/engine/all/`)**: `playermove_t`, `physent_t`, `usercmd_t`, `pmtrace_t`, `pmplane_t`, `movevars_s`, `hull_t`, `model_t`, `plane_t`, and `trace_t`.
- **GameDLL PM exports (`functions/mod/all/`)**: `pfnPM_Move`, `pfnPM_Init`, and `pfnPM_FindTextureType` (plus 1-byte `char` return handling).
- **All 29 `playermove_t` engine callbacks (`functions/engine/all/`)**: `PM_Info_ValueForKey`, `PM_Particle`, `PM_TestPlayerPosition`, `Con_NPrintf`, `Con_DPrintf`, `Con_Printf`, `Sys_FloatTime`, `PM_StuckTouch`, `PM_PointContents`, `PM_TruePointContents`, `PM_HullPointContents`, `PM_PlayerTrace`, `PM_TraceLine`, `RandomLong`, `RandomFloat`, `PM_GetModelType`, `PM_GetModelBounds`, `PM_HullForBsp`, `PM_TraceModel`, `COM_FileSize`, `COM_LoadFile`, `COM_FreeFile`, `memfgets`, `PM_PlaySound`, `PM_TraceTexture`, `PM_PlaybackEventFull`, `PM_PlayerTraceEx`, `PM_TestPlayerPositionEx`, and `PM_TraceLineEx`.
- **Struct-by-value (`sret`) & `double` ABI support**: Functions returning structs by value (such as `PM_PlayerTrace` and `PM_PlayerTraceEx` returning `pmtrace_t`) yield a `pmtrace_t*` pointer directly readable/writable via `Zeus_GetStructMember`, `Zeus_SetStructMember`, `Zeus_GetHookReturn`, and `Zeus_SetHookReturn`. `double` returns (such as `Sys_FloatTime`) map to Pawn `Float:`.
- **Callback pointer arguments**: `pfnIgnore` callback arguments in `PM_PlayerTraceEx`, `PM_TestPlayerPositionEx`, and `PM_TraceLineEx` accept `0` or a raw callback pointer (`void*`).
- **Safe hook unregistration**: `Zeus_RemoveHook` can safely be called from inside an active pre/post hook callback (for example, capturing `g_pMove` in `OnPM_Move_Post` or `OnPM_Init_Post` and unregistering the setup hook immediately).

Example plugin: [amxx/scripting/zeus_pmove_test.sma](amxx/scripting/zeus_pmove_test.sma).

### Hooking & Hook Context

Hook return enum `ZeusHookReturn`: `Zeus_Ignored` (0), `Zeus_Handled` (1), `Zeus_Override` (2), `Zeus_Supercede` (3).

- `native ZeusHook: Zeus_CreateHook(ZeusFunction: hFunction, const szCallback[], const bool: bPost = false);`
- `native ZeusHook: Zeus_CreateHookFromObject(const any: pObject, const szName[], const szClass[], const szCallback[], const bool: bPost = false);`
- `native bool: Zeus_RemoveHook(ZeusHook: hFunction);`
- `native any: Zeus_GetHookReturn(any:...);` — Reads scalar return, `Zeus_GetHookReturn(szBuf, maxLen)`, or `Zeus_GetHookReturn(fVecOrArr)`.
- `native Zeus_SetHookReturn(any:...);` — Sets override return value inside a hook callback.
- `native Zeus_SetHookParam(iParam, any:...);` — Rewrites 1-based parameter in pre-hook callbacks (`1` is `this`/entity ID on class methods). Do not use on struct pointer parameters; modify members via `Zeus_SetStructMember` instead.

### Entvars, Globals, Memory & Private Data

- `native any: Zeus_GetEntVar(iEntity, const szMember[], any:...);`
- `native Zeus_SetEntVar(iEntity, const szMember[], any:...);`
- `native any: Zeus_GetGlobalVar(const szMember[], any:...);`
- `native Zeus_SetGlobalVar(const szMember[], any:...);`
- `native any: Zeus_GetVariable(const szName[], any:...);` — Reads a global registered in `memory/`.
- `native Zeus_SetVariable(const szName[], const any:...);` — Writes a global registered in `memory/`.
- `native any: Zeus_GetPrivateData(const iEnt, const szClassName[], const szMemberName[], any:...);`
- `native Zeus_SetPrivateData(const iEnt, const szClassName[], const szMemberName[], any:...);`
- `native any: Zeus_GetAddressMember(const any: hAddress, const szType[], any:...);`
- `native Zeus_SetAddressMember(const any: hAddress, const szType[], const any:...);`

### Structures (Read, Write, Allocate, Pack)

Struct allocations live in Zeus's map-scoped pool and are freed automatically in `ServerDeactivate` (or manually via `Zeus_FreeStruct`). String values written to `char*` / `const char*` fields (`Zeus_SetStructMember`) are interned in a deduplicated pool with map lifetime.

- `native Zeus_GetStructSize(const szStructName[]);` — Returns `sizeof` in bytes including alignment and tail padding.
- `native any: Zeus_CreateStruct(const szStructName[], const iCount = 1);` — Allocates `iCount` zero-initialized contiguous structs.
- `native any: Zeus_CloneStruct(const any: pSourceAddress, const szStructName[], const iCount = 1);`
- `native any: Zeus_PackStructs(const any: rgStructs[], const iCount, const szStructName[] = "");` — Packs individual pointers into one contiguous array (`szStructName` is auto-detected when elements came from `Zeus_CreateStruct`).
- `native any: Zeus_GetStructFromAddress(const any: pBaseAddress, const szStructName[], const iElementIndex = 0);` — Returns `pBaseAddress + iElementIndex * sizeof(szStructName)` after validating the struct definition.
- `native bool: Zeus_FreeStruct(const any: pStructAddress);`
- `native any: Zeus_GetStructMember(any: pBaseAddress, const szStructName[], const szMemberName[], any:...);`
- `native Zeus_SetStructMember(any: pBaseAddress, const szStructName[], const szMemberName[], any:...);`

### Entity Member Callbacks

Requires `pfnOnFreeEntPrivateData` (or `pfnFreeEntPrivateData`) gamedata and valid `CBaseEntity` byte offsets for `m_pfnThink`, `m_pfnTouch`, `m_pfnUse` in `pdata/`.

- `native Zeus_SetThink(const iEnt, const szCallBack[] = "", const Float: fNextThink = 0.0);` — Callback: `public OnEntityThink(const iEnt)`. Passing `""` / `NULL_STRING` clears `m_pfnThink` and zeroes `nextthink`.
- `native Zeus_SetTouch(const iEnt, const szCallBack[] = "");` — Callback: `public OnEntityTouch(const iEnt, const iOther)`.
- `native Zeus_SetUse(const iEnt, const szCallBack[] = "");` — Callback: `public OnEntityUse(const iEnt, const iActivator, const iCaller, const iUseType, const Float: flValue)`.

### Standalone TraceRay & TraceHull

Defined in [amxx/scripting/include/zeus_traceray.inc](amxx/scripting/include/zeus_traceray.inc). Traces execute in C++ directly against BSP lumps (`maps/<map>.bsp`), `entity_bounds/`, and loaded entities. Returned `ZeusTrace` handles must be closed with `Zeus_CloseTrace`.

- `native ZeusTrace: Zeus_TraceRay(const Float: fVecStart[3], const Float: fVecEndOrDir[3], const iFlags, const ZeusRayType: eRayType = RayType_EndPoint, const szFilter[] = "", const any: iData = 0, const ZeusTraceType: eTraceType = TRACE_EVERYTHING);`
- `native ZeusTrace: Zeus_TraceHull(const Float: fVecStart[3], const Float: fVecEnd[3], const Float: fVecMins[3], const Float: fVecMaxs[3], const iFlags, const szFilter[] = "", const any: iData = 0, const ZeusTraceType: eTraceType = TRACE_EVERYTHING);`
- `native bool: Zeus_CloseTrace(&ZeusTrace: hTrace);` — Frees trace result and sets `hTrace` to `ZEUS_INVALID_TRACE`.
- `native bool: Zeus_DidHit(const ZeusTrace: hTrace);`
- `native Float: Zeus_GetTraceFraction(const ZeusTrace: hTrace);`
- `native Zeus_GetTraceEndPosition(const ZeusTrace: hTrace, Float: fVecEndPos[3]);`
- `native Zeus_GetTracePlaneNormal(const ZeusTrace: hTrace, Float: fVecNormal[3]);`
- `native bool: Zeus_GetTraceSurfaceAngles(const ZeusTrace: hTrace, Float: fVecAngles[3], const ZeusSurfaceAngleMode: eMode = SurfaceAngle_BrushEdge);`
- `native Zeus_GetTraceEntity(const ZeusTrace: hTrace);` — `0` for worldspawn, entity index, or `-1` on miss.
- `native bool: Zeus_StartSolid(const ZeusTrace: hTrace);`
- `native bool: Zeus_AllSolid(const ZeusTrace: hTrace);`
- `native bool: Zeus_InOpen(const ZeusTrace: hTrace);`
- `native bool: Zeus_InWater(const ZeusTrace: hTrace);`
- `native Zeus_GetTraceContents(const ZeusTrace: hTrace);`
- `native Zeus_GetTraceTexture(const ZeusTrace: hTrace, szTexture[], const iMaxLen);`

Filter callback signature:
```pawn
public bool: MyTraceFilter(const iEntity, const iContentsMask, const any: iData)
```
Return `true` to allow hitting `iEntity`, or `false` to skip it.

---

## Examples

### 1. Hooking a Function and Editing a `TraceResult*` Struct

```pawn
#include <amxmodx>
#include <zeus>

new ZeusFunction: g_hTraceLine;

public plugin_precache()
{
    g_hTraceLine = Zeus_GetFunction("pfnTraceLine");
    if (g_hTraceLine != ZEUS_INVALID_FUNCTION)
    {
        Zeus_CreateHook(g_hTraceLine, "OnTraceLine", true);
    }
}

public ZeusHookReturn: OnTraceLine(Float:vStart[3], Float:vEnd[3], iNoMonsters, iSkipEnt, pTraceResult)
{
    if (Zeus_GetStructMember(pTraceResult, "TraceResult", "fAllSolid"))
    {
        return Zeus_Ignored;
    }

    Zeus_SetStructMember(pTraceResult, "TraceResult", "flFraction", 1.0);
    return Zeus_Handled;
}
```

### 2. Building & Packing `Task_t[]` for a Custom `Schedule_t`

```pawn
#include <amxmodx>
#include <zeus>

static g_pSchedule;
static g_pPackTasks;

public plugin_precache()
{
    new rgTasks[2];
    rgTasks[0] = Zeus_CreateStruct("Task_t");
    Zeus_SetStructMember(rgTasks[0], "Task_t", "iTask", 1);
    Zeus_SetStructMember(rgTasks[0], "Task_t", "flData", 0.0);

    rgTasks[1] = Zeus_CreateStruct("Task_t");
    Zeus_SetStructMember(rgTasks[1], "Task_t", "iTask", 2);
    Zeus_SetStructMember(rgTasks[1], "Task_t", "flData", 0.5);

    g_pPackTasks = Zeus_PackStructs(rgTasks, sizeof(rgTasks));

    g_pSchedule = Zeus_CreateStruct("Schedule_t");
    Zeus_SetStructMember(g_pSchedule, "Schedule_t", "pTasklist", g_pPackTasks);
    Zeus_SetStructMember(g_pSchedule, "Schedule_t", "cTasks", sizeof(rgTasks));
    Zeus_SetStructMember(g_pSchedule, "Schedule_t", "pName", "CustomSchedule");

    // Inspect packed elements by index or byte offset
    for (new i = 0; i < sizeof(rgTasks); i++)
    {
        new pElem = Zeus_GetStructFromAddress(g_pPackTasks, "Task_t", i);
        log_amx("Task %d -> iTask=%d", i, Zeus_GetStructMember(pElem, "Task_t", "iTask"));
    }
}
```

### 3. Standalone BSP / Entity Trace with Surface Alignment

```pawn
#include <amxmodx>
#include <zeus>
#include <zeus_traceray>

public bool: FilterIgnoreEnt(const iEntity, const iContentsMask, const any: iIgnoreEnt)
{
    return (iEntity != iIgnoreEnt);
}

public TracePlayerAim(const iPlayer)
{
    new Float:vecStart[3], Float:vecViewOfs[3], Float:vecViewAngles[3];
    Zeus_GetEntVar(iPlayer, "origin", vecStart);
    Zeus_GetEntVar(iPlayer, "view_ofs", vecViewOfs);
    Zeus_GetEntVar(iPlayer, "v_angle", vecViewAngles);

    vecStart[0] += vecViewOfs[0];
    vecStart[1] += vecViewOfs[1];
    vecStart[2] += vecViewOfs[2];

    new ZeusTrace: hTrace = Zeus_TraceRay(
        vecStart,
        vecViewAngles,
        ZEUS_MASK_SHOT,
        RayType_Angles,
        "FilterIgnoreEnt",
        iPlayer,
        TRACE_EVERYTHING
    );

    if (Zeus_DidHit(hTrace))
    {
        new Float:vecHit[3], Float:vecAngles[3];
        new szTexture[32];

        Zeus_GetTraceEndPosition(hTrace, vecHit);
        Zeus_GetTraceSurfaceAngles(hTrace, vecAngles, SurfaceAngle_BrushEdge);
        Zeus_GetTraceTexture(hTrace, szTexture, charsmax(szTexture));

        server_print("Hit tex=%s ent=%d frac=%.3f", szTexture, Zeus_GetTraceEntity(hTrace), Zeus_GetTraceFraction(hTrace));
    }

    Zeus_CloseTrace(hTrace);
}
```

### 4. Hooking & Calling `pmove->PM_PlaySound`

```pawn
#include <amxmodx>
#include <zeus>

new g_pMove = 0;
new ZeusHook: g_hHookPM_Move = ZEUS_INVALID_HOOK;
new ZeusFunction: g_hFuncPM_PlaySound = ZEUS_INVALID_FUNCTION;

public plugin_precache()
{
    new ZeusFunction: hFuncPM_Move = Zeus_GetFunction("pfnPM_Move");
    if (hFuncPM_Move != ZEUS_INVALID_FUNCTION)
    {
        g_hHookPM_Move = Zeus_CreateHook(hFuncPM_Move, "OnPM_Move_Post", true);
    }
}

public OnPM_Move_Post(const pMove, const iServer)
{
    g_pMove = pMove;

    // Safely unregister one-shot setup hook after capturing pMove
    if (g_hHookPM_Move != ZEUS_INVALID_HOOK)
    {
        Zeus_RemoveHook(g_hHookPM_Move);
        g_hHookPM_Move = ZEUS_INVALID_HOOK;
    }

    g_hFuncPM_PlaySound = Zeus_CreateFunctionFromStruct(g_pMove, "playermove_t", "PM_PlaySound");
    if (g_hFuncPM_PlaySound != ZEUS_INVALID_FUNCTION)
    {
        Zeus_CreateHook(g_hFuncPM_PlaySound, "OnPM_PlaySound_Pre", false);
    }
}

public ZeusHookReturn: OnPM_PlaySound_Pre(const iChannel, const szSample[], const Float: fVolume, const Float: fAttenuation, const iFlags, const iPitch)
{
    new iID = g_pMove ? (Zeus_GetStructMember(g_pMove, "playermove_t", "player_index") + 1) : 0;
    server_print("PM_PlaySound: id=%d sample=%s vol=%.2f", iID, szSample, fVolume);

    // Call without triggering hooks:
    // Zeus_CallFunctionFromStruct(g_pMove, "playermove_t", "PM_PlaySound", iChannel, szSample, fVolume, fAttenuation, iFlags, iPitch);

    // Call triggering hooks:
    // Zeus_CallFunctionExFromStruct(g_pMove, "playermove_t", "PM_PlaySound", iChannel, szSample, fVolume, fAttenuation, iFlags, iPitch);

    return Zeus_Ignored;
}
```

---

## Building from Source

Set the three SDK path environment variables before configuring any build:

- `HLSDK` — Path to Half-Life SDK root (`common/`, `dlls/`, `engine/`, `pm_shared/`, `public/`)
- `METAMOD` — Path to Metamod source root (`metamod/`)
- `AMXX` — Path to AMX Mod X source root (`public/`)

### AMBuild (Windows & Linux, Recommended)

Requires Python 3, [AMBuild](https://github.com/alliedmodders/ambuild), and a 32-bit C++20 toolchain (MSVC `x86` on Windows, `gcc-multilib` / `g++-multilib` or `clang -m32` on Linux).

Windows (`x86 Native Tools Command Prompt`):
```bat
mkdir build
cd build
python ..\configure.py
ambuild
```
Output: `build\zeus_amxx\windows-x86\zeus_amxx.dll`

Linux (`-m32`):
```bash
mkdir build_linux
cd build_linux
CC=gcc CXX=g++ python3 ../configure.py
ambuild
```
Output: `build_linux/zeus_amxx_i386/linux-x86_64/zeus_amxx_i386.so` (or `linux-x86/` when configured on a 32-bit host).

[configure.py](configure.py) reads the base version from [product.version](product.version) and automatically generates `utils/Zeus_Version_Auto.h` as `<major>.<minor>.<release>-git<commits>` (or the exact SemVer Git tag when tagged, falling back to `0.1.0-dev` when `.git` is absent).

AMBuild compiles [lcom.c](lcom.c) and wraps GLIBC symbols so the `.so` remains compatible with older Linux dedicated servers while using C++20 features.

### GitHub Actions CI

Pushes and pull requests to `alpha` or `main` run [.github/workflows/ambuild.yml](.github/workflows/ambuild.yml), which checks out `alliedmodders/hlsdk`, `alliedmodders/metamod-hl1`, and `alliedmodders/amxmodx`, builds both `zeus_amxx.dll` and `zeus_amxx_i386.so` via AMBuild, packages them together with `amxx/` as workflow artifacts, and automatically publishes pushes on `alpha` to the rolling `alpha-latest` release.

### Linux CMake (`build.sh`)

```bash
./build.sh -c=gcc -j=4
```

Supported `-c=` values: `gcc`, `clang`, `icc`, `zig`. Note that [CMakeLists.txt](CMakeLists.txt) only globs `*.cpp` and `amxxsdk/*.cpp` (use AMBuild when you want [lcom.c](lcom.c) GLIBC symbol wrapping enabled).

### Visual Studio

Open [zeus.slnx](zeus.slnx) / [zeus.vcxproj](zeus.vcxproj) targeting `Win32` (`x86`) with `HLSDK`, `METAMOD`, and `AMXX` configured.
