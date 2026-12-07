#if defined _zeus_included
    #endinput
#endif
#define _zeus_included

#pragma reqlib zeus
#if !defined AMXMODX_NOAUTOLOAD
    #pragma loadlib zeus
#endif

/**
 * Global Constants
 */
#define ZEUS_INVALID_ENTITY -1
#define ZEUS_INVALID_FUNCTION ZeusFunction: 0
#define ZEUS_INVALID_HOOK ZeusHook: 0

/**
 * Hook Return Types
 */
enum ZeusHookReturn
{
    Zeus_Ignored = 0,    // Forward ignored, engine continues
    Zeus_Handled,        // Forward handled, engine continues
    Zeus_Override,       // Forward handled, return value is overridden
    Zeus_Supercede       // Forward handled, engine call is skipped
};

enum ZeusEngine
{
    Zeus_Engine_HLDS = 0,
    Zeus_Engine_ReHLDS,
    Zeus_Engine_Xash3d,
    Zeus_Engine_Sven
};

/**
 * Retrieves the specific GoldSrc engine variant the server is currently running on.
 *
 * Zeus dynamically structurally analyzes the engine at runtime to determine its architecture.
 * This native allows plugin developers to safely branch their logic and execute engine-specific 
 * code without relying on fragile CVAR checks or unreliable string matching.
 *
 * @return      A ZeusEngine enum value representing the active engine architecture:
 *              Zeus_Engine_HLDS   (0) - Original Valve architecture (Vanilla HLDS)
 *              Zeus_Engine_ReHLDS (1) - Reverse-engineered HLDS
 *              Zeus_Engine_Xash3d (2) - Xash3D custom open-source engine
 *              Zeus_Engine_Sven   (3) - Sven Co-op's proprietary Svengine (Version 5.0+)
 */
native ZeusEngine: Zeus_GetEngineType();

/**
 * Retrieves the name of the engine as a string to use in plugins.
 *
 * @param szEngineName        String holding the name of the engine.
 * @param iLen                The length of the string.
 *
 * @return                    Length of the string
 */
native Zeus_GetEngineName(szEngineName[], const iLen);

/**
 * Retrieves the total number of valid entity classes exported by the GameDLL binary.
 *
 * @return              Total count of valid entity classnames.
 */
native Zeus_GetClassCount();

/**
 * Retrieves an entity classname at the specified index from the cached export list.
 *
 * @param iIndex        The 0-based index of the classname (0 <= iIndex < Zeus_GetClassCount()).
 * @param szClassName   The character buffer where the classname will be stored.
 * @param iLen          The maximum length of the output buffer.
 *
 * @return              The number of characters successfully written, or 0 on failure.
 */
native Zeus_GetEntityClassName(const iIndex, szClassName[], const iLen);

/**
 * Retrieves a handle to a registered function.
 * Use this for non-virtual (static/global) functions.
 *
 * @param szName        The name of the function (matches the JSON filename).
 * @param szClass       The class name (e.g., "CBasePlayer"). Leave empty for global functions.
 *
 * @return              A handle to the function, or ZEUS_INVALID_FUNCTION on failure.
 */
native ZeusFunction: Zeus_GetFunction(const szName[], const szClass[] = "");

/**
 * Retrieves a handle to a virtual function by interrogating a specific entity class.
 * This spawns a temporary "ghost" entity to resolve the VTable address.
 *
 * @param szEntityClass  The entity classname to spawn (e.g., "player", "info_target", "hostage_entity").
 * @param szName         The name of the function (matches the JSON filename).
 * @param szClass        The class name (e.g., "CBasePlayer").
 *
 * @return               A handle to the function, or ZEUS_INVALID_FUNCTION on failure.
 */
native ZeusFunction: Zeus_GetFunctionFromClass(const szEntityClass[], const szName[], const szClass[] = "");

/**
 * Retrieves a handle to a virtual function using a live entity.
 * Prefer this over Zeus_GetFunctionFromClass when an entity of the target class is already spawned.
 *
 * @param iEntId         The index of the live entity to use for resolving the VTable.
 * @param szName         The name of the function (matches the JSON filename).
 * @param szClass        The class name (e.g., "CBasePlayer").
 *
 * @return               A handle to the function, or ZEUS_INVALID_FUNCTION on failure.
 */
native ZeusFunction: Zeus_GetFunctionFromEntity(const iEntId, const szName[], const szClass[] = "");

/**
 * Retrieves a handle to a virtual function using a raw C++ object pointer.
 * Use this for non-entity classes (such as CGameRules) that have a VTable.
 *
 * @param pObject        The raw memory pointer to the C++ object instance.
 * @param szName         The name of the function (matches the JSON filename).
 * @param szClass        The class name (e.g., "CGameRules").
 *
 * @return               A handle to the function, or ZEUS_INVALID_FUNCTION on failure.
 */
native ZeusFunction: Zeus_GetFunctionFromObject(const any: pObject, const szName[], const szClass[] = "");

/**
 * Resolves and binds a function handle from a function-pointer member inside a live memory structure
 * (for example, pmove->PM_PlaySound on playermove_t, or function slots on enginefuncs_t / DLL_FUNCTIONS).
 * The returned ZeusFunction handle supports both hooking (Zeus_CreateHook) and calling (Zeus_CallFunction / Zeus_CallFunctionEx).
 *
 * @param pBaseAddress   The memory pointer to the structure instance (e.g., pmove).
 * @param szStructName   The name of the structure definition (e.g., "playermove_t").
 * @param szMemberName   The name of the function-pointer member inside the struct (e.g., "PM_PlaySound").
 * @param szFuncName     Optional function JSON name if different from szMemberName (defaults to szMemberName).
 *
 * @return               A handle to the resolved function, or ZEUS_INVALID_FUNCTION on failure.
 */
native ZeusFunction: Zeus_CreateFunctionFromStruct(const any: pBaseAddress, const szStructName[], const szMemberName[], const szFuncName[] = "");

/**
 * Retrieves the raw physical memory address of a resolved Zeus function.
 * 
 * @param hFunc          The handle to the Zeus function.
 *
 * @return               The 32-bit memory pointer as an integer, or 0 on failure.
 */
native Zeus_GetFunctionAddress(ZeusFunction: hFunc);

/**
 * Executes a function without triggering its hooks.
 *
 * If the function is a class member, the first argument after the handle 
 * MUST be the entity index (the 'this' pointer).
 *
 * @param iFuncHandle   The ZeusFunction handle.
 * @param ...           The arguments required by the function.
 *
 * @return              The result (int, bool, float, or EntID).
 *                      For Vectors or Strings, use Result retrieval natives immediately after.
 */
native any: Zeus_CallFunction(ZeusFunction: iFuncHandle, any: ...);

/**
 * Calls a function and triggers its hooks.
 * 
 * If the function is a class member, the first argument after the handle 
 * MUST be the entity index (the 'this' pointer).
 *
 * @param iFuncHandle   The ZeusFunction handle.
 * @param ...           The arguments required by the function.
 *
 * @return              The result (int, bool, float, or EntID).
 *                      For Vectors or Strings, use Result retrieval natives immediately after.
 */
native any: Zeus_CallFunctionEx(ZeusFunction: iFuncHandle, any: ...);

/**
 * Calls a function-pointer member directly from a structure instance without triggering active Zeus hooks.
 *
 * @param pBaseAddress   The memory pointer to the structure instance (e.g., pmove).
 * @param szStructName   The name of the structure definition (e.g., "playermove_t").
 * @param szMemberName   The name of the function-pointer member inside the struct (e.g., "PM_PlaySound").
 * @param ...            The arguments required by the function.
 *
 * @return               The result (int, bool, float, struct pointer, or EntID).
 *                       For Vectors or Strings, use Result retrieval natives immediately after.
 */
native any: Zeus_CallFunctionFromStruct(const any: pBaseAddress, const szStructName[], const szMemberName[], any: ...);

/**
 * Calls a function-pointer member directly from a structure instance and triggers any active Zeus hooks
 * (behaving identically to Zeus_CallFunctionEx).
 *
 * @param pBaseAddress   The memory pointer to the structure instance (e.g., pmove).
 * @param szStructName   The name of the structure definition (e.g., "playermove_t").
 * @param szMemberName   The name of the function-pointer member inside the struct (e.g., "PM_PlaySound").
 * @param ...            The arguments required by the function.
 *
 * @return               The result (int, bool, float, struct pointer, or EntID).
 *                       For Vectors or Strings, use Result retrieval natives immediately after.
 */
native any: Zeus_CallFunctionExFromStruct(const any: pBaseAddress, const szStructName[], const szMemberName[], any: ...);

/**
 * Checks if the last pointer resolved by the manager was null.
 * Useful after Zeus_GetFunctionFromClass to ensure the address is valid.
 *
 * @return              True if the pointer is null (equals to nullptr), false otherwise.
 */
native bool: Zeus_IsNullPointer();

/**
 * Retrieves the Vector result from the last Zeus_CallFunction execution.
 * 
 * @param fVecOutput    The float array [3] where the vector will be stored.
 *
 * @return              1 on success, 0 otherwise.
 */
native Zeus_GetVectorResult(Float: fVecOutput[3]);

/**
 * Retrieves a 1D or multi-dimensional array result from the last Zeus_CallFunction execution
 * when the function JSON specifies "array_size" on its return_type (e.g. float* with [4] or [3, 3]).
 *
 * @param arrOutput     The Pawn 1D or multi-dimensional array where elements will be copied.
 *
 * @return              1 on success, 0 otherwise.
 */
native Zeus_GetArrayResult(any: arrOutput[]);

/**
 * Retrieves the String result from the last Zeus_CallFunction execution.
 * 
 * @param szOutput      The character array where the string will be copied.
 * @param iLen          The maximum length of the output buffer.
 *
 * @return              The number of characters successfully copied.
 */
native Zeus_GetStringResult(szOutput[], iLen);

/**
 * Creates a Trampoline hook for a function.
 * @param hFunction      The ZeusFunction handle to hook.
 * @param szCallback     The name of the public callback function.
 * @param bPost          The phase to hook (false for pre, true for post).
 *
 * @return               A handle to the hook, or ZEUS_INVALID_HOOK on failure.
 */
native ZeusHook: Zeus_CreateHook(ZeusFunction: hFunction, const szCallback[], const bool: bPost = false);

/**
 * Creates a Trampoline hook for a virtual function directly from a raw C++ object pointer.
 *
 * @param pObject        The raw memory pointer to the C++ object instance.
 * @param szName         The name of the function (matches the JSON filename).
 * @param szClass        The class name (e.g., "CGameRules").
 * @param szCallback     The name of the public callback function.
 * @param bPost          The phase to hook (false for pre, true for post).
 *
 * @return               A handle to the hook, or ZEUS_INVALID_HOOK on failure.
 */
native ZeusHook: Zeus_CreateHookFromObject(const any: pObject, const szName[], const szClass[], const szCallback[], const bool: bPost = false);

/**
 * Removes an existing hook and restores original instructions.
 *
 * @param hFunction      The ZeusHook handle to remove.
 *
 * @return               True on success, false otherwise.
 */
native bool: Zeus_RemoveHook(ZeusHook: hFunction);

/**
 * Retrieves the return value of the currently active hooked function.
 * MUST be called inside a Zeus hook callback (typically a Post hook).
 * 
 * For standard types (integer, float, entity ID), it returns the value directly:
 *   new iVal = Zeus_GetHookReturn();
 *   new Float:fVal = Float:Zeus_GetHookReturn();
 *
 * For Strings, pass the output buffer and max length:
 *   Zeus_GetHookReturn(szBuffer, charsmax(szBuffer));
 *
 * For Vectors/Arrays, pass the float array:
 *   Zeus_GetHookReturn(fVectorOutput);
 *
 * @param ...           Optional buffer and length for String/Vector returns.
 *
 * @return              The return value of the hooked function (or 1 for string/vector success).
 */
native any: Zeus_GetHookReturn(any:...);

/**
 * Overrides the return value of the currently active hooked function.
 * MUST be called inside a Zeus hook callback (e.g., alongside Zeus_Override or Zeus_Supercede).
 *
 * @param ...           The new return value (integer, float, string, vector array, or Entity ID).
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_SetHookReturn(any:...);

/**
 * Overwrites a parameter of the currently active hooked function before it reaches the engine.
 * MUST be called inside a ZeusHook_Pre callback.
 *
 * Note: If the function belongs to a class (e.g., CBasePlayer), parameter 1 
 * is ALWAYS the entity ID (the 'this' pointer). The actual function arguments begin at parameter 2.
 *
 * IMPORTANT: Do NOT use this for complex structs passed by pointer (e.g., TraceResult*).
 * For struct pointers, use Zeus_SetStructMember directly on the memory address instead.
 *
 * @param iParam        The index of the parameter to modify (1-based).
 * @param ...           The new value (integer, float, string, Vector, 1D/N-D array, or Entity ID).
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_SetHookParam(iParam, any:...);

/*
 * Reads a value from a raw memory address based on types.json.
 * 
 * For integers/floats/bytes:
 * new iValue = Zeus_GetAddressMember(hAddress, "int");
 * 
 * For strings and Vectors (requires buffer):
 * new Float:vecOrigin[3];
 * Zeus_GetAddressMember(hAddress, "Vector", vecOrigin);
 * 
 * new szBuffer[32];
 * Zeus_GetAddressMember(hAddress, "const char*", szBuffer, charsmax(szBuffer));
 */
native any: Zeus_GetAddressMember(const any: hAddress, const szType[], any:...);

/*
 * Writes a value to a raw memory address based on types.json.
 * 
 * Zeus_SetAddressMember(hAddress, "int", 15);
 * Zeus_SetAddressMember(hAddress, "float", 12.5);
 * 
 * new Float:vecOrigin[3] = { 10.0, 20.0, 30.0 };
 * Zeus_SetAddressMember(hAddress, "Vector", vecOrigin);
 */
native Zeus_SetAddressMember(const any: hAddress, const szType[], const any:...);

/**
 * Returns the byte size (sizeof) of a structure registered under gamedata/zeus/structs/.
 *
 * @param szStructName  The name of the structure definition (matches the JSON filename).
 *
 * @return              Byte size of the struct, or 0 if not found.
 */
native Zeus_GetStructSize(const szStructName[]);

/**
 * Allocates one or more zero-initialized contiguous structure instances in Zeus's map-scoped memory pool.
 * Allocations are automatically released on map change (or earlier via Zeus_FreeStruct).
 *
 * @param szStructName  The name of the structure definition (e.g., "Task_t", "Schedule_t").
 * @param iCount        Number of contiguous elements to allocate (default 1).
 *
 * @return              Base memory pointer to the allocated struct(s), or 0 on failure.
 */
native any: Zeus_CreateStruct(const szStructName[], const iCount = 1);

/**
 * Allocates a copy of one or more existing contiguous structure instances in Zeus's map-scoped memory pool.
 *
 * @param pSourceAddress  Source structure memory pointer to clone.
 * @param szStructName    The name of the structure definition (e.g., "Schedule_t").
 * @param iCount          Number of contiguous elements to clone (default 1).
 *
 * @return                Base memory pointer to the cloned struct(s), or 0 on failure.
 */
native any: Zeus_CloneStruct(const any: pSourceAddress, const szStructName[], const iCount = 1);

/**
 * Packs an array of individual structure pointers into a single contiguous structure array in memory
 * (direct equivalent of OrpheuPackStructures, e.g. packing Task_t handles for Schedule_t::pTasklist).
 *
 * @param rgStructs     Array of structure pointers previously created via Zeus_CreateStruct (or engine pointers).
 * @param iCount        Number of elements in rgStructs.
 * @param szStructName  Optional struct name; auto-detected when elements were created via Zeus_CreateStruct.
 *
 * @return              Base memory pointer to the packed contiguous array, or 0 on failure.
 */
native any: Zeus_PackStructs(const any: rgStructs[], const iCount, const szStructName[] = "");

/**
 * Validates and resolves a structure pointer from a base memory address and optional 0-based element index.
 * Supports both raw byte-shifted addresses (iElementIndex = 0) and clean array indexing (iElementIndex >= 0).
 *
 * @param pBaseAddress   Base memory address of the structure or contiguous structure array.
 * @param szStructName   The name of the structure definition (e.g., "Task_t").
 * @param iElementIndex  Optional 0-based element index (adds iElementIndex * sizeof(szStructName) bytes).
 *
 * @return               Memory pointer to the target structure element, or 0 on error.
 */
native any: Zeus_GetStructFromAddress(const any: pBaseAddress, const szStructName[], const iElementIndex = 0);

/**
 * Explicitly frees a structure or packed array previously allocated by Zeus_CreateStruct, Zeus_CloneStruct, or Zeus_PackStructs.
 *
 * @param pStructAddress  Memory pointer returned by a Zeus struct allocation native.
 *
 * @return                True if the allocation was found and freed, false otherwise.
 */
native bool: Zeus_FreeStruct(const any: pStructAddress);

/**
 * Reads a value from an arbitrary memory structure (like TraceResult).
 *
 * For embedded structs or struct-array / struct-pointer members:
 *   new pColor = Zeus_GetStructMember(pEntityState, "entity_state_t", "rendercolor");
 *   new pHull  = Zeus_GetStructMember(pModel, "model_t", "hulls", 1);
 *   new pLight = Zeus_GetStructMember(pModel, "model_t", "lightdata", iIndex);
 *
 * @param pBaseAddress  The memory pointer to the structure.
 * @param szStructName  The name of the structure definition (matches the JSON filename, e.g., "TraceResult").
 * @param szMemberName  The name of the member to read (e.g., "flFraction", "vecEndPos").
 * @param ...           Optional buffer & length for strings, Vector buffer, or element index for struct arrays/pointers.
 *
 * @return              The requested value, nested struct/element pointer, or 1 for string/vector/array success (0 on error).
 */
native any: Zeus_GetStructMember(any: pBaseAddress, const szStructName[], const szMemberName[], any:...);

/**
 * Writes a value to an arbitrary memory structure (like TraceResult).
 *
 * @param pBaseAddress  The memory pointer to the structure.
 * @param szStructName  The name of the structure definition (matches the JSON filename, e.g., "TraceResult").
 * @param szMemberName  The name of the member to write (e.g., "flFraction", "vecEndPos").
 * @param ...           The new value to assign (integer, float, string, or vector array).
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_SetStructMember(any: pBaseAddress, const szStructName[], const szMemberName[], any:...);

/**
 * Reads a value from an entity's PEV (entvars_t) structure.
 * This is a shorthand wrapper for Zeus_GetStructMember.
 *
 * @param iEntity       The target entity index.
 * @param szMember      The name of the PEV member (e.g., "classname", "origin").
 * @param ...           Optional buffer and length for String/Vector returns.
 *
 * @return              The requested value, or 1 for string/vector success (0 on error).
 */
native any: Zeus_GetEntVar(iEntity, const szMember[], any:...);

/**
 * Writes a value to an entity's PEV (entvars_t) structure.
 * This is a shorthand wrapper for Zeus_SetStructMember.
 *
 * @param iEntity       The target entity index.
 * @param szMember      The name of the PEV member (e.g., "classname", "origin").
 * @param ...           The new value to assign (integer, float, string, or vector array).
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_SetEntVar(iEntity, const szMember[], any:...);

/**
 * Reads a value from the engine's global variables (globalvars_t).
 * This is a shorthand wrapper for Zeus_GetStructMember.
 *
 * @param szMember      The name of the global member (e.g., "time", "mapname").
 * @param ...           Optional buffer and length for String/Vector returns.
 *
 * @return              The requested value, or 1 for string/vector success (0 on error).
 */
native any: Zeus_GetGlobalVar(const szMember[], any:...);

/**
 * Writes a value to the engine's global variables (globalvars_t).
 * This is a shorthand wrapper for Zeus_SetStructMember.
 *
 * @param szMember      The name of the global member (e.g., "time", "mapname").
 * @param ...           The new value to assign.
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_SetGlobalVar(const szMember[], any:...);

/**
 * Reads a global memory variable registered under gamedata/zeus/memory/ based on its JSON return_type.
 *
 * Standard Types & Pointers (int, float, bool, void*, Entity*, EHANDLE):
 *   new pGameRules = Zeus_GetVariable("g_pGameRules");
 *   new Float:flVal = Float:Zeus_GetVariable("g_flSomeTimer");
 *
 * 1D & Multi-Dimensional Arrays (configured via "array_size" in JSON, e.g. 3 or [10, 2]):
 *   new Float:vecVal[3];
 *   Zeus_GetVariable("g_vecZero", vecVal);
 *
 *   new rgPairs[10][2];
 *   Zeus_GetVariable("g_rgPairs", rgPairs);
 *
 * Strings (Requires Buffer and Max Length):
 *   new szBuf[64];
 *   Zeus_GetVariable("g_szName", szBuf, charsmax(szBuf));
 *
 * @param szName        The variable name (matches the JSON filename in memory/).
 * @param ...           Optional output buffer, max length, or array element index depending on return_type.
 *
 * @return              The variable value (int, float, pointer, or entity ID), or 1 for string/vector success.
 */
native any: Zeus_GetVariable(const szName[], any:...);

/**
 * Writes a value to a global memory variable registered under gamedata/zeus/memory/ based on its JSON return_type.
 *
 * @param szName        The variable name (matches the JSON filename in memory/).
 * @param ...           The new value (int, float, pointer, entity ID, vector array, or string), plus optional element index.
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_SetVariable(const szName[], const any:...);

/**
 * Reads a member variable directly from an entity's private data (pvPrivateData)
 * using the offsets defined in the JSON pdata configuration.
 *
 * The return type and parameters adapt dynamically based on the member's type:
 *
 * Standard Types (Integer, Float, EHANDLE):
 * new iHealth = Zeus_GetPrivateData(iEnt, "CBasePlayer", "m_iHealth");
 * new iActiveItem = Zeus_GetPrivateData(iEnt, "CBasePlayer", "m_pActiveItem");
 *
 * Arrays/Vectors (Requires Buffer):
 * new Float:vecVelocity[3];
 * Zeus_GetPrivateData(iEnt, "CBasePlayer", "m_vecVelocity", vecVelocity);
 *
 * new rgAmmo[32];
 * Zeus_GetPrivateData(iEnt, "CBasePlayer", "m_rgAmmo", rgAmmo); // Full array read when "array_size" is defined
 *
 * Strings (Requires Buffer and Max Length):
 * new szModel[64];
 * Zeus_GetPrivateData(iEnt, "CBasePlayer", "m_szModel", szModel, charsmax(szModel));
 *
 * @param iEnt          The target entity index.
 * @param szClassName   The name of the C++ class (e.g., "CBasePlayer").
 * @param szMemberName  The name of the class member (e.g., "m_pActiveItem").
 * @param ...           Optional buffer, max length, or element index depending on type.
 *
 * @return              The requested value, or 1 for string/vector success (0 on error).
 */
native any: Zeus_GetPrivateData(const iEnt, const szClassName[], const szMemberName[], any:...);

/**
 * Writes a value directly to an entity's private data (pvPrivateData)
 * using the offsets defined in the JSON pdata configuration.
 *
 * The expected parameters adapt dynamically based on the member's type:
 *
 * Standard Types (Integer, Float, EHANDLE):
 * Zeus_SetPrivateData(iEnt, "CBasePlayer", "m_iHealth", 100);
 * Zeus_SetPrivateData(iEnt, "CBasePlayer", "m_pActiveItem", iWeaponEnt);
 *
 * Arrays/Vectors:
 * new Float:vecVelocity[3] = { 0.0, 0.0, 250.0 };
 * Zeus_SetPrivateData(iEnt, "CBasePlayer", "m_vecVelocity", vecVelocity);
 *
 * Zeus_SetPrivateData(iEnt, "CBasePlayer", "m_rgAmmo", 30, 1); // 30 = Value, 1 = Element Index (or pass an array of 32 cells)
 *
 * Strings:
 * Zeus_SetPrivateData(iEnt, "CBasePlayer", "m_szModel", "models/v_knife.mdl");
 *
 * @param iEnt          The target entity index.
 * @param szClassName   The name of the C++ class (e.g., "CBasePlayer").
 * @param szMemberName  The name of the class member (e.g., "m_pActiveItem").
 * @param ...           The new value, and optional element index for arrays.
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_SetPrivateData(const iEnt, const szClassName[], const szMemberName[], any:...);

/**
 * Assigns or clears a custom Think callback on an entity via CBaseEntity::m_pfnThink.
 *
 * Callback prototype:
 *   public OnEntityThink(const iEnt)
 *
 * Passing NULL_STRING or "" for szCallBack unregisters the active Think forward,
 * resets CBaseEntity::m_pfnThink to nullptr, and resets pev->nextthink to 0.0.
 *
 * @param iEnt          Target entity index (> 0).
 * @param szCallBack    Public callback function name, or NULL_STRING / "" to disable.
 * @param fNextThink    Relative delay in seconds added to gpGlobals->time when > 0.0.
 *
 * @return              1 on success, 0 on failure or if Think gamedata is unavailable.
 */
native Zeus_SetThink(const iEnt, const szCallBack[] = "", const Float: fNextThink = 0.0);

/**
 * Assigns or clears a custom Touch callback on an entity via CBaseEntity::m_pfnTouch.
 *
 * Callback prototype:
 *   public OnEntityTouch(const iEnt, const iOther)
 *
 * Passing NULL_STRING or "" for szCallBack unregisters the active Touch forward
 * and resets CBaseEntity::m_pfnTouch to nullptr.
 *
 * @param iEnt          Target entity index (> 0).
 * @param szCallBack    Public callback function name, or NULL_STRING / "" to disable.
 *
 * @return              1 on success, 0 on failure or if Touch gamedata is unavailable.
 */
native Zeus_SetTouch(const iEnt, const szCallBack[] = "");

/**
 * Assigns or clears a custom Use callback on an entity via CBaseEntity::m_pfnUse.
 *
 * Callback prototype:
 *   public OnEntityUse(const iEnt, const iActivator, const iCaller, const iUseType, const Float: flValue)
 *
 * Passing NULL_STRING or "" for szCallBack unregisters the active Use forward
 * and resets CBaseEntity::m_pfnUse to nullptr.
 *
 * @param iEnt          Target entity index (> 0).
 * @param szCallBack    Public callback function name, or NULL_STRING / "" to disable.
 *
 * @return              1 on success, 0 on failure or if Use gamedata is unavailable.
 */
native Zeus_SetUse(const iEnt, const szCallBack[] = "");

#if defined ZEUS_DEBUG
/**
 * Utility test function for ensuring trampoline hooking memory integrity.
 */
native Zeus_RunVacuumTest();
#endif

/**
 * Example Usage for Universal Structs:
 *
 * public ZeusHookReturn: OnTraceLine(Float:vStart[3], Float:vEnd[3], iMonsters, iEntity, ptrTraceResult)
 * {
 *     // Force fraction to 1.0 (Didn't hit anything)
 *     Zeus_SetStructMember(ptrTraceResult, "TraceResult", "flFraction", 1.0);
 *     return Zeus_Ignored;
 * }
 */

 /**
 * Example Usage for Virtual Functions:
 *
 * new ZeusFunction: hFnSpawn = Zeus_GetFunctionFromClass("player", "Spawn", "CBasePlayer");
 *
 * if (hFnSpawn != ZEUS_INVALID_FUNCTION && !Zeus_IsNullPointer())
 * {
 *     Zeus_CallFunction(hFnSpawn, iID);
 * }
 */