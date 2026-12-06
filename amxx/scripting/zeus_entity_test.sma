#include <amxmodx>
#include <zeus>

public plugin_init()
{
    new iCount = Zeus_GetClassCount();
    new szClassName[64];

    for(new i = 0; i < iCount; i++)
    {
        Zeus_GetEntityClassName(i, szClassName, charsmax(szClassName));

        server_print("Found class %s", szClassName);
    }
}

public plugin_precache()
{
    new ZeusFunction: hFuncGetEntityInit = Zeus_GetFunction("GetEntityInit");

    if (hFuncGetEntityInit == ZEUS_INVALID_FUNCTION || Zeus_IsNullPointer())
    {
        set_fail_state("Unable to find signature/symbol for 'GetEntityInit'");
    }
    else
    {
        Zeus_CreateHook(hFuncGetEntityInit, "OnGetEntityInit", true);
    }
}

public ZeusHookReturn: OnGetEntityInit(const szClassName[])
{
    server_print("Spawned entity %s", szClassName);

    return Zeus_Ignored;
}

public client_disconnected(iID)
{
    if(is_user_connected(iID))
    {
        server_print("Disconnected pid %d", iID);
    }
}