#include <amxmodx>
#include <zeus>

new ZeusFunction: g_hTestEntityPosition = ZEUS_INVALID_FUNCTION;

public plugin_init()
{
    register_plugin("Zeus SV_TestEntityPosition Test", "1.1", "DarthMan");

    register_clcmd("testentitypos", "Cmd_TestEntityPosition");
    register_clcmd("say /testentitypos", "Cmd_TestEntityPosition");
}

public plugin_precache()
{
    if (Zeus_GetEngineType() == Zeus_Engine_ReHLDS)
    {
        set_fail_state("Zeus: 'SV_TestEntityPosition' is inlined on ReHLDS and is not supported.");
    }

    g_hTestEntityPosition = Zeus_GetFunction("SV_TestEntityPosition");

    if (g_hTestEntityPosition == ZEUS_INVALID_FUNCTION || Zeus_IsNullPointer())
    {
        set_fail_state("Zeus: Failed to resolve engine function 'SV_TestEntityPosition'.");
    }

    server_print("[Zeus Test] Resolved SV_TestEntityPosition at 0x%08X", Zeus_GetFunctionAddress(g_hTestEntityPosition));
}

public Cmd_TestEntityPosition(const iPlayer)
{
    if (!is_user_connected(iPlayer))
    {
        return PLUGIN_HANDLED;
    }

    // Zeus converts edict_t* return values to entity indices (-1 / ZEUS_INVALID_ENTITY if nullptr, 0 for worldspawn, >0 for entities)
    new iRet = Zeus_CallFunction(g_hTestEntityPosition, iPlayer);

    if (iRet == ZEUS_INVALID_ENTITY)
    {
        client_print(iPlayer, print_chat, "[Zeus Test] SV_TestEntityPosition(%d) returned %d (clear / nullptr)", iPlayer, iRet);
        console_print(iPlayer, "[Zeus Test] SV_TestEntityPosition(%d) returned %d (clear / nullptr)", iPlayer, iRet);
    }
    else
    {
        new szClassname[32];
        Zeus_GetEntVar(iRet, "classname", szClassname, charsmax(szClassname));

        client_print(iPlayer, print_chat, "[Zeus Test] SV_TestEntityPosition(%d) returned %d (%s)", iPlayer, iRet, szClassname);
        console_print(iPlayer, "[Zeus Test] SV_TestEntityPosition(%d) returned %d (%s)", iPlayer, iRet, szClassname);
    }

    return PLUGIN_HANDLED;
}