#include <amxmodx>
#include <fakemeta>
#include <hamsandwich>
#include <reapi>
#include <zeus>

new ZeusFunction: g_hFuncGiveNamedItem = ZEUS_INVALID_FUNCTION;
new ZeusFunction: g_hFuncStartObserver = ZEUS_INVALID_FUNCTION;
new ZeusFunction: g_hFuncPlayerSpawn = ZEUS_INVALID_FUNCTION;

public plugin_init()
{
    register_plugin("zeus_test", "1.0", "DarthMan");

    register_clcmd("zeus_test", "OnZeusTest");
}

public plugin_precache()
{
    RegisterHookChain(RG_CBasePlayer_Spawn, "OnPlayerSpawn_RG", false)
    RegisterHamPlayer(Ham_Spawn, "OnPlayerSpawn_Ham", false);

    g_hFuncGiveNamedItem = Zeus_GetFunction("GiveNamedItemEx", "CBasePlayer");

    if (g_hFuncGiveNamedItem == ZEUS_INVALID_FUNCTION || Zeus_IsNullPointer())
    {
        set_fail_state("Unable to find signature/symbol for 'CBasePlayer::GiveNamedItemEx'");
    }
    else
    {
        Zeus_CreateHook(g_hFuncGiveNamedItem, "OnGiveItem", false);
    }

    g_hFuncStartObserver = Zeus_GetFunction("StartObserver", "CBasePlayer");

    if (g_hFuncStartObserver == ZEUS_INVALID_FUNCTION || Zeus_IsNullPointer())
    {
        set_fail_state("Unable to find signature/symbol for 'CBasePlayer::StartObserver'");
    }
    else
    {
        Zeus_CreateHook(g_hFuncStartObserver, "OnStartObserver_Post", true);
    }

    g_hFuncPlayerSpawn = Zeus_GetFunctionFromClass("player", "Spawn", "CBasePlayer");

    if (g_hFuncPlayerSpawn == ZEUS_INVALID_FUNCTION || Zeus_IsNullPointer())
    {
        set_fail_state("Unable to find index for 'CBasePlayer::StartSpawn'");
    }
    else
    {
        Zeus_CreateHook(g_hFuncPlayerSpawn, "OnPlayerSpawn_Post", true);
    }
}

public OnZeusTest(const iID)
{
    if(is_user_alive(iID))
    {
        new Float: fVecOrigin[3];
        Zeus_GetEntVar(iID, "origin", fVecOrigin);
        server_print("%n origin = %.2f, %.2f, %.2f", iID, fVecOrigin[0], fVecOrigin[1], fVecOrigin[2]);

        new iChance = random_num(0, 2);

        if(!iChance)
        {
            Zeus_CallSuper(g_hFuncGiveNamedItem, iID, "weapon_m4a1");
        }
        else if(iChance == 1)
        {
            new Float: fVecAngles[3];
            Zeus_GetEntVar(iID, "angles", fVecAngles);

            Zeus_CallFunction(g_hFuncStartObserver, iID, fVecOrigin, fVecAngles);
        }
        else
        {
            Zeus_CallFunction(g_hFuncPlayerSpawn, iID);
        }
    }

    return PLUGIN_HANDLED;
}

public ZeusHookReturn: OnGiveItem(const iID, const szItemName[])
{
    if(iID < 1 || iID > MaxClients)
    {
        server_print("[ZEUS FATAL] Entity conversion failed. Received raw pointer instead of Player ID.");
        return Zeus_Ignored;
    }

    if(is_user_connected(iID))
    {
        server_print("%n got %s", iID, szItemName);
    }

    return Zeus_Ignored;
}

public OnPlayerSpawn_RG(const iID)
{
    if(is_user_connected(iID))
    {
        server_print("Regame pre-test");
        server_print("%n spawned", iID);
    }

    return HC_CONTINUE;
}

public OnPlayerSpawn_Ham(const iID)
{
    if(is_user_connected(iID))
    {
        server_print("HAM pre-test");
        server_print("%n spawned", iID);
    }

    return HAM_IGNORED;
}

public OnPlayerSpawn_Post(const iID)
{
    if(is_user_connected(iID))
    {
        server_print("ZEUS post-test");
        server_print("%n spawned", iID);
    }
}

public OnStartObserver_Post(const iID, const Float: fVecOrigin[3], const Float: fVecAngles[3])
{
    if(is_user_connected(iID))
    {
        server_print("%n joined observer mode - origin: %.2f, %.2f, %.2f, angles: %.2f, %.2f, %.2f", iID, fVecOrigin[0], fVecOrigin[1], fVecOrigin[2], fVecAngles[0], fVecAngles[1], fVecAngles[2]);
    }
}