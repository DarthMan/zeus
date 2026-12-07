#include <amxmodx>
#include <zeus>

new g_pMove = 0;

new ZeusFunction: g_hFuncPM_Init = ZEUS_INVALID_FUNCTION;
new ZeusHook: g_hHookPM_Init = ZEUS_INVALID_HOOK;

new ZeusFunction: g_hFuncPM_PlaySound = ZEUS_INVALID_FUNCTION;
new ZeusHook: g_hHookPM_PlaySound = ZEUS_INVALID_HOOK;

public plugin_init()
{
    register_plugin("zeus_pmove_test", "1.0", "DarthMan");
}

public plugin_precache()
{
    g_hFuncPM_Init = Zeus_GetFunction("pfnPM_Init");

    if (g_hFuncPM_Init == ZEUS_INVALID_FUNCTION || Zeus_IsNullPointer())
    {
        set_fail_state("Unable to find address for 'pfnPM_Init'");
    }
    else
    {
        g_hHookPM_Init = Zeus_CreateHook(g_hFuncPM_Init, "OnPM_Init_Post", true);
    }
}

public OnPM_Init_Post(const pMove)
{
    g_pMove = pMove;

    if (g_hHookPM_Init != ZEUS_INVALID_HOOK)
    {
        Zeus_RemoveHook(g_hHookPM_Init);
        g_hHookPM_Init = ZEUS_INVALID_HOOK;
    }

    if (!g_pMove)
    {
        return;
    }

    g_hFuncPM_PlaySound = Zeus_CreateFunctionFromStruct(g_pMove, "playermove_t", "PM_PlaySound");

    if (g_hFuncPM_PlaySound == ZEUS_INVALID_FUNCTION || Zeus_IsNullPointer())
    {
        set_fail_state("Unable to resolve 'playermove_t::PM_PlaySound'");
    }
    else
    {
        g_hHookPM_PlaySound = Zeus_CreateHook(g_hFuncPM_PlaySound, "OnPM_PlaySound_Pre", false);

        if (g_hHookPM_PlaySound == ZEUS_INVALID_HOOK)
        {
            set_fail_state("Unable to create hook for 'PM_PlaySound'");
        }
    }
}

public ZeusHookReturn: OnPM_PlaySound_Pre(const iChannel, const szSample[], const Float: fVolume, const Float: fAttenuation, const iFlags, const iPitch)
{
    new iID = g_pMove ? (Zeus_GetStructMember(g_pMove, "playermove_t", "player_index") + 1) : 0;

    server_print("[Zeus PM_PlaySound] iID=%d, iChannel=%d, szSample=%s, fVolume=%.2f, fAttenuation=%.2f, iFlags=%d, iPitch=%d",
        iID, iChannel, szSample, fVolume, fAttenuation, iFlags, iPitch);

    /*
       Example calls (bypassing active Zeus hooks):
    Zeus_CallFunctionFromStruct(g_pMove, "playermove_t", "PM_PlaySound", iChannel, szSample, fVolume, fAttenuation, iFlags, iPitch);
    Zeus_CallFunction(g_hFuncPM_PlaySound, iChannel, szSample, fVolume, fAttenuation, iFlags, iPitch);

       Example calls (triggering active Zeus hooks):
    Zeus_CallFunctionExFromStruct(g_pMove, "playermove_t", "PM_PlaySound", iChannel, szSample, fVolume, fAttenuation, iFlags, iPitch);
    Zeus_CallFunctionEx(g_hFuncPM_PlaySound, iChannel, szSample, fVolume, fAttenuation, iFlags, iPitch);
    */

    return Zeus_Ignored;
}
