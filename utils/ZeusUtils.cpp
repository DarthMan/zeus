#include "../amxxsdk/amxxmodule.h"
#include "ZeusUtils.h"

extern uint8 g_iMaxPlayers;

// Safely removes an edict at the right time, to avoid any server crashes
void SAFE_REMOVE_EDICT(const edict_t* pEdict)
{
	edict_t* pEdictToRemove = const_cast<edict_t*>(pEdict);

	REAL fNextThink = { }, fFrameTime = { }, fPvsTime = { };

	fNextThink = pEdictToRemove->v.nextthink;
	fPvsTime = gpGlobals->time;
	fFrameTime = gpGlobals->frametime;

	fPvsTime += fFrameTime;

	if (fNextThink <= 0.0f || fNextThink > fPvsTime)
	{
		g_engfuncs.pfnRemoveEntity(pEdictToRemove);
	}
	else
	{
		pEdictToRemove->v.solid = SOLID_NOT;
		pEdictToRemove->v.globalname = 0;
		pEdictToRemove->v.flags = FL_KILLME;
	}
}

edict_t* INDEXENT2(const int iEdictNum)
{
	if (iEdictNum >= 1 && iEdictNum <= g_iMaxPlayers)
	{
		return MF_GetPlayerEdict(iEdictNum);
	}

	return INDEXENT(iEdictNum);
}