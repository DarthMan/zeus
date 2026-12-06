#ifndef ZEUS_PATCHER_H
#define ZEUS_PATCHER_H

class ZeusPatcher
{
public:
	// Inside ServerActivate for Linux and OnMetaAttach for Windows
	static void ApplyUniversalMapPatch(const int iSpoofedSlots);
	static void ApplyUniversalDeathmatchPatch(const int iDeathmatch);

private:
	// API-Free heuristic memory scanner
	static qboolean ZeusResolveServerStatic();
};

#endif // ZEUS_PATCHER_H