//
// AMX Mod X, based on AMX Mod by Aleksander Naszko ("OLO").
// Copyright (C) The AMX Mod X Development Team.
//
// This software is licensed under the GNU General Public License, version 3 or higher.
// Additional exceptions apply. For full license details, see LICENSE.txt or visit:
//     https://alliedmods.net/amxmodx-license

#ifndef _ZEUS_TYPE_CONVERSION_H_
#define _ZEUS_TYPE_CONVERSION_H_

#include <stddef.h>   // size_t
#include <cstdint>    // std::uintptr_t
#include "ZeusHlSdk.h" // edict_t, etc.
#include <sdk_util.h>  // FNullEnt, INDEXENT, etc.
#include "ZeusUtils.h"

extern int g_iPevOffset;

// --- Global Template Helpers ---

template <typename T> static inline T& RefPdata(void* pPrivateData, int iOffset, int iElement = 0)
{
    return *reinterpret_cast<T*>((reinterpret_cast<int8*>(pPrivateData) + iOffset + (iElement * sizeof(T))));
}

template <typename T> inline T GetPdataDirect(void* pPrivateData, int iOffset, int iElement = 0, int iSize = 0)
{
    return reinterpret_cast<T>(reinterpret_cast<int8*>(pPrivateData) + iOffset + (iElement * iSize));
}

template <typename T> inline T GetPdataDirect(edict_t* pEntity, int iOffset, int iElement = 0, int iSize = 0)
{
    return GetPdataDirect<T>(pEntity->pvPrivateData, iOffset, iElement, iSize);
}

template <typename T> inline T& GetPdata(void* pPrivateData, int iOffset, int iElement = 0)
{
    return RefPdata<T>(pPrivateData, iOffset, iElement);
}

template <typename T> inline T& GetPdata(edict_t* pEntity, int iOffset, int iElement = 0)
{
    return GetPdata<T>(pEntity->pvPrivateData, iOffset, iElement);
}

template <typename T> inline void SetPdata(void* pPrivateData, int iOffset, T tValue, int iElement = 0)
{
    RefPdata<T>(pPrivateData, iOffset, iElement) = tValue;
}

template <typename T> inline void SetPdata(edict_t* pEntity, int iOffset, T tValue, int iElement = 0)
{
    SetPdata<T>(pEntity->pvPrivateData, iOffset, tValue, iElement);
}

extern globalvars_t* gpGlobals;

class ZeusTypeConversion
{
public:

    ZeusTypeConversion() : m_pFirstEdict(nullptr), m_uPevOffset(0), m_bPevVerified(false)
    {
    }

public:

    void Init()
    {
        edict_t* pCurrentFirst = INDEXENT2(0);
        if (m_pFirstEdict != pCurrentFirst)
        {
            m_pFirstEdict = pCurrentFirst;
            m_bPevVerified = false;
            SearchPev();
        }
        // Re-scan if Init() ran before worldspawn received pvPrivateData.
        else if (m_pFirstEdict != nullptr && !m_bPevVerified && m_pFirstEdict->pvPrivateData != nullptr)
        {
            SearchPev();
        }
    }
    void ReleaseTypeConversion()
    {
        m_pFirstEdict = nullptr;
        m_uPevOffset = 0;
        m_bPevVerified = false;
    }

public: // Edict -> Index

    int EdictToId(edict_t* pEdict)
    {
        if (!pEdict || reinterpret_cast<std::uintptr_t>(pEdict) < 0x10000u)
        {
            return -1;
        }

        if (!m_pFirstEdict)
        {
            Init();
        }

        if (!m_pFirstEdict)
        {
            return -1;
        }

        return static_cast<int>(pEdict - m_pFirstEdict);
    }

public: // Entvars -> Edict/Index

    edict_t* EntvarsToEdict(entvars_t* pPev)
    {
        if (!pPev || reinterpret_cast<std::uintptr_t>(pPev) < 0x10000u || !(pPev->pContainingEntity))
        {
            return nullptr;
        }

        return pPev->pContainingEntity;
    }

    int EntvarsToId(entvars_t* pPev)
    {
        return EdictToId(EntvarsToEdict(pPev));
    }

public: // Index -> CBase*/Edict/Entvars

    void* IdToCbase(int iIndex)
    {
        auto pEdict = IdToEdict(iIndex);
        return pEdict ? pEdict->pvPrivateData : nullptr;
    }

    edict_t* IdToEdict(int iIndex)
    {
        if (!gpGlobals || iIndex < 0 || iIndex >= gpGlobals->maxEntities)
        {
            return nullptr;
        }

        if (!m_pFirstEdict)
        {
            Init();
        }

        if (iIndex == 0)
        {
            return m_pFirstEdict;
        }

        edict_t* pEdict = INDEXENT2(iIndex);

        if (pEdict == nullptr)
        {
            return nullptr;
        }

        if (pEdict->free != 0)
        {
            return nullptr;
        }

        return pEdict;
    }

    entvars_t* IdToEntvars(int iIndex)
    {
        auto pEdict = IdToEdict(iIndex);
        return pEdict ? VARS(pEdict) : nullptr;
    }

public: // CBase* -> Entvars/Index

    entvars_t* CbaseToEntvars(void* pCBase)
    {
        if (!pCBase || reinterpret_cast<std::uintptr_t>(pCBase) < 0x10000u)
        {
            return nullptr;
        }

        if (!m_bPevVerified)
        {
            Init();
        }

        return GetPdata<entvars_t*>(pCBase, (int)m_uPevOffset);
    }

    edict_t* CbaseToEdict(void* pCBase)
    {
        return EntvarsToEdict(CbaseToEntvars(pCBase));
    }

    int CbaseToId(void* pCBase)
    {
        return EntvarsToId(CbaseToEntvars(pCBase));
    }

public:

    size_t GetPevOffset()
    {
        return m_uPevOffset;
    }

private:

    void SearchPev()
    {
        const size_t uFallback = (g_iPevOffset > 0) ? static_cast<size_t>(g_iPevOffset) : sizeof(void*);
        if (!m_pFirstEdict)
        {
            m_uPevOffset = uFallback;
            return;
        }

        auto pPev = VARS(m_pFirstEdict);
        auto pPrivateData = reinterpret_cast<byte*>(m_pFirstEdict->pvPrivateData);

        if (!pPev || !pPrivateData)
        {
            m_uPevOffset = uFallback;
            return;
        }

        // Scan the header region of CBaseEntity (4-byte pointer alignment) for the entvars_t* field.
        for (size_t i = 0; i < 32; i += sizeof(void*))
        {
            if (*reinterpret_cast<entvars_t**>(pPrivateData + i) == pPev)
            {
                m_uPevOffset = i;
                m_bPevVerified = true;
                return;
            }
        }

        m_uPevOffset = uFallback;
    }

private:

    edict_t* m_pFirstEdict;
    size_t   m_uPevOffset;
    bool     m_bPevVerified;
};

// --- Entity Handle Wrapper ---

class EHANDLE
{
private:

    edict_t* m_pEnt;
    int      m_iSerialNumber;

public:

    edict_t* Get(void)
    {
        if (m_pEnt)
        {
            if (m_pEnt->serialnumber == m_iSerialNumber)
            {
                return m_pEnt;
            }

            return nullptr;
        }

        return nullptr;
    }

    edict_t* Set(edict_t* pEnt)
    {
        if (pEnt)
        {
            m_pEnt = pEnt;
            m_iSerialNumber = m_pEnt->serialnumber;
        }
        else
        {
            m_pEnt = nullptr;
            m_iSerialNumber = 0;
        }

        return pEnt;
    }
};

#endif // _ZEUS_TYPE_CONVERSION_H_