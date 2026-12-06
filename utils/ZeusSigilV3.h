#pragma once

// Internal Sigil v3 compiler-invariant feature-set engine for ZeusFunctionManager.cpp
// =============================================================================
// Sigil v3: Compiler-Invariant Canonical Feature-Set Engine
// =============================================================================

namespace ZeusSigilV3
{
    static constexpr int VERSION = 3;

    static constexpr int KIND_RET    = 1;
    static constexpr int KIND_ENG    = 2;
    static constexpr int KIND_VT     = 3;
    static constexpr int KIND_STR    = 4;
    static constexpr int KIND_IMP    = 5;
    static constexpr int KIND_CALL   = 6;
    static constexpr int KIND_CONST  = 7;
    static constexpr int KIND_FIELD  = 8;
    static constexpr int KIND_CALLER = 9;

    static constexpr int TIER_COUNT  = 4;
    static constexpr int CTX_TIER    = 4;

    static constexpr int MIN_WEIGHT[TIER_COUNT] = { 6, 6, 6, 4 };
    static constexpr int MAX_INSNS              = 6000;
    static constexpr size_t MAX_REGIONS         = 32;
    static constexpr int THIN_HEAD_INSNS        = 28;

    static constexpr double FUZZY_MIN_SCORE         = 0.64;
    static constexpr double FUZZY_MIN_MARGIN        = 0.12;
    static constexpr int    FUZZY_MIN_SHARED_WEIGHT = 8;

    static inline uint32_t FnvStep(uint32_t uH, uint8_t uByte) noexcept
    {
        return (uH ^ static_cast<uint32_t>(uByte)) * 16777619u;
    }

    static inline uint16_t Fold16(uint32_t uH) noexcept
    {
        return static_cast<uint16_t>((uH ^ (uH >> 16)) & 0xFFFFu);
    }

    static inline uint16_t HashBytes(const uint8_t* pData, size_t uLen) noexcept
    {
        uint32_t uH = 2166136261u;
        for (size_t i = 0; i < uLen; i++)
        {
            uH = FnvStep(uH, pData[i]);
        }
        return Fold16(uH);
    }

    static inline uint16_t HashU32(uint32_t uVal) noexcept
    {
        uint8_t rgBytes[4] = {
            static_cast<uint8_t>(uVal & 0xFFu),
            static_cast<uint8_t>((uVal >> 8) & 0xFFu),
            static_cast<uint8_t>((uVal >> 16) & 0xFFu),
            static_cast<uint8_t>((uVal >> 24) & 0xFFu)
        };
        return HashBytes(rgBytes, 4);
    }

    static inline uint32_t PackFeature(int iKind, uint32_t uVal) noexcept
    {
        return ((static_cast<uint32_t>(iKind) & 0x0Fu) << 16) | (uVal & 0xFFFFu);
    }

    static inline uint16_t HashSortedFeatures(const std::vector<uint32_t>& vecSortedFeats) noexcept
    {
        uint32_t uH = 2166136261u;
        for (uint32_t uF : vecSortedFeats)
        {
            uH = FnvStep(uH, static_cast<uint8_t>(uF & 0xFFu));
            uH = FnvStep(uH, static_cast<uint8_t>((uF >> 8) & 0xFFu));
            uH = FnvStep(uH, static_cast<uint8_t>((uF >> 16) & 0xFFu));
        }
        return Fold16(uH);
    }

    static inline bool IsStrongKind(int iKind) noexcept
    {
        return (iKind == KIND_STR || iKind == KIND_ENG || iKind == KIND_IMP);
    }

    static inline bool IsKindInTier(int iKind, int iTier) noexcept
    {
        int iClamped = (iTier < 0) ? 0 : ((iTier >= TIER_COUNT) ? (TIER_COUNT - 1) : iTier);
        switch (iClamped)
        {
            case 0:
                return (iKind == KIND_ENG || iKind == KIND_VT || iKind == KIND_STR || iKind == KIND_IMP);
            case 1:
                return (iKind == KIND_ENG || iKind == KIND_VT || iKind == KIND_STR || iKind == KIND_IMP ||
                    iKind == KIND_CONST);
            case 2:
                return (iKind == KIND_RET || iKind == KIND_ENG || iKind == KIND_VT || iKind == KIND_STR ||
                    iKind == KIND_IMP || iKind == KIND_CONST || iKind == KIND_FIELD);
            default:
                return (iKind == KIND_RET || iKind == KIND_ENG || iKind == KIND_VT || iKind == KIND_STR ||
                    iKind == KIND_IMP || iKind == KIND_CONST || iKind == KIND_FIELD || iKind == KIND_CALL);
        }
    }

    static inline int KindWeight(int iKind) noexcept
    {
        switch (iKind)
        {
            case KIND_RET:    return 2;
            case KIND_ENG:    return 5;
            case KIND_VT:     return 3;
            case KIND_STR:    return 6;
            case KIND_IMP:    return 4;
            case KIND_CALL:   return 3;
            case KIND_CONST:  return 3;
            case KIND_FIELD:  return 1;
            case KIND_CALLER: return 3;
            default:          return 1;
        }
    }

    static inline int FeaturesWeight(const std::vector<uint32_t>& vecFeats) noexcept
    {
        int iTotal = 0;
        for (uint32_t uF : vecFeats)
        {
            iTotal += KindWeight(static_cast<int>(uF >> 16));
        }
        return iTotal;
    }

    static std::vector<uint32_t> TierSet(const std::vector<uint32_t>& vecSortedFeats, int iTier)
    {
        std::vector<uint32_t> vecOut;
        vecOut.reserve(vecSortedFeats.size());
        for (uint32_t uF : vecSortedFeats)
        {
            if (IsKindInTier(static_cast<int>(uF >> 16), iTier))
            {
                vecOut.push_back(uF);
            }
        }
        return vecOut;
    }

    static bool IsMathFuncName(const std::string& s) noexcept
    {
        static const char* const rgMathFuncs[] = {
            "sin", "cos", "tan", "sincos", "sqrt", "ceil", "floor", "fabs", "atan", "atan2",
            "acos", "asin", "pow", "exp", "exp2", "log", "log2", "log10", "fmod", "round",
            "lround", "trunc", "modf", "frexp", "ldexp", "hypot", "cbrt", "rint", "lrint"
        };
        for (const char* szFn : rgMathFuncs)
        {
            if (s == szFn)
            {
                return true;
            }
        }
        return false;
    }

    static std::string NormalizeImportName(const std::string& strRaw)
    {
        std::string n = strRaw;
        size_t uAt = n.find('@');
        if (uAt != std::string::npos)
        {
            n.erase(uAt);
        }
        if (n.size() >= 6 && n.compare(0, 6, "__imp_") == 0)
        {
            n.erase(0, 6);
        }
        if (n.size() >= 5 && n.compare(0, 2, "__") == 0 && n.compare(n.size() - 4, 4, "_chk") == 0)
        {
            n = (n.size() > 6) ? n.substr(2, n.size() - 6) : std::string();
        }
        if (!(n.size() >= 2 && n[0] == '_' && n[1] == 'Z') && !(n.size() >= 1 && n[0] == '?'))
        {
            size_t uFirstNonUnder = n.find_first_not_of('_');
            if (uFirstNonUnder == std::string::npos)
            {
                n.clear();
            }
            else if (uFirstNonUnder > 0)
            {
                n.erase(0, uFirstNonUnder);
            }
        }
        if (!n.empty() && !IsMathFuncName(n) && (n.back() == 'f' || n.back() == 'l'))
        {
            std::string strStem = n.substr(0, n.size() - 1);
            if (IsMathFuncName(strStem))
            {
                n = std::move(strStem);
            }
        }
        if (n == "stpcpy")
        {
            n = "strcpy";
        }
        return n;
    }

    static uint16_t ImportHash(const std::string& strName)
    {
        std::string strNorm = NormalizeImportName(strName);
        return HashBytes(reinterpret_cast<const uint8_t*>(strNorm.data()), strNorm.size());
    }

    static inline bool IsTrivialFloatBits(uint32_t uBits) noexcept
    {
        return (uBits == 0x00000000u || uBits == 0x80000000u ||
            uBits == 0x3F800000u || uBits == 0xBF800000u);
    }

    static inline bool IsPrefixByte(uint8_t b) noexcept
    {
        return (b == 0x66 || b == 0x67 || b == 0x2E || b == 0x3E ||
            b == 0x26 || b == 0x64 || b == 0x65 || b == 0x36 ||
            b == 0xF0 || b == 0xF2 || b == 0xF3);
    }

    static inline bool Op1HasModRM(uint8_t uOp) noexcept
    {
        return ((uOp >= 0x88 && uOp <= 0x8F) || (uOp >= 0xC0 && uOp <= 0xC1) ||
            (uOp >= 0xD0 && uOp <= 0xD3) || (uOp >= 0xD8 && uOp <= 0xDF) ||
            (uOp >= 0xF6 && uOp <= 0xF7) || uOp == 0xFE || uOp == 0xFF ||
            (uOp >= 0x80 && uOp <= 0x85) || uOp == 0x8A || uOp == 0x8B ||
            (uOp >= 0x38 && uOp <= 0x3B) || (uOp <= 0x03) ||
            (uOp >= 0x08 && uOp <= 0x0B) || (uOp >= 0x10 && uOp <= 0x13) ||
            (uOp >= 0x18 && uOp <= 0x1B) || (uOp >= 0x20 && uOp <= 0x23) ||
            (uOp >= 0x28 && uOp <= 0x2B) || (uOp >= 0x30 && uOp <= 0x33) ||
            uOp == 0x8D || uOp == 0x8E || uOp == 0x8C || uOp == 0x8F ||
            uOp == 0x62 || uOp == 0x63 || uOp == 0x69 || uOp == 0x6B ||
            uOp == 0xC4 || uOp == 0xC5 || uOp == 0xC6 || uOp == 0xC7);
    }

    static inline bool Op2HasModRM(uint8_t uOp) noexcept
    {
        return ((uOp >= 0x10 && uOp <= 0x18) || uOp == 0x1F ||
            (uOp >= 0x20 && uOp <= 0x23) || (uOp >= 0x28 && uOp <= 0x2F) ||
            (uOp >= 0x40 && uOp <= 0x4F) || (uOp >= 0x51 && uOp <= 0x76) ||
            uOp == 0x7E || uOp == 0x7F || (uOp >= 0x90 && uOp <= 0x9F) ||
            (uOp >= 0xA3 && uOp <= 0xBF) || (uOp >= 0xC0 && uOp <= 0xC7) ||
            (uOp >= 0xD0) || (uOp <= 0x03));
    }

    static inline bool IsSseFloatOp(uint8_t uOp) noexcept
    {
        switch (uOp)
        {
            case 0x10: case 0x28: case 0x2E: case 0x2F: case 0x51:
            case 0x54: case 0x55: case 0x56: case 0x57: case 0x58:
            case 0x59: case 0x5A: case 0x5C: case 0x5D: case 0x5E: case 0x5F:
                return true;
            default:
                return false;
        }
    }

    static inline bool IsRegDestOp1(uint8_t uOp) noexcept
    {
        switch (uOp)
        {
            case 0x8A: case 0x02: case 0x03: case 0x0A: case 0x0B:
            case 0x12: case 0x13: case 0x1A: case 0x1B: case 0x22:
            case 0x23: case 0x2A: case 0x2B: case 0x32: case 0x33:
            case 0x69: case 0x6B:
                return true;
            default:
                return false;
        }
    }

    static inline bool IsRmDestOp1(uint8_t uOp) noexcept
    {
        switch (uOp)
        {
            case 0x88: case 0x00: case 0x01: case 0x08: case 0x09:
            case 0x10: case 0x11: case 0x18: case 0x19: case 0x20:
            case 0x21: case 0x28: case 0x29: case 0x30: case 0x31:
            case 0xC6: case 0xC7: case 0xC0: case 0xC1: case 0xD0:
            case 0xD1: case 0xD2: case 0xD3: case 0xF6: case 0xF7:
            case 0xFE: case 0xFF:
                return true;
            default:
                return false;
        }
    }

    template <typename T>
    static void SortAndUnique(std::vector<T>& vec)
    {
        std::sort(vec.begin(), vec.end());
        vec.erase(std::unique(vec.begin(), vec.end()), vec.end());
    }

    struct DecodedSigil
    {
        int iTier = 0;
        std::vector<uint32_t> vecFeatures;
        std::vector<uint16_t> vecCtx;
    };

    static void BuildNibbles(
        int iTier,
        const std::vector<uint32_t>& vecSortedFeatures,
        const std::vector<uint16_t>& vecSortedCtx,
        std::vector<int>& vecOutNibbles)
    {
        vecOutNibbles.clear();
        vecOutNibbles.reserve(3 + (vecSortedFeatures.size() + vecSortedCtx.size()) * 5);
        vecOutNibbles.push_back(0);
        vecOutNibbles.push_back(VERSION);
        vecOutNibbles.push_back(iTier & 0x0F);

        auto PushFeature = [&](uint32_t uFeat)
            {
                uint32_t uVal = uFeat & 0xFFFFu;
                vecOutNibbles.push_back(static_cast<int>((uFeat >> 16) & 0x0Fu));
                vecOutNibbles.push_back(static_cast<int>(uVal & 0x0Fu));
                vecOutNibbles.push_back(static_cast<int>((uVal >> 4) & 0x0Fu));
                vecOutNibbles.push_back(static_cast<int>((uVal >> 8) & 0x0Fu));
                vecOutNibbles.push_back(static_cast<int>((uVal >> 12) & 0x0Fu));
            };

        for (uint32_t uF : vecSortedFeatures)
        {
            PushFeature(uF);
        }
        for (uint16_t uC : vecSortedCtx)
        {
            PushFeature(PackFeature(KIND_CALLER, uC));
        }
    }

    static bool Decode(const std::string& strSigil, DecodedSigil& stOut)
    {
        stOut = DecodedSigil();
        std::vector<int> vecNibbles;
        if (!DecodeSigilNibbles(strSigil, vecNibbles) ||
            vecNibbles.size() < 3 ||
            vecNibbles[0] != 0 ||
            vecNibbles[1] != VERSION)
        {
            return false;
        }

        int iTier = vecNibbles[2];
        if (iTier < 0 || iTier > CTX_TIER)
        {
            return false;
        }
        stOut.iTier = iTier;

        for (size_t i = 3; i + 5 <= vecNibbles.size(); i += 5)
        {
            int iKind = vecNibbles[i];
            uint32_t uVal = static_cast<uint32_t>(vecNibbles[i + 1]) |
                (static_cast<uint32_t>(vecNibbles[i + 2]) << 4) |
                (static_cast<uint32_t>(vecNibbles[i + 3]) << 8) |
                (static_cast<uint32_t>(vecNibbles[i + 4]) << 12);
            if (iKind == 0)
            {
                continue;
            }
            if (iKind == KIND_CALLER)
            {
                stOut.vecCtx.push_back(static_cast<uint16_t>(uVal & 0xFFFFu));
            }
            else
            {
                stOut.vecFeatures.push_back(PackFeature(iKind, uVal));
            }
        }

        SortAndUnique(stOut.vecFeatures);
        SortAndUnique(stOut.vecCtx);
        return (!stOut.vecFeatures.empty() || !stOut.vecCtx.empty());
    }

    struct FeatureSetHash
    {
        size_t operator()(const std::vector<uint32_t>& vecFeats) const noexcept
        {
            uint32_t uH = 2166136261u;
            for (uint32_t uF : vecFeats)
            {
                uH = FnvStep(uH, static_cast<uint8_t>(uF & 0xFFu));
                uH = FnvStep(uH, static_cast<uint8_t>((uF >> 8) & 0xFFu));
                uH = FnvStep(uH, static_cast<uint8_t>((uF >> 16) & 0xFFu));
            }
            return static_cast<size_t>(uH);
        }
    };

    struct OwnFeatures
    {
        std::vector<uint32_t> vecFeatures;
        std::vector<std::pair<size_t, bool>> vecCallees;
        int iInsnCount = 0;
        std::vector<size_t> vecOutOfLine;
    };

    class Extractor
    {
    public:
        void SetMirror(const ZeusMirror* pMirror) noexcept
        {
            m_pMirror = pMirror;
        }

        bool IsSubchunk(size_t uFuncOff) const
        {
            return m_mapSubchunkParent.find(uFuncOff) != m_mapSubchunkParent.end();
        }

        const OwnFeatures& Own(ZeusFunctionManager* pMgr, size_t uFuncOff)
        {
            auto it = m_mapOwn.find(uFuncOff);
            if (it != m_mapOwn.end())
            {
                return it->second;
            }
            m_mapOwn.emplace(uFuncOff, OwnFeatures());
            OwnFeatures stRes = this->Walk(pMgr, uFuncOff);
            auto itSlot = m_mapOwn.find(uFuncOff);
            itSlot->second = std::move(stRes);
            return itSlot->second;
        }

        void BindEntries(
            ZeusFunctionManager* pMgr,
            const std::vector<size_t>& vecEntryOffsets,
            const std::unordered_set<size_t>& setExportedOffsets)
        {
            m_setEntries.clear();
            for (size_t uOff : vecEntryOffsets)
            {
                m_setEntries.insert(uOff);
            }
            m_setExported = setExportedOffsets;
            m_mapIdentity.clear();
            m_mapFull.clear();
            m_mapCanon.clear();
            m_mapExpanded.clear();
            m_mapCallers.clear();
            m_mapSplitTarget.clear();
            m_mapSubchunkParent.clear();

            std::vector<size_t> vecSortedEntries(m_setEntries.begin(), m_setEntries.end());
            std::sort(vecSortedEntries.begin(), vecSortedEntries.end());

            for (size_t uOff : vecSortedEntries)
            {
                const OwnFeatures& stOwn = this->Own(pMgr, uOff);
                for (const auto& pairCallee : stOwn.vecCallees)
                {
                    if (pairCallee.second && m_setEntries.find(pairCallee.first) == m_setEntries.end())
                    {
                        continue;
                    }
                    m_mapCallers[pairCallee.first].push_back(uOff);
                }
                for (size_t uColdOff : stOwn.vecOutOfLine)
                {
                    if (m_setEntries.find(uColdOff) != m_setEntries.end() &&
                        m_setExported.find(uColdOff) == m_setExported.end())
                    {
                        m_mapSubchunkParent.emplace(uColdOff, uOff);
                    }
                }
            }

            for (auto& pairCallers : m_mapCallers)
            {
                SortAndUnique(pairCallers.second);
            }

            for (size_t uOff : vecSortedEntries)
            {
                if (m_mapSubchunkParent.find(uOff) != m_mapSubchunkParent.end())
                {
                    continue;
                }
                const OwnFeatures& stOwn = this->Own(pMgr, uOff);
                if (stOwn.iInsnCount > THIN_HEAD_INSNS)
                {
                    continue;
                }
                std::vector<std::pair<size_t, bool>> vecCallees = this->EffectiveCallees(pMgr, uOff);
                if (vecCallees.size() != 1)
                {
                    continue;
                }
                size_t uTarget = vecCallees[0].first;
                bool bIsTail = vecCallees[0].second;
                if (uTarget == uOff)
                {
                    continue;
                }

                auto itCallers = m_mapCallers.find(uTarget);
                size_t uCallerCount = (itCallers != m_mapCallers.end()) ? itCallers->second.size() : 0;
                bool bHasStrong = false;
                for (uint32_t uF : stOwn.vecFeatures)
                {
                    if (IsStrongKind(static_cast<int>(uF >> 16)))
                    {
                        bHasStrong = true;
                        break;
                    }
                }

                bool bSingleCallerSplit = (uCallerCount == 1 &&
                    m_setExported.find(uTarget) == m_setExported.end() &&
                    !bHasStrong);
                if (bIsTail || bSingleCallerSplit)
                {
                    m_mapSplitTarget[uOff] = uTarget;
                    if (uCallerCount == 1 && m_setExported.find(uTarget) == m_setExported.end())
                    {
                        m_mapSubchunkParent[uTarget] = uOff;
                    }
                }
            }
        }

        bool ThinTail(ZeusFunctionManager* pMgr, size_t uFuncOff, size_t& uOutTail)
        {
            if (!m_setEntries.empty())
            {
                auto it = m_mapSplitTarget.find(uFuncOff);
                if (it != m_mapSplitTarget.end())
                {
                    uOutTail = it->second;
                    return true;
                }
                return false;
            }

            const OwnFeatures& stOwn = this->Own(pMgr, uFuncOff);
            if (stOwn.iInsnCount > THIN_HEAD_INSNS || stOwn.vecCallees.size() != 1)
            {
                return false;
            }
            if (!stOwn.vecCallees[0].second || stOwn.vecCallees[0].first == uFuncOff)
            {
                return false;
            }
            uOutTail = stOwn.vecCallees[0].first;
            return true;
        }

        int Identity(ZeusFunctionManager* pMgr, size_t uFuncOff, int iDepth = 2)
        {
            uint64_t uKey = (static_cast<uint64_t>(uFuncOff) << 4) | static_cast<uint64_t>(iDepth & 0x0F);
            auto it = m_mapIdentity.find(uKey);
            if (it != m_mapIdentity.end())
            {
                return it->second;
            }
            m_mapIdentity[uKey] = -1;

            const OwnFeatures& stOwn = this->Own(pMgr, uFuncOff);
            std::vector<uint32_t> vecStrong;
            for (uint32_t uF : stOwn.vecFeatures)
            {
                if (IsStrongKind(static_cast<int>(uF >> 16)))
                {
                    vecStrong.push_back(uF);
                }
            }

            std::vector<std::pair<size_t, bool>> vecCallees = this->EffectiveCallees(pMgr, uFuncOff);
            size_t uTail = 0;
            if (this->ThinTail(pMgr, uFuncOff, uTail))
            {
                const OwnFeatures& stTailOwn = this->Own(pMgr, uTail);
                for (uint32_t uF : stTailOwn.vecFeatures)
                {
                    if (IsStrongKind(static_cast<int>(uF >> 16)))
                    {
                        vecStrong.push_back(uF);
                    }
                }
                std::vector<std::pair<size_t, bool>> vecMerged;
                for (const auto& ct : vecCallees)
                {
                    if (ct.first != uTail)
                    {
                        vecMerged.push_back(ct);
                    }
                }
                std::vector<std::pair<size_t, bool>> vecTailCallees = this->EffectiveCallees(pMgr, uTail);
                vecMerged.insert(vecMerged.end(), vecTailCallees.begin(), vecTailCallees.end());
                vecCallees = std::move(vecMerged);
            }

            SortAndUnique(vecStrong);
            if (vecStrong.empty() && iDepth > 1)
            {
                for (const auto& ct : vecCallees)
                {
                    int iSub = this->Identity(pMgr, ct.first, iDepth - 1);
                    if (iSub >= 0)
                    {
                        vecStrong.push_back(PackFeature(KIND_CALL, static_cast<uint32_t>(iSub)));
                    }
                }
                SortAndUnique(vecStrong);
            }

            int iVal = vecStrong.empty() ? -1 : static_cast<int>(HashSortedFeatures(vecStrong));
            m_mapIdentity[uKey] = iVal;
            return iVal;
        }

        const std::vector<uint32_t>& Full(ZeusFunctionManager* pMgr, size_t uFuncOff)
        {
            auto it = m_mapFull.find(uFuncOff);
            if (it != m_mapFull.end())
            {
                return it->second;
            }
            const OwnFeatures& stOwn = this->Own(pMgr, uFuncOff);
            std::vector<uint32_t> vecOut = stOwn.vecFeatures;
            for (const auto& ct : this->EffectiveCallees(pMgr, uFuncOff))
            {
                int iIdent = this->Identity(pMgr, ct.first);
                if (iIdent >= 0)
                {
                    vecOut.push_back(PackFeature(KIND_CALL, static_cast<uint32_t>(iIdent)));
                }
            }
            SortAndUnique(vecOut);
            auto pairIns = m_mapFull.emplace(uFuncOff, std::move(vecOut));
            return pairIns.first->second;
        }

        const std::vector<uint32_t>& Canonical(ZeusFunctionManager* pMgr, size_t uFuncOff)
        {
            auto it = m_mapCanon.find(uFuncOff);
            if (it != m_mapCanon.end())
            {
                return it->second;
            }

            std::vector<uint32_t> vecRes;
            size_t uTail = 0;
            if (!this->ThinTail(pMgr, uFuncOff, uTail))
            {
                vecRes = this->Full(pMgr, uFuncOff);
            }
            else
            {
                const OwnFeatures& stOwn = this->Own(pMgr, uFuncOff);
                const OwnFeatures& stTailOwn = this->Own(pMgr, uTail);
                vecRes = stOwn.vecFeatures;
                vecRes.insert(vecRes.end(), stTailOwn.vecFeatures.begin(), stTailOwn.vecFeatures.end());

                for (const auto& ct : this->EffectiveCallees(pMgr, uFuncOff))
                {
                    if (ct.first != uTail)
                    {
                        int iIdent = this->Identity(pMgr, ct.first);
                        if (iIdent >= 0)
                        {
                            vecRes.push_back(PackFeature(KIND_CALL, static_cast<uint32_t>(iIdent)));
                        }
                    }
                }
                for (const auto& ct : this->EffectiveCallees(pMgr, uTail))
                {
                    if (ct.first != uFuncOff)
                    {
                        int iIdent = this->Identity(pMgr, ct.first);
                        if (iIdent >= 0)
                        {
                            vecRes.push_back(PackFeature(KIND_CALL, static_cast<uint32_t>(iIdent)));
                        }
                    }
                }
                SortAndUnique(vecRes);
            }

            auto pairIns = m_mapCanon.emplace(uFuncOff, std::move(vecRes));
            return pairIns.first->second;
        }

        const std::vector<uint32_t>& Expanded(ZeusFunctionManager* pMgr, size_t uFuncOff)
        {
            auto it = m_mapExpanded.find(uFuncOff);
            if (it != m_mapExpanded.end())
            {
                return it->second;
            }

            std::vector<uint32_t> vecOut = this->Canonical(pMgr, uFuncOff);
            std::vector<std::pair<size_t, bool>> vecCallees = this->EffectiveCallees(pMgr, uFuncOff);
            size_t uTail = 0;
            if (this->ThinTail(pMgr, uFuncOff, uTail))
            {
                std::vector<std::pair<size_t, bool>> vecTailCallees = this->EffectiveCallees(pMgr, uTail);
                vecCallees.insert(vecCallees.end(), vecTailCallees.begin(), vecTailCallees.end());
            }
            for (const auto& ct : vecCallees)
            {
                const OwnFeatures& stCalleeOwn = this->Own(pMgr, ct.first);
                for (uint32_t uF : stCalleeOwn.vecFeatures)
                {
                    if (IsStrongKind(static_cast<int>(uF >> 16)))
                    {
                        vecOut.push_back(uF);
                    }
                }
            }
            SortAndUnique(vecOut);
            auto pairIns = m_mapExpanded.emplace(uFuncOff, std::move(vecOut));
            return pairIns.first->second;
        }

        std::vector<uint16_t> CallerIdentitiesSet(ZeusFunctionManager* pMgr, size_t uFuncOff)
        {
            std::vector<uint16_t> vecOut;
            auto it = m_mapCallers.find(uFuncOff);
            if (it == m_mapCallers.end())
            {
                return vecOut;
            }
            for (size_t uCaller : it->second)
            {
                auto itParent = m_mapSubchunkParent.find(uCaller);
                size_t uParent = (itParent != m_mapSubchunkParent.end()) ? itParent->second : uCaller;
                int iIdent = this->Identity(pMgr, uParent);
                if (iIdent >= 0)
                {
                    vecOut.push_back(static_cast<uint16_t>(iIdent));
                }
            }
            SortAndUnique(vecOut);
            return vecOut;
        }

    private:
        const ZeusMirror* m_pMirror = nullptr;
        std::unordered_map<size_t, OwnFeatures> m_mapOwn;
        std::unordered_map<uint64_t, int> m_mapIdentity;
        std::unordered_map<size_t, std::vector<uint32_t>> m_mapFull;
        std::unordered_map<size_t, std::vector<uint32_t>> m_mapCanon;
        std::unordered_map<size_t, std::vector<uint32_t>> m_mapExpanded;
        std::unordered_set<size_t> m_setEntries;
        std::unordered_set<size_t> m_setExported;
        std::unordered_map<size_t, std::vector<size_t>> m_mapCallers;
        std::unordered_map<size_t, size_t> m_mapSplitTarget;
        std::unordered_map<size_t, size_t> m_mapSubchunkParent;

        std::vector<std::pair<size_t, bool>> EffectiveCallees(ZeusFunctionManager* pMgr, size_t uFuncOff)
        {
            const OwnFeatures& stOwn = this->Own(pMgr, uFuncOff);
            if (m_setEntries.empty())
            {
                return stOwn.vecCallees;
            }
            std::vector<std::pair<size_t, bool>> vecOut;
            vecOut.reserve(stOwn.vecCallees.size());
            for (const auto& ct : stOwn.vecCallees)
            {
                if (!(ct.second && m_setEntries.find(ct.first) == m_setEntries.end()))
                {
                    vecOut.push_back(ct);
                }
            }
            return vecOut;
        }

        bool InImage(uint32_t uAddr) const noexcept
        {
            uint32_t uBase = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(m_pMirror->pBaseAddress));
            return (uAddr >= uBase && (uAddr - uBase) < m_pMirror->vecMemory.size());
        }

        bool StringHashAt(size_t uOff, uint16_t& uOutHash) const noexcept
        {
            const uint8_t* pMem = m_pMirror->vecMemory.data();
            size_t uSize = m_pMirror->vecMemory.size();
            if (uOff >= uSize)
            {
                return false;
            }
            uint32_t uH = 2166136261u;
            size_t n = 0;
            while (uOff + n < uSize && n < 96)
            {
                uint8_t c = pMem[uOff + n];
                if (c == 0)
                {
                    break;
                }
                if (!((c >= 0x20 && c <= 0x7E) || c == 0x09 || c == 0x0A || c == 0x0D))
                {
                    return false;
                }
                uH = FnvStep(uH, c);
                n++;
            }
            if (n >= 3)
            {
                uOutHash = Fold16(uH);
                return true;
            }
            return false;
        }

        const std::string* ImportNameAt(uint32_t uAddr) const
        {
            auto itExt = m_pMirror->mapExternNames.find(uAddr);
            if (itExt != m_pMirror->mapExternNames.end() && !itExt->second.empty())
            {
                return &itExt->second;
            }
            uint32_t uBase = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(m_pMirror->pBaseAddress));
            if (uAddr >= uBase && (uAddr - uBase) < m_pMirror->vecMemory.size())
            {
                auto itSlot = m_pMirror->mapImportSlots.find(static_cast<size_t>(uAddr - uBase));
                if (itSlot != m_pMirror->mapImportSlots.end() && !itSlot->second.empty())
                {
                    return &itSlot->second;
                }
            }
            return nullptr;
        }

        const std::string* SlotImportName(uint32_t uSlotAddr) const
        {
            const std::string* pDirect = this->ImportNameAt(uSlotAddr);
            if (pDirect != nullptr)
            {
                return pDirect;
            }
            uint32_t uBase = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(m_pMirror->pBaseAddress));
            size_t uSize = m_pMirror->vecMemory.size();
            if (uSlotAddr >= uBase && (uSlotAddr - uBase) + 4 <= uSize)
            {
                uint32_t uTarget = ZeusReadU32LE(m_pMirror->vecMemory.data() + (uSlotAddr - uBase));
                auto itExt = m_pMirror->mapExternNames.find(uTarget);
                if (itExt != m_pMirror->mapExternNames.end() && !itExt->second.empty())
                {
                    return &itExt->second;
                }
            }
            return nullptr;
        }

        bool FloatBitsAt(size_t uOff, int iWidth, uint32_t& uOutBits) const noexcept
        {
            size_t uSize = m_pMirror->vecMemory.size();
            if (uOff + static_cast<size_t>(iWidth) > uSize)
            {
                return false;
            }
            const uint8_t* pMem = m_pMirror->vecMemory.data();
            if (iWidth == 8)
            {
                double dVal = 0.0;
                std::memcpy(&dVal, pMem + uOff, sizeof(double));
                if (std::isfinite(dVal) && std::fabs(dVal) > 3.4028234663852886e+38)
                {
                    return false;
                }
                float flVal = static_cast<float>(dVal);
                std::memcpy(&uOutBits, &flVal, sizeof(uint32_t));
                return true;
            }
            uOutBits = ZeusReadU32LE(pMem + uOff);
            return true;
        }

        // Returns 1 = import (strOutImp), 2 = internal code offset (uOutIntOff), 0 = none
        int ResolveCodeTarget(
            int64_t iOff,
            bool bHasPicEbx,
            uint32_t uPicEbx,
            std::string& strOutImp,
            size_t& uOutIntOff) const
        {
            const uint8_t* pMem = m_pMirror->vecMemory.data();
            size_t uSize = m_pMirror->vecMemory.size();
            uint32_t uBase = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(m_pMirror->pBaseAddress));

            for (int iHop = 0; iHop < 8; iHop++)
            {
                if (iOff < 0 || static_cast<size_t>(iOff) >= uSize)
                {
                    uint32_t uExtAddr = static_cast<uint32_t>(static_cast<int64_t>(uBase) + iOff);
                    auto itExt = m_pMirror->mapExternNames.find(uExtAddr);
                    if (itExt != m_pMirror->mapExternNames.end() && !itExt->second.empty())
                    {
                        strOutImp = itExt->second;
                        return 1;
                    }
                    return 0;
                }

                size_t uP = static_cast<size_t>(iOff);
                if (uP + 4 <= uSize &&
                    pMem[uP] == 0xF3 && pMem[uP + 1] == 0x0F && pMem[uP + 2] == 0x1E && pMem[uP + 3] == 0xFB)
                {
                    uP += 4;
                }
                if (uP + 6 > uSize)
                {
                    return 0;
                }

                if (pMem[uP] == 0xE9)
                {
                    auto itRef = m_pMirror->mapImportRefs.find(uP + 1);
                    if (itRef != m_pMirror->mapImportRefs.end() && !itRef->second.empty())
                    {
                        strOutImp = itRef->second;
                        return 1;
                    }
                    int64_t iNxt = static_cast<int64_t>(uP) + 5 + static_cast<int64_t>(ZeusReadI32LE(pMem + uP + 1));
                    if (iNxt == iOff)
                    {
                        return 0;
                    }
                    iOff = iNxt;
                    continue;
                }

                if (pMem[uP] == 0xFF && (pMem[uP + 1] == 0x25 || pMem[uP + 1] == 0xA3))
                {
                    uint32_t uSlot = 0;
                    if (pMem[uP + 1] == 0x25)
                    {
                        uSlot = ZeusReadU32LE(pMem + uP + 2);
                    }
                    else
                    {
                        uint32_t uGot = bHasPicEbx ? uPicEbx : static_cast<uint32_t>(m_pMirror->uGotBase);
                        if (uGot == 0)
                        {
                            return 0;
                        }
                        uSlot = uGot + static_cast<uint32_t>(ZeusReadI32LE(pMem + uP + 2));
                    }

                    const std::string* pSlotName = this->SlotImportName(uSlot);
                    if (pSlotName != nullptr)
                    {
                        strOutImp = *pSlotName;
                        return 1;
                    }

                    if (uSlot >= uBase && (uSlot - uBase) + 4 <= uSize)
                    {
                        uint32_t uVal = ZeusReadU32LE(pMem + (uSlot - uBase));
                        if (uVal >= uBase && (uVal - uBase) < uSize && m_pMirror->IsCodeOffset(uVal - uBase))
                        {
                            iOff = static_cast<int64_t>(uVal - uBase);
                            continue;
                        }
                    }
                    return 0;
                }

                size_t uFinalOff = static_cast<size_t>(iOff);
                if (!m_pMirror->IsCodeOffset(uFinalOff))
                {
                    return 0;
                }
                uOutIntOff = uFinalOff;
                return 2;
            }
            return 0;
        }

        OwnFeatures Walk(ZeusFunctionManager* pMgr, size_t uFuncOff)
        {
            OwnFeatures stResult;
            if (pMgr == nullptr || m_pMirror == nullptr || m_pMirror->vecMemory.size() <= 16)
            {
                return stResult;
            }

            const uint8_t* pMem = m_pMirror->vecMemory.data();
            size_t uSize = m_pMirror->vecMemory.size();
            uint32_t uBase = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(m_pMirror->pBaseAddress));
            uint32_t uEng = static_cast<uint32_t>(m_pMirror->uEngfuncsBase);
            uint32_t uEngEnd = (uEng != 0) ? (uEng + static_cast<uint32_t>(sizeof(enginefuncs_t))) : 0u;

            if (uFuncOff + 16 > uSize)
            {
                return stResult;
            }

            std::vector<uint32_t> vecFeats;
            std::unordered_map<size_t, bool> mapCallees;
            uint32_t rgKnown[8] = { 0 };
            bool rgKnownValid[8] = { false };
            uint32_t uRetSlots = 0;
            int iTotal = 0;

            size_t uP = uFuncOff;
            if (uP + 4 <= uSize &&
                pMem[uP] == 0xF3 && pMem[uP + 1] == 0x0F && pMem[uP + 2] == 0x1E && pMem[uP + 3] == 0xFB)
            {
                uP += 4;
            }
            if (uP + 2 <= uSize && pMem[uP] == 0x8B && pMem[uP + 1] == 0xFF)
            {
                uP += 2;
            }
            bool bEbpFrame = (uP + 3 <= uSize && pMem[uP] == 0x55 &&
                ((pMem[uP + 1] == 0x8B && pMem[uP + 2] == 0xEC) ||
                    (pMem[uP + 1] == 0x89 && pMem[uP + 2] == 0xE5)));

            auto AddFeat = [&](int iKind, uint32_t uVal)
                {
                    vecFeats.push_back(PackFeature(iKind, uVal));
                };

            auto AddImport = [&](const std::string& strName)
                {
                    AddFeat(KIND_IMP, ImportHash(strName));
                };

            auto AddCodeRef = [&](int64_t iTargetOff, bool bIsTail)
                {
                    std::string strImp;
                    size_t uIntOff = 0;
                    int iKind = this->ResolveCodeTarget(iTargetOff, rgKnownValid[3], rgKnown[3], strImp, uIntOff);
                    if (iKind == 1)
                    {
                        AddImport(strImp);
                    }
                    else if (iKind == 2 && uIntOff != uFuncOff)
                    {
                        auto itC = mapCallees.find(uIntOff);
                        if (itC == mapCallees.end())
                        {
                            mapCallees.emplace(uIntOff, bIsTail);
                        }
                        else
                        {
                            itC->second = itC->second && bIsTail;
                        }
                    }
                };

            auto ClassifyPointee = [&](uint32_t uVal)
                {
                    if (uEng != 0 && uVal == uEng)
                    {
                        return;
                    }
                    auto itExt = m_pMirror->mapExternNames.find(uVal);
                    if (itExt != m_pMirror->mapExternNames.end() && !itExt->second.empty())
                    {
                        AddImport(itExt->second);
                        return;
                    }
                    if (uVal < uBase || (uVal - uBase) >= uSize)
                    {
                        return;
                    }
                    size_t uVOff = static_cast<size_t>(uVal - uBase);
                    uint16_t uSh = 0;
                    if (this->StringHashAt(uVOff, uSh))
                    {
                        AddFeat(KIND_STR, uSh);
                        return;
                    }
                    if (m_pMirror->IsCodeOffset(uVOff))
                    {
                        AddCodeRef(static_cast<int64_t>(uVOff), false);
                    }
                };

            auto ClassifyAddr = [&](uint32_t uAddr, int iMode, int iFpWidth, int iDstReg)
                {
                    if (uEng != 0 && uAddr >= uEng && uAddr < uEngEnd)
                    {
                        if (iMode == 0 && uAddr == uEng)
                        {
                            if (iDstReg >= 0)
                            {
                                rgKnownValid[iDstReg] = true;
                                rgKnown[iDstReg] = uEng;
                            }
                            return;
                        }
                        AddFeat(KIND_ENG, (uAddr - uEng) / 4u);
                        return;
                    }

                    const std::string* pImpName = this->ImportNameAt(uAddr);
                    if (pImpName != nullptr)
                    {
                        AddImport(*pImpName);
                        return;
                    }

                    if (uAddr < uBase || (uAddr - uBase) >= uSize)
                    {
                        return;
                    }
                    size_t uOff = static_cast<size_t>(uAddr - uBase);

                    if (iFpWidth != 0)
                    {
                        uint32_t uBits = 0;
                        if (this->FloatBitsAt(uOff, iFpWidth, uBits) && !IsTrivialFloatBits(uBits))
                        {
                            AddFeat(KIND_CONST, HashU32(uBits));
                        }
                        return;
                    }

                    if (iMode == 1)
                    {
                        bool bIsPtrSlot = !m_pMirror->setRelocOffsets.empty()
                            ? (m_pMirror->setRelocOffsets.find(uOff) != m_pMirror->setRelocOffsets.end())
                            : (uOff + 4 <= uSize && ZeusReadU32LE(pMem + uOff) != 0 && this->InImage(ZeusReadU32LE(pMem + uOff)));
                        if (bIsPtrSlot && uOff + 4 <= uSize)
                        {
                            uint32_t uVal = ZeusReadU32LE(pMem + uOff);
                            auto itExt = m_pMirror->mapExternNames.find(uVal);
                            if (itExt != m_pMirror->mapExternNames.end() && !itExt->second.empty())
                            {
                                AddImport(itExt->second);
                            }
                            else if (uEng != 0 && uVal == uEng)
                            {
                                if (iDstReg >= 0)
                                {
                                    rgKnownValid[iDstReg] = true;
                                    rgKnown[iDstReg] = uEng;
                                }
                            }
                            else if (this->InImage(uVal))
                            {
                                if (iDstReg >= 0)
                                {
                                    rgKnownValid[iDstReg] = true;
                                    rgKnown[iDstReg] = uVal;
                                }
                                ClassifyPointee(uVal);
                            }
                        }
                        return;
                    }

                    uint16_t uSh = 0;
                    if (this->StringHashAt(uOff, uSh))
                    {
                        AddFeat(KIND_STR, uSh);
                        return;
                    }
                    if (m_pMirror->IsCodeOffset(uOff))
                    {
                        AddCodeRef(static_cast<int64_t>(uOff), false);
                        return;
                    }
                    if (iMode == 0 && iDstReg >= 0)
                    {
                        rgKnownValid[iDstReg] = true;
                        rgKnown[iDstReg] = uAddr;
                    }
                };

            std::deque<size_t> deqRegions;
            deqRegions.push_back(uFuncOff);
            std::unordered_set<size_t> setSeenRegions;
            std::unordered_set<size_t> setVisitedInsns;
            std::vector<size_t> vecOutOfLine;

            while (!deqRegions.empty() && iTotal < MAX_INSNS && setSeenRegions.size() < MAX_REGIONS)
            {
                size_t uStart = deqRegions.front();
                deqRegions.pop_front();
                if (uStart + 16 >= uSize || !setSeenRegions.insert(uStart).second)
                {
                    continue;
                }

                size_t uCur = uStart;
                size_t uMaxBr = uStart;

                while (iTotal < MAX_INSNS && uCur + 16 < uSize)
                {
                    if (pMem[uCur] == 0xCC)
                    {
                        break;
                    }
                    int iLen = pMgr->GetInstructionLength(const_cast<uint8_t*>(pMem + uCur));
                    if (iLen <= 0 || uCur + static_cast<size_t>(iLen) > uSize)
                    {
                        break;
                    }
                    setVisitedInsns.insert(uCur);
                    iTotal++;
                    size_t uNxt = uCur + static_cast<size_t>(iLen);

                    int iOpPos = 0;
                    bool bOp16 = false;
                    bool bAddr16 = false;
                    bool bSeg = false;
                    uint8_t uRep = 0;
                    while (iOpPos < iLen && IsPrefixByte(pMem[uCur + iOpPos]))
                    {
                        uint8_t uPfx = pMem[uCur + iOpPos];
                        if (uPfx == 0x66) bOp16 = true;
                        else if (uPfx == 0x67) bAddr16 = true;
                        else if (uPfx == 0x64 || uPfx == 0x65) bSeg = true;
                        else if (uPfx == 0xF2 || uPfx == 0xF3) uRep = uPfx;
                        iOpPos++;
                    }
                    if (bSeg || iOpPos >= iLen)
                    {
                        uCur = uNxt;
                        continue;
                    }

                    bool bTwo = false;
                    bool bThree = false;
                    uint8_t uOp = pMem[uCur + iOpPos++];
                    if (uOp == 0x0F && iOpPos < iLen)
                    {
                        bTwo = true;
                        uOp = pMem[uCur + iOpPos++];
                        if ((uOp == 0x38 || uOp == 0x3A) && iOpPos < iLen)
                        {
                            bThree = true;
                            uOp = pMem[uCur + iOpPos++];
                        }
                    }

                    // ---- direct calls / PIC thunks
                    if (!bTwo && uOp == 0xE8 && iLen == 5)
                    {
                        int32_t iRel = ZeusReadI32LE(pMem + uCur + iOpPos);
                        int64_t iTgt = static_cast<int64_t>(uNxt) + static_cast<int64_t>(iRel);
                        if (iRel == 0 && uNxt < uSize &&
                            pMem[uNxt] >= 0x58 && pMem[uNxt] <= 0x5F && pMem[uNxt] != 0x5C)
                        {
                            int r = pMem[uNxt] - 0x58;
                            rgKnownValid[r] = true;
                            rgKnown[r] = static_cast<uint32_t>(uBase + uNxt);
                            uCur = uNxt + 1;
                            continue;
                        }
                        if (iTgt >= 0 && static_cast<size_t>(iTgt) + 4 <= uSize &&
                            pMem[iTgt] == 0x8B && (pMem[iTgt + 1] & 0xC7) == 0x04 &&
                            pMem[iTgt + 2] == 0x24 && pMem[iTgt + 3] == 0xC3)
                        {
                            int r = (pMem[iTgt + 1] >> 3) & 7;
                            rgKnownValid[r] = true;
                            rgKnown[r] = static_cast<uint32_t>(uBase + uNxt);
                            uCur = uNxt;
                            continue;
                        }

                        auto itRef = m_pMirror->mapImportRefs.find(uCur + static_cast<size_t>(iOpPos));
                        if (itRef != m_pMirror->mapImportRefs.end() && !itRef->second.empty())
                        {
                            AddImport(itRef->second);
                        }
                        else
                        {
                            AddCodeRef(iTgt, false);
                        }
                        rgKnownValid[0] = rgKnownValid[1] = rgKnownValid[2] = false;
                        uCur = uNxt;
                        continue;
                    }

                    // ---- branches
                    bool bIsJcc8 = !bTwo && ((uOp >= 0x70 && uOp <= 0x7F) || (uOp >= 0xE0 && uOp <= 0xE3));
                    bool bIsJcc32 = bTwo && !bThree && (uOp >= 0x80 && uOp <= 0x8F);
                    if ((!bTwo && (uOp == 0xE9 || uOp == 0xEB)) || bIsJcc8 || bIsJcc32)
                    {
                        int32_t iRel = 0;
                        if (!bTwo && uOp == 0xE9)
                        {
                            iRel = (iLen >= 5) ? ZeusReadI32LE(pMem + uCur + iOpPos) : 0;
                        }
                        else if (bIsJcc32)
                        {
                            iRel = ZeusReadI32LE(pMem + uCur + iOpPos);
                        }
                        else
                        {
                            iRel = static_cast<int8_t>(pMem[uCur + iOpPos]);
                        }

                        int64_t iTgt = static_cast<int64_t>(uNxt) + static_cast<int64_t>(iRel);
                        bool bUncond = !bTwo && (uOp == 0xE9 || uOp == 0xEB);

                        if (!bTwo && uOp == 0xE9)
                        {
                            auto itRef = m_pMirror->mapImportRefs.find(uCur + static_cast<size_t>(iOpPos));
                            if (itRef != m_pMirror->mapImportRefs.end() && !itRef->second.empty())
                            {
                                AddImport(itRef->second);
                            }
                            else if (iTgt >= 0 &&
                                (setVisitedInsns.find(static_cast<size_t>(iTgt)) != setVisitedInsns.end() ||
                                    (static_cast<size_t>(iTgt) >= uStart && static_cast<size_t>(iTgt) <= uMaxBr)))
                            {
                                // Internal already-visited / in-bounds jump
                            }
                            else if (iRel > 0 && iRel <= 1024 && iTgt >= 0 &&
                                (static_cast<size_t>(iTgt) & 0x0Fu) != 0 &&
                                !IsTopFramePrologue(pMem, uSize, static_cast<size_t>(iTgt)))
                            {
                                uMaxBr = std::max(uMaxBr, static_cast<size_t>(iTgt));
                            }
                            else if (iRel != 0)
                            {
                                AddCodeRef(iTgt, true);
                            }
                        }
                        else if (iRel > 0 && iRel <= 16384 && iTgt >= 0)
                        {
                            uMaxBr = std::max(uMaxBr, static_cast<size_t>(iTgt));
                        }
                        else if (iRel != 0 &&
                            (iTgt < static_cast<int64_t>(uStart) || iRel > 16384) &&
                            iTgt >= 0 && static_cast<size_t>(iTgt) < uSize &&
                            m_pMirror->IsCodeOffset(static_cast<size_t>(iTgt)))
                        {
                            size_t uTgtOff = static_cast<size_t>(iTgt);
                            deqRegions.push_back(uTgtOff);
                            if (uTgtOff != uFuncOff)
                            {
                                vecOutOfLine.push_back(uTgtOff);
                            }
                        }

                        if (bUncond && uCur >= uMaxBr)
                        {
                            break;
                        }
                        uCur = uNxt;
                        continue;
                    }

                    if (!bTwo && (uOp == 0xC3 || uOp == 0xCB || uOp == 0xC2))
                    {
                        if (uOp == 0xC2 && iLen >= 3)
                        {
                            uRetSlots = std::max<uint32_t>(uRetSlots, ZeusReadU16LE(pMem + uCur + iOpPos) / 4u);
                        }
                        if (uCur >= uMaxBr)
                        {
                            break;
                        }
                        uCur = uNxt;
                        continue;
                    }
                    if (bTwo && !bThree && uOp == 0x0B) // ud2
                    {
                        if (uCur >= uMaxBr)
                        {
                            break;
                        }
                        uCur = uNxt;
                        continue;
                    }

                    // ---- moffs accumulator moves (A0..A3)
                    if (!bTwo && uOp >= 0xA0 && uOp <= 0xA3 && !bAddr16 && iOpPos + 4 <= iLen)
                    {
                        uint32_t uMoffs = ZeusReadU32LE(pMem + uCur + iOpPos);
                        auto itRef = m_pMirror->mapImportRefs.find(uCur + static_cast<size_t>(iOpPos));
                        if (itRef != m_pMirror->mapImportRefs.end() && !itRef->second.empty())
                        {
                            AddImport(itRef->second);
                            if (uOp == 0xA1)
                            {
                                rgKnownValid[0] = false;
                            }
                        }
                        else if (uOp == 0xA1)
                        {
                            rgKnownValid[0] = false;
                            ClassifyAddr(uMoffs, 1, 0, 0);
                        }
                        else
                        {
                            ClassifyAddr(uMoffs, 2, 0, -1);
                            if (uOp == 0xA0)
                            {
                                rgKnownValid[0] = false;
                            }
                        }
                        uCur = uNxt;
                        continue;
                    }

                    // ---- ModR/M decode
                    bool bHasModRM = (!bTwo) ? Op1HasModRM(uOp) : (bThree ? true : Op2HasModRM(uOp));
                    int iMod = -1, iReg = -1, iRm = -1;
                    int32_t iDisp = 0;
                    int64_t iDispOff = -1;
                    bool bHasMemAbs = false;
                    uint32_t uMemAbs = 0;
                    int iBaseReg = -1;
                    bool bHasIndex = false;
                    bool bMemOp = false;

                    if (bHasModRM && iOpPos < iLen)
                    {
                        uint8_t uModRM = pMem[uCur + iOpPos];
                        iMod = (uModRM >> 6) & 3;
                        iReg = (uModRM >> 3) & 7;
                        iRm = uModRM & 7;
                        int iDp = iOpPos + 1;
                        if (iMod != 3 && !bAddr16)
                        {
                            bMemOp = true;
                            if (iRm == 4)
                            {
                                uint8_t uSib = pMem[uCur + iDp++];
                                iBaseReg = uSib & 7;
                                bHasIndex = (((uSib >> 3) & 7) != 4);
                                if (iBaseReg == 5 && iMod == 0)
                                {
                                    iBaseReg = -1;
                                    iDispOff = static_cast<int64_t>(uCur + static_cast<size_t>(iDp));
                                    iDisp = ZeusReadI32LE(pMem + uCur + iDp);
                                    iDp += 4;
                                    bHasMemAbs = true;
                                    uMemAbs = static_cast<uint32_t>(iDisp);
                                }
                            }
                            else if (iRm == 5 && iMod == 0)
                            {
                                iDispOff = static_cast<int64_t>(uCur + static_cast<size_t>(iDp));
                                iDisp = ZeusReadI32LE(pMem + uCur + iDp);
                                iDp += 4;
                                bHasMemAbs = true;
                                uMemAbs = static_cast<uint32_t>(iDisp);
                            }
                            else
                            {
                                iBaseReg = iRm;
                            }

                            if (iMod == 1)
                            {
                                iDisp = static_cast<int8_t>(pMem[uCur + iDp]);
                                iDp += 1;
                            }
                            else if (iMod == 2)
                            {
                                iDispOff = static_cast<int64_t>(uCur + static_cast<size_t>(iDp));
                                iDisp = ZeusReadI32LE(pMem + uCur + iDp);
                                iDp += 4;
                            }

                            if (iBaseReg >= 0 && rgKnownValid[iBaseReg])
                            {
                                bHasMemAbs = true;
                                uMemAbs = rgKnown[iBaseReg] + static_cast<uint32_t>(iDisp);
                            }
                        }
                    }

                    int iFpWidth = 0;
                    if (bMemOp && !bTwo && uOp >= 0xD8 && uOp <= 0xDF)
                    {
                        if (uOp == 0xD8) iFpWidth = 4;
                        else if (uOp == 0xDC) iFpWidth = 8;
                        else if (uOp == 0xD9 && (iReg == 0 || iReg == 2 || iReg == 3)) iFpWidth = 4;
                        else if (uOp == 0xDD && (iReg == 0 || iReg == 2 || iReg == 3)) iFpWidth = 8;
                    }
                    else if (bMemOp && bTwo && !bThree && IsSseFloatOp(uOp))
                    {
                        iFpWidth = (uRep == 0xF2 || (bOp16 && uRep == 0)) ? 8 : 4;
                    }

                    // ---- indirect call / jmp
                    if (!bTwo && uOp == 0xFF && (iReg == 2 || iReg == 4))
                    {
                        if (bMemOp)
                        {
                            const std::string* pRefName = nullptr;
                            if (iDispOff >= 0 && iBaseReg < 0)
                            {
                                auto itRef = m_pMirror->mapImportRefs.find(static_cast<size_t>(iDispOff));
                                if (itRef != m_pMirror->mapImportRefs.end() && !itRef->second.empty())
                                {
                                    pRefName = &itRef->second;
                                }
                            }

                            if (pRefName != nullptr)
                            {
                                AddImport(*pRefName);
                            }
                            else if (bHasMemAbs)
                            {
                                if (uEng != 0 && uMemAbs >= uEng && uMemAbs < uEngEnd)
                                {
                                    AddFeat(KIND_ENG, (uMemAbs - uEng) / 4u);
                                }
                                else
                                {
                                    const std::string* pSlotName = this->SlotImportName(uMemAbs);
                                    if (pSlotName != nullptr)
                                    {
                                        AddImport(*pSlotName);
                                    }
                                    else if (iReg == 4 && bHasIndex && uMemAbs >= uBase && (uMemAbs - uBase) < uSize)
                                    {
                                        size_t uTOff = static_cast<size_t>(uMemAbs - uBase);
                                        for (size_t k = 0; k < 512; k++)
                                        {
                                            if (uTOff + 4 * k + 4 > uSize)
                                            {
                                                break;
                                            }
                                            uint32_t uVal = ZeusReadU32LE(pMem + uTOff + 4 * k);
                                            if (!this->InImage(uVal) || !m_pMirror->IsCodeOffset(uVal - uBase))
                                            {
                                                break;
                                            }
                                            size_t uCaseOff = static_cast<size_t>(uVal - uBase);
                                            deqRegions.push_back(uCaseOff);
                                            if (uCaseOff != uFuncOff)
                                            {
                                                vecOutOfLine.push_back(uCaseOff);
                                            }
                                        }
                                    }
                                }
                            }
                            else if (iBaseReg >= 0 && iBaseReg != 4 && !(iBaseReg == 5 && bEbpFrame) &&
                                !bHasIndex && iDisp >= 0 && iDisp < 2048 && (iDisp % 4) == 0)
                            {
                                AddFeat(KIND_VT, static_cast<uint32_t>(iDisp / 4));
                            }
                        }

                        if (iReg == 2)
                        {
                            rgKnownValid[0] = rgKnownValid[1] = rgKnownValid[2] = false;
                            uCur = uNxt;
                            continue;
                        }
                        if (uCur >= uMaxBr)
                        {
                            break;
                        }
                        uCur = uNxt;
                        continue;
                    }

                    // ---- immediates
                    bool bHasImm = false;
                    uint32_t uImm = 0;
                    size_t uImmOff = 0;
                    bool bHasImmSmall = false;
                    int32_t iImmSmall = 0;
                    bool bSkipConst = false;

                    if (!bTwo)
                    {
                        if (uOp == 0x68 && !bOp16 && iLen >= 5)
                        {
                            bHasImm = true; uImmOff = uCur + static_cast<size_t>(iLen) - 4;
                        }
                        else if (uOp == 0x6A)
                        {
                            bHasImmSmall = true; iImmSmall = static_cast<int8_t>(pMem[uCur + iLen - 1]);
                        }
                        else if (uOp >= 0xB8 && uOp <= 0xBF && !bOp16 && iLen >= 5)
                        {
                            bHasImm = true; uImmOff = uCur + static_cast<size_t>(iLen) - 4;
                        }
                        else if ((uOp == 0x05 || uOp == 0x0D || uOp == 0x15 || uOp == 0x1D ||
                            uOp == 0x25 || uOp == 0x2D || uOp == 0x35 || uOp == 0x3D || uOp == 0xA9) &&
                            !bOp16 && iLen >= 5)
                        {
                            bHasImm = true; uImmOff = uCur + static_cast<size_t>(iLen) - 4;
                        }
                        else if (uOp == 0x04 || uOp == 0x0C || uOp == 0x14 || uOp == 0x1C ||
                            uOp == 0x24 || uOp == 0x2C || uOp == 0x34 || uOp == 0x3C || uOp == 0xA8)
                        {
                            bHasImmSmall = true; iImmSmall = static_cast<int32_t>(pMem[uCur + iLen - 1]);
                        }
                        else if (uOp == 0xC7 && iReg == 0 && !bOp16 && iLen >= 6)
                        {
                            bHasImm = true; uImmOff = uCur + static_cast<size_t>(iLen) - 4;
                        }
                        else if (uOp == 0xC6 && iReg == 0)
                        {
                            bHasImmSmall = true; iImmSmall = static_cast<int32_t>(pMem[uCur + iLen - 1]);
                        }
                        else if (uOp == 0x81 && !bOp16 && iLen >= 6)
                        {
                            bHasImm = true; uImmOff = uCur + static_cast<size_t>(iLen) - 4;
                            bSkipConst = (iMod == 3 && iRm == 4);
                        }
                        else if (uOp == 0x80 || uOp == 0x82)
                        {
                            bHasImmSmall = true; iImmSmall = static_cast<int32_t>(pMem[uCur + iLen - 1]);
                        }
                        else if (uOp == 0x83)
                        {
                            bHasImmSmall = true; iImmSmall = static_cast<int8_t>(pMem[uCur + iLen - 1]);
                            bSkipConst = (iMod == 3 && iRm == 4);
                        }
                        else if (uOp == 0x69 && !bOp16 && iLen >= 6)
                        {
                            bHasImm = true; uImmOff = uCur + static_cast<size_t>(iLen) - 4;
                        }
                        else if (uOp == 0x6B)
                        {
                            bHasImmSmall = true; iImmSmall = static_cast<int8_t>(pMem[uCur + iLen - 1]);
                        }
                        else if (uOp == 0xF7 && iReg == 0 && !bOp16 && iLen >= 6)
                        {
                            bHasImm = true; uImmOff = uCur + static_cast<size_t>(iLen) - 4;
                        }
                        else if (uOp == 0xF6 && iReg == 0)
                        {
                            bHasImmSmall = true; iImmSmall = static_cast<int32_t>(pMem[uCur + iLen - 1]);
                        }
                    }
                    if (bHasImm)
                    {
                        uImm = ZeusReadU32LE(pMem + uImmOff);
                    }

                    // PIC GOT setup: add reg, imm32 on a register holding a known address
                    if (!bTwo && uOp == 0x81 && iMod == 3 && iReg == 0 && bHasImm && rgKnownValid[iRm])
                    {
                        rgKnown[iRm] += uImm;
                        uCur = uNxt;
                        continue;
                    }
                    if (!bTwo && uOp == 0x05 && bHasImm && rgKnownValid[0])
                    {
                        rgKnown[0] += uImm;
                        uCur = uNxt;
                        continue;
                    }

                    int iDstImmReg = -1;
                    if (!bTwo && uOp >= 0xB8 && uOp <= 0xBF)
                    {
                        iDstImmReg = uOp - 0xB8;
                        rgKnownValid[iDstImmReg] = false;
                    }
                    else if (!bTwo && uOp >= 0xB0 && uOp <= 0xB7)
                    {
                        rgKnownValid[uOp & 3] = false;
                    }

                    if (bHasImm)
                    {
                        auto itRef = m_pMirror->mapImportRefs.find(uImmOff);
                        if (itRef != m_pMirror->mapImportRefs.end() && !itRef->second.empty())
                        {
                            AddImport(itRef->second);
                        }
                        else if (m_pMirror->ImmIsAddress(uImm, uImmOff))
                        {
                            if (iDstImmReg >= 0)
                            {
                                rgKnownValid[iDstImmReg] = true;
                                rgKnown[iDstImmReg] = uImm;
                            }
                            ClassifyAddr(uImm, 0, 0, -1);
                        }
                        else if (!bSkipConst)
                        {
                            int32_t iSVal = static_cast<int32_t>(uImm);
                            if (!(iSVal >= -16 && iSVal <= 16))
                            {
                                AddFeat(KIND_CONST, HashU32(uImm));
                            }
                        }
                    }
                    else if (bHasImmSmall && !bSkipConst)
                    {
                        if (!(iImmSmall >= -16 && iImmSmall <= 16))
                        {
                            AddFeat(KIND_CONST, HashU32(static_cast<uint32_t>(iImmSmall)));
                        }
                    }

                    // ---- memory operand features
                    bool bIsLea = (!bTwo && uOp == 0x8D);
                    bool bIsLoad = (!bTwo && uOp == 0x8B);
                    if (bMemOp)
                    {
                        const std::string* pRefName = nullptr;
                        if (iDispOff >= 0 && iBaseReg < 0)
                        {
                            auto itRef = m_pMirror->mapImportRefs.find(static_cast<size_t>(iDispOff));
                            if (itRef != m_pMirror->mapImportRefs.end() && !itRef->second.empty())
                            {
                                pRefName = &itRef->second;
                            }
                        }

                        if (pRefName != nullptr)
                        {
                            AddImport(*pRefName);
                            if (bIsLea || bIsLoad)
                            {
                                rgKnownValid[iReg] = false;
                            }
                        }
                        else if (bHasMemAbs)
                        {
                            if (bIsLea)
                            {
                                rgKnownValid[iReg] = false;
                                ClassifyAddr(uMemAbs, 0, 0, iReg);
                                if (!rgKnownValid[iReg] && this->InImage(uMemAbs))
                                {
                                    rgKnownValid[iReg] = true;
                                    rgKnown[iReg] = uMemAbs;
                                }
                            }
                            else if (bIsLoad)
                            {
                                rgKnownValid[iReg] = false;
                                ClassifyAddr(uMemAbs, 1, 0, iReg);
                            }
                            else
                            {
                                ClassifyAddr(uMemAbs, 2, iFpWidth, -1);
                            }
                        }
                        else if (iBaseReg >= 0 && iBaseReg != 4 && !(iBaseReg == 5 && bEbpFrame))
                        {
                            if (iDisp >= 0x10 && iDisp <= 4096)
                            {
                                AddFeat(KIND_FIELD, static_cast<uint32_t>(iDisp) & 0xFFFFu);
                            }
                            if (bIsLea || bIsLoad)
                            {
                                rgKnownValid[iReg] = false;
                            }
                        }
                        else if (bIsLea || bIsLoad)
                        {
                            rgKnownValid[iReg] = false;
                        }
                    }

                    // ---- register clobber tracking
                    if (bHasModRM && iReg >= 0)
                    {
                        if (bIsLea || bIsLoad)
                        {
                            if (!bMemOp && bIsLoad)
                            {
                                rgKnownValid[iReg] = rgKnownValid[iRm];
                                rgKnown[iReg] = rgKnown[iRm];
                            }
                        }
                        else if (!bTwo && uOp == 0x89 && iMod == 3)
                        {
                            rgKnownValid[iRm] = rgKnownValid[iReg];
                            rgKnown[iRm] = rgKnown[iReg];
                        }
                        else if ((!bTwo && IsRegDestOp1(uOp)) ||
                            (bTwo && !bThree && (uOp == 0xB6 || uOp == 0xB7 || uOp == 0xBE || uOp == 0xBF ||
                                uOp == 0xAF || (uOp >= 0x40 && uOp <= 0x4F))))
                        {
                            rgKnownValid[iReg] = false;
                        }

                        if (iMod == 3 && !bTwo)
                        {
                            if (IsRmDestOp1(uOp) || ((uOp >= 0x80 && uOp <= 0x83) && iReg != 7))
                            {
                                rgKnownValid[iRm] = false;
                            }
                        }
                    }
                    else if (!bTwo && uOp >= 0x58 && uOp <= 0x5F)
                    {
                        rgKnownValid[uOp - 0x58] = false;
                    }
                    else if (!bTwo && uOp >= 0x91 && uOp <= 0x97)
                    {
                        rgKnownValid[0] = false;
                        rgKnownValid[uOp - 0x90] = false;
                    }
                    else if (!bTwo && uOp >= 0x40 && uOp <= 0x4F)
                    {
                        rgKnownValid[uOp & 7] = false;
                    }

                    uCur = uNxt;
                }
            }

            if (uRetSlots != 0)
            {
                AddFeat(KIND_RET, uRetSlots);
            }

            SortAndUnique(vecFeats);
            SortAndUnique(vecOutOfLine);
            stResult.vecFeatures = std::move(vecFeats);
            stResult.vecOutOfLine = std::move(vecOutOfLine);
            stResult.iInsnCount = iTotal;
            stResult.vecCallees.reserve(mapCallees.size());
            for (const auto& kv : mapCallees)
            {
                stResult.vecCallees.push_back(kv);
            }
            std::sort(
                stResult.vecCallees.begin(),
                stResult.vecCallees.end(),
                [](const std::pair<size_t, bool>& a, const std::pair<size_t, bool>& b)
                {
                    return a.first < b.first;
                });
            return stResult;
        }
    };
}
