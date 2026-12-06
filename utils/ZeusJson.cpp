#include "ZeusJson.h"
#include <sstream>
#include <cctype>
#include <cstdlib>

ZeusJson::ZeusJson() :
    m_eType(Json_Discarded),
    m_strValue(""),
    m_llIntValue(0),
    m_flFloatValue(0.0),
    m_bBoolValue(false)
{}

ZeusJson::ZeusJson(ZeusJsonType eType) :
    m_eType(eType),
    m_strValue(""),
    m_llIntValue(0),
    m_flFloatValue(0.0),
    m_bBoolValue(false)
{}

ZeusJson::ZeusJson(const ZeusJson& jOther) :
    m_eType(Json_Discarded),
    m_strValue(""),
    m_llIntValue(0),
    m_flFloatValue(0.0),
    m_bBoolValue(false)
{
    this->CopyFrom(jOther);
}

ZeusJson::ZeusJson(ZeusJson&& jOther) noexcept :
    m_eType(jOther.m_eType),
    m_strValue(std::move(jOther.m_strValue)),
    m_llIntValue(jOther.m_llIntValue),
    m_flFloatValue(jOther.m_flFloatValue),
    m_bBoolValue(jOther.m_bBoolValue),
    m_vecArray(std::move(jOther.m_vecArray)),
    m_vecObjectValues(std::move(jOther.m_vecObjectValues)),
    m_vecObjectItems(std::move(jOther.m_vecObjectItems)),
    m_mapObjectLookup(std::move(jOther.m_mapObjectLookup))
{
    jOther.m_eType = Json_Discarded;
    jOther.m_llIntValue = 0;
    jOther.m_flFloatValue = 0.0;
    jOther.m_bBoolValue = false;
}

ZeusJson::~ZeusJson()
{
    this->Close();
}

ZeusJson& ZeusJson::operator=(const ZeusJson& jOther)
{
    if (this != &jOther)
    {
        this->Close();
        this->CopyFrom(jOther);
    }

    return *this;
}

ZeusJson& ZeusJson::operator=(ZeusJson&& jOther) noexcept
{
    if (this != &jOther)
    {
        this->Close();

        this->m_eType = jOther.m_eType;
        this->m_strValue = std::move(jOther.m_strValue);
        this->m_llIntValue = jOther.m_llIntValue;
        this->m_flFloatValue = jOther.m_flFloatValue;
        this->m_bBoolValue = jOther.m_bBoolValue;
        this->m_vecArray = std::move(jOther.m_vecArray);
        this->m_vecObjectValues = std::move(jOther.m_vecObjectValues);
        this->m_vecObjectItems = std::move(jOther.m_vecObjectItems);
        this->m_mapObjectLookup = std::move(jOther.m_mapObjectLookup);

        jOther.m_eType = Json_Discarded;
        jOther.m_llIntValue = 0;
        jOther.m_flFloatValue = 0.0;
        jOther.m_bBoolValue = false;
    }

    return *this;
}

void ZeusJson::CopyFrom(const ZeusJson& jOther)
{
    this->m_eType = jOther.m_eType;
    this->m_strValue = jOther.m_strValue;
    this->m_llIntValue = jOther.m_llIntValue;
    this->m_flFloatValue = jOther.m_flFloatValue;
    this->m_bBoolValue = jOther.m_bBoolValue;
    this->m_vecArray = jOther.m_vecArray;

    if (jOther.m_eType == Json_Object)
    {
        this->m_vecObjectValues.reserve(jOther.m_vecObjectItems.size());
        this->m_vecObjectItems.reserve(jOther.m_vecObjectItems.size());

        for (size_t i = 0; i < jOther.m_vecObjectItems.size(); ++i)
        {
            const std::string& strKey = jOther.m_vecObjectItems[i].strKey;
            ZeusJson* pNewCopy = new ZeusJson(*(jOther.m_vecObjectItems[i].pValue));

            this->m_vecObjectValues.push_back(pNewCopy);
            this->m_vecObjectItems.push_back(ZeusJsonItem(strKey, pNewCopy));
            this->m_mapObjectLookup[strKey] = i;
        }
    }
}

void ZeusJson::Close()
{
    if (this->m_stInputFile.is_open())
    {
        this->m_stInputFile.close();
        this->m_stInputFile.clear();
    }

    if (this->m_stOutputFile.is_open())
    {
        this->m_stOutputFile.flush();
        this->m_stOutputFile.close();
        this->m_stOutputFile.clear();
    }

    for (ZeusJson& jElem : this->m_vecArray)
    {
        jElem.Close();
    }
    this->m_vecArray.clear();
    this->m_vecArray.shrink_to_fit();

    for (ZeusJson* pVal : this->m_vecObjectValues)
    {
        if (pVal != nullptr)
        {
            pVal->Close();
            delete pVal;
        }
    }
    this->m_vecObjectValues.clear();
    this->m_vecObjectValues.shrink_to_fit();

    this->m_vecObjectItems.clear();
    this->m_vecObjectItems.shrink_to_fit();

    this->m_mapObjectLookup.clear();

    this->m_strValue.clear();
    this->m_strValue.shrink_to_fit();

    this->m_llIntValue = 0;
    this->m_flFloatValue = 0.0;
    this->m_bBoolValue = false;
    this->m_eType = Json_Discarded;
}

bool ZeusJson::Open(const std::string& strFilePath)
{
    std::filesystem::path pathTarget(strFilePath);
    pathTarget.make_preferred();
    return this->Open(pathTarget);
}

bool ZeusJson::Open(const std::filesystem::path& pathFile)
{
    this->Close();

    std::error_code ecError;
    if (!std::filesystem::exists(pathFile, ecError) || !std::filesystem::is_regular_file(pathFile, ecError))
    {
        return false;
    }

    this->m_stInputFile.open(pathFile, std::ios::in | std::ios::binary);
    if (!this->m_stInputFile.is_open())
    {
        return false;
    }

    std::ostringstream stBuffer;
    stBuffer << this->m_stInputFile.rdbuf();

    this->m_stInputFile.close();
    this->m_stInputFile.clear();

    return this->ParseString(stBuffer.str());
}

bool ZeusJson::ParseString(const std::string& strRawJson)
{
    this->Close();

    if (strRawJson.empty())
    {
        return false;
    }

    size_t uPos = 0;

    // Skip UTF-8 BOM if present
    if (strRawJson.size() >= 3 &&
        static_cast<unsigned char>(strRawJson[0]) == 0xEF &&
        static_cast<unsigned char>(strRawJson[1]) == 0xBB &&
        static_cast<unsigned char>(strRawJson[2]) == 0xBF)
    {
        uPos = 3;
    }

    if (!ZeusJson::ParseValue(strRawJson, uPos, *this))
    {
        this->Close();
        return false;
    }

    return true;
}

ZeusJson ZeusJson::ParseFile(const std::filesystem::path& pathFile)
{
    ZeusJson jResult;
    jResult.Open(pathFile);
    return jResult;
}

ZeusJson ZeusJson::Parse(const std::string& strRawJson)
{
    ZeusJson jResult;
    jResult.ParseString(strRawJson);
    return jResult;
}

bool ZeusJson::Write(const std::string& strFilePath, int iIndentSpaces)
{
    std::filesystem::path pathTarget(strFilePath);
    pathTarget.make_preferred();
    return this->Write(pathTarget, iIndentSpaces);
}

bool ZeusJson::Write(const std::filesystem::path& pathFile, int iIndentSpaces)
{
    if (this->m_stOutputFile.is_open())
    {
        this->m_stOutputFile.close();
        this->m_stOutputFile.clear();
    }

    this->m_stOutputFile.open(pathFile, std::ios::out | std::ios::trunc);
    if (!this->m_stOutputFile.is_open())
    {
        return false;
    }

    std::string strSerialized = this->Dump(iIndentSpaces);
    this->m_stOutputFile << strSerialized;
    this->m_stOutputFile.flush();
    this->m_stOutputFile.close();
    this->m_stOutputFile.clear();

    return true;
}

std::string ZeusJson::Dump(int iIndentSpaces) const
{
    std::string strOut;
    this->DumpInternal(strOut, iIndentSpaces, 0);
    return strOut;
}

std::string ZeusJson::EscapeJsonString(const std::string& strRaw)
{
    std::string strEscaped;
    strEscaped.reserve(strRaw.size() + 8);

    for (size_t i = 0; i < strRaw.size(); ++i)
    {
        char cCh = strRaw[i];
        switch (cCh)
        {
            case '\"':
            {
                strEscaped.append("\\\"");
                break;
            }
            case '\\':
            {
                strEscaped.append("\\\\");
                break;
            }
            case '\n':
            {
                strEscaped.append("\\n");
                break;
            }
            case '\r':
            {
                strEscaped.append("\\r");
                break;
            }
            case '\t':
            {
                strEscaped.append("\\t");
                break;
            }
            default:
            {
                strEscaped.push_back(cCh);
                break;
            }
        }
    }

    return strEscaped;
}

void ZeusJson::DumpInternal(std::string& strOut, int iIndentSpaces, int iCurrentDepth) const
{
    std::string strIndent(iCurrentDepth * iIndentSpaces, ' ');
    std::string strChildIndent((iCurrentDepth + 1) * iIndentSpaces, ' ');

    switch (this->m_eType)
    {
    case Json_Null:
    case Json_Discarded:
    {
        strOut.append("null");
        break;
    }
    case Json_Boolean:
    {
        strOut.append(this->m_bBoolValue ? "true" : "false");
        break;
    }
    case Json_Integer:
    {
        strOut.append(std::to_string(this->m_llIntValue));
        break;
    }
    case Json_Float:
    {
        std::ostringstream stOss;
        stOss << this->m_flFloatValue;
        strOut.append(stOss.str());
        break;
    }
    case Json_String:
    {
        strOut.push_back('\"');
        strOut.append(ZeusJson::EscapeJsonString(this->m_strValue));
        strOut.push_back('\"');
        break;
    }
    case Json_Array:
    {
        if (this->m_vecArray.empty())
        {
            strOut.append("[]");
            break;
        }

        strOut.append("[\n");
        for (size_t i = 0; i < this->m_vecArray.size(); ++i)
        {
            strOut.append(strChildIndent);
            this->m_vecArray[i].DumpInternal(strOut, iIndentSpaces, iCurrentDepth + 1);
            if (i + 1 < this->m_vecArray.size())
            {
                strOut.push_back(',');
            }
            strOut.push_back('\n');
        }
        strOut.append(strIndent);
        strOut.push_back(']');
        break;
    }
    case Json_Object:
    {
        if (this->m_vecObjectItems.empty())
        {
            strOut.append("{}");
            break;
        }

        strOut.append("{\n");
        for (size_t i = 0; i < this->m_vecObjectItems.size(); ++i)
        {
            strOut.append(strChildIndent);
            strOut.push_back('\"');
            strOut.append(ZeusJson::EscapeJsonString(this->m_vecObjectItems[i].strKey));
            strOut.append("\": ");
            this->m_vecObjectItems[i].pValue->DumpInternal(strOut, iIndentSpaces, iCurrentDepth + 1);
            if (i + 1 < this->m_vecObjectItems.size())
            {
                strOut.push_back(',');
            }
            strOut.push_back('\n');
        }
        strOut.append(strIndent);
        strOut.push_back('}');
        break;
    }
    }
}

bool ZeusJson::Contains(const std::string& strKey) const
{
    if (this->m_eType != Json_Object)
    {
        return false;
    }

    return this->m_mapObjectLookup.find(strKey) != this->m_mapObjectLookup.end();
}

bool ZeusJson::Empty() const
{
    if (this->m_eType == Json_Array)
    {
        return this->m_vecArray.empty();
    }
    if (this->m_eType == Json_Object)
    {
        return this->m_vecObjectItems.empty();
    }
    if (this->m_eType == Json_String)
    {
        return this->m_strValue.empty();
    }

    return true;
}

size_t ZeusJson::Size() const
{
    if (this->m_eType == Json_Array)
    {
        return this->m_vecArray.size();
    }
    if (this->m_eType == Json_Object)
    {
        return this->m_vecObjectItems.size();
    }

    return 0;
}

std::string ZeusJson::GetString(const std::string& strDefault) const
{
    if (this->m_eType == Json_String)
    {
        return this->m_strValue;
    }

    return strDefault;
}

int64_t ZeusJson::GetInt64(int64_t llDefault) const
{
    if (this->m_eType == Json_Integer)
    {
        return this->m_llIntValue;
    }
    if (this->m_eType == Json_Float)
    {
        return static_cast<int64_t>(this->m_flFloatValue);
    }
    if (this->m_eType == Json_Boolean)
    {
        return this->m_bBoolValue ? 1 : 0;
    }

    return llDefault;
}

int ZeusJson::GetInt(int iDefault) const
{
    return static_cast<int>(this->GetInt64(iDefault));
}

uintptr_t ZeusJson::GetUIntPtr(uintptr_t uDefault) const
{
    if (this->m_eType == Json_Integer)
    {
        return static_cast<uintptr_t>(this->m_llIntValue);
    }
    if (this->m_eType == Json_Float)
    {
        return static_cast<uintptr_t>(this->m_flFloatValue);
    }

    return uDefault;
}

double ZeusJson::GetFloat(double flDefault) const
{
    if (this->m_eType == Json_Float)
    {
        return this->m_flFloatValue;
    }
    if (this->m_eType == Json_Integer)
    {
        return static_cast<double>(this->m_llIntValue);
    }

    return flDefault;
}

bool ZeusJson::GetBool(bool bDefault) const
{
    if (this->m_eType == Json_Boolean)
    {
        return this->m_bBoolValue;
    }
    if (this->m_eType == Json_Integer)
    {
        return this->m_llIntValue != 0;
    }

    return bDefault;
}

void ZeusJson::SetString(const std::string& strVal)
{
    this->Close();
    this->m_eType = Json_String;
    this->m_strValue = strVal;
}

void ZeusJson::SetInt(int64_t llVal)
{
    this->Close();
    this->m_eType = Json_Integer;
    this->m_llIntValue = llVal;
}

void ZeusJson::SetFloat(double flVal)
{
    this->Close();
    this->m_eType = Json_Float;
    this->m_flFloatValue = flVal;
}

void ZeusJson::SetBool(bool bVal)
{
    this->Close();
    this->m_eType = Json_Boolean;
    this->m_bBoolValue = bVal;
}

void ZeusJson::PushBack(const ZeusJson& jVal)
{
    if (this->m_eType != Json_Array)
    {
        this->Close();
        this->m_eType = Json_Array;
    }

    this->m_vecArray.push_back(jVal);
}

std::string ZeusJson::value(const std::string& strKey, const std::string& strDefault) const
{
    if (!this->Contains(strKey))
    {
        return strDefault;
    }

    const ZeusJson& jChild = (*this)[strKey];
    return jChild.IsString() ? jChild.GetString() : strDefault;
}

std::string ZeusJson::value(const std::string& strKey, const char* szDefault) const
{
    return this->value(strKey, std::string(szDefault ? szDefault : ""));
}

int ZeusJson::value(const std::string& strKey, int iDefault) const
{
    if (!this->Contains(strKey))
    {
        return iDefault;
    }

    const ZeusJson& jChild = (*this)[strKey];
    return jChild.IsNumber() ? jChild.GetInt(iDefault) : iDefault;
}

bool ZeusJson::value(const std::string& strKey, bool bDefault) const
{
    if (!this->Contains(strKey))
    {
        return bDefault;
    }

    const ZeusJson& jChild = (*this)[strKey];
    return (jChild.IsBoolean() || jChild.IsInteger()) ? jChild.GetBool(bDefault) : bDefault;
}

double ZeusJson::value(const std::string& strKey, double flDefault) const
{
    if (!this->Contains(strKey))
    {
        return flDefault;
    }

    const ZeusJson& jChild = (*this)[strKey];
    return jChild.IsNumber() ? jChild.GetFloat(flDefault) : flDefault;
}

const ZeusJson& ZeusJson::GetStaticNull()
{
    static const ZeusJson s_jNull(Json_Null);
    return s_jNull;
}

ZeusJson& ZeusJson::operator[](const std::string& strKey)
{
    if (this->m_eType != Json_Object)
    {
        this->Close();
        this->m_eType = Json_Object;
    }

    auto it = this->m_mapObjectLookup.find(strKey);
    if (it != this->m_mapObjectLookup.end())
    {
        return *(this->m_vecObjectValues[it->second]);
    }

    size_t uNewIndex = this->m_vecObjectValues.size();
    ZeusJson* pNewNode = new ZeusJson(Json_Null);

    this->m_vecObjectValues.push_back(pNewNode);
    this->m_vecObjectItems.push_back(ZeusJsonItem(strKey, pNewNode));
    this->m_mapObjectLookup[strKey] = uNewIndex;

    return *pNewNode;
}

const ZeusJson& ZeusJson::operator[](const std::string& strKey) const
{
    if (this->m_eType != Json_Object)
    {
        return ZeusJson::GetStaticNull();
    }

    auto it = this->m_mapObjectLookup.find(strKey);
    if (it != this->m_mapObjectLookup.end())
    {
        return *(this->m_vecObjectValues[it->second]);
    }

    return ZeusJson::GetStaticNull();
}

ZeusJson& ZeusJson::operator[](size_t uIndex)
{
    if (this->m_eType != Json_Array || uIndex >= this->m_vecArray.size())
    {
        static ZeusJson s_jDummy(Json_Null);
        return s_jDummy;
    }

    return this->m_vecArray[uIndex];
}

const ZeusJson& ZeusJson::operator[](size_t uIndex) const
{
    if (this->m_eType != Json_Array || uIndex >= this->m_vecArray.size())
    {
        return ZeusJson::GetStaticNull();
    }

    return this->m_vecArray[uIndex];
}

// =========================================================================
// RECURSIVE DESCENT LEXER & PARSER
// =========================================================================

void ZeusJson::SkipWhitespaceAndComments(const std::string& strText, size_t& uPos)
{
    size_t uLen = strText.length();

    while (uPos < uLen)
    {
        char cCh = strText[uPos];

        if (cCh == ' ' || cCh == '\t' || cCh == '\n' || cCh == '\r')
        {
            uPos++;
            continue;
        }

        // Support C++ style // and /* */ comments in JSON files
        if (cCh == '/' && (uPos + 1) < uLen)
        {
            if (strText[uPos + 1] == '/')
            {
                uPos += 2;
                while (uPos < uLen && strText[uPos] != '\n')
                {
                    uPos++;
                }
                continue;
            }
            else if (strText[uPos + 1] == '*')
            {
                uPos += 2;
                while ((uPos + 1) < uLen && !(strText[uPos] == '*' && strText[uPos + 1] == '/'))
                {
                    uPos++;
                }
                if ((uPos + 1) < uLen)
                {
                    uPos += 2;
                }
                continue;
            }
        }

        break;
    }
}

bool ZeusJson::ParseValue(const std::string& strText, size_t& uPos, ZeusJson& jOut)
{
    ZeusJson::SkipWhitespaceAndComments(strText, uPos);

    if (uPos >= strText.length())
    {
        return false;
    }

    char cCh = strText[uPos];

    if (cCh == '{')
    {
        return ZeusJson::ParseObject(strText, uPos, jOut);
    }
    if (cCh == '[')
    {
        return ZeusJson::ParseArray(strText, uPos, jOut);
    }
    if (cCh == '\"')
    {
        jOut.m_eType = Json_String;
        return ZeusJson::ParseStringLiteral(strText, uPos, jOut.m_strValue);
    }
    if (cCh == '-' || (cCh >= '0' && cCh <= '9'))
    {
        return ZeusJson::ParseNumber(strText, uPos, jOut);
    }
    if (cCh == 't' || cCh == 'f' || cCh == 'n')
    {
        return ZeusJson::ParseKeyword(strText, uPos, jOut);
    }

    return false;
}

bool ZeusJson::ParseObject(const std::string& strText, size_t& uPos, ZeusJson& jOut)
{
    jOut.m_eType = Json_Object;
    uPos++; // Skip '{'

    ZeusJson::SkipWhitespaceAndComments(strText, uPos);
    if (uPos < strText.length() && strText[uPos] == '}')
    {
        uPos++;
        return true;
    }

    while (uPos < strText.length())
    {
        ZeusJson::SkipWhitespaceAndComments(strText, uPos);

        // Allow trailing comma before '}'
        if (uPos < strText.length() && strText[uPos] == '}')
        {
            uPos++;
            return true;
        }

        if (uPos >= strText.length() || strText[uPos] != '\"')
        {
            return false;
        }

        std::string strKey;
        if (!ZeusJson::ParseStringLiteral(strText, uPos, strKey))
        {
            return false;
        }

        ZeusJson::SkipWhitespaceAndComments(strText, uPos);
        if (uPos >= strText.length() || strText[uPos] != ':')
        {
            return false;
        }
        uPos++; // Skip ':'

        ZeusJson jChildVal;
        if (!ZeusJson::ParseValue(strText, uPos, jChildVal))
        {
            return false;
        }

        jOut[strKey] = std::move(jChildVal);

        ZeusJson::SkipWhitespaceAndComments(strText, uPos);
        if (uPos < strText.length() && strText[uPos] == ',')
        {
            uPos++;
            continue;
        }
        if (uPos < strText.length() && strText[uPos] == '}')
        {
            uPos++;
            return true;
        }

        return false;
    }

    return false;
}

bool ZeusJson::ParseArray(const std::string& strText, size_t& uPos, ZeusJson& jOut)
{
    jOut.m_eType = Json_Array;
    uPos++; // Skip '['

    ZeusJson::SkipWhitespaceAndComments(strText, uPos);
    if (uPos < strText.length() && strText[uPos] == ']')
    {
        uPos++;
        return true;
    }

    while (uPos < strText.length())
    {
        ZeusJson::SkipWhitespaceAndComments(strText, uPos);

        // Allow trailing comma before ']'
        if (uPos < strText.length() && strText[uPos] == ']')
        {
            uPos++;
            return true;
        }

        ZeusJson jElement;
        if (!ZeusJson::ParseValue(strText, uPos, jElement))
        {
            return false;
        }

        jOut.m_vecArray.push_back(std::move(jElement));

        ZeusJson::SkipWhitespaceAndComments(strText, uPos);
        if (uPos < strText.length() && strText[uPos] == ',')
        {
            uPos++;
            continue;
        }
        if (uPos < strText.length() && strText[uPos] == ']')
        {
            uPos++;
            return true;
        }

        return false;
    }

    return false;
}

bool ZeusJson::ParseStringLiteral(const std::string& strText, size_t& uPos, std::string& strOut)
{
    strOut.clear();

    if (uPos >= strText.length() || strText[uPos] != '\"')
    {
        return false;
    }

    uPos++; // Skip opening '"'
    size_t uLen = strText.length();

    while (uPos < uLen)
    {
        char cCh = strText[uPos++];

        if (cCh == '\"')
        {
            return true;
        }

        if (cCh == '\\')
        {
            if (uPos >= uLen)
            {
                return false;
            }

            char cEsc = strText[uPos];

            if (cEsc == '\"')
            {
                strOut.push_back('\"');
                uPos++;
            }
            else if (cEsc == '\\')
            {
                strOut.push_back('\\');
                uPos++;
            }
            else if (cEsc == '/')
            {
                strOut.push_back('/');
                uPos++;
            }
            else if (cEsc == 'n')
            {
                strOut.push_back('\n');
                uPos++;
            }
            else if (cEsc == 'r')
            {
                strOut.push_back('\r');
                uPos++;
            }
            else if (cEsc == 't')
            {
                strOut.push_back('\t');
                uPos++;
            }
            else
            {
                // Native GoldSrc / AMXX Signature Support:
                // Preserves raw backslashes in patterns like "\x55\x8B\xEC" without failing!
                strOut.push_back('\\');
            }
        }
        else
        {
            strOut.push_back(cCh);
        }
    }

    return false;
}

bool ZeusJson::ParseNumber(const std::string& strText, size_t& uPos, ZeusJson& jOut)
{
    size_t uStart = uPos;
    size_t uLen = strText.length();
    bool bIsFloat = false;
    bool bIsHex = false;

    if (strText[uPos] == '-')
    {
        uPos++;
    }

    if ((uPos + 1) < uLen && strText[uPos] == '0' && (strText[uPos + 1] == 'x' || strText[uPos + 1] == 'X'))
    {
        bIsHex = true;
        uPos += 2;
        while (uPos < uLen && std::isxdigit(static_cast<unsigned char>(strText[uPos])))
        {
            uPos++;
        }
    }
    else
    {
        while (uPos < uLen)
        {
            char cCh = strText[uPos];
            if (cCh >= '0' && cCh <= '9')
            {
                uPos++;
            }
            else if (cCh == '.' || cCh == 'e' || cCh == 'E' || cCh == '+' || cCh == '-')
            {
                bIsFloat = true;
                uPos++;
            }
            else
            {
                break;
            }
        }
    }

    std::string strNum = strText.substr(uStart, uPos - uStart);
    if (strNum.empty() || strNum == "-")
    {
        return false;
    }

    char* pEndPtr = nullptr;

    if (bIsHex)
    {
        jOut.m_eType = Json_Integer;
        jOut.m_llIntValue = static_cast<int64_t>(std::strtoull(strNum.c_str(), &pEndPtr, 16));
        return (pEndPtr != strNum.c_str());
    }
    else if (bIsFloat)
    {
        jOut.m_eType = Json_Float;
        jOut.m_flFloatValue = std::strtod(strNum.c_str(), &pEndPtr);
        return (pEndPtr != strNum.c_str());
    }
    else
    {
        jOut.m_eType = Json_Integer;
        jOut.m_llIntValue = std::strtoll(strNum.c_str(), &pEndPtr, 10);
        return (pEndPtr != strNum.c_str());
    }
}

bool ZeusJson::ParseKeyword(const std::string& strText, size_t& uPos, ZeusJson& jOut)
{
    if (strText.compare(uPos, 4, "true") == 0)
    {
        jOut.m_eType = Json_Boolean;
        jOut.m_bBoolValue = true;
        uPos += 4;
        return true;
    }
    if (strText.compare(uPos, 5, "false") == 0)
    {
        jOut.m_eType = Json_Boolean;
        jOut.m_bBoolValue = false;
        uPos += 5;
        return true;
    }
    if (strText.compare(uPos, 4, "null") == 0)
    {
        jOut.m_eType = Json_Null;
        uPos += 4;
        return true;
    }

    return false;
}