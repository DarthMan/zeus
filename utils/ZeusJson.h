#ifndef ZEUS_JSON_H
#define ZEUS_JSON_H

#include <string>
#include <vector>
#include <unordered_map>
#include <filesystem>
#include <fstream>
#include <cstdint>
#include <type_traits>

enum ZeusJsonType
{
    Json_Discarded = 0,
    Json_Null,
    Json_Object,
    Json_Array,
    Json_String,
    Json_Integer,
    Json_Float,
    Json_Boolean
};

class ZeusJson;

struct ZeusJsonItem
{
    std::string strKey;
    ZeusJson* pValue;

    ZeusJsonItem() :
        strKey(""),
        pValue(nullptr)
    {}

    ZeusJsonItem(const std::string& strInKey, ZeusJson* pInVal) :
        strKey(strInKey),
        pValue(pInVal)
    {}

    const std::string& key() const
    {
        return this->strKey;
    }

    ZeusJson& value() const
    {
        return *(this->pValue);
    }
};

class ZeusJson
{
public:
    ZeusJson();
    ZeusJson(ZeusJsonType eType);
    ZeusJson(const ZeusJson& jOther);
    ZeusJson(ZeusJson&& jOther) noexcept;
    ~ZeusJson();

    ZeusJson& operator=(const ZeusJson& jOther);
    ZeusJson& operator=(ZeusJson&& jOther) noexcept;

    // --- File & Memory Lifecycle ---
    bool Open(const std::string& strFilePath);
    bool Open(const std::filesystem::path& pathFile);
    bool ParseString(const std::string& strRawJson);
    bool Write(const std::string& strFilePath, int iIndentSpaces = 4);
    bool Write(const std::filesystem::path& pathFile, int iIndentSpaces = 4);
    std::string Dump(int iIndentSpaces = 4) const;
    void Close();

    // --- Static Parse Helpers ---
    static ZeusJson ParseFile(const std::filesystem::path& pathFile);
    static ZeusJson Parse(const std::string& strRawJson);

    // --- Type Checks ---
    bool IsDiscarded() const { return this->m_eType == Json_Discarded; }
    bool IsNull() const { return this->m_eType == Json_Null; }
    bool IsObject() const { return this->m_eType == Json_Object; }
    bool IsArray() const { return this->m_eType == Json_Array; }
    bool IsString() const { return this->m_eType == Json_String; }
    bool IsInteger() const { return this->m_eType == Json_Integer; }
    bool IsFloat() const { return this->m_eType == Json_Float; }
    bool IsNumber() const { return this->m_eType == Json_Integer || this->m_eType == Json_Float; }
    bool IsBoolean() const { return this->m_eType == Json_Boolean; }

    // Compatibility Aliases
    bool is_discarded() const { return this->IsDiscarded(); }
    bool is_object() const { return this->IsObject(); }
    bool is_array() const { return this->IsArray(); }
    bool is_string() const { return this->IsString(); }
    bool is_number_integer() const { return this->IsInteger(); }
    bool is_number() const { return this->IsNumber(); }
    bool is_boolean() const { return this->IsBoolean(); }

    // --- Queries & Size ---
    bool Contains(const std::string& strKey) const;
    bool contains(const std::string& strKey) const { return this->Contains(strKey); }
    bool Empty() const;
    bool empty() const { return this->Empty(); }
    size_t Size() const;
    size_t size() const { return this->Size(); }

    // --- Value Getters ---
    std::string GetString(const std::string& strDefault = "") const;
    int64_t GetInt64(int64_t llDefault = 0) const;
    int GetInt(int iDefault = 0) const;
    uintptr_t GetUIntPtr(uintptr_t uDefault = 0) const;
    double GetFloat(double flDefault = 0.0) const;
    bool GetBool(bool bDefault = false) const;

    // --- Value Setters (For Writing JSON) ---
    void SetString(const std::string& strVal);
    void SetInt(int64_t llVal);
    void SetFloat(double flVal);
    void SetBool(bool bVal);
    void PushBack(const ZeusJson& jVal);

    // --- Defaulted Field Lookups ---
    std::string value(const std::string& strKey, const std::string& strDefault) const;
    std::string value(const std::string& strKey, const char* szDefault) const;
    int value(const std::string& strKey, int iDefault) const;
    bool value(const std::string& strKey, bool bDefault) const;
    double value(const std::string& strKey, double flDefault) const;

    // --- Template Getter Compatibility ---
    template <typename T>
    T get() const
    {
        if constexpr (std::is_same_v<T, std::string>)
        {
            return this->GetString();
        }
        else if constexpr (std::is_same_v<T, bool>)
        {
            return this->GetBool();
        }
        else if constexpr (std::is_floating_point_v<T>)
        {
            return static_cast<T>(this->GetFloat());
        }
        else if constexpr (std::is_same_v<T, uintptr_t> || std::is_unsigned_v<T>)
        {
            return static_cast<T>(this->GetUIntPtr());
        }
        else
        {
            return static_cast<T>(this->GetInt64());
        }
    }

    // --- Indexing Operators ---
    ZeusJson& operator[](const std::string& strKey);
    const ZeusJson& operator[](const std::string& strKey) const;
    ZeusJson& operator[](size_t uIndex);
    const ZeusJson& operator[](size_t uIndex) const;

    // --- Iteration ---
    std::vector<ZeusJson>::iterator begin() { return this->m_vecArray.begin(); }
    std::vector<ZeusJson>::iterator end() { return this->m_vecArray.end(); }
    std::vector<ZeusJson>::const_iterator begin() const { return this->m_vecArray.begin(); }
    std::vector<ZeusJson>::const_iterator end() const { return this->m_vecArray.end(); }

    const std::vector<ZeusJsonItem>& Items() const { return this->m_vecObjectItems; }
    const std::vector<ZeusJsonItem>& items() const { return this->m_vecObjectItems; }

private:
    ZeusJsonType m_eType;
    std::string m_strValue;
    int64_t m_llIntValue;
    double m_flFloatValue;
    bool m_bBoolValue;

    std::vector<ZeusJson> m_vecArray;
    std::vector<ZeusJson*> m_vecObjectValues;
    std::vector<ZeusJsonItem> m_vecObjectItems;
    std::unordered_map<std::string, size_t> m_mapObjectLookup;

    std::ifstream m_stInputFile;
    std::ofstream m_stOutputFile;

    void CopyFrom(const ZeusJson& jOther);
    void DumpInternal(std::string& strOut, int iIndentSpaces, int iCurrentDepth) const;
    static std::string EscapeJsonString(const std::string& strRaw);

    // --- Recursive Descent Lexer / Parser ---
    static void SkipWhitespaceAndComments(const std::string& strText, size_t& uPos);
    static bool ParseValue(const std::string& strText, size_t& uPos, ZeusJson& jOut);
    static bool ParseObject(const std::string& strText, size_t& uPos, ZeusJson& jOut);
    static bool ParseArray(const std::string& strText, size_t& uPos, ZeusJson& jOut);
    static bool ParseStringLiteral(const std::string& strText, size_t& uPos, std::string& strOut);
    static bool ParseNumber(const std::string& strText, size_t& uPos, ZeusJson& jOut);
    static bool ParseKeyword(const std::string& strText, size_t& uPos, ZeusJson& jOut);

    static const ZeusJson& GetStaticNull();
};

#endif // ZEUS_JSON_H