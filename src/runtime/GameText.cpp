#include "GameText.h"
#include <climits>
#include <cstring>
#include <vector>
namespace san9 {
TextResult simplifyGameText(char* text,size_t capacity,const TextApi& api) {
    if(!text || !capacity || capacity>INT_MAX || !api.decode || !api.simplify || !api.encode) return TextResult::invalidBuffer;
    const auto* end=static_cast<const char*>(std::memchr(text,0,capacity));
    if(!end) return TextResult::unterminated;
    const int length=static_cast<int>(end-text);
    if(!length) return TextResult::success;
    const int wideSize=api.decode(950,MB_ERR_INVALID_CHARS,text,length,nullptr,0);
    if(wideSize<=0) return TextResult::decodeFailed;
    std::vector<wchar_t> wide(wideSize);
    if(api.decode(950,MB_ERR_INVALID_CHARS,text,length,wide.data(),wideSize)!=wideSize) return TextResult::decodeFailed;
    const int mappedSize=api.simplify(0x0804,LCMAP_SIMPLIFIED_CHINESE,wide.data(),wideSize,nullptr,0);
    if(mappedSize<=0) return TextResult::mapFailed;
    std::vector<wchar_t> mapped(mappedSize);
    if(api.simplify(0x0804,LCMAP_SIMPLIFIED_CHINESE,wide.data(),wideSize,mapped.data(),mappedSize)!=mappedSize) return TextResult::mapFailed;
    BOOL substituted=FALSE;
    const int outputSize=api.encode(936,WC_NO_BEST_FIT_CHARS,mapped.data(),mappedSize,nullptr,0,nullptr,&substituted);
    if(outputSize<=0) return TextResult::encodeFailed;
    if(substituted) return TextResult::unrepresentable;
    if(static_cast<size_t>(outputSize)>=capacity) return TextResult::insufficientCapacity;
    std::vector<char> output(outputSize);
    substituted=FALSE;
    if(api.encode(936,WC_NO_BEST_FIT_CHARS,mapped.data(),mappedSize,output.data(),outputSize,nullptr,&substituted)!=outputSize) return TextResult::encodeFailed;
    if(substituted) return TextResult::unrepresentable;
    std::memcpy(text,output.data(),output.size());text[output.size()]=0;
    return TextResult::success;
}
namespace {
const wchar_t* lookupSan9Gaiji(unsigned short code) {
    // Koei San9 F_Font.s9 custom Big5 gaiji codes (0xFA40..0xFAFE), verified from live San9WPK officer records.
    static constexpr wchar_t kU4F37[] = {L'\x4F37', L'\0'};            // 伷 (孔伷, 司馬伷)
    static constexpr wchar_t kU749D[] = {L'\x749D', L'\0'};            // 璝 (劉璝)
    static constexpr wchar_t kU5BD7[] = {L'\x5BD7', L'\0'};            // 寗 (寗隨)
    static constexpr wchar_t kU29166[] = {L'\xD864', L'\xDD66', L'\0'}; // 𩅦 (孫𩅦, U+29166)
    static constexpr wchar_t kU5101[] = {L'\x5101', L'\0'};            // 儁 (朱儁)
    switch (code) {
    case 0xFA40u: return kU4F37;
    case 0xFA41u: return kU749D;
    case 0xFA42u: return kU5BD7;
    case 0xFA44u: return kU29166;
    case 0xFA45u: return kU5101;
    default: return nullptr;
    }
}
bool appendBig5Chunk(const char* chunk,int length,std::wstring& result,const TextApi& api) {
    if (length<=0) return true;
    const int wideSize=api.decode(950,MB_ERR_INVALID_CHARS,chunk,length,nullptr,0);
    if (wideSize<=0) return false;
    const size_t offset=result.size();
    result.resize(offset+static_cast<size_t>(wideSize));
    if (api.decode(950,MB_ERR_INVALID_CHARS,chunk,length,result.data()+offset,wideSize)!=wideSize) return false;
    return true;
}
}
TextResult decodeGameText(const char* text,size_t capacity,std::wstring& out,const TextApi& api) {
    if (!text || !capacity || capacity>INT_MAX || !api.decode) return TextResult::invalidBuffer;
    const auto* end=static_cast<const char*>(std::memchr(text,0,capacity));
    if (!end) return TextResult::unterminated;
    const int length=static_cast<int>(end-text);
    if (!length) {
        out.clear();
        return TextResult::success;
    }
    std::wstring result;
    int chunkStart=0;
    for (int i=0;i<length;) {
        const unsigned char lead=static_cast<unsigned char>(text[i]);
        if (lead<0x81u) {
            ++i;
            continue;
        }
        if (i+1>=length) return TextResult::decodeFailed;
        const unsigned char trail=static_cast<unsigned char>(text[i+1]);
        const unsigned short code=static_cast<unsigned short>((static_cast<unsigned>(lead)<<8)|trail);
        if (const wchar_t* gaiji=lookupSan9Gaiji(code)) {
            if (!appendBig5Chunk(text+chunkStart,i-chunkStart,result,api)) return TextResult::decodeFailed;
            result+=gaiji;
            i+=2;
            chunkStart=i;
            continue;
        }
        i+=2;
    }
    if (!appendBig5Chunk(text+chunkStart,length-chunkStart,result,api)) return TextResult::decodeFailed;
    out=std::move(result);
    return TextResult::success;
}
}
