#pragma once
#include <Windows.h>
#include <cstddef>
#include <string>
namespace san9 {
enum class TextResult { success, invalidBuffer, unterminated, decodeFailed, mapFailed, encodeFailed, unrepresentable, insufficientCapacity };
struct TextApi {
    decltype(&::MultiByteToWideChar) decode=&::MultiByteToWideChar;
    decltype(&::LCMapStringW) simplify=&::LCMapStringW;
    decltype(&::WideCharToMultiByte) encode=&::WideCharToMultiByte;
};
// Bounded, atomic in-place conversion. No caller bytes change on failure.
TextResult simplifyGameText(char* text,size_t capacity,const TextApi& api=TextApi{});
// Bounded Big5 (CP950) + Koei San9 custom gaiji (F_Font.s9) decoder to UTF-16.
TextResult decodeGameText(const char* text,size_t capacity,std::wstring& out,const TextApi& api=TextApi{});
}
