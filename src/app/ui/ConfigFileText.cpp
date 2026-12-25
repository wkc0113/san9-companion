#include "ConfigFileText.h"
namespace app
{
std::wstring configFileText(const ConfigFileResult &result)
{
    const wchar_t *reason = L"";
    switch (result.error)
    {
    case ConfigFileError::none: return {};
    case ConfigFileError::missingFile: reason = L"配置檔案不存在"; break;
    case ConfigFileError::openFailed: reason = L"無法開啟配置檔案"; break;
    case ConfigFileError::missingLine: reason = L"配置缺少資料行"; break;
    case ConfigFileError::invalidInteger: reason = L"資料不是有效整數"; break;
    case ConfigFileError::integerOverflow: reason = L"整數超出儲存範圍"; break;
    case ConfigFileError::outOfRange: reason = L"欄位超出允許範圍或分隔點順序錯誤"; break;
    case ConfigFileError::extraData: reason = L"配置包含多餘資料"; break;
    case ConfigFileError::readFailed: reason = L"讀取配置失敗"; break;
    case ConfigFileError::invalidConfig: reason = L"配置無效，無法儲存"; break;
    case ConfigFileError::createFailed: reason = L"無法在目標目錄建立暫存檔"; break;
    case ConfigFileError::writeFailed: reason = L"寫入配置失敗"; break;
    case ConfigFileError::flushFailed: reason = L"同步寫入配置檔案失敗"; break;
    case ConfigFileError::closeFailed: reason = L"關閉配置檔案失敗"; break;
    case ConfigFileError::replaceFailed: reason = L"取代配置檔案失敗，請檢查檔案是否被佔用或設為唯讀"; break;
    }
    std::wstring text = reason;
    if (result.line) text += L"，第 " + std::to_wstring(result.line) + L" 行";
    if (result.systemError) text += L"（系統錯誤 " + std::to_wstring(result.systemError) + L"）";
    text += L"。已保留原配置。";
    if (result.cleanupSystemError)
        text += L"清理暫存檔時發生錯誤（系統錯誤 " + std::to_wstring(result.cleanupSystemError) +
                L"）：" + result.temporaryFile.wstring() + L"。";
    return text;
}
}
