#include "RuntimeStatusText.h"
#include <sstream>
#include <iomanip>
namespace app
{
static std::wstring primaryStatusText(const RuntimeStatus2026 &s)
{
    switch (s.kind)
    {
    case RuntimeStatusKind2026::None:
        return L"";
    case RuntimeStatusKind2026::Connected:
        return L"正在監控遊戲(" + std::to_wstring(s.errorCount) + L")" + std::wstring(s.activityDots, L'·');
    case RuntimeStatusKind2026::WaitingForGame:
        return L"找不到遊戲視窗！";
    case RuntimeStatusKind2026::UnsupportedVersion:
        return L"不支援遊戲的目前版本！";
    case RuntimeStatusKind2026::ExitCleanupFailed:
        return L"遊戲已結束，但控制代碼清理失敗；稍後重試。";
    case RuntimeStatusKind2026::ProcessExited:
        return L"遊戲已結束，舊工作階段已清理，等待重新連線。";
    case RuntimeStatusKind2026::IdentityUnavailable:
        return L"無法確認原遊戲處理程序，已停止復原並保留日誌。";
    case RuntimeStatusKind2026::RecoveryRequired:
        return L"復原未完成，已保留修改日誌；請重試復原。";
    case RuntimeStatusKind2026::Restored:
        return L"復原已完成。";
    case RuntimeStatusKind2026::ModificationBlocked:
        return L"存在未完成的復原，已停止修改；請先重試復原。";
    case RuntimeStatusKind2026::ModificationRolledBack:
        return L"修改失敗，本次修改已回滾。";
    case RuntimeStatusKind2026::ExceptionRolledBack:
        return L"執行階段異常，本次修改已回滾。";
    }
    return L"";
}
namespace {
const wchar_t* operationText(RuntimeOperation2026 operation) {
    switch (operation) {
    case RuntimeOperation2026::None: return L"";
    case RuntimeOperation2026::ResolveProcess: return L"尋找處理程序";
    case RuntimeOperation2026::OpenProcess: return L"開啟處理程序";
    case RuntimeOperation2026::CaptureIdentity: return L"讀取處理程序身分";
    case RuntimeOperation2026::VerifyProcess: return L"確認處理程序身分與存活狀態";
    case RuntimeOperation2026::VerifyWindow: return L"確認遊戲視窗";
    case RuntimeOperation2026::RegisterMessage: return L"註冊遊戲通知";
    case RuntimeOperation2026::CloseProcess: return L"關閉處理程序控制代碼";
    case RuntimeOperation2026::ClosePendingChanges: return L"檢查控制代碼釋放順序";
    case RuntimeOperation2026::Allocate: return L"配置修補記憶體";
    case RuntimeOperation2026::QueryProtection: return L"查詢記憶體保護";
    case RuntimeOperation2026::ValidateProtection: return L"檢查記憶體區域";
    case RuntimeOperation2026::Protect: return L"修改記憶體保護";
    case RuntimeOperation2026::Read: return L"讀取遊戲記憶體";
    case RuntimeOperation2026::ReadOriginal: return L"儲存原始位元組";
    case RuntimeOperation2026::Write: return L"寫入修補程式";
    case RuntimeOperation2026::Flush: return L"清除指令快取";
    case RuntimeOperation2026::RestoreBytes: return L"復原原始位元組";
    case RuntimeOperation2026::RestoreFlush: return L"清除復原後的指令快取";
    case RuntimeOperation2026::RestoreProtection: return L"復原記憶體保護";
    case RuntimeOperation2026::ReleaseAllocation: return L"釋放修補記憶體";
    case RuntimeOperation2026::CloseExitedProcess: return L"清理已結束處理程序控制代碼";
    case RuntimeOperation2026::RuntimeException: return L"執行階段異常";
    case RuntimeOperation2026::ValidateSpeed: return L"加速入口被修改或計時模組不受支援";
    case RuntimeOperation2026::PauseThreads: return L"暫停遊戲執行緒以更新加速入口";
    case RuntimeOperation2026::ResumeThreads: return L"恢復遊戲執行緒執行";
    case RuntimeOperation2026::SpeedBusy: return L"遊戲正在執行加速入口，請稍後重試";
    }
    return L"未知操作";
}
std::wstring failureText(const RuntimeFailure2026& failure) {
    std::wostringstream text;
    text << operationText(failure.operation);
    if (failure.target) text << L"，位址 0x" << std::uppercase << std::hex
        << std::setfill(L'0') << std::setw(8) << failure.target << std::dec;
    switch (failure.operation) {
    case RuntimeOperation2026::Read:
    case RuntimeOperation2026::ReadOriginal:
    case RuntimeOperation2026::Write:
    case RuntimeOperation2026::Flush:
    case RuntimeOperation2026::RestoreBytes:
    case RuntimeOperation2026::RestoreFlush:
        text << L"，傳輸 " << failure.transferred << L"/" << failure.requested << L" 位元組";
        break;
    default:
        if (failure.requested) text << L"，範圍 " << failure.requested << L" 位元組";
        break;
    }
    if (failure.systemError) text << L"，系統錯誤 " << failure.systemError;
    return text.str();
}
}
std::wstring statusText(const RuntimeStatus2026& status) {
    return primaryStatusText(status);
}
std::wstring statusDetails(const RuntimeStatus2026& status) {
    auto text = primaryStatusText(status);
    if (status.failure) text += L" 原因：" + failureText(status.failure) + L"。";
    if (status.recoveryFailure) text += L" 復原失敗：" + failureText(status.recoveryFailure) + L"。";
    return text;
}
} // namespace app
