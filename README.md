# San9 Companion

《三國志 9 威力加強版》優化伴侶的 Win32（x86）工程，以 2026 年 2 月版優化伴侶為基線並完整移植至 Steam 官方版 `San9WPK.exe`（PE2）。介面採用繁體中文與 Windows 原生控制項，不依賴 MFC。

支援參數、武將、都市、兵法與陣型配置的編輯與套用；執行階段負責遊戲處理程序連線、記憶體掛鉤、演出加速（1×／2×／4×）與退出復原。

## Steam 版執行說明

本優化伴侶直接支援 Steam 官方繁體中文版《三國志9 威力加強版》（`San9WPK.exe`）：

1. **原生支援官方執行檔**：全部 88 項參數、固定規則、錯誤修正、戰爭迷霧、經濟／AI／戰鬥／成長掛鉤與演出加速均已移植至 Steam 官方 `San9WPK.exe` 記憶體佈局，無需替換或降版遊戲執行檔。
2. **安裝與執行**：將建置產出的 `San9Companion.exe` 與五份預設配置 `San9PKHard*.txt` 放入 Steam 遊戲安裝根目錄（例如 `steamapps/common/San9WPK`）；程序偏好會儲存在同目錄的 `San9PKHardSettings.ini`。配置說明見 [配置文檔](docs/configuration.md)。
3. **啟動方式**：可由 Steam 直接啟動遊戲再開啟伴侶，或點擊伴侶主視窗「啟動39」（會自動偵測同目錄下的 `San9PK.exe` 或 `San9WPK.exe`）。
4. **繁體中文與造字顯示**：介面已全面繁體中文化，讀取遊戲內武將／都市／兵法／陣型名稱時直接以 Big5（CP950）解碼並內建光榮 `F_Font.s9` 造字對映（如 `孔伷`、`司馬伷`、`朱儁`、`孫𩅦`、`寗隨`、`劉璝`）。

## 從源碼建置

環境：Windows、Visual Studio C++ v145、Windows SDK、Git、Python 3.10+；目標架構為 x86。

開啟 `San9Companion.sln`，或在 PowerShell 中執行：

```powershell
./Build.ps1                         # Debug 建置
./Build.ps1 -Configuration Publish  # 靜態 CRT 獨立發布建置
./Verify.ps1 -Runtime               # 靜態檢查、離線測試與介面冒煙檢查
```

Debug 產物位於 `build/app/Debug/San9Companion.exe`（Publish 產物位於 `build/app/Publish/San9Companion.exe`，建置時會自動複製五份 `San9PKHard*.txt`）。其他建置與驗證指令見 [開發與驗證](docs/development.md)。

## 專案結構

| 路徑 | 內容 |
| --- | --- |
| `src/app/` | Win32 繁體中文介面與應用服務 |
| `src/runtime/` | 遊戲工作階段、PE2 注入、復原、快照與 Big5／造字解碼 |
| `src/model/` | 配置解析與資料模型 |
| `src/generated/` | 由 `tools/` 生成器維護的固定資料 |
| `assets/` | 預設配置、圖示與介面資源 |
| `build-config/` | MSBuild 專案與編譯設定 |
| `tests/`、`tools/` | 離線測試、建置與驗證工具 |
| `docs/` | 架構、配置及開發文件 |
| `recovery/` | 原始 2026 基線恢復輸入與證據 |
| `reference-exes/` | 開發比對用 PE1／PE2 參考執行檔 |

更多說明：[優化說明](docs/optimizations.md) · [架構](docs/architecture.md) · [執行階段](docs/runtime.md) · [恢復資料](recovery/README.md) · [開發約定](CONTRIBUTING.md)
