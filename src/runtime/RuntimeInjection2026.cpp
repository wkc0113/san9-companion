#include "Runtime2026.h"
#include <cstring>

using _DWORD = DWORD;
using _WORD = WORD;
using _BYTE = BYTE;
static_assert(sizeof(void*) == 4, "2026 injection requires Win32");
#include "../generated/Symbols.inc"

static const BYTE unk_41CD60[] = {
#include "../generated/OfficialLoyalty.inc"
};

// Evidence: 0x409E10. All commands execute inside the caller's journal transaction.
void Runtime2026::modifyBranches(ModifyReason2026 reason)
{
  const HWND window = findGameWindow(ClassName, nullptr);
  if (!window)
  {
    field<HANDLE>(san9::layout2026::ProcessHandle) = nullptr;
    field<HWND>(san9::layout2026::TargetWindow) = nullptr;
    field<DWORD>(san9::layout2026::ConnectTicks) = 0;
    setStatus(RuntimeStatusKind2026::WaitingForGame);
    return;
  }
  if (field<HWND>(san9::layout2026::TargetWindow) != window)
  {
    if (!connectGame(window)) return;
    installCoreHooks();
    installNotificationBridge();
    installGameplayPatches();
    applyGameConfiguration(reason);
    applyParameterPatches();
    const BYTE instruction = skipDurabilitySiegeSelection_ ? 0x33 : 0x85;
    writeMemory(field<HANDLE>(san9::layout2026::ProcessHandle), (LPVOID)0x4BFF68u, &instruction, 1, nullptr);
    animateConnectedStatus();
    return;
  }
  switch (reason)
  {
  case ModifyReason2026::ParametersConfirmed:
    applyGameConfiguration(reason);
    applyParameterPatches();
    break;
  case ModifyReason2026::GameNotification:
  case ModifyReason2026::GameDialogClosed:
    applyGameConfiguration(reason);
    break;
  case ModifyReason2026::TimerTick:
  case ModifyReason2026::PresentationSpeed:
    break;
  default:
    return;
  }
  animateConnectedStatus();
}

bool Runtime2026::connectGame(HWND window)
{
  const int ticks = static_cast<int>(++field<DWORD>(san9::layout2026::ConnectTicks));
  if (ticks <= 5) return false;
  field<DWORD>(san9::layout2026::ConnectTicks) = 0;
  field<DWORD>(san9::layout2026::StatusTicks) = 0;
  field<HWND>(san9::layout2026::TargetWindow) = window;
  resolveProcess(window, &field<DWORD>(san9::layout2026::ProcessId));
  const HANDLE process = openProcess(0x38u, false, field<DWORD>(san9::layout2026::ProcessId));
  field<HANDLE>(san9::layout2026::ProcessHandle) = process;
  if (!checkVersion())
  {
    field<HWND>(san9::layout2026::TargetWindow) = nullptr;
    closeProcess(process);
    field<HANDLE>(san9::layout2026::ProcessHandle) = nullptr;
    setStatus(RuntimeStatusKind2026::UnsupportedVersion);
    return false;
  }
  protectMemory(process, (LPVOID)0x00401000, 0x0020E000, PAGE_EXECUTE_READWRITE, nullptr);
  protectMemory(process, (LPVOID)0x0060F000, 0x0004C000, PAGE_READWRITE, nullptr);
  const DWORD pageSize = field<DWORD>(san9::injection2026::PageSize);
  const auto allocation = allocateMemory(process, nullptr,
      pageSize * field<DWORD>(san9::injection2026::AllocPageNum), MEM_COMMIT, PAGE_EXECUTE_READWRITE);
  field<DWORD>(san9::layout2026::AllocationBase) = reinterpret_cast<DWORD>(allocation);
  if (rebase()) lpAddress = allocation;
  field<DWORD>(san9::layout2026::EventSequence) = 0;
  return true;
}

void Runtime2026::animateConnectedStatus()
{
  const int ticks = static_cast<int>(++field<DWORD>(san9::layout2026::StatusTicks));
  if (ticks < 1) return;
  setStatus(RuntimeStatusKind2026::Connected);
  status_.errorCount = field<DWORD>(san9::layout2026::ErrorCount);
  status_.activityDots = unsigned(ticks - 1);
  if (ticks == 6) field<DWORD>(san9::layout2026::StatusTicks) = 0;
}

void Runtime2026::installCoreHooks()
{
  const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase);
  if (allocBase == 0) return;

  const auto writeLe32 = [](BYTE *dst, DWORD value)
  {
    std::memcpy(dst, &value, sizeof(value));
  };
  const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
  {
    BYTE callPatch[5] = { 0xE8, 0x00, 0x00, 0x00, 0x00 };
    writeLe32(callPatch + 1, targetAddress - (patchAddress + 5u));
    writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
  };
  const auto writeMovEcxEsiRelCall = [&](DWORD patchAddress, DWORD targetAddress)
  {
    BYTE patch[7] = { 0x8B, 0xCE, 0xE8, 0x00, 0x00, 0x00, 0x00 };
    writeLe32(patch + 3, targetAddress - (patchAddress + 7u));
    writePatch((LPVOID)patchAddress, patch, sizeof(patch));
  };

  const DWORD listAddr = allocBase + 0x0500u;
  const DWORD listHeadAddr = listAddr + 4u;
  const DWORD filterCbAddr = allocBase + 0x81E0u;
  const DWORD pickerHookAddr = allocBase + 0x8200u;
  const DWORD clearHookAddr = allocBase + 0x8290u;
  const DWORD countAddr = clearHookAddr + 0x16u;
  const DWORD performAddr = allocBase + 0x82B0u;
  const DWORD perform2Addr = allocBase + 0x8320u;

  // 1. Initialize multi-select CPersonList at allocBase + 0x0500 (PE2 vtable 0x616CB4, CPerson RTTI 0x6160F8).
  const DWORD personListInit[8] = {
    0x616CB4u, 0u, 0u, 0u, 0u, 0u, 0xAu, 0x6160F8u
  };
  writePatch((LPVOID)listAddr, personListInit, sizeof(personListInit));

  // 2. Upload 5 PE2-mapped multi-select code payloads to allocation base.
  BYTE codeFilterCb[0x14] = {
    0x8B, 0x44, 0x24, 0x04,             // mov eax, [esp+4]
    0x8B, 0x00,                         // mov eax, [eax]
    0xB9, 0x00, 0x00, 0x00, 0x00,       // mov ecx, listAddr
    0x50,                               // push eax
    0xB8, 0x10, 0x39, 0x47, 0x00,       // mov eax, 0x473910 (PE2 Contains)
    0xFF, 0xD0,                         // call eax
    0xC3                                // ret
  };
  writeLe32(codeFilterCb + 7, listAddr);
  writePatch((LPVOID)filterCbAddr, codeFilterCb, sizeof(codeFilterCb));

  BYTE codePickerHook[0x88] = {
    0x56,                               // push esi
    0x57,                               // push edi
    0x55,                               // push ebp
    0x53,                               // push ebx
    0x8B, 0x74, 0x24, 0x18,             // mov esi, [esp+0x18]
    0xBF, 0x00, 0x00, 0x00, 0x00,       // mov edi, listAddr
    0x8B, 0x5C, 0x24, 0x14,             // mov ebx, [esp+0x14]
    0x8B, 0x6E, 0x0C,                   // mov ebp, [esi+0x0C]
    0x6A, 0x00,                         // push 0
    0x68, 0x00, 0x00, 0x00, 0x00,       // push filterCbAddr
    0x8B, 0xCE,                         // mov ecx, esi
    0xB8, 0x40, 0x48, 0x47, 0x00,       // mov eax, 0x474840 (PE2 Sort)
    0xFF, 0xD0,                         // call eax
    0x8B, 0x44, 0x24, 0x10,             // mov eax, [esp+0x10]
    0x3D, 0x10, 0x81, 0x4E, 0x00,       // cmp eax, 0x4E8110 (PE2 caller ret after 0x4E810B)
    0x75, 0x24,                         // jne skip_cap
    0x8B, 0x0D, 0xB4, 0x24, 0x24, 0x01, // mov ecx, ds:[0x12424B4] (PE2 ActiveForce*)
    0x8B, 0x81, 0x88, 0x00, 0x00, 0x00, // mov eax, [ecx+0x88]
    0x99,                               // cdq
    0xB9, 0xB8, 0x0B, 0x00, 0x00,       // mov ecx, 0xBB8 (3000)
    0xF7, 0xF1,                         // div ecx
    0x3B, 0xC5,                         // cmp eax, ebp
    0x7D, 0x0C,                         // jge skip_cap
    0x8B, 0xE8,                         // mov ebp, eax
    0x55,                               // push ebp
    0x8B, 0xCF,                         // mov ecx, edi
    0xB8, 0x80, 0x3C, 0x47, 0x00,       // mov eax, 0x473C80 (PE2 Truncate)
    0xFF, 0xD0,                         // call eax
    // skip_cap:
    0x8B, 0x44, 0x24, 0x20,             // mov eax, [esp+0x20]
    0x8B, 0x54, 0x24, 0x1C,             // mov edx, [esp+0x1C]
    0x6A, 0x00,                         // push 0
    0x6A, 0x01,                         // push 1
    0x50,                               // push eax
    0x52,                               // push edx
    0x55,                               // push ebp
    0x56,                               // push esi
    0x57,                               // push edi
    0xB8, 0x90, 0xDB, 0x57, 0x00,       // mov eax, 0x57DB90 (PE2 MultiSelectPicker)
    0xFF, 0xD0,                         // call eax
    0x83, 0xC4, 0x1C,                   // add esp, 0x1C
    0x85, 0xC0,                         // test eax, eax
    0x8B, 0x57, 0x0C,                   // mov edx, [edi+0x0C]
    0x89, 0x15, 0x00, 0x00, 0x00, 0x00, // mov ds:[countAddr], edx
    0x74, 0x08,                         // je done
    0x8B, 0x4F, 0x04,                   // mov ecx, [edi+0x04]
    0x8B, 0x41, 0x08,                   // mov eax, [ecx+0x08]
    0x89, 0x03,                         // mov [ebx], eax
    // done:
    0x5B,                               // pop ebx
    0x5D,                               // pop ebp
    0x5F,                               // pop edi
    0x5E,                               // pop esi
    0xC3                                // ret
  };
  writeLe32(codePickerHook + 0x09, listAddr);
  writeLe32(codePickerHook + 0x17, filterCbAddr);
  writeLe32(codePickerHook + 0x75, countAddr);
  writePatch((LPVOID)pickerHookAddr, codePickerHook, sizeof(codePickerHook));

  BYTE codeClearHook[0x1A] = {
    0x51,                               // push ecx
    0xB9, 0x00, 0x00, 0x00, 0x00,       // mov ecx, listAddr
    0xB8, 0x00, 0x69, 0x40, 0x00,       // mov eax, 0x406900 (PE2 RemoveAll)
    0xFF, 0xD0,                         // call eax
    0x33, 0xC0,                         // xor eax, eax
    0xA3, 0x00, 0x00, 0x00, 0x00,       // mov ds:[countAddr], eax
    0x59,                               // pop ecx
    0xC3,                               // ret
    0x00, 0x00, 0x00, 0x00              // selectedCount storage at countAddr
  };
  writeLe32(codeClearHook + 0x02, listAddr);
  writeLe32(codeClearHook + 0x10, countAddr);
  writePatch((LPVOID)clearHookAddr, codeClearHook, sizeof(codeClearHook));

  BYTE codePerform[0x6E] = {
    0xA1, 0x00, 0x00, 0x00, 0x00,       // mov eax, ds:[countAddr]
    0x83, 0xF8, 0x01,                   // cmp eax, 1
    0x7F, 0x0D,                         // jg multi_loop
    0xB8, 0x00, 0x00, 0x00, 0x00,       // mov eax, clearHookAddr
    0xFF, 0xD0,                         // call eax
    0x68, 0x80, 0xBB, 0x48, 0x00,       // push 0x48BB80 (PE2 [ecx]->vtable[0x2C])
    0xC3,                               // ret
    // multi_loop:
    0x55,                               // push ebp
    0x57,                               // push edi
    0x53,                               // push ebx
    0xBD, 0xEC, 0x55, 0x55, 0x01,       // mov ebp, 0x15555EC (PE2 task list)
    0x8B, 0x3D, 0x00, 0x00, 0x00, 0x00, // mov edi, ds:[listHeadAddr]
    0x8B, 0x4F, 0x08,                   // mov ecx, [edi+0x08]
    0x8B, 0x01,                         // mov eax, [ecx]
    0xFF, 0x50, 0x34,                   // call [eax+0x34]
    0x8D, 0x58, 0x34,                   // lea ebx, [eax+0x34]
    // loop_iter:
    0x8B, 0xCD,                         // mov ecx, ebp
    0xB8, 0x00, 0x69, 0x40, 0x00,       // mov eax, 0x406900 (PE2 RemoveAll)
    0xFF, 0xD0,                         // call eax
    0x8B, 0x57, 0x08,                   // mov edx, [edi+0x08]
    0x52,                               // push edx
    0x8B, 0xCD,                         // mov ecx, ebp
    0xB8, 0xE0, 0x3D, 0x47, 0x00,       // mov eax, 0x473DE0 (PE2 AddTail)
    0xFF, 0xD0,                         // call eax
    0x8B, 0xCE,                         // mov ecx, esi
    0x8B, 0x06,                         // mov eax, [esi]
    0xFF, 0x50, 0x2C,                   // call [eax+0x2C]
    0x3B, 0x3D, 0x00, 0x00, 0x00, 0x00, // cmp edi, ds:[listHeadAddr]
    0x75, 0x05,                         // jne advance
    0xFF, 0x33,                         // push [ebx]
    0x80, 0x23, 0xFE,                   // and byte ptr [ebx], 0xFE
    // advance:
    0x8B, 0x3F,                         // mov edi, [edi]
    0x85, 0xFF,                         // test edi, edi
    0x75, 0xD0,                         // jne loop_iter
    0x58,                               // pop eax
    0x24, 0x01,                         // and al, 1
    0x08, 0x03,                         // or [ebx], al
    0x5B,                               // pop ebx
    0x5F,                               // pop edi
    0x5D,                               // pop ebp
    0x68, 0x00, 0x00, 0x00, 0x00,       // push clearHookAddr
    0xC3                                // ret
  };
  writeLe32(codePerform + 0x01, countAddr);
  writeLe32(codePerform + 0x0B, clearHookAddr);
  writeLe32(codePerform + 0x21, listHeadAddr);
  writeLe32(codePerform + 0x4F, listHeadAddr);
  writeLe32(codePerform + 0x69, clearHookAddr);
  writePatch((LPVOID)performAddr, codePerform, sizeof(codePerform));

  BYTE codePerform2[0x34] = {
    0xA1, 0x00, 0x00, 0x00, 0x00,       // mov eax, ds:[countAddr]
    0x85, 0xC0,                         // test eax, eax
    0x75, 0x06,                         // jne loop_init
    0x68, 0x85, 0xBB, 0x48, 0x00,       // push 0x48BB85 (PE2 [ecx]->vtable[0x30])
    0xC3,                               // ret
    // loop_init:
    0x57,                               // push edi
    0x8B, 0x3D, 0x00, 0x00, 0x00, 0x00, // mov edi, ds:[listHeadAddr]
    // loop_next:
    0x8B, 0x57, 0x08,                   // mov edx, [edi+0x08]
    0x89, 0x56, 0x40,                   // mov [esi+0x40], edx
    0x8B, 0xCE,                         // mov ecx, esi
    0xB8, 0x85, 0xBB, 0x48, 0x00,       // mov eax, 0x48BB85
    0xFF, 0xD0,                         // call eax
    0x8B, 0x3F,                         // mov edi, [edi]
    0x85, 0xFF,                         // test edi, edi
    0x75, 0xEB,                         // jne loop_next
    0xB8, 0x00, 0x00, 0x00, 0x00,       // mov eax, clearHookAddr
    0xFF, 0xD0,                         // call eax
    0x5F,                               // pop edi
    0xC3                                // ret
  };
  writeLe32(codePerform2 + 0x01, countAddr);
  writeLe32(codePerform2 + 0x12, listHeadAddr);
  writeLe32(codePerform2 + 0x2C, clearHookAddr);
  writePatch((LPVOID)perform2Addr, codePerform2, sizeof(codePerform2));

  // 3. Install virtual thunk [ecx]->vtable[0x30] at 0x48BB85 (in PE2 int3 padding).
  static constexpr BYTE thunk48BB85[] = { 0x8B, 0x01, 0xFF, 0x60, 0x30 };
  writePatch((LPVOID)0x48BB85u, thunk48BB85, sizeof(thunk48BB85));

  // 4. Install execution hooks (SearchStop at 0x4FA950 -> jmp 0x4D31F0 [PE1 0x4E6270 -> jmp 0x4CB4A0],
  //    SearchPerform, InvitePerform, PerformThunk2).
  BYTE stopPatch[11] = {
    0xE8, 0x00, 0x00, 0x00, 0x00,       // call clearHookAddr
    0x68, 0xF0, 0x31, 0x4D, 0x00,       // push 0x4D31F0 (PE2 CDialog::OnCancel)
    0xC3                                // ret
  };
  writeLe32(stopPatch + 1, clearHookAddr - (0x4FA950u + 5u));
  writePatch((LPVOID)0x4FA950u, stopPatch, sizeof(stopPatch));
  writeMovEcxEsiRelCall(0x48BF94u, performAddr);   // SearchPerform (7 bytes)
  writeRelCall(0x49BD9Du, performAddr);            // InvitePerform (5 bytes, ecx=esi at 0x49BD9B)
  writeMovEcxEsiRelCall(0x48BFF5u, perform2Addr);  // PerformThunk2 (7 bytes)

  // 5. Redirect all 12 PE2 single-select dialog picker calls (call 0x57DA10) to pickerHookAddr.
  static constexpr DWORD pe2DialogCallSites[] = {
    0x4D751Bu, 0x4D8E2Eu, 0x4D912Bu, 0x4E36CBu,
    0x4E464Bu, 0x4E810Bu, 0x4E972Bu, 0x4EA44Bu,
    0x4EEB6Du, 0x4F4EA4u, 0x4F5B4Eu, 0x4F6A7Bu
  };
  for (DWORD callSite : pe2DialogCallSites)
    writeRelCall(callSite, pickerHookAddr);
}

void Runtime2026::installNotificationBridge()
{
  if (field<DWORD>(san9::layout2026::MessageId) == 0)
    field<DWORD>(san9::layout2026::MessageId) = registerRuntimeMessage(String);

  const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase);
  if (allocBase == 0)
    return;

  const auto writeLe32 = [](BYTE *dst, DWORD value)
  {
    std::memcpy(dst, &value, sizeof(value));
  };
  const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
  {
    const DWORD rel = targetAddress - (patchAddress + 5u);
    const BYTE callPatch[5] = {
      0xE8u,
      static_cast<BYTE>(rel & 0xFFu),
      static_cast<BYTE>((rel >> 8u) & 0xFFu),
      static_cast<BYTE>((rel >> 16u) & 0xFFu),
      static_cast<BYTE>((rel >> 24u) & 0xFFu)
    };
    writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
  };

  const DWORD notifyDataAddr      = allocBase + 0xB5A0u; // 12B: OwnerWindow, MessageId, CallbackReturnStub
  const DWORD notifySendMsgAddr   = allocBase + 0xB5B0u; // 26B (0xB5B0..0xB5C9)
  const DWORD changeInterfaceAddr = allocBase + 0xB5D0u; // 20B (0xB5D0..0xB5E3)
  const DWORD updateEndAddr       = allocBase + 0xB5F0u; // 27B (0xB5F0..0xB60A)

  writePatch((LPVOID)notifyDataAddr, stateBytes(san9::layout2026::OwnerWindow, 0xCu), 0xCu);

  // 1. codeSendMsgPe2 (26B): NULL-HWND guarded USER32!SendMessageA via PE2 IAT [0x0060F3C4]
  BYTE codeSendMsgPe2[26] = {
    0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x01] mov eax, notifyDataAddr
    0x83u, 0x38u, 0x00u, 0x74u, 0x0Du,
    0x5Au, 0xFFu, 0x70u, 0x04u, 0xFFu, 0x30u, 0x52u,
    0xFFu, 0x25u, 0xC4u, 0xF3u, 0x60u, 0x00u,
    0xC2u, 0x08u, 0x00u
  };
  writeLe32(codeSendMsgPe2 + 0x01, notifyDataAddr);
  writePatch((LPVOID)notifySendMsgAddr, codeSendMsgPe2, sizeof(codeSendMsgPe2));

  // 2. codeChangeInterfacePe2 (20B): hooks PE2 0x0056E931, sends action=2, lParam=[esi+0x2C]
  BYTE codeChangeInterfacePe2[20] = {
    0x8Bu, 0xF1u, 0xFFu, 0x76u, 0x2Cu, 0x6Au, 0x02u,
    0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x08] mov eax, notifySendMsgAddr
    0xFFu, 0xD0u, 0x8Bu, 0x46u, 0x2Cu, 0x8Bu, 0xCEu, 0xC3u
  };
  writeLe32(codeChangeInterfacePe2 + 0x08, notifySendMsgAddr);
  writePatch((LPVOID)changeInterfaceAddr, codeChangeInterfacePe2, sizeof(codeChangeInterfacePe2));
  writeRelCall(0x56E931u, changeInterfaceAddr);

  // 3. codeUpdateEndPe2 (27B): hooks PE2 0x00519FE1 & 0x0056D65E, calls PE2 0x0045E9C0, sends action=1, lParam=retVal
  BYTE codeUpdateEndPe2[27] = {
    0xFFu, 0x74u, 0x24u, 0x04u,
    0xB8u, 0xC0u, 0xE9u, 0x45u, 0x00u, 0xFFu, 0xD0u,
    0x83u, 0xC4u, 0x04u, 0x50u, 0x50u, 0x6Au, 0x01u,
    0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x13] mov eax, notifySendMsgAddr
    0xFFu, 0xD0u, 0x58u, 0xC3u
  };
  writeLe32(codeUpdateEndPe2 + 0x13, notifySendMsgAddr);
  writePatch((LPVOID)updateEndAddr, codeUpdateEndPe2, sizeof(codeUpdateEndPe2));
  writeRelCall(0x519FE1u, updateEndAddr);
  writeRelCall(0x56D65Eu, updateEndAddr);
}

void Runtime2026::uploadInjectionPayloads()
{
  // PE2 code caves are uploaded alongside their verified hooks in installCoreHooks(),
  // installGameplayPatches(), and applyParameterPatches().
}

void Runtime2026::installGameplayPatches()
{
  // Section 1: Standalone fixed PE2 rules (Phase 1-2A/1-2B/1-2C).
  {
  // Phase 1-2A, 1-2B & 1-2C standalone fixed PE2 rules verified against San9WPK.exe.
  // Note: CultivateMinPoliticsAddr and SearchMinPoliticsAddr both point to 0x4BDE27; PE1 wrote
  // CultivateMinPolitics (35) then SearchMinPolitics (60) to the same byte, so we write 60 once.
  // All standalone and coupled Phase 1-2 fixed PE2 rules are now active (including YearTableInvalidFlag,
  // CommandOfficerEndFlag, IntelligenceOfficerEndFlag, NotGetPersonQuota, GoalNullCity,
  // AntiAttackAssistant, and TroopFromBuilding).
  struct FixedRulePatch {
    DWORD addressOffset;
    DWORD valueOffset;
    SIZE_T size;
  };
  static constexpr FixedRulePatch kFixedRulePatches[] = {
    // Phase 1-2A: experience + base thresholds
    { san9::injection2026::BurnExperienceAddr, san9::injection2026::BurnExperienceCode, 4u },
    { san9::injection2026::RobExperienceAddr, san9::injection2026::RobExperienceCode, 4u },
    { san9::injection2026::ReinforceExperienceAddr, san9::injection2026::ReinforceExperienceCode, 4u },
    { san9::injection2026::TrainExperienceAddr, san9::injection2026::TrainExperienceCode, 4u },
    { san9::injection2026::RepairExperienceAddr, san9::injection2026::RepairExperienceCode, 4u },
    { san9::injection2026::BuildExperienceAddr, san9::injection2026::BuildExperienceCode, 1u },
    { san9::injection2026::SearchMinPoliticsAddr, san9::injection2026::SearchMinPolitics, 1u },
    { san9::injection2026::OfficerBasicCommandAddr, san9::injection2026::OfficerBasicCommand, 1u },
    { san9::injection2026::OfficerBasicIntAddr, san9::injection2026::OfficerBasicInt, 4u },
    { san9::injection2026::CounselorMinCandidateAddr, san9::injection2026::CounselorMinCandidate, 1u },
    { san9::injection2026::SaveBaseAddr, san9::injection2026::SaveBase, 1u },
    { san9::injection2026::GameEndYearAddr, san9::injection2026::GameEndYear, 4u },
    // Phase 1-2B: strategy intelligence experience + trick/loyalty/skill rules
    { san9::injection2026::AlienateIntelligenceAddr, san9::injection2026::AlienateIntelligenceCode, 1u },
    { san9::injection2026::GossipIntelligenceAddr, san9::injection2026::GossipIntelligenceCode, 1u },
    { san9::injection2026::InspireIntelligenceAddr, san9::injection2026::InspireIntelligenceCode, 1u },
    { san9::injection2026::CheatIntelligenceAddr, san9::injection2026::CheatIntelligenceCode, 1u },
    { san9::injection2026::DisorderIntelligenceAddr, san9::injection2026::DisorderIntelligenceCode, 1u },
    { san9::injection2026::ChaosDayAddr, san9::injection2026::ChaosDayCoef, 4u },
    { san9::injection2026::LowerTrickAddr, san9::injection2026::LowerTrickCoef, 1u },
    { 6480u, 6484u, 1u },
    { san9::injection2026::LowerTrapAddr, san9::injection2026::LowerTrickCoef, 1u },
    { san9::injection2026::AlienateForceNameAddr, san9::injection2026::AlienateForceName, 1u },
    { 6740u, 6744u, 1u },
    { 6752u, san9::injection2026::GossipSubLoyalty, 1u },
    { san9::injection2026::InviteSubLoyatyAddr, san9::injection2026::InviteSubLoyaty, 1u },
    { san9::injection2026::FootAntiElephantAddr, san9::injection2026::FootAntiElephant, 4u },
    { san9::injection2026::ShowCelueKillerAddr, san9::injection2026::ShowCelueKiller, 4u },
    { san9::injection2026::EnableSecondKillerAddr, san9::injection2026::EnableSecondKiller, 1u },
    // Phase 1-2C: dispatch, AI target selection, defense & combat behavior rules
    { san9::injection2026::DispatchArrayAddr, san9::injection2026::DispatchArray, 1u },
    { san9::injection2026::DispatchShipAddr, san9::injection2026::DispatchShip, 1u },
    { san9::injection2026::AntiAttackMinSoldierdAddr, san9::injection2026::AntiAttackMinSoldier, 4u },
    { san9::injection2026::AntiAttackBarbarismAddr, san9::injection2026::AntiAttackBarbarism, 1u },
    { san9::injection2026::AntiMinTroopSoldierAddr, san9::injection2026::AntiMinTroopSoldier, 4u },
    { san9::injection2026::InspireMaxVigourAddr, san9::injection2026::InspireMaxVigour, 1u },
    { san9::injection2026::NullBulidingDangerAddr, san9::injection2026::NullBulidingDanger, 1u },
    { san9::injection2026::AvoidNearCityAddr, san9::injection2026::AvoidNearCity, 2u },
    { san9::injection2026::RetreatMinVigourAddr, san9::injection2026::RetreatMinVigour, 1u },
    { san9::injection2026::SelectCleverKillerAddr, san9::injection2026::SelectCleverKiller, 1u },
    { san9::injection2026::SameForceTroopAddr, san9::injection2026::SameForceTroop, 1u },
    { san9::injection2026::SameForceTroopAddr2, san9::injection2026::SameForceTroop, 1u },
    { san9::injection2026::AttackIgnoreAntitrapAddr, san9::injection2026::AttackIgnoreAntitrap, 1u },
    { san9::injection2026::HomeForceDoorAddr, san9::injection2026::HomeForceDoor, 1u },
    { san9::injection2026::AvoidInduceMaxDayAddr, san9::injection2026::AvoidInduceMaxDay, 1u },
    { san9::injection2026::GetTroopGoalBugAddr, san9::injection2026::GetTroopGoalBug, 4u },
    { san9::injection2026::GoalToSourceDamageAddr, san9::injection2026::GoalToSourceDamage, 1u },
    { san9::injection2026::BadBrothersArrayEndAddr, san9::injection2026::BadBrothersArrayEnd, 4u },
    { san9::injection2026::FalseAntiTroopAddr, san9::injection2026::ExternalAntiTroop, 4u },
    { san9::injection2026::DisorderAntiTroopAddr, san9::injection2026::InternalAntiTroop, 4u },
    { san9::injection2026::DeclareAttackTroopAddr, san9::injection2026::DeclareAttackTroop, 1u },
    { san9::injection2026::LvbuAttackDoorAddr, san9::injection2026::LvbuAttackDoor, 1u },
    { san9::injection2026::TroopGoalBuildingAddr, san9::injection2026::TroopGoalBuilding, 4u },
    { san9::injection2026::TransportGoalInfoAddr, san9::injection2026::TransportGoalInfo, 4u },
    { san9::injection2026::NoarrayToBuildingAddr, san9::injection2026::NoarrayToBuilding, 1u },
    { san9::injection2026::NoarrayToBuildingAddr2, san9::injection2026::NoarrayToBuilding, 1u },
    { san9::injection2026::SearchNoResultAddr, san9::injection2026::SearchNoResult, 1u },
    { san9::injection2026::AttackBuildForceAddr, san9::injection2026::AttackBuildForce, 1u },
    { san9::injection2026::BuildMaxArriveDayAddr, san9::injection2026::BuildMaxArriveDay, 1u },
    { san9::injection2026::BuildMinBuildingAddr, san9::injection2026::BuildMinBuilding, 1u },
    { san9::injection2026::UpdateGoalForceAddr, san9::injection2026::UpdateGoalForce, 1u },
    { san9::injection2026::UpdateGoalPropAddr, san9::injection2026::UpdateGoalProp, 1u },
    // Phase 2C-3B2B: final 2 coupled Phase 1-2 fixed rules
    { 6504u, 6508u, 4u }, // AntiAttackAssistant (PE2 0x004AA322: pop eax; pop eax; jmp +1)
    { san9::injection2026::TroopFromBuildingAddr, san9::injection2026::TroopFromBuilding, 4u }, // PE2 0x004C39F0 -> 0x00426BB0
  };
  const auto state = reinterpret_cast<std::uintptr_t>(state_.data());
  for (const auto &patch : kFixedRulePatches) {
    writePatch(*(LPVOID *)(state + patch.addressOffset), stateBytes(patch.valueOffset, patch.size), patch.size);
  }
  writePatch((LPVOID)(*(_DWORD *)(state + san9::injection2026::BuildMinBuildingAddr) - 32u),
             stateBytes(san9::injection2026::BuildMinBuilding, 1u), 1u);
  // FootAntiElephant companion calculation at PE2 0x507857 (PE1 0x4FEB44 / dword_424240):
  // replaces `pop edi; pop esi; mov eax, 0xf` (7 bytes) with `sub al, 4; sub eax, edi; pop edi; pop esi; nop`.
  static constexpr BYTE kFootAntiElephantCalcPe2[7] = { 0x2Cu, 0x04u, 0x2Bu, 0xC7u, 0x5Fu, 0x5Eu, 0x90u };
  writePatch((LPVOID)0x507857u, kFootAntiElephantCalcPe2, sizeof(kFootAntiElephantCalcPe2));
  }

  // Section 2: Standalone PE2 bug-fix hooks (Phase 2A).
  {
  // Phase 2A standalone PE2 bug-fix code caves & inline patches (allocBase + 0x9000..0x90FF).
  // Note: Wa/Matsuura (倭/末芦) relay point crash (PE1 0x4F573B, docs/optimizations.md §5) is
  // already absent in PE2 (0x4FE2AE..0x4FE2D4 has no Wa/Matsuura special restriction block).
  if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
  {

    const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      const BYTE callPatch[5] = {
        0xE8u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu)
      };
      writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
    };

    // 1. Load-game building type preload before soldier setter (docs/optimizations.md §10).
    // PE2 Building::Load (0x438FE0): edi=Building*, esi=SaveCursor*, eax=soldierCount at 0x438FF9.
    const DWORD loadTypeAddr = allocBase + 0x9000u;
    static constexpr BYTE codeLoadBuildingTypePe2[23] = {
      0x8Bu, 0xE8u,                         // mov ebp, eax (save soldier count)
      0x8Bu, 0x06u,                         // mov eax, [esi] (SaveCursor->ptr)
      0x0Fu, 0xB6u, 0x40u, 0x17u,           // movzx eax, byte ptr [eax+0x17]
      0x50u,                                // push eax
      0xB8u, 0x00u, 0x6Au, 0x45u, 0x00u,    // mov eax, 0x456A00 (PE2 GetBuildingTypeById)
      0xFFu, 0xD0u,                         // call eax
      0x83u, 0xC4u, 0x04u,                  // add esp, 4
      0x89u, 0x47u, 0x48u,                  // mov [edi+0x48], eax
      0xC3u                                 // ret (eax=[edi+0x48], ebp=soldierCount)
    };
    writePatch((LPVOID)loadTypeAddr, codeLoadBuildingTypePe2, sizeof(codeLoadBuildingTypePe2));
    writeRelCall(0x438FF9u, loadTypeAddr);

    // 2. Search mediation event (賊歸順) failure uninitialized soldier reward fix (docs/optimizations.md §12).
    // PE2 0x58F472, 0x58F4A5, 0x58F594, 0x58F5B3 (PE1 0x42CADC[0..3], +0xD8B0).
    static constexpr BYTE kMediationPatch1[1] = { 0x7Du };
    static constexpr BYTE kMediationPatch2[25] = {
      0x2Bu, 0x85u, 0x88u, 0x00u, 0x00u, 0x00u, 0x7Fu, 0x02u,
      0x33u, 0xC0u, 0x8Bu, 0x7Eu, 0x4Cu, 0x3Bu, 0xC7u, 0x7Eu,
      0x02u, 0x8Bu, 0xC7u, 0x89u, 0x46u, 0x4Cu, 0x83u, 0xECu, 0x08u
    };
    static constexpr BYTE kMediationPatch3[17] = {
      0x83u, 0xF8u, 0x02u, 0x0Fu, 0x8Fu, 0xA7u, 0x00u, 0x00u,
      0x00u, 0x8Bu, 0x4Eu, 0x40u, 0x6Au, 0x02u, 0x48u, 0x7Eu, 0x0Eu
    };
    static constexpr BYTE kMediationPatch4[8] = {
      0x39u, 0x7Eu, 0x48u, 0x75u, 0x7Cu, 0x39u, 0x7Eu, 0x44u
    };
    writePatch((LPVOID)0x58F472u, kMediationPatch1, sizeof(kMediationPatch1));
    writePatch((LPVOID)0x58F4A5u, kMediationPatch2, sizeof(kMediationPatch2));
    writePatch((LPVOID)0x58F594u, kMediationPatch3, sizeof(kMediationPatch3));
    writePatch((LPVOID)0x58F5B3u, kMediationPatch4, sizeof(kMediationPatch4));

    // 3. 5-slot rotating autosave mapped to user slots 36-40: D_Sav035.S9..D_Sav039.S9 (docs/optimizations.md §22).
    const DWORD autoSaveAddr = allocBase + 0x9020u;
    static constexpr BYTE codeAutoSaveDocnamePe2[21] = {
      0xC7u, 0x46u, 0x02u, 0x53u, 0x61u, 0x76u, 0x30u, // mov dword ptr [esi+2], "Sav0"
      0xC6u, 0x46u, 0x06u, 0x33u,                      // mov byte ptr [esi+6], '3'
      0x80u, 0x46u, 0x07u, 0x05u,                      // add byte ptr [esi+7], 5 ('0'..'4' -> '5'..'9')
      0x68u, 0x80u, 0x7Bu, 0x45u, 0x00u,               // push 0x457B80 (PE2 SavePathBuilder)
      0xC3u                                            // ret
    };
    writePatch((LPVOID)autoSaveAddr, codeAutoSaveDocnamePe2, sizeof(codeAutoSaveDocnamePe2));
    writeRelCall(0x45ED8Au, autoSaveAddr);

    // 4. Player executing ordinary captive deducts base prestige (docs/optimizations.md §24).
    // PE2 0x49142B: ecx=[esi+0x40] (executed Person*), ebx=executing Force*.
    const DWORD killPrestigeAddr = allocBase + 0x9040u;
    static constexpr BYTE codeKillSubPrestigePe2[46] = {
      0xB8u, 0xF0u, 0xF9u, 0x44u, 0x00u,    // mov eax, 0x44F9F0 (Person::GetMaxAbility)
      0xFFu, 0xD0u,                         // call eax
      0x99u,                                // cdq
      0x6Au, 0x0Cu,                         // push 12
      0x59u,                                // pop ecx
      0xF7u, 0xF9u,                         // idiv ecx
      0x3Cu, 0x02u,                         // cmp al, 2
      0x7Du, 0x02u,                         // jge +2
      0xB0u, 0x02u,                         // mov al, 2
      0x50u,                                // push eax
      0x8Bu, 0xCBu,                         // mov ecx, ebx
      0xB8u, 0x20u, 0x11u, 0x44u, 0x00u,    // mov eax, 0x441120 (Force::SubBasePrestige)
      0xFFu, 0xD0u,                         // call eax
      0x6Au, 0x01u,                         // push 1
      0x8Bu, 0xCBu,                         // mov ecx, ebx
      0xB8u, 0x20u, 0x56u, 0x44u, 0x00u,    // mov eax, 0x445620 (Force::RecalcPrestige)
      0xFFu, 0xD0u,                         // call eax
      0x68u, 0xD0u, 0x44u, 0x57u, 0x00u,    // push 0x5744D0 (FormatDialogMessage)
      0xC3u                                 // ret
    };
    writePatch((LPVOID)killPrestigeAddr, codeKillSubPrestigePe2, sizeof(codeKillSubPrestigePe2));
    writeRelCall(0x49142Bu, killPrestigeAddr);

    // 5. Stop-task loop bug fix (codeStopTaskBug): Visit, Cultivate, Repair, Train, Commerce.
    // In all 5 PE2 AI domestic loops, edi=this and loop head `lea ecx, [edi+0x44]` is at (site+5) - 105.
    const DWORD stopTaskAddr = allocBase + 0x9080u;
    static constexpr BYTE codeStopTaskBugPe2[23] = {
      0xB8u, 0xB0u, 0x61u, 0x47u, 0x00u,    // mov eax, 0x4761B0 (CPersonList::~CPersonList)
      0xFFu, 0xD0u,                         // call eax
      0x83u, 0x7Fu, 0x50u, 0x00u,           // cmp dword ptr [edi+0x50], 0
      0x75u, 0x01u,                         // jne skip_next_building
      0xC3u,                                // ret
      // skip_next_building:
      0x58u,                                // pop eax (ret_addr = site + 5)
      0x53u,                                // push ebx (restore ebx push before loop's pop ebx)
      0x05u, 0x97u, 0xFFu, 0xFFu, 0xFFu,    // add eax, -105 (0xFFFFFF97 -> lea ecx, [edi+0x44])
      0x50u,                                // push eax
      0xC3u                                 // ret
    };
    writePatch((LPVOID)stopTaskAddr, codeStopTaskBugPe2, sizeof(codeStopTaskBugPe2));
    static constexpr DWORD kStopTaskSitesPe2[5] = {
      0x4B1B9Fu, // Visit
      0x4B24BFu, // Cultivate
      0x4B2A8Fu, // Repair
      0x4B508Fu, // Train
      0x4BA9DFu  // Commerce
    };
    for (DWORD site : kStopTaskSitesPe2)
      writeRelCall(site, stopTaskAddr);
  }
  }

  // Section 3: Deferred coupled rules + core fixed AI caves (Phase 2C-2).
  {
  // Phase 2C-2: Deferred Phase 1-2 Coupled Rules (4 of 7) + Core Fixed AI Caves (§1, §2, §3, §8, §9, §25).
  // Allocated inside existing AllocPageNum = 11 at allocBase + 0xA000..0xA399.
  if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
  {

    const auto writeLe32 = [](BYTE *dst, DWORD value)
    {
      std::memcpy(dst, &value, sizeof(value));
    };
    const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      const BYTE callPatch[5] = {
        0xE8u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu)
      };
      writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
    };
    const auto writeRelJmp = [&](DWORD patchAddress, DWORD targetAddress)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      const BYTE jmpPatch[5] = {
        0xE9u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu)
      };
      writePatch((LPVOID)patchAddress, jmpPatch, sizeof(jmpPatch));
    };
    const auto writeRelJmpNop6 = [&](DWORD patchAddress, DWORD targetAddress)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      const BYTE jmpPatch[6] = {
        0xE9u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu),
        0x90u
      };
      writePatch((LPVOID)patchAddress, jmpPatch, sizeof(jmpPatch));
    };

    // Cave addresses (allocBase + 0xA000..0xA399):
    const DWORD yearTableInfoAddr       = allocBase + 0xA000u; // 23B
    const DWORD monthTableInfoAddr      = allocBase + 0xA020u; // 34B
    const DWORD getOfficerTypeAddr      = allocBase + 0xA050u; // 32B
    const DWORD cmdOfficerParaAddr      = allocBase + 0xA080u; // 43B
    const DWORD intOfficerParaAddr      = allocBase + 0xA0B0u; // 47B
    const DWORD deleteMaxOfficerAddr    = allocBase + 0xA0F0u; // 78B
    const DWORD personQuotaFlagAddr     = allocBase + 0xA140u; // 1B scratch (init 0x01)
    const DWORD getPersonQuotaAddr      = allocBase + 0xA150u; // 104B
    const DWORD filterPersonMoveAddr    = allocBase + 0xA1C0u; // 68B
    const DWORD selectBuildingPredAddr  = allocBase + 0xA210u; // 24B
    const DWORD selectSoldierSumAddr    = allocBase + 0xA230u; // 21B
    const DWORD monarchCompatAddr       = allocBase + 0xA260u; // 55B
    const DWORD giftDiplomacyAddr       = allocBase + 0xA2A0u; // 30B
    const DWORD surrenderCompatAddr     = allocBase + 0xA2D0u; // 62B
    const DWORD personalityAttackAddr   = allocBase + 0xA320u; // 53B (dynamic byte at +0x07)
    const DWORD strategyGroupAddr       = allocBase + 0xA360u; // 58B

    // 1. YearTableInvalidFlag + codeYearTableInfoPe2 + codeMonthTableInfoPe2
    const BYTE yearTableInvalidFlag = static_cast<BYTE>(field<DWORD>(san9::injection2026::YearTableInvalidFlag) & 0xFFu);
    writePatch((LPVOID)field<DWORD>(san9::injection2026::YearTableInvalidFlagAddr), &yearTableInvalidFlag, 1u);

    static constexpr BYTE codeYearTableInfoPe2[23] = {
      0x0Fu, 0xB7u, 0x44u, 0x02u, 0x0Cu,       // movzx eax, word ptr [edx+eax+0x0C]
      0x85u, 0xC0u, 0x75u, 0x02u, 0x48u, 0xC3u,
      0x05u, 0x23u, 0x01u, 0x00u, 0x00u,
      0x85u, 0xC0u, 0x7Du, 0x02u, 0xF7u, 0xD8u, 0xC3u
    };
    writePatch((LPVOID)yearTableInfoAddr, codeYearTableInfoPe2, sizeof(codeYearTableInfoPe2));
    writeRelCall(0x44DB75u, yearTableInfoAddr);

    static constexpr BYTE codeMonthTableInfoPe2[34] = {
      0x81u, 0xFFu, 0xE8u, 0x03u, 0x00u, 0x00u,
      0x7Cu, 0x14u,
      0x66u, 0x3Bu, 0x7Cu, 0x24u, 0x38u,       // cmp di, word ptr [esp+0x38] (PE2)
      0x74u, 0x0Du,
      0x80u, 0xFAu, 0x0Au,
      0x7Du, 0x08u,
      0xC7u, 0x44u, 0x24u, 0x08u, 0xBCu, 0x98u, 0x62u, 0x00u, // "%d%s" = 0x006298BC
      0x68u, 0xB0u, 0x71u, 0x5Cu, 0x00u,       // push 0x005C71B0 (PE2 sprintf)
      0xC3u
    };
    writePatch((LPVOID)monthTableInfoAddr, codeMonthTableInfoPe2, sizeof(codeMonthTableInfoPe2));
    writeRelCall(0x4312EEu, monthTableInfoAddr);

    // 2. CommandOfficerEndFlag & IntelligenceOfficerEndFlag + Officer Caves
    const BYTE commandOfficerEndFlag = static_cast<BYTE>(field<DWORD>(san9::injection2026::CommandOfficerEndFlag) & 0xFFu);
    const BYTE intelligenceOfficerEndFlag = static_cast<BYTE>(field<DWORD>(san9::injection2026::IntelligenceOfficerEndFlag) & 0xFFu);
    writePatch((LPVOID)field<DWORD>(san9::injection2026::CommandOfficerEndFlagAddr), &commandOfficerEndFlag, 1u);
    writePatch((LPVOID)field<DWORD>(san9::injection2026::IntelligenceOfficerEndFlagAddr), &intelligenceOfficerEndFlag, 1u);

    static constexpr BYTE codeGetOfficerTypePe2[32] = {
      0x0Fu, 0xB6u, 0x41u, 0x04u,
      0x83u, 0xE8u, 0x04u,
      0x85u, 0xC0u, 0x7Cu, 0x12u,
      0xC1u, 0xE8u, 0x02u,
      0x83u, 0xF8u, 0x10u, 0x7Du, 0x07u,
      0xA8u, 0x01u, 0x74u, 0x03u,
      0xB0u, 0x02u, 0xC3u,
      0xB0u, 0x01u, 0xC3u,
      0x33u, 0xC0u, 0xC3u
    };
    writePatch((LPVOID)getOfficerTypeAddr, codeGetOfficerTypePe2, sizeof(codeGetOfficerTypePe2));

    BYTE codeCommandOfficerParaPe2[43] = {
      0x8Bu, 0x44u, 0x24u, 0x04u,
      0x56u, 0x8Bu, 0x30u, 0x8Bu, 0xCEu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,       // [+0x0A] mov eax, getOfficerTypeAddr
      0xFFu, 0xD0u,
      0x33u, 0xD2u, 0x3Cu, 0x01u, 0x74u, 0x01u, 0x42u,
      0x89u, 0x56u, 0x08u, 0x33u, 0xC0u, 0x85u, 0xD2u, 0x75u, 0x09u,
      0x0Fu, 0xB6u, 0x46u, 0x04u, 0x83u, 0xE8u, 0x4Du, 0xF7u, 0xD8u,
      0x5Eu, 0xC3u
    };
    writeLe32(codeCommandOfficerParaPe2 + 0x0A, getOfficerTypeAddr);
    writePatch((LPVOID)cmdOfficerParaAddr, codeCommandOfficerParaPe2, sizeof(codeCommandOfficerParaPe2));
    writePatch((LPVOID)0x4BA0B7u, &cmdOfficerParaAddr, sizeof(cmdOfficerParaAddr));

    BYTE codeIntelligenceOfficerParaPe2[47] = {
      0x8Bu, 0x44u, 0x24u, 0x04u,
      0x56u, 0x8Bu, 0x30u, 0x8Bu, 0xCEu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,       // [+0x0A] mov eax, getOfficerTypeAddr
      0xFFu, 0xD0u,
      0xBAu, 0x10u, 0x27u, 0x00u, 0x00u,
      0x3Cu, 0x02u, 0x74u, 0x01u, 0x42u,
      0x89u, 0x56u, 0x08u, 0x33u, 0xC0u, 0xF6u, 0xC2u, 0x01u, 0x75u, 0x09u,
      0x0Fu, 0xB6u, 0x46u, 0x04u, 0x83u, 0xE8u, 0x4Du, 0xF7u, 0xD8u,
      0x5Eu, 0xC3u
    };
    writeLe32(codeIntelligenceOfficerParaPe2 + 0x0A, getOfficerTypeAddr);
    writePatch((LPVOID)intOfficerParaAddr, codeIntelligenceOfficerParaPe2, sizeof(codeIntelligenceOfficerParaPe2));
    writePatch((LPVOID)0x4BA1FFu, &intOfficerParaAddr, sizeof(intOfficerParaAddr));

    static constexpr BYTE codeDeleteMaxOfficerPe2[78] = {
      0x51u,                                   // push ecx
      0x8Bu, 0x4Cu, 0x24u, 0x1Cu,              // mov ecx, dword ptr [esp+0x1C] (this)
      0x83u, 0xC1u, 0x64u,                     // add ecx, 0x64 (&m_officerList)
      0x8Bu, 0x41u, 0x04u,                     // mov eax, dword ptr [ecx+4] (head)
      0x85u, 0xC0u, 0x74u, 0x38u,              // test eax, eax; je done_pop
      0x8Bu, 0x10u,                            // mov edx, dword ptr [eax] (next)
      0x89u, 0x51u, 0x04u,                     // mov dword ptr [ecx+4], edx
      0x85u, 0xD2u, 0x74u, 0x09u,              // test edx, edx; je empty_tail
      0xC7u, 0x42u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, // mov dword ptr [edx+4], 0
      0xEBu, 0x03u,                            // jmp free_node
      // empty_tail (+0x21):
      0x89u, 0x51u, 0x08u,                     // mov dword ptr [ecx+8], edx (0)
      // free_node (+0x24):
      0x8Bu, 0x51u, 0x10u,                     // mov edx, dword ptr [ecx+0x10]
      0x89u, 0x10u,                            // mov dword ptr [eax], edx
      0x89u, 0x41u, 0x10u,                     // mov dword ptr [ecx+0x10], eax
      0xFFu, 0x49u, 0x0Cu,                     // dec dword ptr [ecx+0x0C]
      0x75u, 0x16u,                            // jne done_pop
      0x33u, 0xD2u,                            // xor edx, edx
      0x89u, 0x51u, 0x10u,                     // mov dword ptr [ecx+0x10], edx
      0x8Bu, 0x41u, 0x14u,                     // mov eax, dword ptr [ecx+0x14]
      0x89u, 0x51u, 0x14u,                     // mov dword ptr [ecx+0x14], edx
      0x51u, 0x8Bu, 0xC8u,                     // push ecx; mov ecx, eax
      0xB8u, 0x80u, 0x7Fu, 0x5Cu, 0x00u,       // mov eax, 0x005C7F80 (PE2 CPlex::FreeDataChain)
      0xFFu, 0xD0u, 0x59u,                     // call eax; pop ecx
      // done_pop (+0x47):
      0x59u,                                   // pop ecx
      0x68u, 0xE0u, 0x3Du, 0x47u, 0x00u,       // push 0x00473DE0 (PE2 CPersonList::AddTail)
      0xC3u
    };
    writePatch((LPVOID)deleteMaxOfficerAddr, codeDeleteMaxOfficerPe2, sizeof(codeDeleteMaxOfficerPe2));
    writeRelCall(0x4BA084u, deleteMaxOfficerAddr);

    // 3. NotGetPersonQuota (5B NOP at 0x4C57FD) + 2026 PersonQuota + §3 Obstacle Exclusion
    static constexpr BYTE kNop5[5] = { 0x90u, 0x90u, 0x90u, 0x90u, 0x90u };
    writePatch((LPVOID)0x4C57FDu, kNop5, sizeof(kNop5));

    const BYTE personQuotaInit = 0x01u;
    writePatch((LPVOID)personQuotaFlagAddr, &personQuotaInit, 1u);

    BYTE codeGetPersonQuotaPe2[104] = {
      0xC6u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, // [+0x02] mov byte ptr [personQuotaFlagAddr], 1
      0xB8u, 0xF0u, 0x7Fu, 0x45u, 0x00u,       // mov eax, 0x00457FF0 (PE2 GetElapsedDays)
      0xFFu, 0xD0u,
      0x3Du, 0x68u, 0x01u, 0x00u, 0x00u, 0x7Cu, 0x41u,
      0xB8u, 0x70u, 0x80u, 0x45u, 0x00u,       // mov eax, 0x00458070 (PE2 GetDayOfYear)
      0xFFu, 0xD0u,
      0x3Du, 0x68u, 0x01u, 0x00u, 0x00u, 0x74u, 0x07u,
      0x3Du, 0xB4u, 0x00u, 0x00u, 0x00u, 0x75u, 0x2Cu,
      0x8Bu, 0x56u, 0x38u,
      0x8Bu, 0x8Au, 0xB8u, 0x00u, 0x00u, 0x00u,
      0xB8u, 0xA0u, 0x0Cu, 0x44u, 0x00u,       // mov eax, 0x00440CA0 (PE2 Force::GetLegionCount)
      0xFFu, 0xD0u,
      0x83u, 0xF8u, 0x02u, 0x7Cu, 0x17u,
      0x8Bu, 0x56u, 0x38u,
      0x3Bu, 0x92u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x74u, 0x05u,
      0x33u, 0xC0u, 0xC2u, 0x08u, 0x00u,
      0xC6u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x51] mov byte ptr [personQuotaFlagAddr], 0
      0x8Du, 0x4Eu, 0x08u,
      0xB8u, 0xE0u, 0x54u, 0x4Cu, 0x00u,       // mov eax, 0x004C54E0 (PE2 CPersonQuota::Update)
      0xFFu, 0xD0u,
      0x8Bu, 0xCEu,
      0x68u, 0xF0u, 0x07u, 0x4Bu, 0x00u,       // push 0x004B07F0 (PE2 PersonMove::CollectCandidates)
      0xC3u
    };
    writeLe32(codeGetPersonQuotaPe2 + 0x02, personQuotaFlagAddr);
    writeLe32(codeGetPersonQuotaPe2 + 0x51, personQuotaFlagAddr);
    writePatch((LPVOID)getPersonQuotaAddr, codeGetPersonQuotaPe2, sizeof(codeGetPersonQuotaPe2));
    writeRelCall(0x4B09EAu, getPersonQuotaAddr);

    BYTE codeFilterPersonMovePe2[68] = {
      0x56u, 0x57u,
      0x8Bu, 0x7Cu, 0x24u, 0x0Cu,              // mov edi, [esp+0x0C]
      0x8Du, 0x47u, 0xF8u,                     // lea eax, [edi-8]
      0xBAu, 0xC0u, 0x52u, 0x46u, 0x00u,       // mov edx, 0x004652C0 (PE2 GetEnabledPerson)
      0xFFu, 0xD2u,
      0x85u, 0xC0u, 0x74u, 0x2Du,              // test eax, eax; jz fail
      0x8Bu, 0xF0u,                            // mov esi, eax
      0x83u, 0xBEu, 0x84u, 0x00u, 0x00u, 0x00u, 0x03u, // cmp dword ptr [esi+0x84], 3
      0x76u, 0x04u,                            // jbe active_ok
      0x33u, 0xC0u, 0xEBu, 0x1Eu,              // xor eax, eax; jmp fail
      // active_ok (+0x23):
      0x0Fu, 0xB6u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x26] movzx eax, byte ptr [personQuotaFlagAddr]
      0xF7u, 0xD8u, 0x1Bu, 0xC0u, 0x83u, 0xE0u, 0x04u,
      0x8Bu, 0xCEu, 0x8Bu, 0x16u,
      0xFFu, 0x54u, 0x10u, 0x30u,              // call dword ptr [eax+edx+0x30]
      0x2Bu, 0x47u, 0x0Cu,
      0xF7u, 0xD8u, 0x1Bu, 0xC0u, 0x40u,
      // fail (+0x41):
      0x5Fu, 0x5Eu, 0xC3u
    };
    writeLe32(codeFilterPersonMovePe2 + 0x26, personQuotaFlagAddr);
    writePatch((LPVOID)filterPersonMoveAddr, codeFilterPersonMovePe2, sizeof(codeFilterPersonMovePe2));
    writePatch((LPVOID)0x4B060Cu, &filterPersonMoveAddr, sizeof(filterPersonMoveAddr));

    BYTE codeSelectBuildingPredPe2[24] = {
      0x5Au,                                   // pop edx
      0x80u, 0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x03] cmp byte ptr [personQuotaFlagAddr], 0
      0x74u, 0x07u,                            // je force_mode
      0x68u, 0x00u, 0x1Au, 0x47u, 0x00u,       // push 0x00471A00 (PE2 legion building pred, excludes obstacles)
      0xFFu, 0xE2u,                            // jmp edx
      // force_mode:
      0x68u, 0x40u, 0x19u, 0x47u, 0x00u,       // push 0x00471940 (PE2 force building pred, excludes obstacles)
      0xFFu, 0xE2u                             // jmp edx
    };
    writeLe32(codeSelectBuildingPredPe2 + 0x03, personQuotaFlagAddr);
    writePatch((LPVOID)selectBuildingPredAddr, codeSelectBuildingPredPe2, sizeof(codeSelectBuildingPredPe2));
    writeRelCall(0x4B062Cu, selectBuildingPredAddr);
    writeRelCall(0x4B0881u, selectBuildingPredAddr);

    BYTE codeSelectSoldierSumPe2[21] = {
      0x80u, 0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x02] cmp byte ptr [personQuotaFlagAddr], 0
      0x74u, 0x06u,                            // je force_sum
      0x68u, 0xB0u, 0x0Au, 0x44u, 0x00u,       // push 0x00440AB0 (PE2 Legion::GetUnitSoldierSum)
      0xC3u,
      // force_sum:
      0x68u, 0x00u, 0x0Au, 0x44u, 0x00u,       // push 0x00440A00 (PE2 Force::GetUnitSoldierSum)
      0xC3u
    };
    writeLe32(codeSelectSoldierSumPe2 + 0x02, personQuotaFlagAddr);
    writePatch((LPVOID)selectSoldierSumAddr, codeSelectSoldierSumPe2, sizeof(codeSelectSoldierSumPe2));
    writeRelCall(0x4B064Au, selectSoldierSumAddr);

    // 4. Pure inline Core AI fixes (§1, §2, §8)
    static constexpr BYTE kCounselorIntPriorityPe2[10] = {
      0x0Fu, 0xB6u, 0xC0u, 0xC1u, 0xE6u, 0x08u, 0x09u, 0xF0u, 0x5Eu, 0xC3u
    };
    writePatch((LPVOID)0x4B7200u, kCounselorIntPriorityPe2, sizeof(kCounselorIntPriorityPe2));

    static constexpr BYTE kMeleeShipReplacedPortPe2[2] = { 0x8Bu, 0xC3u };
    writePatch((LPVOID)0x46760Cu, kMeleeShipReplacedPortPe2, sizeof(kMeleeShipReplacedPortPe2));

    static constexpr BYTE kDiplomacyRankPreservePe2[2] = { 0xEBu, 0x08u };
    writePatch((LPVOID)0x4C5DA2u, kDiplomacyRankPreservePe2, sizeof(kDiplomacyRankPreservePe2));

    // 5. §9 Monarch Compatibility Penalty on Gift & Surrender
    static constexpr BYTE codeMonarchCompatPenaltyPe2[55] = {
      0x8Bu, 0x92u, 0xBCu, 0x00u, 0x00u, 0x00u,
      0x8Bu, 0x89u, 0xBCu, 0x00u, 0x00u, 0x00u,
      0x8Bu, 0x52u, 0x6Cu,
      0x8Bu, 0x49u, 0x6Cu,
      0x2Bu, 0xCAu, 0x79u, 0x02u, 0xF7u, 0xD9u,
      0xB8u, 0x4Bu, 0x00u, 0x00u, 0x00u,
      0x3Bu, 0xC8u, 0x7Eu, 0x05u, 0xF7u, 0xD9u, 0x8Du, 0x0Cu, 0x41u,
      0xB8u, 0x67u, 0x66u, 0x66u, 0x66u,
      0xF7u, 0xE9u, 0xD1u, 0xFAu, 0x8Bu, 0xC2u, 0xC1u, 0xE8u, 0x1Fu, 0x03u, 0xC2u, 0xC3u
    };
    writePatch((LPVOID)monarchCompatAddr, codeMonarchCompatPenaltyPe2, sizeof(codeMonarchCompatPenaltyPe2));

    BYTE codeGiftDiplomacyPe2[30] = {
      0x8Bu, 0xE9u,
      0x8Bu, 0x5Cu, 0x24u, 0x04u,
      0x8Bu, 0xD3u,
      0xE8u, 0x00u, 0x00u, 0x00u, 0x00u,       // [+0x09] call monarchCompatAddr (rel32)
      0x8Bu, 0xF8u, 0x53u, 0x8Bu, 0xCDu,
      0xB8u, 0x00u, 0x30u, 0x44u, 0x00u,       // mov eax, 0x00443000 (PE2 Force::GetDiplomacy)
      0xFFu, 0xD0u, 0x2Bu, 0xC7u,
      0xC2u, 0x04u, 0x00u
    };
    writeLe32(codeGiftDiplomacyPe2 + 0x09, monarchCompatAddr - (giftDiplomacyAddr + 0x0Du));
    writePatch((LPVOID)giftDiplomacyAddr, codeGiftDiplomacyPe2, sizeof(codeGiftDiplomacyPe2));
    writeRelCall(0x49F6B6u, giftDiplomacyAddr);

    const BYTE giftMinMinus15 = 0xF1u;
    writePatch((LPVOID)0x49F72Bu, &giftMinMinus15, 1u);

    BYTE codeSurrenderCompatPe2[62] = {
      0x8Bu, 0xD6u,                            // mov edx, esi
      0x8Bu, 0xCFu,                            // mov ecx, edi
      0xE8u, 0x00u, 0x00u, 0x00u, 0x00u,       // [+0x05] call monarchCompatAddr (rel32)
      0x8Bu, 0xF8u,                            // mov edi, eax
      0xB8u, 0x20u, 0x4Eu, 0x00u, 0x00u,       // mov eax, 20000
      0x3Bu, 0xE8u, 0x7Du, 0x02u, 0x8Bu, 0xE8u,// cmp ebp, eax; jge +2; mov ebp, eax
      0x8Bu, 0xC3u, 0x33u, 0xD2u, 0xF7u, 0xFDu,// mov eax, ebx; xor edx, edx; idiv ebp
      0x83u, 0xF8u, 0x03u, 0x7Cu, 0x17u,       // cmp eax, 3; jl fail_surrender
      0x2Bu, 0xC7u,                            // sub eax, edi
      0x8Bu, 0x3Du, 0x30u, 0xF3u, 0x60u, 0x00u,// mov edi, dword ptr [0x0060F330]
      0x83u, 0xECu, 0x08u,                     // sub esp, 8
      0x8Bu, 0x54u, 0x24u, 0x1Cu,              // mov edx, dword ptr [esp+0x1C]
      0x8Bu, 0xD8u,                            // mov ebx, eax
      0x68u, 0x14u, 0x79u, 0x49u, 0x00u,       // push 0x00497914
      0xC3u,
      // fail_surrender (+0x38):
      0x68u, 0xD9u, 0x78u, 0x49u, 0x00u,       // push 0x004978D9
      0xC3u
    };
    writeLe32(codeSurrenderCompatPe2 + 0x05, monarchCompatAddr - (surrenderCompatAddr + 0x09u));
    writePatch((LPVOID)surrenderCompatAddr, codeSurrenderCompatPe2, sizeof(codeSurrenderCompatPe2));
    writeRelJmpNop6(0x4978BCu, surrenderCompatAddr);

    // 6. §25 Personality Attack Strength + <4 AI Force Strategic Grouping
    static constexpr BYTE codePersonalityAttackPe2[53] = {
      0x50u, 0xF7u, 0xD8u, 0x1Bu, 0xC0u,
      0x83u, 0xE0u, 0x19u,                     // [+0x07] and eax, 0x19 (dynamic: 25 or 10)
      0x83u, 0xC0u, 0x73u,
      0x8Bu, 0x4Bu, 0x38u,                     // mov ecx, dword ptr [ebx+0x38] (PE2 planner = ebx)
      0x8Bu, 0x89u, 0xBCu, 0x00u, 0x00u, 0x00u,
      0x8Bu, 0x51u, 0x78u,
      0x6Bu, 0xD2u, 0x0Au, 0x03u, 0xC2u, 0x0Fu, 0xAFu, 0xF0u,
      0x58u, 0x85u, 0xC0u,
      0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u,
      0x74u, 0x06u,
      0x68u, 0xE3u, 0xD0u, 0x4Bu, 0x00u,       // push 0x004BD0E3 (PE2 strategic group)
      0xC3u,
      0x68u, 0x2Eu, 0xD1u, 0x4Bu, 0x00u,       // push 0x004BD12E (PE2 normal group)
      0xC3u
    };
    writePatch((LPVOID)personalityAttackAddr, codePersonalityAttackPe2, sizeof(codePersonalityAttackPe2));
    writeRelJmp(0x4BD11Cu, personalityAttackAddr);

    BYTE codeStrategyGroupPe2[58] = {
      0xB0u, 0x19u,
      0x83u, 0xF9u, 0x04u, 0x7Du, 0x2Du,
      0x8Bu, 0x4Cu, 0x24u, 0x24u,              // mov ecx, [esp+0x24] (PE2 barbarian list head)
      0x85u, 0xC9u, 0x74u, 0x0Bu,
      0x8Bu, 0x41u, 0x08u, 0x80u, 0x48u, 0x0Cu, 0x80u,
      0x8Bu, 0x09u, 0xEBu, 0xF1u,
      0x8Bu, 0x8Cu, 0x24u, 0xA8u, 0x00u, 0x00u, 0x00u, // mov ecx, [esp+0xA8] (PE2 NPC main list head)
      0x85u, 0xC9u, 0x74u, 0x0Bu,
      0x8Bu, 0x41u, 0x08u, 0x80u, 0x48u, 0x0Cu, 0x80u,
      0x8Bu, 0x09u, 0xEBu, 0xF1u,
      0xB0u, 0x0Au, 0x3Cu, 0x60u,
      0xA2u, 0x00u, 0x00u, 0x00u, 0x00u,       // [+0x35] mov [personalityAttackAddr + 0x07], al
      0xC3u
    };
    writeLe32(codeStrategyGroupPe2 + 0x35, personalityAttackAddr + 0x07u);
    writePatch((LPVOID)strategyGroupAddr, codeStrategyGroupPe2, sizeof(codeStrategyGroupPe2));
    writeRelCall(0x4C5E00u, strategyGroupAddr);
  }
  }
}

void Runtime2026::applyParameterPatches()
{
  const auto state = reinterpret_cast<std::uintptr_t>(state_.data());
  DWORD patchValue = 0;

  // 1. Slash / death coefficient
  patchValue = *(_DWORD *)(state + san9::injection2026::OldSlashDeadCoef) + 4 * *(_DWORD *)(state + san9::injection2026::SlashDeadCoef);
  writePatch(*(LPVOID *)(state + san9::injection2026::SlashDeadCoefAddr), &patchValue, 1u);

  // 2. Anti-player league probability and duration
  patchValue = 4 - (*(_DWORD *)(state + san9::injection2026::AntiPlayerLeagueCoef) >> 2);
  writePatch(*(LPVOID *)(state + san9::injection2026::CheckLeagueProbabilityAddr), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + san9::injection2026::LeagueTimeAddr), stateBytes(san9::injection2026::LeagueTime, 1u), 1u);

  // 3. Female officer coefficient
  writePatch(*(LPVOID *)(state + san9::injection2026::SexCoefAddr), stateBytes(san9::injection2026::SexCoef, 1u), 1u);

  // 4a. Immortal / Natural death (武将长生不老, control 1017)
  if ( *(_DWORD *)(state + san9::injection2026::AllPersonLiveEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::AllPersonLive);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldAllPersonLive);
  writePatch(*(LPVOID *)(state + san9::injection2026::AllPersonLiveAddr), &patchValue, 1u);

  // 4b. High ability generals can die in battle (高能武将可阵亡, control 1018)
  if ( *(_DWORD *)(state + san9::injection2026::AllPersonDeadEnabled) != 0 )
    patchValue = *(_DWORD *)(state + 6608); // 121
  else
    patchValue = *(_DWORD *)(state + 6612); // 80
  writePatch(*(LPVOID *)(state + 6596), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + 6600), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + 6604), &patchValue, 1u);

  // 4c. Troop commanders can die in battle (部队大将可阵亡, control 1019)
  if ( *(_DWORD *)(state + san9::injection2026::GeneralDeadEnabled) != 0 )
    patchValue = *(_DWORD *)(state + 6628); // 0
  else
    patchValue = *(_DWORD *)(state + 6632); // 4
  writePatch(*(LPVOID *)(state + 6616), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + 6620), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + 6624), &patchValue, 1u);

  // 5. Wounded soldiers (Troops & Buildings)
  if ( *(_DWORD *)(state + san9::injection2026::SubWoundSoldierEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::TroopWound);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldTroopWound);
  writePatch(*(LPVOID *)(state + san9::injection2026::TroopWoundAddr), &patchValue, 1u);
  if ( *(_DWORD *)(state + san9::injection2026::SubWoundSoldierEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::BuildingWound);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldBuildingWound);
  writePatch(*(LPVOID *)(state + san9::injection2026::BuildingWoundAddr), &patchValue, 1u);

  // 6. Disable NPC Plot Force
  if ( *(_DWORD *)(state + san9::injection2026::DisableNpcPlotForceEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::DisableNpcPlotForce);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldDisableNpcPlotForce);
  writePatch(*(LPVOID *)(state + san9::injection2026::DisableNpcPlotForceAddr), &patchValue, 1u);

  // 7. Fire & Burn Food effects
  if ( *(_DWORD *)(state + san9::injection2026::BurnFoodEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::BurnFoodProbability);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldBurnFoodProbability);
  writePatch(*(LPVOID *)(state + san9::injection2026::BurnFoodProbabilityAddr), &patchValue, 1u);
  if ( *(_DWORD *)(state + san9::injection2026::BurnFoodEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::BurnFoodEffect);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldBurnFoodEffect);
  writePatch(*(LPVOID *)(state + san9::injection2026::BurnFoodEffectAddr), &patchValue, 1u);
  if ( *(_DWORD *)(state + san9::injection2026::BurnFoodEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::BurnBuildingEffect);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldBurnBuildingEffect);
  writePatch(*(LPVOID *)(state + san9::injection2026::BurnBuildingEffectAddr), &patchValue, 1u);

  // 8. Double Building Defense
  if ( *(_DWORD *)(state + san9::injection2026::DoubleBuildingDefenseEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::BuildingDefenseCoef);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldBuildingDefenseCoef);
  writePatch(*(LPVOID *)(state + san9::injection2026::BuildingDefenseCoefAddr), &patchValue, 1u);

  // 9. Hua Tuo Event
  if ( *(_DWORD *)(state + san9::injection2026::DisableSearchEventEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::EventMeetHuaTuo);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldEventMeetHuaTuo);
  writePatch(*(LPVOID *)(state + san9::injection2026::EventMeetHuaTuoAddr), &patchValue, 1u);

  // 10. Search Max Ability & Basic 4 Abilities Breakthrough
  if ( *(_DWORD *)(state + san9::injection2026::SearchMaxAbilityEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::MaxBasicAbility);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldMaxBasicAbility);
  writePatch(*(LPVOID *)(state + san9::injection2026::MaxSearchAbilityAddr), &patchValue, 1u);
  writePatch((LPVOID)0x44F96B, &patchValue, 1u);
  writePatch((LPVOID)0x44F986, &patchValue, 1u);
  writePatch((LPVOID)0x44F9A1, &patchValue, 1u);
  writePatch((LPVOID)0x44F9BC, &patchValue, 1u);

  // 11. Formation block count & Goose/Jixing (箕形) killer linkage bonus (PE2 0x0050AED9, 6B reversible)
  if ( *(_DWORD *)(state + san9::injection2026::GooseKillerLinkageEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::BlockArrayNum);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldBlockArrayNum);
  writePatch(*(LPVOID *)(state + san9::injection2026::BlockArrayNumAddr), &patchValue, 1u);
  {
    static constexpr BYTE kGooseKillerLinkageOn[6]  = { 0x6Au, 0x02u, 0x5Fu, 0x6Au, 0x05u, 0x90u };
    static constexpr BYTE kGooseKillerLinkageOff[6] = { 0xBFu, 0x02u, 0x00u, 0x00u, 0x00u, 0x57u };
    const BYTE* linkagePatch = (*(_DWORD *)(state + san9::injection2026::GooseKillerLinkageEnabled) != 0)
        ? kGooseKillerLinkageOn
        : kGooseKillerLinkageOff;
    writePatch((LPVOID)0x50AED9u, linkagePatch, sizeof(kGooseKillerLinkageOn));
  }

  // 12. NPC Search Treasure
  if ( *(_DWORD *)(state + san9::injection2026::NpcSearchTreasureEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::NpcSearchTreasure);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldNpcSearchTreasure);
  writePatch(*(LPVOID *)(state + san9::injection2026::NpcSearchTreasureAddr), &patchValue, 1u);
  if ( *(_DWORD *)(state + san9::injection2026::NpcSearchTreasureEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::NpcDisplayTreasure);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldNpcDisplayTreasure);
  writePatch(*(LPVOID *)(state + san9::injection2026::NpcDisplayTreasureAddr), &patchValue, 1u);

  // 13. Disable execute/kill person
  if ( *(_DWORD *)(state + san9::injection2026::DisableKillPersonEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::KillPersonProp);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldKillPersonProp);
  writePatch(*(LPVOID *)(state + san9::injection2026::KillPersonPropAddr), &patchValue, 1u);

  // 14. Kill General gains Proficiency
  if ( *(_DWORD *)(state + san9::injection2026::KillAddProficiencyEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::BattleExperienceCode);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::BattleExperienceOldCode);
  writePatch(*(LPVOID *)(state + san9::injection2026::BattleExperienceAddr), &patchValue, 1u);
  if ( *(_DWORD *)(state + san9::injection2026::KillAddProficiencyEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::WaterExperienceCode);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::WaterExperienceOldCode);
  writePatch(*(LPVOID *)(state + san9::injection2026::WaterExperienceAddr), &patchValue, 1u);

  // 15. Disable Move General
  if ( *(_DWORD *)(state + san9::injection2026::DisableMovePersonEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::EnableGoMenu);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldEnableGoMenu);
  writePatch(*(LPVOID *)(state + san9::injection2026::EnableGoMenuAddr), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + san9::injection2026::EnableComeMenuAddr), &patchValue, 1u);

  // 16. Hide exchange dialog
  if ( *(_DWORD *)(state + san9::injection2026::NotDisplayExchangeEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::NotDisplayExchange);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldNotDisplayExchange);
  writePatch(*(LPVOID *)(state + san9::injection2026::NotDisplayExchangeAddr1), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + san9::injection2026::NotDisplayExchangeAddr2), &patchValue, 1u);

  // 17. War Fog (disable burn/attack explorer + general position mask + full visibility caves)
  if ( *(_DWORD *)(state + san9::injection2026::WarFogEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::DisableBurnExplorer);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldDisableBurnExplorer);
  writePatch(*(LPVOID *)(state + san9::injection2026::DisableBurnExplorerAddr), &patchValue, 4u);
  if ( *(_DWORD *)(state + san9::injection2026::WarFogEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::DisableAttackExplorer);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldDisableAttackExplorer);
  writePatch(*(LPVOID *)(state + san9::injection2026::DisableAttackExplorerAddr), &patchValue, 1u);
  if ( *(_DWORD *)(state + san9::injection2026::WarFogEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::MaskPersonWhere);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldMaskPersonWhere);
  writePatch(*(LPVOID *)(state + san9::injection2026::MaskPersonWhereAddr), &patchValue, 1u);
  // Phase 2B: Full War Fog visibility system.
  {
  // Phase 2B: Full War Fog Visibility System (PE2 San9WPK.exe, allocBase + 0x9100..0x98FF).
  if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
  {

    const auto writeLe32 = [](BYTE *dst, DWORD value)
    {
      std::memcpy(dst, &value, sizeof(value));
    };
    const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      const BYTE callPatch[5] = {
        0xE8u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu)
      };
      writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
    };
    const auto writeRelCallNop = [&](DWORD patchAddress, DWORD targetAddress, SIZE_T totalSize)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      BYTE patch[8] = {
        0xE8u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu),
        0x90u, 0x90u, 0x90u
      };
      writePatch((LPVOID)patchAddress, patch, totalSize);
    };

    const bool enabled = field<DWORD>(san9::injection2026::WarFogEnabled) != 0;

    // Data block at allocBase + 0x9100 (16B):
    // +0x00 TroopViewRange, +0x01 BuildingViewRange, +0x02 CityViewRange,
    // +0x03 SoldierDisplayError & 0x7F, +0x04 CounselorReportCoef,
    // +0x08 savedTroopDisplayObj (initialized once to 0xFFFFFFFF if still 0).
    const DWORD warFogDataAddr = allocBase + 0x9100u;
    const DWORD savedTroopObjAddr = warFogDataAddr + 8u;
    const BYTE paramsBytes[5] = {
      static_cast<BYTE>(field<DWORD>(san9::injection2026::TroopViewRange) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::BuildingViewRange) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::CityViewRange) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::SoldierDisplayError) & 0x7Fu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::CounselorReportCoef) & 0xFFu)
    };
    writePatch((LPVOID)warFogDataAddr, paramsBytes, sizeof(paramsBytes));
    DWORD currentSavedObj = 0;
    readMemory(field<HANDLE>(san9::layout2026::ProcessHandle), savedTroopObjAddr, &currentSavedObj, sizeof(currentSavedObj), nullptr);
    if (currentSavedObj == 0) {
      const DWORD initSentinel = 0xFFFFFFFFu;
      writePatch((LPVOID)savedTroopObjAddr, &initSentinel, sizeof(initSentinel));
    }

    // Cave addresses (allocBase + 0x9110..0x98EF, strictly inside 11-page allocation):
    const DWORD getPlayerForceAddr           = allocBase + 0x9110u; // 27B
    const DWORD comparePersonNameAddr        = allocBase + 0x9130u; // 53B
    const DWORD getDistanceAddr              = allocBase + 0x9170u; // 56B
    const DWORD getInfoDistanceAddr          = allocBase + 0x91B0u; // 108B
    const DWORD checkPlayerViewRangeAddr     = allocBase + 0x9220u; // 155B
    const DWORD testPlayerViewRangeAddr      = allocBase + 0x92C0u; // 117B
    const DWORD getBuildingViewStateAddr     = allocBase + 0x9340u; // 28B
    const DWORD getTroopViewStateAddr        = allocBase + 0x9360u; // 27B
    const DWORD displayTroopConditionAddr    = allocBase + 0x9380u; // 86B
    const DWORD displayBuildingConditionAddr = allocBase + 0x9420u; // 184B
    const DWORD troopAtSmallMapAddr          = allocBase + 0x9540u; // 22B
    const DWORD personSmallDialogAddr        = allocBase + 0x9580u; // 16B
    const DWORD journeyGoalTroopAddr         = allocBase + 0x95E0u; // 29B
    const DWORD falseGoalTroopAddr           = allocBase + 0x9630u; // 26B
    const DWORD hideDutyPersonNumAddr        = allocBase + 0x9680u; // 62B
    const DWORD hideInfoMenuAddr             = allocBase + 0x96C0u; // 45B
    const DWORD damageNumberDownAddr         = allocBase + 0x9710u; // 26B
    const DWORD hideDownStoneAddr            = allocBase + 0x9760u; // 26B
    const DWORD hideSpecialStateAddr         = allocBase + 0x97B0u; // 23B
    const DWORD hideCityMoraleAddr           = allocBase + 0x9800u; // 26B
    const DWORD hideCityIncomeAddr           = allocBase + 0x9840u; // 25B
    const DWORD counselorReportPropAddr      = allocBase + 0x9880u; // 96B
    const DWORD saveTroopObjCaveAddr         = allocBase + 0x98E0u; // 19B

    // 1. codeGetPlayerForcePe2 (27B): scans PE2 ForceArray 0x01263C78 (50 * 0xD4, [eax+0x34] & 1).
    BYTE codeGetPlayerForcePe2[27] = {
      enabled ? static_cast<BYTE>(0x33u) : static_cast<BYTE>(0xEBu),
      enabled ? static_cast<BYTE>(0xD2u) : static_cast<BYTE>(0x16u), // xor edx, edx (ON) / jmp +0x16 -> xor eax, eax (OFF)
      0xB8u, 0x78u, 0x3Cu, 0x26u, 0x01u,    // mov eax, 0x01263C78 (PE2 ForceArray)
      0xF6u, 0x40u, 0x34u, 0x01u,           // test byte ptr [eax+0x34], 1
      0x75u, 0x0Du,                         // jne end
      0x05u, 0xD4u, 0x00u, 0x00u, 0x00u,    // add eax, 0xD4
      0x42u,                                // inc edx
      0x80u, 0xFAu, 0x32u,                  // cmp dl, 50
      0x7Cu, 0xEFu,                         // jl loop_force
      0x33u, 0xC0u,                         // xor eax, eax
      0xC3u                                 // ret
    };
    writePatch((LPVOID)getPlayerForceAddr, codeGetPlayerForcePe2, sizeof(codeGetPlayerForcePe2));

    // 2. codeComparePersonNamePe2 (53B)
    static constexpr BYTE codeComparePersonNamePe2[53] = {
      0x56u, 0x53u, 0x33u, 0xDBu, 0x8Bu, 0x74u, 0x24u, 0x0Cu,
      0x8Au, 0x06u, 0x8Au, 0x11u, 0x80u, 0xFAu, 0x00u, 0x75u, 0x09u,
      0x80u, 0xFBu, 0x05u, 0x7Du, 0x04u, 0x41u, 0x43u, 0xEBu, 0xF0u,
      0x3Au, 0xC2u, 0x75u, 0x10u, 0x3Cu, 0x00u, 0x74u, 0x08u,
      0x46u, 0x41u, 0x43u, 0x80u, 0xFBu, 0x09u, 0x7Cu, 0xDEu,
      0x33u, 0xC0u, 0xEBu, 0x02u, 0xB0u, 0x01u,
      0x5Bu, 0x5Eu, 0xC2u, 0x04u, 0x00u
    };
    writePatch((LPVOID)comparePersonNameAddr, codeComparePersonNamePe2, sizeof(codeComparePersonNamePe2));

    // 3. codeGetDistancePe2 (56B): uses PE2 SanCalc.dll!sqr IAT [0x0060F31C].
    static constexpr BYTE codeGetDistancePe2[56] = {
      0x8Bu, 0x54u, 0x24u, 0x04u, 0x8Bu, 0x42u, 0x10u, 0x03u, 0x42u, 0x18u,
      0x2Bu, 0x41u, 0x10u, 0x2Bu, 0x41u, 0x18u, 0xD1u, 0xF8u, 0x0Fu, 0xAFu, 0xC0u, 0x50u,
      0x8Bu, 0x42u, 0x14u, 0x03u, 0x42u, 0x1Cu, 0x2Bu, 0x41u, 0x14u, 0x2Bu, 0x41u, 0x1Cu,
      0xD1u, 0xF8u, 0x0Fu, 0xAFu, 0xC0u, 0x5Au, 0x03u, 0xC2u, 0x50u,
      0xFFu, 0x15u, 0x1Cu, 0xF3u, 0x60u, 0x00u, // call dword ptr [0x0060F31C]
      0x83u, 0xC4u, 0x04u, 0xC2u, 0x04u, 0x00u, 0x90u
    };
    writePatch((LPVOID)getDistanceAddr, codeGetDistancePe2, 55u);

    // 4. codeGetInfoDistancePe2 (108B): uses PE2 SanCalc.dll!sqr IAT [0x0060F31C].
    static constexpr BYTE codeGetInfoDistancePe2[108] = {
      0x56u, 0x57u, 0x8Bu, 0x31u, 0x81u, 0xEEu, 0x00u, 0x19u, 0x00u, 0x00u,
      0x6Bu, 0xF6u, 0x0Au, 0xC1u, 0xFEu, 0x06u, 0x8Bu, 0x79u, 0x04u, 0x6Bu, 0xFFu, 0x0Au,
      0xC1u, 0xEFu, 0x05u, 0x4Fu, 0x8Bu, 0xC6u, 0x03u, 0xC7u, 0xD1u, 0xE8u, 0x2Bu, 0xFEu,
      0xD1u, 0xEFu, 0x8Bu, 0xF0u, 0x8Bu, 0x4Cu, 0x24u, 0x0Cu, 0x8Bu, 0x11u,
      0x81u, 0xEAu, 0x00u, 0x19u, 0x00u, 0x00u, 0x6Bu, 0xD2u, 0x0Au, 0xC1u, 0xFAu, 0x06u,
      0x8Bu, 0x49u, 0x04u, 0x6Bu, 0xC9u, 0x0Au, 0xC1u, 0xE9u, 0x05u, 0x49u, 0x8Bu, 0xC2u,
      0x03u, 0xC1u, 0xD1u, 0xE8u, 0x2Bu, 0xCAu, 0xD1u, 0xE9u, 0x2Bu, 0xC6u, 0x0Fu, 0xAFu, 0xC0u,
      0x2Bu, 0xCFu, 0x0Fu, 0xAFu, 0xC9u, 0x03u, 0xC1u, 0x3Du, 0x00u, 0x64u, 0x00u, 0x00u,
      0x7Fu, 0x08u, 0x50u,
      0xFFu, 0x15u, 0x1Cu, 0xF3u, 0x60u, 0x00u, // call dword ptr [0x0060F31C]
      0x5Au, 0x5Fu, 0x5Eu, 0xC2u, 0x04u, 0x00u
    };
    writePatch((LPVOID)getInfoDistanceAddr, codeGetInfoDistancePe2, sizeof(codeGetInfoDistancePe2));

    // 5. codeCheckPlayerViewRangePe2 (155B): calls getPlayerForce, GetTroopByIndex 0x00478820, getDistance.
    BYTE codeCheckPlayerViewRangePe2[155] = {
      0x56u, 0x8Bu, 0xF1u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x04] mov eax, getPlayerForceAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x04u,
      0xB0u, 0x01u, 0x5Eu, 0xC3u,
      0x8Bu, 0x4Eu, 0x74u, 0x85u, 0xC9u, 0x75u, 0x04u,
      0x33u, 0xC0u, 0x5Eu, 0xC3u,
      0x39u, 0x81u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x74u, 0xE9u,
      0x83u, 0x7Eu, 0x48u, 0x00u, 0x7Fu, 0xEEu,
      0x57u, 0x55u, 0x53u, 0x33u, 0xFFu, 0x8Bu, 0xE8u,
      0xF6u, 0x46u, 0x20u, 0x01u, 0x74u, 0x03u, 0x8Bu, 0x76u, 0x64u,
      0x57u,
      0xB8u, 0xE0u, 0x92u, 0x47u, 0x00u,    // mov eax, 0x004792E0 (PE2 GetObjByUnifiedIndex 0..0x44B)
      0xFFu, 0xD0u,
      0x8Bu, 0x48u, 0x74u, 0x85u, 0xC9u, 0x74u, 0x3Du,
      0x39u, 0xA9u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x75u, 0x35u,
      0x33u, 0xDBu, 0xB7u, 0x04u,
      0xBAu, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x57] mov edx, warFogDataAddr
      0x8Bu, 0xC8u, 0x81u, 0xFFu, 0xFAu, 0x00u, 0x00u, 0x00u, 0x7Du, 0x0Eu,
      0x8Bu, 0x48u, 0x64u, 0xB7u, 0x04u, 0x42u,
      0x83u, 0xFFu, 0x32u, 0x7Du, 0x03u, 0xB7u, 0x04u, 0x42u,
      0x39u, 0x58u, 0x30u, 0x7Cu, 0x0Fu,
      0x0Fu, 0xB6u, 0x1Au, 0x56u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x7D] mov eax, getDistanceAddr
      0xFFu, 0xD0u, 0x3Bu, 0xC3u, 0x7Eu, 0x0Du,
      0x47u, 0x81u, 0xFFu, 0x4Cu, 0x04u, 0x00u, 0x00u, 0x7Cu, 0xABu,
      0x33u, 0xC0u, 0xEBu, 0x02u, 0xB0u, 0x01u,
      0x5Bu, 0x5Du, 0x5Fu, 0x5Eu, 0xC3u
    };
    writeLe32(codeCheckPlayerViewRangePe2 + 0x04, getPlayerForceAddr);
    writeLe32(codeCheckPlayerViewRangePe2 + 0x57, warFogDataAddr);
    writeLe32(codeCheckPlayerViewRangePe2 + 0x7D, getDistanceAddr);
    writePatch((LPVOID)checkPlayerViewRangeAddr, codeCheckPlayerViewRangePe2, sizeof(codeCheckPlayerViewRangePe2));

    // 6. codeTestPlayerViewRangePe2 (117B): scans PE2 DisplayInfoArray 0x01555EA4 (250*0x80) & 0x0155DBA4 (850*0x90).
    BYTE codeTestPlayerViewRangePe2[117] = {
      0x57u, 0x55u,
      0xBFu, 0xA4u, 0x5Eu, 0x55u, 0x01u,    // mov edi, 0x01555EA4 (PE2 DisplayInfoArray)
      0x33u, 0xEDu,
      0x8Du, 0x47u, 0x38u, 0x50u, 0x8Bu, 0xCBu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x10] mov eax, comparePersonNameAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x36u,
      0xB4u, 0x04u,
      0xB9u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x1D] mov ecx, warFogDataAddr
      0x81u, 0xFDu, 0xFAu, 0x00u, 0x00u, 0x00u, 0x7Du, 0x0Bu,
      0xB4u, 0x04u, 0x41u, 0x83u, 0xFDu, 0x32u, 0x7Du, 0x03u, 0xB4u, 0x04u, 0x41u,
      0x39u, 0x47u, 0x10u, 0x7Cu, 0x17u,
      0x51u, 0x8Du, 0x47u, 0x08u, 0x50u, 0x8Du, 0x4Eu, 0x04u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x42] mov eax, getInfoDistanceAddr
      0xFFu, 0xD0u, 0x59u, 0x0Fu, 0xB6u, 0x11u, 0x3Bu, 0xC2u, 0x7Eu, 0x1Eu,
      0x81u, 0xC7u, 0x80u, 0x00u, 0x00u, 0x00u,
      0x81u, 0xFDu, 0xFAu, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x03u, 0x83u, 0xC7u, 0x10u,
      0x45u, 0x81u, 0xFDu, 0x4Cu, 0x04u, 0x00u, 0x00u, 0x7Cu, 0x9Fu,
      0x33u, 0xC0u, 0xEBu, 0x04u,
      0x8Bu, 0x47u, 0x04u, 0x40u,
      0x5Du, 0x5Fu, 0xC3u
    };
    writeLe32(codeTestPlayerViewRangePe2 + 0x10, comparePersonNameAddr);
    writeLe32(codeTestPlayerViewRangePe2 + 0x1D, warFogDataAddr);
    writeLe32(codeTestPlayerViewRangePe2 + 0x42, getInfoDistanceAddr);
    writePatch((LPVOID)testPlayerViewRangeAddr, codeTestPlayerViewRangePe2, sizeof(codeTestPlayerViewRangePe2));

    // 7. codeGetBuildingViewStatePe2 (28B): reads PE2 DisplayInfoArray 0x01555EA4.
    static constexpr BYTE codeGetBuildingViewStatePe2[28] = {
      0x8Bu, 0x01u, 0xFFu, 0x50u, 0x0Cu,
      0x69u, 0xC0u, 0x80u, 0x00u, 0x00u, 0x00u,
      0x05u, 0xA4u, 0x5Eu, 0x55u, 0x01u,    // add eax, 0x01555EA4
      0x33u, 0xC9u, 0xF6u, 0x40u, 0x20u, 0x80u,
      0x0Fu, 0x94u, 0xC1u, 0x8Bu, 0xC1u, 0xC3u
    };
    writePatch((LPVOID)getBuildingViewStateAddr, codeGetBuildingViewStatePe2, sizeof(codeGetBuildingViewStatePe2));

    // 8. codeGetTroopViewStatePe2 (27B): reads PE2 TroopDisplayInfoArray 0x0155DBA4.
    static constexpr BYTE codeGetTroopViewStatePe2[27] = {
      0x0Fu, 0xB7u, 0x41u, 0x04u,
      0x69u, 0xC0u, 0x90u, 0x00u, 0x00u, 0x00u,
      0x05u, 0xA4u, 0xDBu, 0x55u, 0x01u,    // add eax, 0x0155DBA4
      0x33u, 0xC9u, 0xF6u, 0x40u, 0x20u, 0x01u,
      0x0Fu, 0x95u, 0xC1u, 0x8Bu, 0xC1u, 0xC3u
    };
    writePatch((LPVOID)getTroopViewStateAddr, codeGetTroopViewStatePe2, sizeof(codeGetTroopViewStatePe2));

    // 9. codeDisplayTroopConditionPe2 (86B): PE2 0x53B9CB inlined `movsx eax, word ptr [esi+0x22]; mov [edi+0x50], eax`
    //    and checks [troop+0x48] > 0 directly (hiding undeployed enemy troops) before testPlayerViewRange.
    BYTE codeDisplayTroopConditionPe2[86] = {
      0x0Fu, 0xBFu, 0x46u, 0x22u,           // movsx eax, word ptr [esi+0x22]
      0x89u, 0x47u, 0x50u,                  // mov [edi+0x50], eax
      0x53u,                                // push ebx
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x09] mov eax, getPlayerForceAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x02u,
      0x5Bu, 0xC3u,                         // end: pop ebx; ret
      0x8Bu, 0x88u, 0xBCu, 0x00u, 0x00u, 0x00u,
      0x8Du, 0x59u, 0x10u, 0x8Du, 0x46u, 0x68u, 0x50u, 0x8Bu, 0xCBu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x25] mov eax, comparePersonNameAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0xE4u, // je end
      0xFFu, 0x36u,                         // push dword ptr [esi]
      0xB8u, 0x60u, 0x64u, 0x45u, 0x00u,    // mov eax, 0x00456460 (PE2 GetTroopById)
      0xFFu, 0xD0u, 0x5Au,                  // call eax; pop edx
      0x85u, 0xC0u, 0x74u, 0x13u,           // test eax, eax; jz hide_troop (null-guard empty/despawning troop)
      0x83u, 0x78u, 0x48u, 0x00u,           // cmp dword ptr [eax+0x48], 0
      0x7Fu, 0x0Du,                         // jg hide_troop
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x44] mov eax, testPlayerViewRangeAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x02u, // je hide_troop
      0x5Bu, 0xC3u,                         // pop ebx; ret
      // hide_troop:
      0x80u, 0x66u, 0x28u, 0xFEu,           // and byte ptr [esi+0x28], 0xFE
      0x5Bu, 0xC3u                          // pop ebx; ret
    };
    writeLe32(codeDisplayTroopConditionPe2 + 0x09, getPlayerForceAddr);
    writeLe32(codeDisplayTroopConditionPe2 + 0x25, comparePersonNameAddr);
    writeLe32(codeDisplayTroopConditionPe2 + 0x44, testPlayerViewRangeAddr);
    writePatch((LPVOID)displayTroopConditionAddr, codeDisplayTroopConditionPe2, sizeof(codeDisplayTroopConditionPe2));

    // 10. codeDisplayBuildingConditionPe2 (184B): PE2 0x53A689.
    BYTE codeDisplayBuildingConditionPe2[184] = {
      0x8Bu, 0xF9u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x03] mov eax, getPlayerForceAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x07u,
      0x8Bu, 0x56u, 0x50u, 0x8Bu, 0x4Eu, 0x54u, 0xC3u,
      0x53u, 0x8Bu, 0x88u, 0xBCu, 0x00u, 0x00u, 0x00u,
      0x8Du, 0x59u, 0x10u, 0x8Du, 0x46u, 0x58u, 0x50u, 0x8Bu, 0xCBu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x25] mov eax, comparePersonNameAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x03u,
      0x5Bu, 0xEBu, 0xDBu,
      0xC6u, 0x46u, 0x54u, 0x00u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x37] mov eax, testPlayerViewRangeAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x3Cu,
      0x33u, 0xC0u, 0x89u, 0x46u, 0x0Cu, 0x89u, 0x46u, 0x74u,
      0x66u, 0x8Bu, 0x46u, 0x16u, 0x66u, 0x89u, 0x46u, 0x14u,
      0x80u, 0x4Eu, 0x34u, 0x88u, 0x80u, 0x66u, 0x34u, 0xFFu,
      0xC6u, 0x46u, 0x50u, 0x01u,
      0xF6u, 0x47u, 0x20u, 0x08u, 0x75u, 0x18u,
      0x80u, 0x77u, 0x20u, 0x08u,
      0x8Bu, 0x0Du, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x69] mov ecx, [savedTroopObjAddr]
      0x85u, 0xC9u, 0x7Eu, 0x0Au,
      0x6Au, 0x01u, 0x57u,
      0xB8u, 0x30u, 0x09u, 0x54u, 0x00u,    // mov eax, 0x00540930 (PE2 TroopDispUpdate)
      0xFFu, 0xD0u, 0xEBu, 0xB2u,
      0x8Bu, 0x16u, 0x42u, 0xF7u, 0xEAu,
      0x0Fu, 0xB6u, 0x15u, 0xDCu, 0x26u, 0x24u, 0x01u, // movzx edx, byte ptr [0x012426DC] (PE2 GameDate)
      0x42u, 0xF7u, 0xEAu, 0x8Bu, 0xD8u,
      0x0Fu, 0xB6u, 0x0Du, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x91] movzx ecx, byte ptr [warFogDataAddr+3]
      0x41u, 0x99u, 0xF7u, 0xF9u, 0x8Bu, 0xC2u,
      0xF7u, 0x6Eu, 0x0Cu, 0x99u, 0xB9u, 0x64u, 0x00u, 0x00u, 0x00u,
      0xF7u, 0xF9u, 0xF6u, 0xC3u, 0x01u, 0x74u, 0x02u, 0xF7u, 0xD8u,
      0x01u, 0x46u, 0x0Cu, 0xF6u, 0x47u, 0x20u, 0x08u, 0x75u, 0xADu, 0xEBu, 0xC3u
    };
    writeLe32(codeDisplayBuildingConditionPe2 + 0x03, getPlayerForceAddr);
    writeLe32(codeDisplayBuildingConditionPe2 + 0x25, comparePersonNameAddr);
    writeLe32(codeDisplayBuildingConditionPe2 + 0x37, testPlayerViewRangeAddr);
    writeLe32(codeDisplayBuildingConditionPe2 + 0x69, savedTroopObjAddr);
    writeLe32(codeDisplayBuildingConditionPe2 + 0x91, warFogDataAddr + 3u);
    writePatch((LPVOID)displayBuildingConditionAddr, codeDisplayBuildingConditionPe2, sizeof(codeDisplayBuildingConditionPe2));

    // 11. codeTroopAtSmallMapPe2 (22B): PE2 0x59F7FF.
    BYTE codeTroopAtSmallMapPe2[22] = {
      0xB8u, 0xE0u, 0x80u, 0x46u, 0x00u,    // mov eax, 0x004680E0 (PE2 TroopSmallMapOrig)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x01u, 0xC3u,
      0x8Bu, 0xCEu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x0F] mov eax, getTroopViewStateAddr
      0xFFu, 0xD0u, 0xC3u
    };
    writeLe32(codeTroopAtSmallMapPe2 + 0x0F, getTroopViewStateAddr);
    writePatch((LPVOID)troopAtSmallMapAddr, codeTroopAtSmallMapPe2, sizeof(codeTroopAtSmallMapPe2));

    // 12. codePersonSmallDialogPe2 (16B): PE2 0x434C1D.
    BYTE codePersonSmallDialogPe2[16] = {
      0x50u, 0x8Bu, 0x4Cu, 0x24u, 0x14u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x06] mov eax, checkPlayerViewRangeAddr
      0xFFu, 0xD0u, 0x8Bu, 0xC8u, 0x58u, 0xC3u
    };
    writeLe32(codePersonSmallDialogPe2 + 0x06, checkPlayerViewRangeAddr);
    writePatch((LPVOID)personSmallDialogAddr, codePersonSmallDialogPe2, sizeof(codePersonSmallDialogPe2));

    // 13. codeJourneyGoalTroopPe2 (29B): PE2 0x475E3E, 0x475F6F.
    BYTE codeJourneyGoalTroopPe2[29] = {
      0xFFu, 0x74u, 0x24u, 0x04u,
      0xB8u, 0xC0u, 0x1Cu, 0x46u, 0x00u,    // mov eax, 0x00461CC0 (PE2 IsSameOrAllied)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x0Bu,
      0x8Bu, 0xCEu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x12] mov eax, getTroopViewStateAddr
      0xFFu, 0xD0u, 0x34u, 0x01u, 0xC2u, 0x04u, 0x00u
    };
    writeLe32(codeJourneyGoalTroopPe2 + 0x12, getTroopViewStateAddr);
    writePatch((LPVOID)journeyGoalTroopAddr, codeJourneyGoalTroopPe2, sizeof(codeJourneyGoalTroopPe2));

    // 14. codeFalseGoalTroopPe2 (26B): PE2 0x47A473, 0x47A5D9.
    BYTE codeFalseGoalTroopPe2[26] = {
      0x56u,
      0xB8u, 0xF0u, 0x3Bu, 0x44u, 0x00u,    // mov eax, 0x00443BF0 (PE2 IsHostile)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x0Bu,
      0x8Bu, 0xCFu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x0F] mov eax, getTroopViewStateAddr
      0xFFu, 0xD0u, 0x34u, 0x01u, 0xC2u, 0x04u, 0x00u
    };
    writeLe32(codeFalseGoalTroopPe2 + 0x0F, getTroopViewStateAddr);
    writePatch((LPVOID)falseGoalTroopAddr, codeFalseGoalTroopPe2, sizeof(codeFalseGoalTroopPe2));

    // 15. codeHideDutyPersonNumPe2 (62B): PE2 0x534A07, 0x535297.
    BYTE codeHideDutyPersonNumPe2[62] = {
      0x51u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x02] mov eax, getPlayerForceAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x59u, 0x74u, 0x2Bu,
      0x51u, 0x50u,
      0xB8u, 0xC0u, 0x69u, 0x43u, 0x00u,    // mov eax, 0x004369C0 (PE2 Building::IsSameForce)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x59u, 0x75u, 0x1Du,
      0x8Bu, 0x01u, 0xFFu, 0x50u, 0x0Cu,
      0x69u, 0xC0u, 0x80u, 0x00u, 0x00u, 0x00u,
      0x05u, 0xA4u, 0x5Eu, 0x55u, 0x01u,    // add eax, 0x01555EA4 (PE2 DisplayInfoArray)
      0x8Bu, 0x40u, 0x7Cu, 0x8Bu, 0x4Cu, 0x24u, 0x04u, 0x89u, 0x41u, 0x0Cu,
      0xC2u, 0x0Cu, 0x00u,
      0x68u, 0xE0u, 0x83u, 0x43u, 0x00u,    // push 0x004383E0 (PE2 GetDutyPersons)
      0xC3u
    };
    writeLe32(codeHideDutyPersonNumPe2 + 0x02, getPlayerForceAddr);
    writePatch((LPVOID)hideDutyPersonNumAddr, codeHideDutyPersonNumPe2, sizeof(codeHideDutyPersonNumPe2));

    // 16. codeHideInfoMenuPe2 (45B): PE2 0x51D76B.
    BYTE codeHideInfoMenuPe2[45] = {
      0x50u,
      0xB8u, 0xD0u, 0x9Au, 0x51u, 0x00u,    // mov eax, 0x00519AD0 (PE2 GetInfoMenuFlags)
      0xFFu, 0xD0u, 0x50u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x0A] mov eax, getPlayerForceAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x15u,
      0xFFu, 0x76u, 0x38u, 0x8Bu, 0xC8u,
      0xB8u, 0xC0u, 0x1Cu, 0x46u, 0x00u,    // mov eax, 0x00461CC0 (PE2 IsSameOrAllied)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x05u,
      0x58u, 0xB0u, 0x0Fu, 0xEBu, 0x01u,
      0x58u, 0xC2u, 0x04u, 0x00u
    };
    writeLe32(codeHideInfoMenuPe2 + 0x0A, getPlayerForceAddr);
    writePatch((LPVOID)hideInfoMenuAddr, codeHideInfoMenuPe2, sizeof(codeHideInfoMenuPe2));

    // 17. codeDamageNumberDownPe2 (26B): PE2 0x511BF3.
    BYTE codeDamageNumberDownPe2[26] = {
      0x51u, 0x8Bu, 0x4Cu, 0x24u, 0x0Cu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x06] mov eax, checkPlayerViewRangeAddr
      0xFFu, 0xD0u, 0x59u, 0x85u, 0xC0u, 0x75u, 0x03u,
      0xC2u, 0x20u, 0x00u,
      0x68u, 0x40u, 0x97u, 0x53u, 0x00u,    // push 0x00539740 (PE2 ShowDamageNum)
      0xC3u
    };
    writeLe32(codeDamageNumberDownPe2 + 0x06, checkPlayerViewRangeAddr);
    writePatch((LPVOID)damageNumberDownAddr, codeDamageNumberDownPe2, sizeof(codeDamageNumberDownPe2));

    // 18. codeHideDownStonePe2 (26B): PE2 0x51140A.
    BYTE codeHideDownStonePe2[26] = {
      0x51u, 0x8Bu, 0x4Cu, 0x24u, 0x08u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x06] mov eax, checkPlayerViewRangeAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x59u, 0x74u, 0x06u,
      0x68u, 0x20u, 0x8Fu, 0x53u, 0x00u,    // push 0x00538F20 (PE2 ShowDownStone)
      0xC3u,
      0xC2u, 0x0Cu, 0x00u
    };
    writeLe32(codeHideDownStonePe2 + 0x06, checkPlayerViewRangeAddr);
    writePatch((LPVOID)hideDownStoneAddr, codeHideDownStonePe2, sizeof(codeHideDownStonePe2));

    // 19. codeHideSpecialStatePe2 (23B): PE2 0x44D2C5.
    BYTE codeHideSpecialStatePe2[23] = {
      0x8Bu, 0x41u, 0x04u, 0x8Bu, 0x48u, 0x08u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x07] mov eax, checkPlayerViewRangeAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x05u,
      0x68u, 0x30u, 0x51u, 0x43u, 0x00u,    // push 0x00435130 (PE2 ShowSpecialState)
      0xC3u
    };
    writeLe32(codeHideSpecialStatePe2 + 0x07, checkPlayerViewRangeAddr);
    writePatch((LPVOID)hideSpecialStateAddr, codeHideSpecialStatePe2, sizeof(codeHideSpecialStatePe2));

    // 20. codeHideCityMoralePe2 (26B): PE2 0x534532.
    //     PE2 stack offset is [esp+0x78] in caller -> [esp+0x7C] in callee, and caller does `call [eax+0x24]`
    //     right after return so we restore `mov eax, [edi]` before `ret`.
    BYTE codeHideCityMoralePe2[26] = {
      0xC6u, 0x44u, 0x24u, 0x7Cu, 0x0Bu,    // mov byte ptr [esp+0x7C], 0x0B
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x06] mov eax, getBuildingViewStateAddr
      0xFFu, 0xD0u, 0x8Bu, 0xCFu, 0x85u, 0xC0u, 0x75u, 0x05u,
      0xC6u, 0x44u, 0x24u, 0x08u, 0x90u,    // mov byte ptr [esp+0x08], 0x90
      0x8Bu, 0x07u,                         // mov eax, dword ptr [edi] (restore vtable ptr for caller)
      0xC3u
    };
    writeLe32(codeHideCityMoralePe2 + 0x06, getBuildingViewStateAddr);
    writePatch((LPVOID)hideCityMoraleAddr, codeHideCityMoralePe2, sizeof(codeHideCityMoralePe2));

    // 21. codeHideCityIncomePe2 (23B): PE2 0x5345E6, 0x5346B2.
    BYTE codeHideCityIncomePe2[23] = {
      0x8Bu, 0xCFu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x03] mov eax, getBuildingViewStateAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x75u, 0x03u,
      0xC2u, 0x04u, 0x00u,
      0x8Bu, 0xCFu, 0x8Bu, 0x01u, 0xFFu, 0x60u, 0x18u
    };
    writeLe32(codeHideCityIncomePe2 + 0x03, getBuildingViewStateAddr);
    writePatch((LPVOID)hideCityIncomeAddr, codeHideCityIncomePe2, sizeof(codeHideCityIncomePe2));

    // 22. codeCounselorReportPropPe2 (96B): PE2 0x51ED40 holds counselor Person* in ebp (`push ebp` = 0x55).
    BYTE codeCounselorReportPropPe2[96] = {
      0x51u, 0x57u,
      0xB8u, 0x10u, 0x39u, 0x47u, 0x00u,    // mov eax, 0x00473910 (PE2 ListContains)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x04u,
      // normal (+0x0D):
      0x59u, 0xC2u, 0x04u, 0x00u,
      // test_war_fog_flag (+0x11):
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x12] mov eax, getPlayerForceAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0xF1u, // je normal
      0x50u, 0x8Bu, 0xCEu,
      0xB8u, 0xC0u, 0x69u, 0x43u, 0x00u,    // mov eax, 0x004369C0 (PE2 Building::IsSameForce)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0xE3u, // je normal
      0x55u,                                // push ebp (PE2 counselor Person*)
      0xB8u, 0xC0u, 0x1Cu, 0x51u, 0x00u,    // mov eax, 0x00511CC0 (PE2 GetCounselorInt)
      0xFFu, 0xD0u, 0x59u,
      0x0Fu, 0xB6u, 0x15u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x36] movzx edx, byte ptr [warFogDataAddr+4]
      0xF7u, 0xEAu, 0x99u, 0x6Au, 0x06u, 0x59u, 0xF7u, 0xF9u, 0x50u,
      0xB8u, 0x60u, 0x5Fu, 0x4Bu, 0x00u,    // mov eax, 0x004B5F60 (PE2 RandPercent)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x04u,
      0x33u, 0xC0u, 0xEBu, 0xBBu,           // jmp normal (+0x0D from +0x52 = -69 = 0xBB)
      // counselor_report_fail (+0x52):
      0x59u, 0x57u,
      0xB8u, 0xE0u, 0x3Du, 0x47u, 0x00u,    // mov eax, 0x00473DE0 (PE2 ListAddTail)
      0xFFu, 0xD0u, 0xB0u, 0x01u, 0xC2u, 0x04u, 0x00u
    };
    writeLe32(codeCounselorReportPropPe2 + 0x12, getPlayerForceAddr);
    writeLe32(codeCounselorReportPropPe2 + 0x36, warFogDataAddr + 4u);
    writePatch((LPVOID)counselorReportPropAddr, codeCounselorReportPropPe2, sizeof(codeCounselorReportPropPe2));

    // 23. codeSaveTroopObjPe2 (19B): hooks PE2 0x53D9BB (permanent CMapWnd::m_viewport caller only,
    //     excluding 0x53CAF2 partial-rect stack temporary) and saves non-null viewport pointer.
    BYTE codeSaveTroopObjPe2[19] = {
      0x8Bu, 0x44u, 0x24u, 0x04u,           // mov eax, dword ptr [esp+4] (permanent esi+0xF4 or 0)
      0x85u, 0xC0u,                         // test eax, eax
      0x74u, 0x05u,                         // je tail_jump (+0x0D)
      0xA3u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x09] mov dword ptr [savedTroopObjAddr], eax
      // tail_jump (+0x0D):
      0x68u, 0x00u, 0xC7u, 0x53u, 0x00u,    // push 0x0053C700
      0xC3u                                 // ret
    };
    writeLe32(codeSaveTroopObjPe2 + 0x09, savedTroopObjAddr);
    writePatch((LPVOID)saveTroopObjCaveAddr, codeSaveTroopObjPe2, sizeof(codeSaveTroopObjPe2));

    // Install or restore all 19 reversible PE2 hook sites.
    if (enabled) {
      writeRelCallNop(0x53B9CBu, displayTroopConditionAddr, 7u);
      writeRelCall(0x53A689u, displayBuildingConditionAddr);
      writeRelCall(0x53D9BBu, saveTroopObjCaveAddr);
      writeRelCall(0x59F7FFu, troopAtSmallMapAddr);
      writeRelCallNop(0x434C1Du, personSmallDialogAddr, 6u);
      writeRelCall(0x475E3Eu, journeyGoalTroopAddr);
      writeRelCall(0x475F6Fu, journeyGoalTroopAddr);
      writeRelCall(0x47A473u, falseGoalTroopAddr);
      writeRelCall(0x47A5D9u, falseGoalTroopAddr);
      writeRelCall(0x534A07u, hideDutyPersonNumAddr);
      writeRelCall(0x535297u, hideDutyPersonNumAddr);
      writeRelCall(0x51D76Bu, hideInfoMenuAddr);
      writeRelCall(0x511BF3u, damageNumberDownAddr);
      writeRelCall(0x51140Au, hideDownStoneAddr);
      writeRelCall(0x44D2C5u, hideSpecialStateAddr);
      writeRelCall(0x534532u, hideCityMoraleAddr);
      writeRelCall(0x5345E6u, hideCityIncomeAddr);
      writeRelCall(0x5346B2u, hideCityIncomeAddr);
      writeRelCall(0x51ED40u, counselorReportPropAddr);
    } else {
      struct OriginalSite {
        DWORD address;
        SIZE_T size;
        BYTE bytes[8];
      };
      static constexpr OriginalSite kOrigSites[19] = {
        { 0x53B9CBu, 7u, { 0x0Fu, 0xBFu, 0x46u, 0x22u, 0x89u, 0x47u, 0x50u } },
        { 0x53A689u, 5u, { 0x8Bu, 0xF9u, 0x8Bu, 0x4Eu, 0x54u } },
        { 0x53D9BBu, 5u, { 0xE8u, 0x40u, 0xEDu, 0xFFu, 0xFFu } },
        { 0x59F7FFu, 5u, { 0xE8u, 0xDCu, 0x88u, 0xECu, 0xFFu } },
        { 0x434C1Du, 6u, { 0x8Bu, 0x0Du, 0x7Cu, 0x83u, 0x23u, 0x01u } },
        { 0x475E3Eu, 5u, { 0xE8u, 0x7Du, 0xBEu, 0xFEu, 0xFFu } },
        { 0x475F6Fu, 5u, { 0xE8u, 0x4Cu, 0xBDu, 0xFEu, 0xFFu } },
        { 0x47A473u, 5u, { 0xE8u, 0x78u, 0x97u, 0xFCu, 0xFFu } },
        { 0x47A5D9u, 5u, { 0xE8u, 0x12u, 0x96u, 0xFCu, 0xFFu } },
        { 0x534A07u, 5u, { 0xE8u, 0xD4u, 0x39u, 0xF0u, 0xFFu } },
        { 0x535297u, 5u, { 0xE8u, 0x44u, 0x31u, 0xF0u, 0xFFu } },
        { 0x51D76Bu, 5u, { 0xE8u, 0x60u, 0xC3u, 0xFFu, 0xFFu } },
        { 0x511BF3u, 5u, { 0xE8u, 0x48u, 0x7Bu, 0x02u, 0x00u } },
        { 0x51140Au, 5u, { 0xE8u, 0x11u, 0x7Bu, 0x02u, 0x00u } },
        { 0x44D2C5u, 5u, { 0xE8u, 0x66u, 0x7Eu, 0xFEu, 0xFFu } },
        { 0x534532u, 5u, { 0xC6u, 0x44u, 0x24u, 0x78u, 0x0Bu } },
        { 0x5345E6u, 5u, { 0x8Bu, 0xCFu, 0xFFu, 0x50u, 0x18u } },
        { 0x5346B2u, 5u, { 0x8Bu, 0xCFu, 0xFFu, 0x52u, 0x18u } },
        { 0x51ED40u, 5u, { 0xE8u, 0xCBu, 0x4Bu, 0xF5u, 0xFFu } },
      };
      for (const auto &site : kOrigSites)
        writePatch((LPVOID)site.address, site.bytes, site.size);
    }
  }
  }

  // Phase 2C-1: Economy, income, harvest & draft difficulty.
  {
  // Phase 2C-1: Economy, Income, Harvest & Draft Difficulty (17 UI parameters, allocBase + 0x9900..0x9FFF).
  if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
  {

    const auto writeLe32 = [](BYTE *dst, DWORD value)
    {
      std::memcpy(dst, &value, sizeof(value));
    };
    const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      const BYTE callPatch[5] = {
        0xE8u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu)
      };
      writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
    };
    const auto writeRelCallNop6 = [&](DWORD patchAddress, DWORD targetAddress)
    {
      const DWORD rel = targetAddress - (patchAddress + 5u);
      const BYTE callPatch[6] = {
        0xE8u,
        static_cast<BYTE>(rel & 0xFFu),
        static_cast<BYTE>((rel >> 8u) & 0xFFu),
        static_cast<BYTE>((rel >> 16u) & 0xFFu),
        static_cast<BYTE>((rel >> 24u) & 0xFFu),
        0x90u
      };
      writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
    };

    // 1. Direct 1-byte parameter: NoOfficialSalary at PE2 0x44FD2F (orig 0x01).
    const BYTE noOfficialSalary = static_cast<BYTE>(field<DWORD>(san9::injection2026::NoOfficialSalary) & 0xFFu);
    writePatch((LPVOID)0x44FD2Fu, &noOfficialSalary, 1u);

    // 2. Data block at allocBase + 0x9900 (0x80 bytes):
    // +0x00..+0x02 MoneyCut1..3, +0x03..+0x05 FoodCut1..3, +0x06..+0x08 DraftCut1..3,
    // +0x09 AddNpcMoneyFoodEnabled, +0x0A NotAddDraftEnabled, +0x0B NpcAutoDraftEnabled,
    // +0x0C SubRobFoodEnabled, +0x0D FightSubIncomeCoef, +0x0E NullCitySubMunicipalEnabled,
    // +0x10..+0x41 cityFightCount[50] (preserved across live updates).
    const DWORD econDataAddr       = allocBase + 0x9900u;
    const DWORD cityFightCountAddr = econDataAddr + 0x10u;
    const BYTE fightSubCoef = static_cast<BYTE>(field<DWORD>(san9::injection2026::FightSubIncomeCoef) & 0xFFu);
    const bool popCoefEnabled = field<DWORD>(san9::injection2026::EnableCityPopulationCoefEnabled) != 0;
    const bool subRobFoodEnabled = field<DWORD>(san9::injection2026::SubRobFoodEnabled) != 0;
    const bool nullCitySubEnabled = field<DWORD>(san9::injection2026::NullCitySubMunicipalEnabled) != 0;
    const BYTE econParams[15] = {
      static_cast<BYTE>(field<DWORD>(san9::injection2026::MoneyCut1) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::MoneyCut2) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::MoneyCut3) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::FoodCut1) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::FoodCut2) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::FoodCut3) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::DraftCut1) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::DraftCut2) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::DraftCut3) & 0xFFu),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::AddNpcMoneyFoodEnabled) != 0 ? 1u : 0u),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::NotAddDraftEnabled) != 0 ? 1u : 0u),
      static_cast<BYTE>(field<DWORD>(san9::injection2026::NpcAutoDraftEnabled) != 0 ? 1u : 0u),
      static_cast<BYTE>(subRobFoodEnabled ? 1u : 0u),
      fightSubCoef,
      static_cast<BYTE>(nullCitySubEnabled ? 1u : 0u)
    };
    writePatch((LPVOID)econDataAddr, econParams, sizeof(econParams));

    // Cave addresses (allocBase + 0x9980..0x9F60, strictly inside 11-page allocation):
    const DWORD getForceMilPopAddr     = allocBase + 0x9980u; // 40B
    const DWORD checkDraftFoodAddr     = allocBase + 0x99C0u; // 82B
    const DWORD incomeAddr             = allocBase + 0x9A30u; // 111B
    const DWORD harvestAddr            = allocBase + 0x9AC0u; // 114B
    const DWORD showCityDraftAddr      = allocBase + 0x9B60u; // 96B (shared_draft at +0x14)
    const DWORD sharedDraftAddr        = showCityDraftAddr + 0x14u;
    const DWORD addCityDraftAddr       = allocBase + 0x9BF0u; // 138B
    const DWORD robFoodAddr            = allocBase + 0x9CE0u; // 112B
    const DWORD cityPopulationCoefAddr = allocBase + 0x9D80u; // 36B code + 50B table = 86B
    const DWORD fightSubIncomeAddr     = allocBase + 0x9E00u; // 100B
    const DWORD beforeGoEconAddr       = allocBase + 0x9EC0u; // 146B

    // 1. codeGetForceMilitaryPopPe2 (40B): PE2 0x440A00, 0x440B60, 0x442A50.
    static constexpr BYTE codeGetForceMilitaryPopPe2[40] = {
      0x56u, 0x57u, 0x8Bu, 0xF1u,
      0xB8u, 0x00u, 0x0Au, 0x44u, 0x00u,    // mov eax, 0x00440A00 (PE2 Force::GetMilPop1)
      0xFFu, 0xD0u, 0x8Bu, 0xF8u, 0x8Bu, 0xCEu,
      0xB8u, 0x60u, 0x0Bu, 0x44u, 0x00u,    // mov eax, 0x00440B60 (PE2 Force::GetMilPop2)
      0xFFu, 0xD0u, 0x03u, 0xF8u, 0x8Bu, 0xCEu,
      0xB8u, 0x50u, 0x2Au, 0x44u, 0x00u,    // mov eax, 0x00442A50 (PE2 Force::GetMilPop3)
      0xFFu, 0xD0u, 0x03u, 0xF8u, 0x8Bu, 0xC7u, 0x5Fu, 0x5Eu, 0xC3u
    };
    writePatch((LPVOID)getForceMilPopAddr, codeGetForceMilitaryPopPe2, sizeof(codeGetForceMilitaryPopPe2));

    // 2. codeCheckDraftFoodPe2 (82B): PE2 0x440700 (GetNeedFood), 0x458070 (GetQuarterDay),
    //    inlined PE1 0x43DA80 (`push 0x168; push 0x472710; lea ecx, [esi+0x78]; call 0x4735D0`).
    static constexpr BYTE codeCheckDraftFoodPe2[82] = {
      0x56u, 0x53u,
      0xB8u, 0x00u, 0x07u, 0x44u, 0x00u,    // mov eax, 0x00440700 (PE2 Force::GetNeedFood)
      0xF6u, 0x41u, 0x34u, 0x04u,
      0x75u, 0x42u,                         // jne end
      0x8Bu, 0xF1u, 0x6Au, 0x01u, 0xFFu, 0xD0u, 0x8Bu, 0xD8u,
      0xB8u, 0x70u, 0x80u, 0x45u, 0x00u,    // mov eax, 0x00458070 (PE2 GetQuarterDay)
      0xFFu, 0xD0u, 0x05u, 0x96u, 0x00u, 0x00u, 0x00u, 0xF7u, 0xEBu,
      0x39u, 0x46u, 0x18u,
      0x7Cu, 0x25u,                         // jl fail
      0x50u,
      0x68u, 0x68u, 0x01u, 0x00u, 0x00u,    // push 0x168
      0x68u, 0x10u, 0x27u, 0x47u, 0x00u,    // push 0x00472710 (PE2 CityHarvestForDays cb)
      0x8Du, 0x4Eu, 0x78u,                  // lea ecx, [esi+0x78]
      0xB8u, 0xD0u, 0x35u, 0x47u, 0x00u,    // mov eax, 0x004735D0 (PE2 ListSum)
      0xFFu, 0xD0u, 0x5Au,
      0x69u, 0xDBu, 0x68u, 0x01u, 0x00u, 0x00u, 0x03u, 0xD3u, 0x2Bu, 0xD0u,
      0x39u, 0x56u, 0x18u,
      0x7Du, 0x02u,                         // jge end
      0x33u, 0xC0u,                         // fail: xor eax, eax
      0x5Bu, 0x5Eu, 0xC3u                   // end: pop ebx; pop esi; ret
    };
    writePatch((LPVOID)checkDraftFoodAddr, codeCheckDraftFoodPe2, sizeof(codeCheckDraftFoodPe2));

    // 3. codeIncomePe2 (111B): PE2 0x43C2E0, null-guarded [legion+0xB8], calls 0x00444FD0 (Force::GetTotalMoney).
    BYTE codeIncomePe2[111] = {
      0x51u, 0xBAu, 0xD3u, 0x4Du, 0x62u, 0x10u,
      0x8Bu, 0x8Eu, 0xCCu, 0x00u, 0x00u, 0x00u, 0x85u, 0xC9u, 0x74u, 0x5Bu,
      0x8Bu, 0x89u, 0xB8u, 0x00u, 0x00u, 0x00u,
      0x85u, 0xC9u, 0x74u, 0x51u,
      0xF6u, 0x41u, 0x34u, 0x04u, 0x75u, 0x4Bu,
      0xF6u, 0x41u, 0x34u, 0x01u, 0x75u, 0x0Bu,
      0xF6u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, // [+0x28] test byte ptr [econData+9], 1
      0x74u, 0x02u, 0xD1u, 0xE2u,
      0x52u,
      0xB8u, 0xD0u, 0x4Fu, 0x44u, 0x00u,    // mov eax, 0x00444FD0 (PE2 Force::GetTotalMoney)
      0xFFu, 0xD0u, 0x5Au,
      0xC1u, 0xE8u, 0x0Cu, 0x8Bu, 0xCAu, 0xC1u, 0xE9u, 0x02u,
      0x3Du, 0x80u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x04u, 0x8Bu, 0xD1u, 0xEBu, 0x1Eu,
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x16u, 0x2Bu, 0xD1u, // [+0x4F] MoneyCut1
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x0Cu, 0x2Bu, 0xD1u, // [+0x59] MoneyCut2
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x02u, 0x2Bu, 0xD1u, // [+0x63] MoneyCut3
      0x8Bu, 0xC2u, 0x59u, 0xC3u
    };
    writeLe32(codeIncomePe2 + 0x28, econDataAddr + 9u);
    writeLe32(codeIncomePe2 + 0x4F, econDataAddr + 0u);
    writeLe32(codeIncomePe2 + 0x59, econDataAddr + 1u);
    writeLe32(codeIncomePe2 + 0x63, econDataAddr + 2u);
    writePatch((LPVOID)incomeAddr, codeIncomePe2, sizeof(codeIncomePe2));

    // 4. codeHarvestPe2 (114B): PE2 0x43C382, calls 0x004458E0 & 0x004452F0.
    BYTE codeHarvestPe2[114] = {
      0x51u, 0x57u, 0xBFu, 0xD3u, 0x4Du, 0x62u, 0x10u,
      0x8Bu, 0xCEu, 0x8Bu, 0x01u, 0xFFu, 0x50u, 0x30u, 0x85u, 0xC0u, 0x74u, 0x5Bu,
      0xF6u, 0x40u, 0x34u, 0x01u, 0x75u, 0x0Bu,
      0x80u, 0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x1A] cmp byte ptr [econData+9], 0
      0x74u, 0x02u, 0xD1u, 0xE7u,
      0x50u, 0x8Bu, 0xC8u,
      0xB8u, 0xE0u, 0x58u, 0x44u, 0x00u,    // mov eax, 0x004458E0 (PE2 Force::GetTotalFood2)
      0xFFu, 0xD0u, 0x59u, 0x50u,
      0xB8u, 0xF0u, 0x52u, 0x44u, 0x00u,    // mov eax, 0x004452F0 (PE2 Force::GetTotalFood1)
      0xFFu, 0xD0u, 0x5Au, 0x2Bu, 0xC2u, 0x85u, 0xC0u, 0x7Eu, 0x30u,
      0xC1u, 0xE8u, 0x0Du, 0x83u, 0xF8u, 0x7Fu, 0x7Eu, 0x05u, 0xC1u, 0xEFu, 0x02u, 0xEBu, 0x23u,
      0x8Bu, 0xD7u, 0xC1u, 0xEAu, 0x02u,
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x16u, 0x2Bu, 0xFAu, // [+0x51] FoodCut1
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x0Cu, 0x2Bu, 0xFAu, // [+0x5B] FoodCut2
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x02u, 0x2Bu, 0xFAu, // [+0x65] FoodCut3
      0x8Bu, 0xC7u, 0x5Fu, 0x59u, 0xC3u
    };
    writeLe32(codeHarvestPe2 + 0x1A, econDataAddr + 9u);
    writeLe32(codeHarvestPe2 + 0x51, econDataAddr + 3u);
    writeLe32(codeHarvestPe2 + 0x5B, econDataAddr + 4u);
    writeLe32(codeHarvestPe2 + 0x65, econDataAddr + 5u);
    writePatch((LPVOID)harvestAddr, codeHarvestPe2, sizeof(codeHarvestPe2));

    // 5. codeShowCityDraftPe2 (96B): PE2 0x43D138, calls [0x0060F32C] & shared_draft (+0x14).
    BYTE codeShowCityDraftPe2[96] = {
      0x5Eu,
      0xFFu, 0x15u, 0x2Cu, 0xF3u, 0x60u, 0x00u, // call dword ptr [0x0060F32C] (PE2 SanCalc)
      0x56u, 0x8Bu, 0x4Cu, 0x24u, 0x28u,
      0xBAu, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x0D] mov edx, sharedDraftAddr
      0xFFu, 0xD2u, 0xC3u,
      // shared_draft (+0x14):
      0x57u, 0x8Bu, 0xF8u, 0x8Bu, 0x01u, 0xFFu, 0x50u, 0x30u,
      0x85u, 0xC0u, 0x74u, 0x3Au,
      0xF6u, 0x40u, 0x34u, 0x01u, 0x74u, 0x36u,
      0x8Bu, 0xC8u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x29] mov eax, getForceMilPopAddr
      0xFFu, 0xD0u,
      0xC1u, 0xE8u, 0x0Eu, 0x83u, 0xF8u, 0x7Fu, 0x7Eu, 0x02u, 0xB0u, 0x7Fu,
      0x8Bu, 0xD7u, 0xC1u, 0xEAu, 0x02u,
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x16u, 0x2Bu, 0xFAu, // [+0x40] DraftCut1
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x0Cu, 0x2Bu, 0xFAu, // [+0x4A] DraftCut2
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x02u,               // [+0x54] DraftCut3
      0xD1u, 0xEFu,
      0x8Bu, 0xC7u, 0x5Fu, 0xC3u
    };
    writeLe32(codeShowCityDraftPe2 + 0x0D, sharedDraftAddr);
    writeLe32(codeShowCityDraftPe2 + 0x29, getForceMilPopAddr);
    writeLe32(codeShowCityDraftPe2 + 0x40, econDataAddr + 6u);
    writeLe32(codeShowCityDraftPe2 + 0x4A, econDataAddr + 7u);
    writeLe32(codeShowCityDraftPe2 + 0x54, econDataAddr + 8u);
    writePatch((LPVOID)showCityDraftAddr, codeShowCityDraftPe2, sizeof(codeShowCityDraftPe2));

    // 6. codeAddCityDraftPe2 (138B): PE2 0x485DD0, null-guarded [legion+0xB8], calls sharedDraft, checkDraftFood, 0x004376E0.
    BYTE codeAddCityDraftPe2[138] = {
      0x51u,
      0xBAu, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x02] mov edx, sharedDraftAddr
      0xFFu, 0xD2u, 0x59u, 0x89u, 0x44u, 0x24u, 0x04u,
      0x57u, 0x8Du, 0xBEu, 0xC0u, 0x01u, 0x00u, 0x00u,
      0x80u, 0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x16] cmp byte ptr [econData+0x0A], 0 (NotAddDraft)
      0x75u, 0x0Eu, 0x03u, 0x07u, 0x3Du, 0x20u, 0xA1u, 0x07u, 0x00u, 0x7Eu, 0x05u,
      0xB8u, 0x20u, 0xA1u, 0x07u, 0x00u,
      0x89u, 0x07u,
      0x80u, 0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x2F] cmp byte ptr [econData+0x0B], 0 (NpcAutoDraft)
      0x74u, 0x50u,
      0x8Bu, 0x89u, 0xCCu, 0x00u, 0x00u, 0x00u, 0x85u, 0xC9u, 0x74u, 0x46u,
      0x8Bu, 0x81u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x85u, 0xC0u, 0x74u, 0x3Cu,
      0xF6u, 0x40u, 0x34u, 0x01u, 0x75u, 0x36u,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x51] mov eax, checkDraftFoodAddr
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x2Bu,
      0x8Bu, 0x86u, 0x88u, 0x00u, 0x00u, 0x00u, 0x03u, 0x07u, 0x50u,
      0x33u, 0xC0u, 0x89u, 0x07u, 0x8Bu, 0xCEu,
      0xB8u, 0xE0u, 0x76u, 0x43u, 0x00u,    // mov eax, 0x004376E0 (PE2 City::GetMaxSoldier)
      0xFFu, 0xD0u, 0x5Au, 0x2Bu, 0xC2u, 0x85u, 0xC0u, 0x7Du, 0x08u,
      0x8Bu, 0xC8u, 0xF7u, 0xD8u, 0x89u, 0x07u, 0x03u, 0xD1u,
      0x89u, 0x96u, 0x88u, 0x00u, 0x00u, 0x00u,
      0x5Fu, 0xC2u, 0x04u, 0x00u
    };
    writeLe32(codeAddCityDraftPe2 + 0x02, sharedDraftAddr);
    writeLe32(codeAddCityDraftPe2 + 0x16, econDataAddr + 0x0Au);
    writeLe32(codeAddCityDraftPe2 + 0x2F, econDataAddr + 0x0Bu);
    writeLe32(codeAddCityDraftPe2 + 0x51, checkDraftFoodAddr);
    writePatch((LPVOID)addCityDraftAddr, codeAddCityDraftPe2, sizeof(codeAddCityDraftPe2));

    // 7. codeRobFoodPe2 (112B): PE2 0x45BDAC, null-guarded [ebx+0x74] (Legion*) load, calls 0x00441060 & getForceMilPopAddr.
    BYTE codeRobFoodPe2[112] = {
      0x8Bu, 0x43u, 0x74u,                  // mov eax, dword ptr [ebx+0x74]
      0x85u, 0xC0u, 0x74u, 0x04u,           // test eax, eax; je keep_esi
      0x8Bu, 0xF0u, 0x8Bu, 0xC8u,           // mov esi, eax; mov ecx, eax
      // keep_esi:
      0xB8u, 0x60u, 0x10u, 0x44u, 0x00u,    // mov eax, 0x00441060 (PE2 Force::GetRobFoodBase)
      0xFFu, 0xD0u, 0x85u, 0xC0u, 0x7Eu, 0x1Eu,
      0x80u, 0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x18] cmp byte ptr [econData+0x0C], 0 (SubRobFood)
      0x74u, 0x15u,
      0xF6u, 0x47u, 0x34u, 0x01u, 0x74u, 0x0Fu,
      0xF6u, 0x43u, 0x20u, 0x01u, 0x74u, 0x09u,
      0x8Bu, 0x4Bu, 0x64u, 0x80u, 0x79u, 0x06u, 0x05u, 0x74u, 0x01u, 0xC3u,
      0x50u, 0x8Bu, 0xCFu,
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x39] mov eax, getForceMilPopAddr
      0xFFu, 0xD0u, 0x59u,
      0xC1u, 0xE8u, 0x0Eu, 0x83u, 0xF8u, 0x7Fu, 0x7Eu, 0x05u, 0xC1u, 0xE1u, 0x02u, 0xEBu, 0x20u,
      0x8Bu, 0xD1u,
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x16u, 0x03u, 0xCAu, // [+0x51] DraftCut1
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x0Cu, 0x03u, 0xCAu, // [+0x5B] DraftCut2
      0x3Au, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x02u, 0x03u, 0xCAu, // [+0x65] DraftCut3
      0x8Bu, 0xC1u, 0xC3u
    };
    writeLe32(codeRobFoodPe2 + 0x18, econDataAddr + 0x0Cu);
    writeLe32(codeRobFoodPe2 + 0x39, getForceMilPopAddr);
    writeLe32(codeRobFoodPe2 + 0x51, econDataAddr + 6u);
    writeLe32(codeRobFoodPe2 + 0x5B, econDataAddr + 7u);
    writeLe32(codeRobFoodPe2 + 0x65, econDataAddr + 8u);
    writePatch((LPVOID)robFoodAddr, codeRobFoodPe2, sizeof(codeRobFoodPe2));

    // 8. codeCityPopulationCoefPe2 (36B code + 50B table = 86B): byte +6 = 0x0F (ON) / 0xC3 (OFF).
    BYTE codeCityPopulationCoefPe2[86] = {
      0x8Bu, 0x81u, 0xC4u, 0x01u, 0x00u, 0x00u, // mov eax, dword ptr [ecx+0x1C4]
      popCoefEnabled ? static_cast<BYTE>(0x0Fu) : static_cast<BYTE>(0xC3u),
      0xB6u, 0x51u, 0x04u,                      // movzx edx, byte ptr [ecx+4] (or ret when OFF)
      0x0Fu, 0xB6u, 0x92u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x0D] movzx edx, byte ptr [edx+table]
      0xF7u, 0xEAu,
      0xB9u, 0xABu, 0xAAu, 0xAAu, 0x2Au,
      0xF7u, 0xE9u, 0xD1u, 0xFAu, 0x8Bu, 0xC2u, 0xC1u, 0xE8u, 0x1Fu, 0x03u, 0xC2u, 0xC3u,
      // 50-city population coefficient table (+0x24):
      0x08u, 0x08u, 0x0Cu, 0x0Eu, 0x0Cu,
      0x12u, 0x0Cu, 0x0Cu, 0x0Eu, 0x0Eu,
      0x0Eu, 0x12u, 0x0Cu, 0x0Eu, 0x0Eu,
      0x18u, 0x18u, 0x08u, 0x08u, 0x08u,
      0x08u, 0x0Eu, 0x0Cu, 0x12u, 0x0Cu,
      0x08u, 0x0Eu, 0x0Eu, 0x08u, 0x12u,
      0x0Eu, 0x0Cu, 0x0Eu, 0x08u, 0x08u,
      0x08u, 0x08u, 0x08u, 0x0Eu, 0x08u,
      0x12u, 0x0Cu, 0x08u, 0x08u, 0x0Eu,
      0x0Cu, 0x08u, 0x08u, 0x08u, 0x08u
    };
    writeLe32(codeCityPopulationCoefPe2 + 0x0D, cityPopulationCoefAddr + 36u);
    writePatch((LPVOID)cityPopulationCoefAddr, codeCityPopulationCoefPe2, sizeof(codeCityPopulationCoefPe2));

    // 9. codeFightSubIncomePe2 (100B): PE2 0x4A22CA / 0x4A22F2 / 0x4A231A (ret_addr low byte 0xCF at first site),
    //    uses PE2 GameDate low byte [0x012426DC].
    BYTE codeFightSubIncomePe2[100] = {
      0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u,
      0x80u, 0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x07] cmp byte ptr [econData+0x0D], 0
      0x75u, 0x01u, 0xC3u,
      0x51u, 0x56u,
      0x0Fu, 0xB6u, 0x4Fu, 0x04u,
      0x81u, 0xC1u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x17] add ecx, cityFightCountAddr
      0x0Fu, 0xB6u, 0x11u,
      0x80u, 0x7Cu, 0x24u, 0x08u, 0xCFu,        // cmp byte ptr [esp+8], 0xCF (0x4A22CA + 5)
      0x75u, 0x03u, 0x42u, 0x88u, 0x11u,
      0xB8u, 0x81u, 0x5Au, 0xBFu, 0x52u,
      0x4Au, 0x74u, 0x31u, 0x50u,
      0x0Fu, 0xB6u, 0x35u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x34] movzx esi, byte ptr [econData+0x0D]
      0x8Bu, 0xC6u, 0x0Fu, 0xAFu, 0xF2u, 0x99u, 0x6Au, 0x03u, 0x59u, 0xF7u, 0xF9u,
      0x8Au, 0x15u, 0xDCu, 0x26u, 0x24u, 0x01u, // mov dl, byte ptr [0x012426DC] (PE2 GameDate)
      0x80u, 0xE2u, 0x03u, 0x3Au, 0xD0u, 0x58u, 0x7Fu, 0x10u,
      0x83u, 0xFEu, 0x0Au, 0x7Eu, 0x03u, 0x6Au, 0x0Au, 0x5Eu,
      0x69u, 0xF6u, 0xF0u, 0x2Eu, 0x15u, 0x00u, 0x2Bu, 0xC6u,
      0x5Eu, 0x59u, 0xC3u
    };
    writeLe32(codeFightSubIncomePe2 + 0x07, econDataAddr + 0x0Du);
    writeLe32(codeFightSubIncomePe2 + 0x17, cityFightCountAddr);
    writeLe32(codeFightSubIncomePe2 + 0x34, econDataAddr + 0x0Du);
    writePatch((LPVOID)fightSubIncomeAddr, codeFightSubIncomePe2, sizeof(codeFightSubIncomePe2));

    // 10. codeBeforeGoEconPe2 (160B): PE2 0x5185E1 (`call 0x46F440`).
    //     Zeroes cityFightCount[50], optionally runs null_city_sub_municipal over PE2 CityArray 0x0125DB98..0x01263C78
    //     calling verified 0-arg PE2 Building::GetCityPersonCount 0x00438D30 (zero heap interaction),
    //     calls codeNatureAttractPe2 (+0xA6B0) & codeUpdateAttackedCoefPe2 (+0xA850), then tail-jumps to 0x0046F440.
    const BYTE natureAttractCoef = static_cast<BYTE>(field<DWORD>(san9::injection2026::NatureAttractCoef) & 0xFFu);
    const bool npcAllieAttack = field<DWORD>(san9::injection2026::NpcAllieAttackEnabled) != 0;
    const bool enableRelayDispatch = field<DWORD>(san9::injection2026::EnableRelayDispatchEnabled) != 0;
    const DWORD natureAttractAddr = allocBase + 0xA6B0u;
    const DWORD updateAttackedCoefAddr = allocBase + 0xA850u;
    BYTE codeBeforeGoEconPe2[160] = {
      0x51u, 0x57u,
      0x33u, 0xC0u,
      0xBFu, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x05] mov edi, cityFightCountAddr
      0x6Au, 0x32u, 0x59u, 0xF3u, 0xAAu,    // push 50; pop ecx; rep stosb
      0xF6u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, // [+0x10] test byte ptr [econData+0x0E], 1
      0x74u, 0x73u,                         // je end_sub_municipal
      0xB9u, 0x98u, 0xDBu, 0x25u, 0x01u,    // mov ecx, 0x0125DB98 (PE2 CityArray)
      0xBFu, 0xC8u, 0x00u, 0x00u, 0x00u,    // mov edi, 200
      // loop_city (+0x21):
      0x8Bu, 0x81u, 0xCCu, 0x00u, 0x00u, 0x00u, 0x85u, 0xC0u, 0x7Eu, 0x51u,
      0xF6u, 0x40u, 0x34u, 0x04u, 0x75u, 0x4Bu,
      0xF6u, 0x41u, 0x7Au, 0x40u, 0x75u, 0x45u,
      0x51u,
      0xB8u, 0x30u, 0x8Du, 0x43u, 0x00u,    // mov eax, 0x00438D30 (PE2 Building::GetCityPersonCount, 0-arg)
      0xFFu, 0xD0u, 0x59u, 0x85u, 0xC0u, 0x75u, 0x38u,
      0x8Bu, 0xD1u, 0x81u, 0xC2u, 0xBCu, 0x01u, 0x00u, 0x00u,
      0x8Bu, 0x42u, 0x08u, 0x3Bu, 0xC7u, 0x7Cu, 0x09u, 0x6Bu, 0xC0u, 0x7Eu, 0xC1u, 0xE8u, 0x07u, 0x89u, 0x42u, 0x08u,
      0x8Bu, 0x42u, 0x10u, 0x3Bu, 0xC7u, 0x7Cu, 0x09u, 0x6Bu, 0xC0u, 0x7Eu, 0xC1u, 0xE8u, 0x07u, 0x89u, 0x42u, 0x10u,
      0x8Bu, 0x42u, 0x14u, 0x3Bu, 0xC7u, 0x7Cu, 0x09u, 0x6Bu, 0xC0u, 0x7Eu, 0xC1u, 0xE8u, 0x07u, 0x89u, 0x42u, 0x14u,
      // next_city (+0x7C):
      0x81u, 0xC1u, 0xF0u, 0x01u, 0x00u, 0x00u,
      0x81u, 0xF9u, 0x78u, 0x3Cu, 0x26u, 0x01u, // cmp ecx, 0x01263C78 (CityArray + 50 * 0x1F0)
      0x7Cu, 0x97u,                             // jl loop_city
      // end_sub_municipal (+0x8A):
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x8B] mov eax, natureAttractAddr
      0xFFu, 0xD0u,                         // call eax
      0xB8u, 0x00u, 0x00u, 0x00u, 0x00u,    // [+0x92] mov eax, updateAttackedCoefAddr
      0xFFu, 0xD0u,                         // call eax
      0x5Fu, 0x59u,                         // pop edi; pop ecx
      0x68u, 0x40u, 0xF4u, 0x46u, 0x00u,    // push 0x0046F440 (PE2 BeforeGoOrig)
      0xC3u
    };
    writeLe32(codeBeforeGoEconPe2 + 0x05, cityFightCountAddr);
    writeLe32(codeBeforeGoEconPe2 + 0x10, econDataAddr + 0x0Eu);
    writeLe32(codeBeforeGoEconPe2 + 0x8B, natureAttractAddr);
    writeLe32(codeBeforeGoEconPe2 + 0x92, updateAttackedCoefAddr);
    writePatch((LPVOID)beforeGoEconAddr, codeBeforeGoEconPe2, sizeof(codeBeforeGoEconPe2));

    // 3. Install PE2 hook sites (13 call hooks + 0x44FD2F above = 14 sites total).
    writeRelCall(0x43C2E0u, incomeAddr);
    writeRelCall(0x43C382u, harvestAddr);
    writeRelCallNop6(0x43D138u, showCityDraftAddr);
    writeRelCall(0x485DD0u, addCityDraftAddr);

    if (subRobFoodEnabled) {
      writeRelCall(0x45BDACu, robFoodAddr);
    } else {
      static constexpr BYTE kOrigRobFood[5] = { 0xE8u, 0xAFu, 0x52u, 0xFEu, 0xFFu };
      writePatch((LPVOID)0x45BDACu, kOrigRobFood, sizeof(kOrigRobFood));
    }

    if (nullCitySubEnabled || fightSubCoef != 0 || natureAttractCoef != 0 || npcAllieAttack || enableRelayDispatch) {
      writeRelCall(0x5185E1u, beforeGoEconAddr);
    } else {
      static constexpr BYTE kOrigBeforeGo[5] = { 0xE8u, 0x5Au, 0x6Eu, 0xF5u, 0xFFu };
      writePatch((LPVOID)0x5185E1u, kOrigBeforeGo, sizeof(kOrigBeforeGo));
    }

    if (popCoefEnabled) {
      writeRelCallNop6(0x43D047u, cityPopulationCoefAddr);
      writeRelCallNop6(0x43D12Bu, cityPopulationCoefAddr);
      writeRelCallNop6(0x485CABu, cityPopulationCoefAddr);
      writeRelCallNop6(0x485DBDu, cityPopulationCoefAddr);
    } else {
      static constexpr BYTE kOrigPop123[6] = { 0xFFu, 0x92u, 0xE8u, 0x00u, 0x00u, 0x00u };
      static constexpr BYTE kOrigPop4[6]   = { 0xFFu, 0x90u, 0xE8u, 0x00u, 0x00u, 0x00u };
      writePatch((LPVOID)0x43D047u, kOrigPop123, sizeof(kOrigPop123));
      writePatch((LPVOID)0x43D12Bu, kOrigPop123, sizeof(kOrigPop123));
      writePatch((LPVOID)0x485CABu, kOrigPop123, sizeof(kOrigPop123));
      writePatch((LPVOID)0x485DBDu, kOrigPop4, sizeof(kOrigPop4));
    }

    if (fightSubCoef != 0) {
      writeRelCall(0x4A22CAu, fightSubIncomeAddr);
      writeRelCall(0x4A22F2u, fightSubIncomeAddr);
      writeRelCall(0x4A231Au, fightSubIncomeAddr);
    } else {
      static constexpr BYTE kOrigFightSub[5] = { 0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u };
      writePatch((LPVOID)0x4A22CAu, kOrigFightSub, sizeof(kOrigFightSub));
      writePatch((LPVOID)0x4A22F2u, kOrigFightSub, sizeof(kOrigFightSub));
      writePatch((LPVOID)0x4A231Au, kOrigFightSub, sizeof(kOrigFightSub));
    }
  }
  }

  // 18. Soldier cultivation limit (开启小兵培养, control 1013)
  patchValue = *(_DWORD *)(state + san9::injection2026::EnableTrainEnabled) != 0
                   ? *(_DWORD *)(state + san9::injection2026::OldTrainNum)
                   : 0;
  writePatch(*(LPVOID *)(state + 6224), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + 6228), &patchValue, 1u);

  // 19. Disable NPC force merge (禁止电脑势力合并, control 1164)
  if ( *(_DWORD *)(state + san9::injection2026::Parameter1164) != 0 )
    patchValue = *(_DWORD *)(state + 7572);
  else
    patchValue = *(_DWORD *)(state + 7576);
  writePatch(*(LPVOID *)(state + 7568), &patchValue, 2u);

  // 20. Municipal force draft (重视内政委任军团可征兵, control 1056)
  if ( *(_DWORD *)(state + san9::injection2026::MunicipalForceDraftEnabled) != 0 )
    patchValue = *(_DWORD *)(state + san9::injection2026::MunicipalForceDraft);
  else
    patchValue = *(_DWORD *)(state + san9::injection2026::OldMunicipalForceDraft);
  writePatch(*(LPVOID *)(state + 6876), &patchValue, 1u);
  if ( *(_DWORD *)(state + san9::injection2026::MunicipalForceDraftEnabled) != 0 )
    patchValue = *(_DWORD *)(state + 7440);
  else
    patchValue = *(_DWORD *)(state + 7444);
  writePatch(*(LPVOID *)(state + 7436), &patchValue, 1u);

  // 21. Barbarian generals remain after faction fall (蛮族灭亡武将不消失, control 1158)
  if ( *(_DWORD *)(state + san9::injection2026::BarbarianNotDisappearEnabled) != 0 )
    patchValue = *(_DWORD *)(state + 7412);
  else
    patchValue = *(_DWORD *)(state + 7416);
  writePatch(*(LPVOID *)(state + 7400), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + 7404), &patchValue, 1u);
  writePatch(*(LPVOID *)(state + 7408), &patchValue, 1u);

  // 22. AI Strategy, Ploy, Counselor & Year Parameters (Phase 2C-3A, allocBase + 0xA3A0..0xA499).
  {
    const bool disableBurn = field<DWORD>(san9::injection2026::DisableBurnEnabled) != 0;
    const BYTE disableBurnByte = disableBurn ? 0x33u : 0x85u;
    writePatch((LPVOID)field<DWORD>(6924u), &disableBurnByte, 1u);

    const bool disableAlienate = field<DWORD>(san9::injection2026::DisableAlienateEnabled) != 0;
    static constexpr BYTE kDisableAlienateOn[3]  = { 0x33u, 0xC0u, 0xC3u };
    static constexpr BYTE kDisableAlienateOff[3] = { 0x8Bu, 0x44u, 0x24u };
    writePatch((LPVOID)0x4B83E0u, disableAlienate ? kDisableAlienateOn : kDisableAlienateOff, 3u);

    const bool friendToAlienate = field<DWORD>(san9::injection2026::FriendToAlienateEnabled) != 0;
    const BYTE inviteAddLoyaty = static_cast<BYTE>(field<DWORD>(friendToAlienate ? 7056u : 7060u) & 0xFFu);
    writePatch((LPVOID)field<DWORD>(7052u), &inviteAddLoyaty, 1u);

    if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
    {
      const auto writeLe32 = [](BYTE *dst, DWORD value)
      {
        std::memcpy(dst, &value, sizeof(value));
      };
      const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[5] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };
      const auto writeRelJmp = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE jmpPatch[5] = {
          0xE9u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, jmpPatch, sizeof(jmpPatch));
      };

      const DWORD notSureCaptiveAddr     = allocBase + 0xA3A0u; // 19B
      const DWORD subCounsellorJudgeAddr = allocBase + 0xA3C0u; // 78B
      const DWORD displayYearAddr        = allocBase + 0xA410u; // 34B
      const DWORD phaseErrorAlienateAddr = allocBase + 0xA440u; // 56B
      const DWORD phaseErrorInviteAddr   = allocBase + 0xA490u; // 10B

      // 22a. NotSureCaptiveEnabled (PE2 0x46A804)
      static constexpr BYTE codeNotSureCaptivePe2[19] = {
        0x85u, 0xF6u,                         // test esi, esi
        0x74u, 0x06u,                         // je call_orig
        0xF6u, 0x46u, 0x34u, 0x01u,           // test byte ptr [esi+0x34], 1 (player force)
        0x75u, 0x06u,                         // jne ret_1
        // call_orig (+0x0A):
        0x68u, 0x60u, 0x57u, 0x40u, 0x00u,    // push 0x00405760 (PE2 IsValidObj)
        0xC3u,                                // ret
        // ret_1 (+0x10):
        0xB0u, 0x01u,                         // mov al, 1
        0xC3u                                 // ret
      };
      writePatch((LPVOID)notSureCaptiveAddr, codeNotSureCaptivePe2, sizeof(codeNotSureCaptivePe2));
      if (field<DWORD>(san9::injection2026::NotSureCaptiveEnabled) != 0) {
        writeRelCall(0x46A804u, notSureCaptiveAddr);
      } else {
        static constexpr BYTE kOrigNotSureCaptive[5] = { 0xE8u, 0x57u, 0xAFu, 0xF9u, 0xFFu };
        writePatch((LPVOID)0x46A804u, kOrigNotSureCaptive, sizeof(kOrigNotSureCaptive));
      }

      // 22b. SubCounsellorJudgeEnabled (PE2 0x511CC0) via native polymorphic CPersonData::GetForce (0x004505B0)
      const bool subCounsellorJudge = field<DWORD>(san9::injection2026::SubCounsellorJudgeEnabled) != 0;
      const BYTE npcBonus = subCounsellorJudge ? 9u : 5u;
      const BYTE judgeDivisor = subCounsellorJudge ? 3u : 1u;
      const BYTE codeSubCounsellorJudgePe2[78] = {
        0x56u,                                      // push esi
        0x8Bu, 0x74u, 0x24u, 0x08u,                 // mov esi, [esp+8] (Person*)
        0x85u, 0xF6u, 0x74u, 0x41u,                 // test esi, esi; je ret_zero
        0x8Bu, 0xCEu,                               // mov ecx, esi
        0xB8u, 0xB0u, 0x05u, 0x45u, 0x00u,          // mov eax, 0x004505B0 (PE2 CPersonData::GetForce)
        0xFFu, 0xD0u,                               // call eax
        0x8Bu, 0xC8u,                               // mov ecx, eax
        0x0Fu, 0xB6u, 0x46u, 0x58u,                 // movzx eax, byte ptr [esi+0x58] (intelligence)
        0x85u, 0xC9u, 0x74u, 0x08u,                 // test ecx, ecx; je check_range
        0xF6u, 0x41u, 0x34u, 0x01u, 0x75u, 0x02u,   // test byte ptr [ecx+0x34], 1; jne check_range
        0x04u, npcBonus,                            // [+0x23] add al, npcBonus (9 ON / 5 OFF)
        // check_range (+0x24):
        0x3Cu, 0x5Au, 0x7Eu, 0x06u,                 // cmp al, 0x5A; jle basic
        0x3Cu, 0x5Fu, 0x7Fu, 0x10u,                 // cmp al, 0x5F; jg high_int
        0x5Eu, 0xC3u,                               // pop esi; ret
        // basic (+0x2E):
        0x3Cu, 0x50u, 0x7Fu, 0x04u,                 // cmp al, 0x50; jg adv
        0x2Cu, 0x0Au, 0x5Eu, 0xC3u,                 // sub al, 0x0A; pop esi; ret
        // adv (+0x36):
        0xD0u, 0xE0u, 0x2Cu, 0x5Au, 0x5Eu, 0xC3u,   // shl al, 1; sub al, 0x5A; pop esi; ret
        // high_int (+0x3C):
        0x2Cu, 0x5Fu,                               // sub al, 0x5F
        0xB9u, judgeDivisor, 0x00u, 0x00u, 0x00u,   // [+0x3F] mov ecx, divisor (3 ON / 1 OFF)
        0x99u, 0xF7u, 0xF1u,                        // cdq; div ecx
        0x04u, 0x5Fu, 0x5Eu, 0xC3u,                 // add al, 0x5F; pop esi; ret
        // ret_zero (+0x4A):
        0x33u, 0xC0u, 0x5Eu, 0xC3u                  // xor eax, eax; pop esi; ret
      };
      writePatch((LPVOID)subCounsellorJudgeAddr, codeSubCounsellorJudgePe2, sizeof(codeSubCounsellorJudgePe2));
      writeRelJmp(0x511CC0u, subCounsellorJudgeAddr);

      // 22c. YearDifference (updates codeYearTableInfoPe2 + 0x0C and hooks PE2 0x53186D when != 0)
      const DWORD yearDiff = field<DWORD>(san9::injection2026::YearDifference);
      writePatch((LPVOID)(allocBase + 0xA00Cu), &yearDiff, sizeof(yearDiff));
      BYTE codeDisplayYearPe2[34] = {
        0x81u, 0xC1u, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x02] add ecx, yearDiff
        0x85u, 0xC9u,                             // test ecx, ecx
        0x7Cu, 0x0Au,                             // jl display_negative_year
        // update_year (+0x0A):
        0x89u, 0x4Cu, 0x24u, 0x0Cu,               // mov [esp+0x0C], ecx
        0x68u, 0xEEu, 0x2Au, 0x5Eu, 0x00u,        // push 0x005E2AEE (PE2 sprintf)
        0xC3u,                                    // ret
        // display_negative_year (+0x14):
        0x66u, 0xC7u, 0x02u, 0xABu, 0x65u,        // mov word ptr [edx], 0x65AB
        0x83u, 0x44u, 0x24u, 0x04u, 0x02u,        // add dword ptr [esp+4], 2
        0xF7u, 0xD9u,                             // neg ecx
        0xEBu, 0xE8u                              // jmp update_year
      };
      writeLe32(codeDisplayYearPe2 + 0x02, yearDiff);
      writePatch((LPVOID)displayYearAddr, codeDisplayYearPe2, sizeof(codeDisplayYearPe2));
      if (yearDiff != 0) {
        writeRelCall(0x53186Du, displayYearAddr);
      } else {
        static constexpr BYTE kOrigDisplayYear[5] = { 0xE8u, 0x7Cu, 0x12u, 0x0Bu, 0x00u };
        writePatch((LPVOID)0x53186Du, kOrigDisplayYear, sizeof(kOrigDisplayYear));
      }

      // 22d. FriendToAlienateEnabled — PhaseErrorAlienate (PE2 0x499AC0) & PhaseErrorInvite (PE2 0x49BA6B)
      static constexpr BYTE codePhaseErrorAlienatePe2[56] = {
        0x8Bu, 0xF0u,
        0x85u, 0xC0u, 0x7Eu, 0x2Au,
        0x8Bu, 0x4Cu, 0x24u, 0x10u,
        0x51u, 0x8Bu, 0x01u, 0xFFu, 0x50u, 0x30u, 0x59u,
        0x85u, 0xC0u, 0x74u, 0x1Bu,               // test eax, eax; je save_alienate_prop
        0xFFu, 0xB0u, 0xBCu, 0x00u, 0x00u, 0x00u,
        0xB8u, 0x70u, 0xF6u, 0x44u, 0x00u,        // mov eax, 0x0044F670 (PE2 Person::GetXiangXingDiff)
        0xFFu, 0xD0u,
        0x3Cu, 0x0Au, 0x7Du, 0x0Au,
        0x83u, 0xE8u, 0x0Au, 0xF7u, 0xD8u, 0x6Bu, 0xC0u, 0x04u, 0x2Bu, 0xF0u,
        0x89u, 0x74u, 0x24u, 0x10u,
        0x58u, 0x5Eu, 0x50u, 0xC3u
      };
      writePatch((LPVOID)phaseErrorAlienateAddr, codePhaseErrorAlienatePe2, sizeof(codePhaseErrorAlienatePe2));

      static constexpr BYTE codePhaseErrorInvitePe2[10] = {
        0x85u, 0xD2u,                             // test edx, edx
        0x7Du, 0x03u,                             // jge +3
        0xC1u, 0xE2u, 0x02u,                      // shl edx, 2
        0x33u, 0xDBu,                             // xor ebx, ebx
        0xC3u                                     // ret
      };
      writePatch((LPVOID)phaseErrorInviteAddr, codePhaseErrorInvitePe2, sizeof(codePhaseErrorInvitePe2));

      if (friendToAlienate) {
        writeRelCall(0x499AC0u, phaseErrorAlienateAddr);
        writeRelCall(0x49BA6Bu, phaseErrorInviteAddr);
      } else {
        static constexpr BYTE kOrigPhaseErrorAlienate[5] = { 0x5Eu, 0x89u, 0x44u, 0x24u, 0x08u };
        static constexpr BYTE kOrigPhaseErrorInvite[5]   = { 0x8Bu, 0xDAu, 0xC1u, 0xEBu, 0x1Fu };
        writePatch((LPVOID)0x499AC0u, kOrigPhaseErrorAlienate, sizeof(kOrigPhaseErrorAlienate));
        writePatch((LPVOID)0x49BA6Bu, kOrigPhaseErrorInvite, sizeof(kOrigPhaseErrorInvite));
      }
    }
  }

  // 23. AI Military, Dispatch, Captive, Attack Disorder & Nature Attract (Phase 2C-3B1, allocBase + 0xA4A0..0xA74A).
  {
    // 23a. Parameter1165 (電腦出征數目不限): 23B inline at PE2 0x004BC1C3
    const bool unlimitedDispatch = field<DWORD>(san9::injection2026::Parameter1165) != 0;
    const BYTE param1165Patch[23] = {
      0x8Bu, 0x76u, 0x0Cu,                               // mov esi, [esi+0xC]
      0x3Bu, 0x75u, 0x00u,                               // cmp esi, [ebp+0]
      0x76u, 0x04u,                                      // jbe +4
      unlimitedDispatch ? static_cast<BYTE>(0x89u) : static_cast<BYTE>(0x83u),
      unlimitedDispatch ? static_cast<BYTE>(0x75u) : static_cast<BYTE>(0xE6u),
      0x00u,                                             // mov [ebp+0], esi (ON) / and esi, 0 (OFF)
      0x90u,                                             // nop
      0xC7u, 0x84u, 0x24u, 0x34u, 0x04u, 0x00u, 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu // mov [esp+0x434], -1
    };
    writePatch((LPVOID)0x4BC1C3u, param1165Patch, sizeof(param1165Patch));

    if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
    {
      const auto writeLe32 = [](BYTE *dst, DWORD value)
      {
        std::memcpy(dst, &value, sizeof(value));
      };
      const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[5] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };

      const DWORD npcAttackIntensiveAddr  = allocBase + 0xA4A0u; // 1B data
      const DWORD natureAttractCoefAddr   = allocBase + 0xA4A1u; // 1B data
      const DWORD tryInviteCaptiveAddr    = allocBase + 0xA4B0u; // 129B
      const DWORD mainForceDispatchAddr   = allocBase + 0xA550u; // 95B
      const DWORD testNotNullCityAddr     = allocBase + 0xA5C0u; // 41B
      const DWORD testAttackGoalForceAddr = allocBase + 0xA600u; // 144B
      const DWORD natureAttractAddr       = allocBase + 0xA6B0u; // 155B

      // 23b. TryInviteCaptive (FriendToAlienateEnabled): reversible hook at PE2 0x004BEBD1
      static constexpr BYTE codeTryInviteCaptivePe2[129] = {
        0x51u, 0x55u,                                      // push ecx; push ebp
        0x8Bu, 0x6Fu, 0x04u,                               // mov ebp, [edi+4]
        0x85u, 0xEDu, 0x74u, 0x70u,                        // test ebp, ebp; je call_orig (+0x79)
        // loop_captive (+0x09):
        0x8Bu, 0x4Du, 0x08u,                               // mov ecx, [ebp+8]
        0x80u, 0xB9u, 0x84u, 0x00u, 0x00u, 0x00u, 0x04u,   // cmp byte ptr [ecx+0x84], 4
        0x75u, 0x5Du,                                      // jne next_captive (+0x72)
        0x8Bu, 0x01u, 0xFFu, 0x50u, 0x3Cu,                 // mov eax, [ecx]; call [eax+0x3C]
        0x85u, 0xC0u, 0x74u, 0x54u,                        // test eax, eax; je next_captive
        0x8Bu, 0x45u, 0x08u,                               // mov eax, [ebp+8]
        0x83u, 0x78u, 0x50u, 0x3Cu, 0x7Du, 0x12u,          // cmp [eax+0x50], 60; jge not_garbage (+0x39)
        0x83u, 0x78u, 0x58u, 0x41u, 0x7Du, 0x0Cu,          // cmp [eax+0x58], 65; jge not_garbage
        0x83u, 0x78u, 0x60u, 0x3Cu, 0x7Du, 0x06u,          // cmp [eax+0x60], 60; jge not_garbage
        0x83u, 0x78u, 0x68u, 0x41u, 0x7Cu, 0x39u,          // cmp [eax+0x68], 65; jl next_captive
        // not_garbage (+0x39):
        0x8Bu, 0x4Eu, 0x38u,                               // mov ecx, [esi+0x38]
        0xB8u, 0x40u, 0x15u, 0x44u, 0x00u, 0xFFu, 0xD0u,   // call 0x00441540 (PE2 Force::GetMonarch)
        0x85u, 0xC0u, 0x74u, 0x2Bu,                        // test eax, eax; je next_captive
        0x50u, 0x8Bu, 0x4Du, 0x08u,                        // push eax; mov ecx, [ebp+8]
        0xB8u, 0x70u, 0xF6u, 0x44u, 0x00u, 0xFFu, 0xD0u,   // call 0x0044F670 (PE2 Person::GetXiangXingDiff)
        0x3Cu, 0x14u, 0x7Du, 0x1Cu,                        // cmp al, 20; jge next_captive
        0x8Bu, 0x4Bu, 0x04u,                               // mov ecx, [ebx+4]
        0x85u, 0xC9u, 0x74u, 0x15u,                        // test ecx, ecx; je next_captive
        0x8Bu, 0x45u, 0x08u,                               // mov eax, [ebp+8]
        0x5Du, 0x59u,                                      // pop ebp; pop ecx
        0x89u, 0x44u, 0x24u, 0x20u,                        // mov [esp+0x20], eax (caller [esp+0x1C] = captive)
        0x8Bu, 0x41u, 0x08u,                               // mov eax, [ecx+8]
        0x89u, 0x44u, 0x24u, 0x1Cu,                        // mov [esp+0x1C], eax (caller [esp+0x18] = officer)
        0x83u, 0x04u, 0x24u, 0x15u,                        // add dword ptr [esp], 0x15 (0x4BEBD6 -> 0x4BEBEB)
        0xC3u,
        // next_captive (+0x72):
        0x8Bu, 0x6Du, 0x00u,                               // mov ebp, [ebp]
        0x85u, 0xEDu, 0x75u, 0x90u,                        // test ebp, ebp; jne loop_captive
        // call_orig (+0x79):
        0x5Du, 0x59u,                                      // pop ebp; pop ecx
        0x68u, 0x00u, 0x63u, 0x4Bu, 0x00u,                 // push 0x004B6300
        0xC3u
      };
      writePatch((LPVOID)tryInviteCaptiveAddr, codeTryInviteCaptivePe2, sizeof(codeTryInviteCaptivePe2));
      if (field<DWORD>(san9::injection2026::FriendToAlienateEnabled) != 0) {
        writeRelCall(0x4BEBD1u, tryInviteCaptiveAddr);
      } else {
        static constexpr BYTE kOrigTryInviteCaptive[5] = { 0xE8u, 0x2Au, 0x77u, 0xFFu, 0xFFu };
        writePatch((LPVOID)0x4BEBD1u, kOrigTryInviteCaptive, sizeof(kOrigTryInviteCaptive));
      }

      // 23c. MunicipalDraftEnabled (禁止玩家委任軍團運輸和救援): hook at PE2 0x004A9BBD
      const bool disableSubforceTransport = field<DWORD>(san9::injection2026::MunicipalDraftEnabled) != 0;
      const BYTE codeMainForceDispatchPe2[95] = {
        0x51u,                                             // push ecx
        0x8Bu, 0x4Cu, 0x24u, 0x1Cu,                        // mov ecx, [esp+0x1C] (PE2 Force*)
        0x85u, 0xC9u, 0x74u, 0x10u,                        // test ecx, ecx; je fail_pop
        0xE8u, 0x11u, 0x00u, 0x00u, 0x00u,                 // call test_npc_first_force
        0x85u, 0xC0u, 0x59u, 0x74u, 0x07u,                 // test eax, eax; pop ecx; je ret_fail
        0x68u, 0x10u, 0x4Au, 0x47u, 0x00u, 0xC3u,          // push 0x00474A10; ret
        0x59u,                                             // fail_pop: pop ecx
        0x33u, 0xC0u, 0xC2u, 0x08u, 0x00u,                 // ret_fail: xor eax, eax; ret 8
        // test_npc_first_force (+0x1F):
        0x8Bu, 0x81u, 0xB8u, 0x00u, 0x00u, 0x00u,          // mov eax, [ecx+0xB8]
        0x85u, 0xC0u, 0x74u, 0x0Bu,                        // test eax, eax; je fail_ret
        0x3Bu, 0xC8u, 0x75u, 0x01u, 0xC3u,                 // cmp ecx, eax; jne test_player_force; ret
        0xF6u, 0x40u, 0x34u, 0x01u,                        // test byte ptr [eax+0x34], 1
        0x75u, disableSubforceTransport ? static_cast<BYTE>(0x00u) : static_cast<BYTE>(0x03u), // [+0x33]
        0x33u, 0xC0u, 0xC3u,                               // fail_ret: xor eax, eax; ret
        0xBAu, 0x78u, 0x3Cu, 0x26u, 0x01u,                 // mov edx, 0x01263C78 (PE2 ForceArray)
        0x3Bu, 0xD0u, 0x74u, 0x0Cu,                        // cmp edx, eax; je next_force
        0x3Bu, 0xD1u, 0x74u, 0x16u,                        // cmp edx, ecx; je end_loop
        0x39u, 0x82u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x74u, 0x0Eu, // cmp [edx+0xB8], eax; je end_loop
        0x81u, 0xC2u, 0xD4u, 0x00u, 0x00u, 0x00u,          // add edx, 0xD4
        0x81u, 0xFAu, 0x0Cu, 0x65u, 0x26u, 0x01u,          // cmp edx, 0x0126650C
        0x7Eu, 0xE2u,                                      // jle loop_force
        0x3Bu, 0xD1u, 0x75u, 0xD6u,                        // cmp edx, ecx; jne fail_ret
        0xC3u
      };
      writePatch((LPVOID)mainForceDispatchAddr, codeMainForceDispatchPe2, sizeof(codeMainForceDispatchPe2));
      writeRelCall(0x4A9BBDu, mainForceDispatchAddr);

      // 23d. NpcAttackDisorder + GoalNullCity (PE2 0x004BD874 & 0x004BD789)
      DWORD intensive = field<DWORD>(san9::injection2026::NpcAttackDisorder);
      if (intensive != 0) intensive = 10u - intensive;
      const BYTE intensiveByte = static_cast<BYTE>(intensive & 0xFFu);
      writePatch((LPVOID)npcAttackIntensiveAddr, &intensiveByte, 1u);

      const DWORD goalNullCityValue = field<DWORD>(san9::injection2026::GoalNullCity);
      writePatch((LPVOID)field<DWORD>(san9::injection2026::GoalNullCityAddr), &goalNullCityValue, sizeof(goalNullCityValue));

      BYTE codeTestAttackGoalForcePe2[144] = {
        0x56u, 0x8Bu, 0x54u, 0x24u, 0x08u,
        0x8Bu, 0x82u, 0xCCu, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC0u, 0x74u, 0x10u,
        0x8Bu, 0xB0u, 0xB8u, 0x00u, 0x00u, 0x00u,
        0x85u, 0xF6u, 0x74u, 0x06u,
        0xF6u, 0x46u, 0x34u, 0x01u, 0x74u, 0x09u,
        0xB8u, 0x01u, 0x00u, 0x00u, 0x00u, 0x5Eu, 0xC2u, 0x04u, 0x00u,
        0x8Bu, 0x51u, 0x0Cu, 0xC1u, 0xEAu, 0x0Cu, 0x8Bu, 0xC2u, 0x24u, 0x0Fu,
        0x3Cu, 0x02u, 0x75u, 0x09u, 0xC1u, 0xEAu, 0x04u, 0x4Au, 0x3Au, 0x56u, 0x04u, 0x74u, 0xE0u,
        0x8Bu, 0x81u, 0xBCu, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC0u, 0x74u, 0x41u,
        0xFFu, 0x70u, 0x74u, 0x56u,
        0xB8u, 0x00u, 0x30u, 0x44u, 0x00u, 0xFFu, 0xD0u, // call 0x00443000 (PE2 Force::GetDiplomacy)
        0x83u, 0xE8u, 0x3Cu, 0xF7u, 0xD8u,
        0x85u, 0xC0u, 0x5Au, 0x7Eu, 0x2Cu,
        0x8Au, 0x0Du, 0x00u, 0x00u, 0x00u, 0x00u,        // [+0x60] mov cl, [npcAttackIntensiveAddr]
        0x84u, 0xC9u, 0x74u, 0x07u,
        0xC1u, 0xE0u, 0x04u, 0xD3u, 0xE8u, 0xEBu, 0x11u,
        0xC1u, 0xE8u, 0x01u,
        0x83u, 0xEAu, 0x05u, 0x85u, 0xD2u, 0x7Du, 0x02u, 0x33u, 0xD2u,
        0x6Bu, 0xD2u, 0x07u, 0x03u, 0xC2u,
        0x50u, 0xB8u, 0x60u, 0x5Fu, 0x4Bu, 0x00u, 0xFFu, 0xD0u, // call 0x004B5F60 (PE2 RandPercent)
        0xEBu, 0x02u, 0x33u, 0xC0u, 0x5Eu, 0xC2u, 0x04u, 0x00u
      };
      writeLe32(codeTestAttackGoalForcePe2 + 0x60, npcAttackIntensiveAddr);
      writePatch((LPVOID)testAttackGoalForceAddr, codeTestAttackGoalForcePe2, sizeof(codeTestAttackGoalForcePe2));

      BYTE codeTestNotNullCityPe2[41] = {
        0x8Bu, 0x4Bu, 0x38u,
        0x83u, 0x79u, 0x24u, 0x04u, 0x7Cu, 0x03u,
        0x33u, 0xC0u, 0xC3u,
        0x56u, 0x55u,
        0xB8u, 0x60u, 0x78u, 0x4Bu, 0x00u, 0xFFu, 0xD0u, // call 0x004B7860
        0x83u, 0xC4u, 0x08u,
        0x85u, 0xC0u, 0x75u, 0x01u, 0xC3u,
        0x8Bu, 0x4Bu, 0x38u, 0x56u,
        0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, 0xFFu, 0xD0u, // [+0x22] call testAttackGoalForceAddr
        0xC3u
      };
      writeLe32(codeTestNotNullCityPe2 + 0x22, testAttackGoalForceAddr);
      writePatch((LPVOID)testNotNullCityAddr, codeTestNotNullCityPe2, sizeof(codeTestNotNullCityPe2));
      writeRelCall(0x4BD789u, testNotNullCityAddr);

      // 23e. NatureAttractCoef (相性同化係數): called from codeBeforeGoEconPe2
      const BYTE natureAttractCoef = static_cast<BYTE>(field<DWORD>(san9::injection2026::NatureAttractCoef) & 0xFFu);
      writePatch((LPVOID)natureAttractCoefAddr, &natureAttractCoef, 1u);
      BYTE codeNatureAttractPe2[155] = {
        0x0Fu, 0xB6u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u,   // [+0x03] movzx eax, byte ptr [natureAttractCoefAddr]
        0x85u, 0xC0u, 0x75u, 0x01u, 0xC3u,
        0x56u, 0x57u, 0x53u, 0x55u,
        0x6Bu, 0xD8u, 0x0Au,
        0xBDu, 0x96u, 0x00u, 0x00u, 0x00u,
        0xBEu, 0x20u, 0x8Fu, 0x26u, 0x01u,                 // mov esi, 0x01268F20 (PE2 PersonArray)
        0x8Bu, 0x86u, 0x84u, 0x00u, 0x00u, 0x00u,
        0x48u, 0x83u, 0xF8u, 0x02u, 0x77u, 0x5Fu,
        0x8Bu, 0xCEu,
        0xB8u, 0xB0u, 0x05u, 0x45u, 0x00u, 0xFFu, 0xD0u,   // call 0x004505B0 (CPersonData::GetForce)
        0x85u, 0xC0u, 0x74u, 0x52u,
        0x8Bu, 0xB8u, 0xBCu, 0x00u, 0x00u, 0x00u,
        0x85u, 0xFFu, 0x74u, 0x48u,
        0x8Bu, 0x86u, 0xF4u, 0x00u, 0x00u, 0x00u,
        0x3Bu, 0x87u, 0xF4u, 0x00u, 0x00u, 0x00u, 0x75u, 0x3Au,
        0x83u, 0xFBu, 0x64u, 0x7Du, 0x0Cu,
        0x53u, 0xB8u, 0x60u, 0x5Fu, 0x4Bu, 0x00u, 0xFFu, 0xD0u, // call 0x004B5F60 (RandPercent)
        0x85u, 0xC0u, 0x74u, 0x29u,
        0x8Bu, 0x47u, 0x6Cu, 0x8Bu, 0x56u, 0x6Cu,
        0x2Bu, 0xC2u, 0x7Cu, 0x10u, 0x74u, 0x1Du,
        0x83u, 0xF8u, 0x4Bu, 0x7Eu, 0x0Eu,
        0x4Au, 0x85u, 0xD2u, 0x7Du, 0x02u, 0x03u, 0xD5u, 0xEBu, 0x0Cu,
        0x83u, 0xF8u, 0xB5u, 0x7Du, 0xF2u,
        0x42u, 0x3Bu, 0xD5u, 0x7Cu, 0x02u, 0x2Bu, 0xD5u,
        0x89u, 0x56u, 0x6Cu,
        0x81u, 0xC6u, 0x28u, 0x01u, 0x00u, 0x00u,
        0x81u, 0xFEu, 0x30u, 0x66u, 0x2Au, 0x01u,          // cmp esi, 0x012A6630 (850 * 0x128)
        0x7Cu, 0x87u,
        0x5Du, 0x5Bu, 0x5Fu, 0x5Eu, 0xC3u
      };
      writeLe32(codeNatureAttractPe2 + 0x03, natureAttractCoefAddr);
      writePatch((LPVOID)natureAttractAddr, codeNatureAttractPe2, sizeof(codeNatureAttractPe2));
    }
  }

  // 24. NpcAllieAttackEnabled + EnableBaramArrayEnabled (Phase 2C-3B2A, allocBase + 0xA750..0xAA9A).
  {
    if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
    {
      const auto writeLe32 = [](BYTE *dst, DWORD value)
      {
        std::memcpy(dst, &value, sizeof(value));
      };
      const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[5] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };
      const auto writeRelCallNop6 = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[6] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu),
          0x90u
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };

      const DWORD buildingAttackedCoefAddr = allocBase + 0xA750u; // 250B data ([0..49] cities, [50..249] facilities)
      const DWORD updateAttackedCoefAddr   = allocBase + 0xA850u; // 126B
      const DWORD getPlayerCityAddr        = allocBase + 0xA8D0u; // 176B
      const DWORD allieAttackAddr          = allocBase + 0xA990u; // 46B
      const DWORD notAttackNearTroopAddr   = allocBase + 0xA9D0u; // 84B
      const DWORD useBaramArrayAddr        = allocBase + 0xAA30u; // 107B
      const DWORD dispatchToPlayerAddr     = allocBase + 0xAAA0u; // 103B
      const DWORD relayFailedDispatchAddr  = allocBase + 0xAB30u; // 150B
      const DWORD relayVisitedAddr         = allocBase + 0xAC00u; // 50B data

      // 24a. codeUpdateAttackedCoefPe2 (126B @ +0xA850): called from codeBeforeGoEconPe2 (also zeroes relayVisited[50])
      BYTE codeUpdateAttackedCoefPe2[126] = {
        0x56u, 0x57u, 0x53u,
        0xBFu, 0x00u, 0x00u, 0x00u, 0x00u,                 // [+0x04] mov edi, buildingAttackedCoefAddr
        0x33u, 0xC0u, 0xB9u, 0xFAu, 0x00u, 0x00u, 0x00u, 0xF3u, 0xAAu,
        0xBFu, 0x00u, 0x00u, 0x00u, 0x00u,                 // [+0x12] mov edi, relayVisitedAddr
        0x6Au, 0x32u, 0x59u, 0xF3u, 0xAAu,                 // push 50; pop ecx; rep stosb
        0xBFu, 0x00u, 0x00u, 0x00u, 0x00u,                 // [+0x1C] mov edi, buildingAttackedCoefAddr
        0xBEu, 0xF0u, 0x93u, 0x4Cu, 0x01u,                 // mov esi, 0x014C93F0 (PE2 TroopArray)
        0x83u, 0x7Eu, 0x24u, 0x00u, 0x74u, 0x41u,
        0xF6u, 0x46u, 0x20u, 0x03u, 0x75u, 0x3Bu,
        0x80u, 0x7Eu, 0x58u, 0x26u, 0x75u, 0x35u,
        0x0Fu, 0xB6u, 0x4Eu, 0x50u,
        0x8Au, 0x46u, 0x52u,
        0x3Cu, 0x05u, 0x74u, 0x07u,
        0x3Cu, 0x04u, 0x75u, 0x26u,
        0x83u, 0xC1u, 0x32u,
        0x81u, 0xF9u, 0xFAu, 0x00u, 0x00u, 0x00u, 0x73u, 0x1Bu,
        0x8Bu, 0x86u, 0x88u, 0x00u, 0x00u, 0x00u,
        0xC1u, 0xE8u, 0x0Au,
        0x0Fu, 0xB6u, 0x1Cu, 0x0Fu, 0x03u, 0xC3u,
        0x3Du, 0xFFu, 0x00u, 0x00u, 0x00u, 0x7Eu, 0x02u, 0xB0u, 0xFFu,
        0x88u, 0x04u, 0x0Fu,
        0x81u, 0xC6u, 0x04u, 0x01u, 0x00u, 0x00u,
        0x81u, 0xFEu, 0x70u, 0xE0u, 0x51u, 0x01u,          // cmp esi, 0x0151E070 (850 * 0x104)
        0x7Cu, 0xABu,
        0x5Bu, 0x5Fu, 0x5Eu, 0xC3u
      };
      writeLe32(codeUpdateAttackedCoefPe2 + 0x04, buildingAttackedCoefAddr);
      writeLe32(codeUpdateAttackedCoefPe2 + 0x12, relayVisitedAddr);
      writeLe32(codeUpdateAttackedCoefPe2 + 0x1C, buildingAttackedCoefAddr);
      writePatch((LPVOID)updateAttackedCoefAddr, codeUpdateAttackedCoefPe2, sizeof(codeUpdateAttackedCoefPe2));

      // 24b. NpcAllieAttackEnabled (電腦群攻): 3 caves + 3 reversible hooks
      BYTE codeGetPlayerCityPe2[176] = {
        0x8Bu, 0x46u, 0x38u,
        0x83u, 0x78u, 0x24u, 0x02u, 0x7Cu, 0x06u,
        0x68u, 0xB0u, 0xD4u, 0x4Bu, 0x00u, 0xC3u,        // push 0x004BD4B0; ret
        0x8Bu, 0x80u, 0xB8u, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC0u, 0x74u, 0x06u,
        0xF6u, 0x40u, 0x34u, 0x01u, 0x74u, 0x05u,
        0x33u, 0xC0u, 0xC2u, 0x04u, 0x00u,
        0x8Bu, 0x4Cu, 0x24u, 0x04u, 0x53u, 0x57u,
        0x8Bu, 0x59u, 0x04u, 0x85u, 0xDBu, 0x74u, 0x71u,
        0x8Bu, 0x7Bu, 0x08u,
        0x8Bu, 0x97u, 0xCCu, 0x00u, 0x00u, 0x00u,
        0x85u, 0xD2u, 0x74u, 0x5Eu,
        0xF6u, 0x42u, 0x34u, 0x01u, 0x74u, 0x58u,
        0x52u, 0xFFu, 0x76u, 0x38u,
        0xB8u, 0xD0u, 0x77u, 0x4Bu, 0x00u, 0xFFu, 0xD0u, // call 0x004B77D0
        0x83u, 0xC4u, 0x08u, 0x85u, 0xC0u, 0x74u, 0x46u,
        0x0Fu, 0xB6u, 0x47u, 0x04u,
        0x80u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x09u, // [+0x5C] buildingAttackedCoefAddr
        0x7Du, 0x3Fu,
        0xBAu, 0xB8u, 0x80u, 0x24u, 0x01u,               // mov edx, 0x012480B8 (PE2 FacilityArray)
        0x39u, 0x7Au, 0x44u, 0x75u, 0x21u,
        0x8Bu, 0x82u, 0xCCu, 0x00u, 0x00u, 0x00u,
        0x3Bu, 0x87u, 0xCCu, 0x00u, 0x00u, 0x00u, 0x75u, 0x13u,
        0x80u, 0x7Au, 0x06u, 0x05u, 0x74u, 0x0Du,
        0x0Fu, 0xB6u, 0x42u, 0x04u,
        0x80u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x09u, // [+0x87] buildingAttackedCoefAddr + 50
        0x7Du, 0x14u,
        0x81u, 0xC2u, 0xBCu, 0x01u, 0x00u, 0x00u,
        0x81u, 0xFAu, 0x98u, 0xDBu, 0x25u, 0x01u,        // cmp edx, 0x0125DB98
        0x7Cu, 0xCCu,
        0x8Bu, 0x1Bu, 0x85u, 0xDBu, 0x75u, 0x8Fu,
        0x33u, 0xC0u, 0x85u, 0xDBu, 0x74u, 0x03u,
        0x8Bu, 0x43u, 0x08u,
        0x5Fu, 0x5Bu, 0xC2u, 0x04u, 0x00u
      };
      writeLe32(codeGetPlayerCityPe2 + 0x5C, buildingAttackedCoefAddr);
      writeLe32(codeGetPlayerCityPe2 + 0x87, buildingAttackedCoefAddr + 50u);
      writePatch((LPVOID)getPlayerCityAddr, codeGetPlayerCityPe2, sizeof(codeGetPlayerCityPe2));

      static constexpr BYTE codeAllieAttackPe2[46] = {
        0x3Bu, 0x87u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x75u, 0x01u, 0xC3u,
        0x8Bu, 0x8Cu, 0x24u, 0x88u, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC9u, 0x74u, 0x10u,
        0x8Bu, 0x89u, 0xCCu, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC9u, 0x74u, 0x06u,
        0xF6u, 0x41u, 0x34u, 0x01u, 0x75u, 0x07u,
        0x3Bu, 0x87u, 0xB8u, 0x00u, 0x00u, 0x00u, 0xC3u,
        0x3Bu, 0xC0u, 0xC3u
      };
      writePatch((LPVOID)allieAttackAddr, codeAllieAttackPe2, sizeof(codeAllieAttackPe2));

      static constexpr BYTE codeNotAttackNearTroopPe2[84] = {
        0x80u, 0x79u, 0x58u, 0x26u, 0x75u, 0x46u,
        0x8Au, 0x41u, 0x52u, 0x3Cu, 0x03u, 0x74u, 0x3Fu,
        0x0Fu, 0xB6u, 0x51u, 0x50u,
        0xB9u, 0x20u, 0x61u, 0x45u, 0x00u,               // PE2 GetCity 0x00456120
        0x3Cu, 0x05u, 0x74u, 0x05u,
        0xB9u, 0xB0u, 0x60u, 0x45u, 0x00u,               // PE2 GetFacility 0x004560B0
        0x52u, 0xFFu, 0xD1u, 0x5Au,
        0x85u, 0xC0u, 0x74u, 0x25u,
        0x8Bu, 0x88u, 0xCCu, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC9u, 0x74u, 0x1Bu,
        0xF6u, 0x41u, 0x34u, 0x01u, 0x74u, 0x15u,
        0x57u, 0xB8u, 0xD0u, 0x35u, 0x44u, 0x00u, 0xFFu, 0xD0u, // PE2 Force::IsSameMonarchAsTroop 0x004435D0
        0x85u, 0xC0u, 0x75u, 0x09u,
        0x5Au, 0x68u, 0x4Du, 0x91u, 0x46u, 0x00u, 0xC2u, 0x04u, 0x00u, // return to 0x0046914D (mov ebx, 2)
        0x8Bu, 0xCEu, 0x68u, 0x80u, 0x51u, 0x46u, 0x00u, 0xC3u         // tail-jump 0x00465180
      };
      writePatch((LPVOID)notAttackNearTroopAddr, codeNotAttackNearTroopPe2, sizeof(codeNotAttackNearTroopPe2));

      if (field<DWORD>(san9::injection2026::NpcAllieAttackEnabled) != 0) {
        writeRelCall(0x4BD83Du, getPlayerCityAddr);
        writeRelCallNop6(0x4BB64Au, allieAttackAddr);
        writeRelCall(0x4690D1u, notAttackNearTroopAddr);
      } else {
        static constexpr BYTE kOrigGetPlayerCity[5]      = { 0xE8u, 0x6Eu, 0xFCu, 0xFFu, 0xFFu };
        static constexpr BYTE kOrigAllieAttack[6]        = { 0x3Bu, 0x87u, 0xB8u, 0x00u, 0x00u, 0x00u };
        static constexpr BYTE kOrigNotAttackNearTroop[5] = { 0xE8u, 0xAAu, 0xC0u, 0xFFu, 0xFFu };
        writePatch((LPVOID)0x4BD83Du, kOrigGetPlayerCity, sizeof(kOrigGetPlayerCity));
        writePatch((LPVOID)0x4BB64Au, kOrigAllieAttack, sizeof(kOrigAllieAttack));
        writePatch((LPVOID)0x4690D1u, kOrigNotAttackNearTroop, sizeof(kOrigNotAttackNearTroop));
      }

      // 24c. EnableBaramArrayEnabled (啟用電腦蠻族陣型): reversible hook at PE2 0x004BC1DE
      static constexpr BYTE codeUseBaramArrayPe2[107] = {
        0x85u, 0xF6u, 0x74u, 0x61u,
        0x51u, 0x56u, 0x53u,
        0x8Bu, 0x45u, 0x08u, 0x85u, 0xC0u, 0x74u, 0x54u,
        0x8Bu, 0x70u, 0x04u, 0x85u, 0xF6u, 0x74u, 0x4Du,
        0x8Bu, 0x4Eu, 0x08u, 0x85u, 0xC9u, 0x74u, 0x40u,
        0x8Bu, 0x51u, 0x6Cu, 0x85u, 0xD2u, 0x74u, 0x39u,
        0x8Au, 0x42u, 0x04u,
        0x3Cu, 0x00u, 0x75u, 0x09u,
        0xBBu, 0x12u, 0x00u, 0x00u, 0x00u, 0x6Au, 0x0Fu, 0xEBu, 0x0Bu,
        0x3Cu, 0x02u, 0x75u, 0x25u,
        0xBBu, 0x10u, 0x00u, 0x00u, 0x00u, 0x6Au, 0x0Au,
        0xB8u, 0x60u, 0x5Fu, 0x4Bu, 0x00u, 0xFFu, 0xD0u,   // PE2 RandPercent 0x004B5F60
        0x85u, 0xC0u, 0x74u, 0x13u,
        0x53u, 0xB8u, 0x80u, 0x6Bu, 0x45u, 0x00u, 0xFFu, 0xD0u, 0x5Bu, // PE2 GetFormation 0x00456B80
        0x85u, 0xC0u, 0x74u, 0x06u,
        0x8Bu, 0x4Eu, 0x08u, 0x89u, 0x41u, 0x6Cu,
        0x8Bu, 0x36u, 0x85u, 0xF6u, 0x75u, 0xB3u,
        0x5Bu, 0x5Eu, 0x59u,
        0x68u, 0xF0u, 0x15u, 0x47u, 0x00u, 0xC3u           // tail-jump 0x004715F0
      };
      writePatch((LPVOID)useBaramArrayAddr, codeUseBaramArrayPe2, sizeof(codeUseBaramArrayPe2));
      if (field<DWORD>(san9::injection2026::EnableBaramArrayEnabled) != 0) {
        writeRelCall(0x4BC1DEu, useBaramArrayAddr);
      } else {
        static constexpr BYTE kOrigUseBaramArray[5] = { 0xE8u, 0x0Du, 0x54u, 0xFBu, 0xFFu };
        writePatch((LPVOID)0x4BC1DEu, kOrigUseBaramArray, sizeof(kOrigUseBaramArray));
      }

      // 24d. DispatchSoldierToPlayerEnabled (重點布兵): reversible hook at PE2 0x004C3A8D
      const DWORD cityRelationAddr = field<DWORD>(4828u);
      if (cityRelationAddr != 0) {
        BYTE codeDispatchSoldierToPlayerPe2[103] = {
          0xB8u, 0x20u, 0x67u, 0x50u, 0x00u, 0xFFu, 0xD0u,   // call 0x00506720 (orig desired garrison)
          0x83u, 0xFEu, 0x32u, 0x73u, 0x5Au,                 // cmp esi, 50; jae done
          0x8Bu, 0x4Cu, 0x24u, 0x58u,                        // mov ecx, [esp+0x58] (caller [esp+0x54] = Force*)
          0x85u, 0xC9u, 0x74u, 0x52u,                        // test ecx, ecx; je done
          0xF6u, 0x41u, 0x34u, 0x01u, 0x75u, 0x4Cu,          // test byte ptr [ecx+0x34], 1; jne done
          0x50u, 0x53u, 0x55u, 0x57u,
          0x8Bu, 0xEEu, 0xC1u, 0xE5u, 0x03u,
          0x81u, 0xC5u, 0x00u, 0x00u, 0x00u, 0x00u,          // [+0x25] add ebp, cityRelationAddr
          0x33u, 0xDBu,
          0x0Fu, 0xB6u, 0x44u, 0x1Du, 0x00u,
          0x3Bu, 0xC6u, 0x74u, 0x28u,
          0x50u, 0xB8u, 0x20u, 0x61u, 0x45u, 0x00u, 0xFFu, 0xD0u, 0x5Au, // call 0x00456120 (GetCity)
          0x85u, 0xC0u, 0x74u, 0x1Bu,
          0x8Bu, 0x88u, 0xCCu, 0x00u, 0x00u, 0x00u,
          0x85u, 0xC9u, 0x74u, 0x11u,
          0xF6u, 0x41u, 0x34u, 0x01u, 0x74u, 0x0Bu,
          0x5Fu, 0x5Du, 0x5Bu, 0x58u,
          0x8Bu, 0xD0u, 0xD1u, 0xEAu, 0x03u, 0xC2u, 0xC3u,   // eax += eax >> 1 (1.5x garrison)
          0x43u, 0x83u, 0xFBu, 0x08u, 0x7Cu, 0xC9u,
          0x5Fu, 0x5Du, 0x5Bu, 0x58u,
          0xC3u
        };
        writeLe32(codeDispatchSoldierToPlayerPe2 + 0x25, cityRelationAddr);
        writePatch((LPVOID)dispatchToPlayerAddr, codeDispatchSoldierToPlayerPe2, sizeof(codeDispatchSoldierToPlayerPe2));
      }
      if (field<DWORD>(san9::injection2026::DispatchSoldierToPlayerEnabled) != 0 && cityRelationAddr != 0) {
        writeRelCall(0x4C3A8Du, dispatchToPlayerAddr);
      } else {
        static constexpr BYTE kOrigDispatchToPlayer[5] = { 0xE8u, 0x8Eu, 0x2Cu, 0x04u, 0x00u };
        writePatch((LPVOID)0x4C3A8Du, kOrigDispatchToPlayer, sizeof(kOrigDispatchToPlayer));
      }

      // 24e. EnableRelayDispatchEnabled (接力救援): reversible hook at PE2 0x004AA080
      if (cityRelationAddr != 0) {
        BYTE codeRelayFailedDispatchPe2[150] = {
          0xB8u, 0xF0u, 0x15u, 0x47u, 0x00u, 0xFFu, 0xD0u,   // call 0x004715F0 (orig CObList::~CObList)
          0x85u, 0xDBu, 0x0Fu, 0x84u, 0x86u, 0x00u, 0x00u, 0x00u,
          0x8Bu, 0x43u, 0x44u, 0x85u, 0xC0u, 0x0Fu, 0x84u, 0x7Bu, 0x00u, 0x00u, 0x00u,
          0x56u, 0x57u, 0x55u,
          0x8Bu, 0xF8u,
          0x0Fu, 0xB6u, 0x77u, 0x04u,
          0x83u, 0xFEu, 0x32u, 0x73u, 0x6Au,
          0x80u, 0xBEu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,   // [+0x2A] cmp byte ptr [esi + relayVisitedAddr], 0
          0x75u, 0x61u,
          0xC6u, 0x86u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u,   // [+0x33] mov byte ptr [esi + relayVisitedAddr], 1
          0x8Bu, 0xEEu, 0xC1u, 0xE5u, 0x03u,
          0x81u, 0xC5u, 0x00u, 0x00u, 0x00u, 0x00u,          // [+0x3F] add ebp, cityRelationAddr
          0x33u, 0xF6u,
          0x0Fu, 0xB6u, 0x44u, 0x35u, 0x00u,
          0x83u, 0xF8u, 0x32u, 0x73u, 0x3Du,                 // cmp eax, 50; jae next_mid (+0x8C)
          0x80u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,   // [+0x51] cmp byte ptr [eax + relayVisitedAddr], 0
          0x75u, 0x34u,
          0x50u, 0xB8u, 0x20u, 0x61u, 0x45u, 0x00u, 0xFFu, 0xD0u, 0x5Au, // call 0x00456120 (GetCity)
          0x85u, 0xC0u, 0x74u, 0x27u,
          0x3Bu, 0xC7u, 0x74u, 0x23u,
          0x8Bu, 0x88u, 0xCCu, 0x00u, 0x00u, 0x00u,
          0x3Bu, 0x8Fu, 0xCCu, 0x00u, 0x00u, 0x00u, 0x75u, 0x15u,
          0xC6u, 0x82u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u,   // [+0x79] mov byte ptr [edx + relayVisitedAddr], 1
          0x50u, 0x8Du, 0x4Cu, 0x24u, 0x30u,                 // push mid; lea ecx, [esp+0x30] (caller [esp+0x1C])
          0xB8u, 0xE0u, 0x3Du, 0x47u, 0x00u, 0xFFu, 0xD0u,   // call 0x00473DE0 (PE2 CObList::AddTail)
          0xEBu, 0x06u,
          0x46u, 0x83u, 0xFEu, 0x08u, 0x7Cu, 0xB3u,
          0x5Du, 0x5Fu, 0x5Eu,
          0xC3u
        };
        writeLe32(codeRelayFailedDispatchPe2 + 0x2A, relayVisitedAddr);
        writeLe32(codeRelayFailedDispatchPe2 + 0x33, relayVisitedAddr);
        writeLe32(codeRelayFailedDispatchPe2 + 0x3F, cityRelationAddr);
        writeLe32(codeRelayFailedDispatchPe2 + 0x51, relayVisitedAddr);
        writeLe32(codeRelayFailedDispatchPe2 + 0x79, relayVisitedAddr);
        writePatch((LPVOID)relayFailedDispatchAddr, codeRelayFailedDispatchPe2, sizeof(codeRelayFailedDispatchPe2));
      }
      if (field<DWORD>(san9::injection2026::EnableRelayDispatchEnabled) != 0 && cityRelationAddr != 0) {
        writeRelCall(0x4AA080u, relayFailedDispatchAddr);
      } else {
        static constexpr BYTE kOrigRelayFailedDispatch[5] = { 0xE8u, 0x6Bu, 0x75u, 0xFCu, 0xFFu };
        writePatch((LPVOID)0x4AA080u, kOrigRelayFailedDispatch, sizeof(kOrigRelayFailedDispatch));
      }
    }
  }

  // 25. Combat, Durability, Captive & Leader Inspire (Phase 2D-1, allocBase + 0xAD00..0xAF04).
  {
    // 25a. OnePersonKillerProp..FivePersonKillerProp (5 direct 1B writes at PE2 0x0050777B + i*8)
    static constexpr DWORD kKillerPropFields[5] = {
      san9::injection2026::OnePersonKillerProp,
      san9::injection2026::TwoPersonKillerProp,
      san9::injection2026::ThreePersonKillerProp,
      san9::injection2026::FourPersonKillerProp,
      san9::injection2026::FivePersonKillerProp
    };
    for (DWORD i = 0; i < 5u; ++i) {
      const BYTE propVal = static_cast<BYTE>(field<DWORD>(kKillerPropFields[i]) & 0xFFu);
      writePatch((LPVOID)(0x50777Bu + i * 8u), &propVal, 1u);
    }

    if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
    {
      const auto writeLe32 = [](BYTE *dst, DWORD value)
      {
        std::memcpy(dst, &value, sizeof(value));
      };
      const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[5] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };
      const auto writeRelCallNop6 = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[6] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu),
          0x90u
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };

      const DWORD maxCaptiveLimitAddr    = allocBase + 0xAD00u; // 4B DWORD
      const DWORD maxCaptiveCoefAddr     = allocBase + 0xAD04u; // 1B BYTE
      const DWORD minDurabilityAddr      = allocBase + 0xAD10u; // 23B
      const DWORD lowDurabilityChaosAddr = allocBase + 0xAD30u; // 140B
      const DWORD setMaxCaptiveAddr      = allocBase + 0xADD0u; // 45B
      const DWORD getMaxCaptiveAddr      = allocBase + 0xAE10u; // 23B
      const DWORD leaderInspireAddr      = allocBase + 0xAE30u; // 213B

      // 25b. MinDurabilityZeroEnabled (PE2 0x004A05F9, 6B reversible call+nop)
      // Default ON (1) keeps vanilla behavior (durability can reach 0).
      // OFF (0) installs the hook to clamp non-field-fort buildings (cities/gates/ports) to min durability 1.
      static constexpr BYTE codeMinDurabilityPe2[23] = {
        0x8Bu, 0xCFu, 0xB8u, 0xC0u, 0x66u, 0x43u, 0x00u, 0xFFu, 0xD0u,
        0x85u, 0xC0u, 0x75u, 0x04u, 0xFFu, 0x4Cu, 0x24u, 0x04u,
        0xFFu, 0x25u, 0x08u, 0xF3u, 0x60u, 0x00u
      };
      writePatch((LPVOID)minDurabilityAddr, codeMinDurabilityPe2, sizeof(codeMinDurabilityPe2));
      if (field<DWORD>(san9::injection2026::MinDurabilityZeroEnabled) == 0) {
        writeRelCallNop6(0x4A05F9u, minDurabilityAddr);
      } else {
        static constexpr BYTE kOrigMinDurability[6] = { 0xFFu, 0x15u, 0x08u, 0xF3u, 0x60u, 0x00u };
        writePatch((LPVOID)0x4A05F9u, kOrigMinDurability, sizeof(kOrigMinDurability));
      }

      // 25c. LowDurabilityChaosEnabled (PE2 0x0051393F, 5B reversible call)
      static constexpr BYTE codeLowDurabilityChaosPe2[140] = {
        0x57u, 0x56u, 0x33u, 0xFFu, 0x57u, 0xB8u, 0xE0u, 0x92u, 0x47u, 0x00u, 0xFFu, 0xD0u,
        0x85u, 0xC0u, 0x74u, 0x6Bu, 0x8Bu, 0xF0u, 0x8Bu, 0xC8u,
        0xB8u, 0x90u, 0x66u, 0x43u, 0x00u, 0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x5Cu,
        0xF6u, 0x46u, 0x7Au, 0x40u, 0x74u, 0x56u, 0x80u, 0x7Eu, 0x7Cu, 0x01u, 0x75u, 0x50u,
        0x8Bu, 0x4Eu, 0x48u, 0x85u, 0xC9u, 0x74u, 0x49u,
        0x0Fu, 0xB7u, 0x46u, 0x3Cu, 0x6Bu, 0xC0u, 0x05u, 0x3Bu, 0x41u, 0x24u, 0x7Du, 0x3Du,
        0x8Bu, 0x86u, 0xE0u, 0x00u, 0x00u, 0x00u, 0x85u, 0xC0u, 0x74u, 0x06u,
        0x8Bu, 0x48u, 0x08u, 0x8Bu, 0x41u, 0x68u, 0xC1u, 0xE8u, 0x01u,
        0x83u, 0xE8u, 0x3Cu, 0xF7u, 0xD8u, 0x50u,
        0xB8u, 0x60u, 0x5Fu, 0x4Bu, 0x00u, 0xFFu, 0xD0u, 0x85u, 0xC0u, 0x74u, 0x19u,
        0x6Au, 0x78u, 0x58u, 0x2Bu, 0x86u, 0x90u, 0x00u, 0x00u, 0x00u, 0x99u, 0x6Au, 0x14u,
        0x59u, 0xF7u, 0xF1u, 0x88u, 0x86u, 0x80u, 0x00u, 0x00u, 0x00u,
        0xC6u, 0x46u, 0x7Cu, 0x06u, 0x47u, 0x81u, 0xFFu, 0xFAu, 0x00u, 0x00u, 0x00u, 0x7Cu, 0x80u,
        0x5Eu, 0x5Fu, 0x68u, 0xF0u, 0x5Fu, 0x45u, 0x00u, 0xC3u
      };
      writePatch((LPVOID)lowDurabilityChaosAddr, codeLowDurabilityChaosPe2, sizeof(codeLowDurabilityChaosPe2));
      if (field<DWORD>(san9::injection2026::LowDurabilityChaosEnabled) != 0) {
        writeRelCall(0x51393Fu, lowDurabilityChaosAddr);
      } else {
        static constexpr BYTE kOrigLowDurabilityChaos[5] = { 0xE8u, 0xACu, 0x26u, 0xF4u, 0xFFu };
        writePatch((LPVOID)0x51393Fu, kOrigLowDurabilityChaos, sizeof(kOrigLowDurabilityChaos));
      }

      // 25d. MaxCaptiveCoef (PE2 0x0046A6DB 6B & 0x0046A9B3 5B; active when < 10)
      const DWORD maxCaptiveVal = field<DWORD>(san9::injection2026::MaxCaptiveCoef);
      const BYTE maxCaptiveCoef = static_cast<BYTE>(maxCaptiveVal & 0xFFu);
      writePatch((LPVOID)maxCaptiveCoefAddr, &maxCaptiveCoef, 1u);

      BYTE codeSetMaxCaptivePe2[45] = {
        0x8Bu, 0x85u, 0x90u, 0x00u, 0x00u, 0x00u, 0x8Bu, 0xD0u,
        0xF6u, 0x45u, 0x20u, 0x01u, 0x74u, 0x18u, 0x50u,
        0x0Fu, 0xB6u, 0x0Du, 0x00u, 0x00u, 0x00u, 0x00u, // [+0x12] maxCaptiveCoefAddr
        0xF7u, 0xE9u, 0xB1u, 0x0Au, 0xF7u, 0xF9u, 0x85u, 0xD2u, 0x74u, 0x01u, 0x40u,
        0x8Bu, 0xD0u, 0x58u, 0x8Bu, 0xCDu,
        0x89u, 0x15u, 0x00u, 0x00u, 0x00u, 0x00u,        // [+0x28] maxCaptiveLimitAddr
        0xC3u
      };
      writeLe32(codeSetMaxCaptivePe2 + 0x12, maxCaptiveCoefAddr);
      writeLe32(codeSetMaxCaptivePe2 + 0x28, maxCaptiveLimitAddr);
      writePatch((LPVOID)setMaxCaptiveAddr, codeSetMaxCaptivePe2, sizeof(codeSetMaxCaptivePe2));

      BYTE codeGetMaxCaptivePe2[23] = {
        0x8Bu, 0x44u, 0x24u, 0x5Cu,
        0x3Bu, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u,        // [+0x06] maxCaptiveLimitAddr
        0x7Du, 0x06u, 0x68u, 0xB0u, 0x1Du, 0x45u, 0x00u, 0xC3u,
        0x33u, 0xC0u, 0xC2u, 0x08u, 0x00u
      };
      writeLe32(codeGetMaxCaptivePe2 + 0x06, maxCaptiveLimitAddr);
      writePatch((LPVOID)getMaxCaptiveAddr, codeGetMaxCaptivePe2, sizeof(codeGetMaxCaptivePe2));

      if (maxCaptiveVal < 10u) {
        writeRelCallNop6(0x46A6DBu, setMaxCaptiveAddr);
        writeRelCall(0x46A9B3u, getMaxCaptiveAddr);
      } else {
        static constexpr BYTE kOrigSetMaxCaptive[6] = { 0x8Bu, 0x85u, 0x90u, 0x00u, 0x00u, 0x00u };
        static constexpr BYTE kOrigGetMaxCaptive[5] = { 0xE8u, 0xF8u, 0x73u, 0xFEu, 0xFFu };
        writePatch((LPVOID)0x46A6DBu, kOrigSetMaxCaptive, sizeof(kOrigSetMaxCaptive));
        writePatch((LPVOID)0x46A9B3u, kOrigGetMaxCaptive, sizeof(kOrigGetMaxCaptive));
      }

      // 25e. LeaderInspireEnabled (PE2 0x004A1F47, 5B reversible call)
      static constexpr BYTE codeLeaderInspirePe2[213] = {
        0x57u, 0x55u, 0x53u, 0x80u, 0x78u, 0x06u, 0x03u, 0x74u, 0x09u,
        0x83u, 0xC0u, 0x58u, 0xF6u, 0x40u, 0x22u, 0x40u, 0x74u, 0x3Fu,
        0x83u, 0x78u, 0x38u, 0x46u, 0x7Du, 0x39u, 0x83u, 0x78u, 0x24u, 0x01u, 0x75u, 0x33u,
        0x8Bu, 0xE8u, 0x8Bu, 0xDAu, 0x8Bu, 0xC8u, 0x8Bu, 0x01u, 0xFFu, 0x90u, 0xBCu, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC0u, 0x74u, 0x21u, 0x83u, 0xB8u, 0x84u, 0x00u, 0x00u, 0x00u, 0x01u, 0x7Fu, 0x18u,
        0x83u, 0xB8u, 0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x75u, 0x0Fu,
        0x8Bu, 0xF8u, 0x6Au, 0x04u, 0xB8u, 0x60u, 0x5Fu, 0x4Bu, 0x00u, 0xFFu, 0xD0u,
        0x85u, 0xC0u, 0x75u, 0x02u, 0xEBu, 0x77u,
        0x8Bu, 0xCFu, 0xB8u, 0x50u, 0xFAu, 0x44u, 0x00u, 0xFFu, 0xD0u,
        0x99u, 0x6Au, 0x18u, 0x59u, 0xF7u, 0xF1u, 0x3Cu, 0x06u, 0x7Du, 0x02u, 0xB0u, 0x06u,
        0x01u, 0x45u, 0x38u, 0x8Bu, 0x45u, 0x74u, 0x85u, 0xC0u, 0x74u, 0x4Bu,
        0xF6u, 0x40u, 0x34u, 0x01u, 0x75u, 0x16u, 0x80u, 0x7Bu, 0x06u, 0x03u, 0x74u, 0x03u, 0x83u, 0xC3u, 0x58u,
        0x8Bu, 0x43u, 0x74u, 0x85u, 0xC0u, 0x74u, 0x35u, 0xF6u, 0x40u, 0x34u, 0x01u, 0x74u, 0x2Fu,
        0x55u, 0x55u, 0x8Bu, 0xCEu, 0xB8u, 0x10u, 0x16u, 0x51u, 0x00u, 0xFFu, 0xD0u,
        0x57u, 0x6Au, 0x01u, 0x68u, 0xB4u, 0x1Au, 0x00u, 0x00u, 0xB8u, 0xD0u, 0x44u, 0x57u, 0x00u, 0xFFu, 0xD0u,
        0x6Au, 0x01u, 0x6Au, 0x00u, 0x68u, 0xAAu, 0x00u, 0x00u, 0x00u, 0x50u, 0x57u,
        0xB8u, 0xA0u, 0x4Fu, 0x48u, 0x00u, 0xFFu, 0xD0u, 0x83u, 0xC4u, 0x20u,
        0x6Au, 0x1Cu, 0x55u, 0x55u, 0x8Bu, 0xCEu, 0xB8u, 0x80u, 0x16u, 0x51u, 0x00u, 0xFFu, 0xD0u,
        0x5Bu, 0x5Du, 0x5Fu, 0x8Bu, 0xCEu, 0x68u, 0x20u, 0x15u, 0x4Au, 0x00u, 0xC3u
      };
      writePatch((LPVOID)leaderInspireAddr, codeLeaderInspirePe2, sizeof(codeLeaderInspirePe2));
      if (field<DWORD>(san9::injection2026::LeaderInspireEnabled) != 0) {
        writeRelCall(0x4A1F47u, leaderInspireAddr);
      } else {
        static constexpr BYTE kOrigLeaderInspire[5] = { 0xE8u, 0xD4u, 0xF5u, 0xFFu, 0xFFu };
        writePatch((LPVOID)0x4A1F47u, kOrigLeaderInspire, sizeof(kOrigLeaderInspire));
      }
    }
  }

  // 26. Killer Probability, Linkage, Damage & Water Skills (Phase 2D-2, allocBase + 0xAF10..0xB3BF)
  {
    if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
    {
      const auto writeLe32 = [](BYTE *dst, DWORD value)
      {
        std::memcpy(dst, &value, sizeof(value));
      };
      const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[5] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };
      const auto writeRelCallNop6 = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[6] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu),
          0x90u
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };

      const DWORD secondKillerPersonAddr      = allocBase + 0xAF10u; // 4B DWORD ([edi - 4])
      const DWORD secondKillerIdAddr          = allocBase + 0xAF14u; // 12B (id[4]/idx/arrCoef/probs[4])
      const DWORD weakenLongRangeKillerAddr   = allocBase + 0xAF20u; // 84B (0xAF20..0xAF73)
      const DWORD blockPropAddr               = allocBase + 0xAFB0u; // 30B (0xAFB0..0xAFCD)
      const DWORD abilityKillerPropAddr       = allocBase + 0xAFE0u; // 84B (0xAFE0..0xB033)
      const DWORD fightToKillerAddr           = allocBase + 0xB040u; // 27B (0xB040..0xB05A)
      const DWORD waterKillerPropAddr         = allocBase + 0xB060u; // 90B (0xB060..0xB0B9)
      const DWORD judgeKillerLinkageAddr      = allocBase + 0xB0C0u; // 37B (0xB0C0..0xB0E4)
      const DWORD killerArrayCoefAddr         = allocBase + 0xB0F0u; // 130B (0xB0F0..0xB171)
      const DWORD secondKillerAddr            = allocBase + 0xB180u; // 408B (0xB180..0xB317)
      const DWORD secondKillerIntervalAddr    = allocBase + 0xB320u; // 54B (0xB320..0xB355)
      const DWORD clearSecondKillerPersonAddr = allocBase + 0xB360u; // 13B (0xB360..0xB36C)
      const DWORD addWaterKillerAddr          = allocBase + 0xB370u; // 53B (0xB370..0xB3A4)
      const DWORD enableWaterKillerAddr       = allocBase + 0xB3B0u; // 16B (0xB3B0..0xB3BF)
      const DWORD soldierCommandKillerAddr    = allocBase + 0xB3C0u; // 100B (0xB3C0..0xB423)
      const DWORD updateKillerDamageAddr      = allocBase + 0xB430u; // 52B (0xB430..0xB463)

      // 26a. KillerPowerCoef, WeakenLongRangeKillerEnabled, SoldierCommandKillerEnabled & SoldierSubKillerEnabled (PE2 0x00507C57, 5B reversible call)
      const DWORD killerPowerCoef = field<DWORD>(san9::injection2026::KillerPowerCoef);
      const bool weakenLongRange = field<DWORD>(san9::injection2026::WeakenLongRangeKillerEnabled) != 0;
      const bool soldierCommandKiller = field<DWORD>(san9::injection2026::SoldierCommandKillerEnabled) != 0;
      const bool soldierSubKiller = field<DWORD>(san9::injection2026::SoldierSubKillerEnabled) != 0;

      BYTE codeSoldierCommandKillerPe2[100] = {
        0x56u, 0x8Bu, 0xF1u, 0x8Bu, 0x4Du, 0x3Cu, 0x85u, 0xC9u, 0x74u, 0x1Fu, 0x8Bu, 0x41u,
        0x30u, 0x3Du, 0x10u, 0x27u, 0x00u, 0x00u, 0x7Du, 0x17u, 0x50u, 0xFFu, 0x15u, 0x1Cu,
        0xF3u, 0x60u, 0x00u, 0x5Au, 0x0Fu, 0xAFu, 0x06u, 0x99u, 0xB9u, 0x64u, 0x00u, 0x00u,
        0x00u, 0xF7u, 0xF1u, 0x89u, 0x06u, 0x5Eu, 0xC3u, 0x50u, 0x8Bu, 0x4Du, 0x30u, 0x85u,
        0xC9u, 0x74u, 0x2Eu, 0x8Bu, 0x41u, 0x68u, 0x83u, 0xE8u, 0x3Cu, 0x85u, 0xC0u, 0x7Du,
        0x02u, 0x33u, 0xC0u, 0x69u, 0xC0u, 0xE8u, 0x03u, 0x00u, 0x00u, 0x59u, 0x3Bu, 0xC1u,
        0x7Eu, 0x02u, 0x8Bu, 0xC1u, 0x05u, 0xA0u, 0x86u, 0x01u, 0x00u, 0xC1u, 0xE8u, 0x04u,
        0x0Fu, 0xAFu, 0x06u, 0xB9u, 0x6Au, 0x18u, 0x00u, 0x00u, 0x99u, 0xF7u, 0xF1u, 0xEBu,
        0xC6u, 0x58u, 0x5Eu, 0xC3u
      };
      codeSoldierCommandKillerPe2[0x25] = soldierSubKiller ? 0xF7u : 0xEBu;
      codeSoldierCommandKillerPe2[0x26] = soldierSubKiller ? 0xF1u : 0x02u;
      codeSoldierCommandKillerPe2[0x60] = soldierCommandKiller ? 0xC6u : 0xC8u;
      writePatch((LPVOID)soldierCommandKillerAddr, codeSoldierCommandKillerPe2, sizeof(codeSoldierCommandKillerPe2));

      BYTE codeWeakenLongRangeKillerPe2[84] = {
        0x56u, 0x8Bu, 0xF1u, 0x8Bu, 0x4Du, 0x40u, 0x85u, 0xC9u, 0x74u, 0x48u, 0xF6u, 0x41u,
        0x20u, 0x01u, 0x74u, 0x42u, 0x8Bu, 0x45u, 0x34u, 0x3Cu, 0x06u, 0x7Cu, 0x3Bu, 0x3Cu,
        0x0Bu, 0x7Fu, 0x37u, 0x3Cu, 0x08u, 0x7Eu, 0x14u, 0x8Bu, 0x55u, 0x3Cu, 0x85u, 0xD2u,
        0x74u, 0x2Cu, 0x8Bu, 0x42u, 0x6Cu, 0x85u, 0xC0u, 0x74u, 0x25u, 0x80u, 0x78u, 0x04u,
        0x08u, 0x74u, 0x1Fu, 0x0Fu, 0xB7u, 0x41u, 0xE4u, 0x2Du, 0x00u, 0x08u, 0x00u, 0x00u,
        0xF7u, 0xD8u, 0x3Du, 0x00u, 0x04u, 0x00u, 0x00u, 0x7Du, 0x05u, 0xB8u, 0x00u, 0x04u,
        0x00u, 0x00u, 0x0Fu, 0xAFu, 0x06u, 0xC1u, 0xE8u, 0x0Bu, 0x89u, 0x06u, 0x5Eu, 0xC3u
      };
      codeWeakenLongRangeKillerPe2[0] = weakenLongRange ? 0x56u : 0xC3u;
      writePatch((LPVOID)weakenLongRangeKillerAddr, codeWeakenLongRangeKillerPe2, sizeof(codeWeakenLongRangeKillerPe2));

      BYTE codeUpdateKillerDamagePe2[52] = {
        0x50u, 0x8Du, 0x4Cu, 0x24u, 0x14u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, 0xFFu, 0xD0u,
        0x8Du, 0x4Cu, 0x24u, 0x14u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, 0xFFu, 0xD0u, 0x8Bu,
        0x44u, 0x24u, 0x14u, 0x6Bu, 0xC0u, 0x0Au, 0x99u, 0xB9u, 0x0Au, 0x00u, 0x00u, 0x00u,
        0xF7u, 0xF1u, 0x89u, 0x44u, 0x24u, 0x14u, 0x58u, 0xBEu, 0x0Au, 0x00u, 0x00u, 0x00u,
        0x83u, 0xF8u, 0x06u, 0xC3u
      };
      writeLe32(codeUpdateKillerDamagePe2 + 0x06, soldierCommandKillerAddr);
      writeLe32(codeUpdateKillerDamagePe2 + 0x11, weakenLongRangeKillerAddr);
      codeUpdateKillerDamagePe2[0x1D] = static_cast<BYTE>(killerPowerCoef & 0xFFu);
      writePatch((LPVOID)updateKillerDamageAddr, codeUpdateKillerDamagePe2, sizeof(codeUpdateKillerDamagePe2));

      if (killerPowerCoef != 10u || weakenLongRange || soldierCommandKiller || soldierSubKiller) {
        writeRelCall(0x507C57u, updateKillerDamageAddr);
      } else {
        static constexpr BYTE kOrigUpdateKillerDamage[5] = { 0xBEu, 0x0Au, 0x00u, 0x00u, 0x00u };
        writePatch((LPVOID)0x507C57u, kOrigUpdateKillerDamage, sizeof(kOrigUpdateKillerDamage));
      }

      // 26b. BlockPropCoef (PE2 0x0050BC11, 5B always-on call; undo restores vanilla B8 1F 85 EB 51)
      const DWORD blockPropCoef = field<DWORD>(san9::injection2026::BlockPropCoef);
      const BYTE blockDivisor = static_cast<BYTE>((blockPropCoef * 2u < 40u) ? (40u - blockPropCoef * 2u) : 1u);
      BYTE codeBlcokPropPe2[30] = {
        0x85u, 0xFFu, 0x7Eu, 0x03u, 0x83u, 0xEFu, 0x05u, 0xB9u, 0x1Eu, 0x00u, 0x00u, 0x00u,
        0x99u, 0xF7u, 0xF1u, 0x83u, 0xF8u, 0x32u, 0x7Eu, 0x02u, 0xB0u, 0x32u, 0x68u, 0x2Au,
        0xBCu, 0x50u, 0x00u, 0xC2u, 0x04u, 0x00u
      };
      codeBlcokPropPe2[0x08] = blockDivisor;
      writePatch((LPVOID)blockPropAddr, codeBlcokPropPe2, sizeof(codeBlcokPropPe2));
      writeRelCall(0x50BC11u, blockPropAddr);

      // 26c. AbilityKillerPropEnabled (PE2 0x005077C0, 6B reversible call+nop)
      static constexpr BYTE codeAbilityKillerPropPe2[84] = {
        0x53u, 0x8Bu, 0xD9u, 0x83u, 0xFBu, 0x05u, 0x7Eu, 0x03u, 0x6Au, 0x05u, 0x5Bu, 0x8Bu,
        0x4Eu, 0x30u, 0x85u, 0xC9u, 0x74u, 0x3Eu, 0x8Bu, 0x91u, 0xF8u, 0x00u, 0x00u, 0x00u,
        0x85u, 0xD2u, 0x74u, 0x34u, 0x83u, 0x7Au, 0x54u, 0x06u, 0x7Du, 0x05u, 0xFFu, 0x71u,
        0x68u, 0xEBu, 0x03u, 0xFFu, 0x71u, 0x58u, 0xB8u, 0x70u, 0xDBu, 0x41u, 0x00u, 0xFFu,
        0xD0u, 0x5Au, 0x83u, 0xC0u, 0x3Cu, 0x3Du, 0x96u, 0x00u, 0x00u, 0x00u, 0x7Eu, 0x05u,
        0xB8u, 0x96u, 0x00u, 0x00u, 0x00u, 0xF7u, 0x6Cu, 0x9Cu, 0x14u, 0xB9u, 0x64u, 0x00u,
        0x00u, 0x00u, 0xF7u, 0xF9u, 0x89u, 0x44u, 0x9Cu, 0x14u, 0x8Bu, 0xC3u, 0x5Bu, 0xC3u
      };
      writePatch((LPVOID)abilityKillerPropAddr, codeAbilityKillerPropPe2, sizeof(codeAbilityKillerPropPe2));
      if (field<DWORD>(san9::injection2026::AbilityKillerPropEnabled) != 0) {
        writeRelCallNop6(0x5077C0u, abilityKillerPropAddr);
      } else {
        static constexpr BYTE kOrigAbilityKillerProp[6] = { 0xFFu, 0x15u, 0x08u, 0xF3u, 0x60u, 0x00u };
        writePatch((LPVOID)0x5077C0u, kOrigAbilityKillerProp, sizeof(kOrigAbilityKillerProp));
      }

      // 26d. FightKillerPropEnabled (PE2 0x004A173F, 6B reversible call+nop)
      static constexpr BYTE codeFightToKillerPe2[27] = {
        0x8Bu, 0x03u, 0x8Bu, 0xCBu, 0xFFu, 0x50u, 0x64u, 0x85u, 0xC0u, 0x74u, 0x0Au, 0x8Bu,
        0x40u, 0x38u, 0x83u, 0xE8u, 0x50u, 0x01u, 0x44u, 0x24u, 0x04u, 0xFFu, 0x25u, 0xF0u,
        0xF2u, 0x60u, 0x00u
      };
      writePatch((LPVOID)fightToKillerAddr, codeFightToKillerPe2, sizeof(codeFightToKillerPe2));
      if (field<DWORD>(san9::injection2026::FightKillerPropEnabled) != 0) {
        writeRelCallNop6(0x4A173Fu, fightToKillerAddr);
      } else {
        static constexpr BYTE kOrigFightToKiller[6] = { 0xFFu, 0x15u, 0xF0u, 0xF2u, 0x60u, 0x00u };
        writePatch((LPVOID)0x4A173Fu, kOrigFightToKiller, sizeof(kOrigFightToKiller));
      }

      // 26e. UpdateWaterKillerPropEnabled (PE2 0x0050ED54, 5B reversible call)
      static constexpr BYTE codeWaterKillerPropPe2[90] = {
        0xB8u, 0x80u, 0x36u, 0x47u, 0x00u, 0xFFu, 0xD0u, 0x8Bu, 0xF8u, 0x85u, 0xFFu, 0x74u,
        0x4Au, 0xBBu, 0x80u, 0x22u, 0x45u, 0x00u, 0x8Bu, 0x8Eu, 0x80u, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC9u, 0x74u, 0x3Bu, 0x8Bu, 0x51u, 0x70u, 0x85u, 0xD2u, 0x74u, 0x34u, 0x0Fu,
        0xB6u, 0x42u, 0x04u, 0x83u, 0xE8u, 0x15u, 0x85u, 0xC0u, 0x7Cu, 0x29u, 0x3Cu, 0x02u,
        0x7Fu, 0x25u, 0x74u, 0x0Bu, 0x04u, 0x0Cu, 0x50u, 0x8Bu, 0xCFu, 0xFFu, 0xD3u, 0x85u,
        0xC0u, 0x75u, 0x18u, 0x6Au, 0x0Eu, 0x8Bu, 0xCFu, 0xFFu, 0xD3u, 0x85u, 0xC0u, 0x75u,
        0x0Eu, 0xFFu, 0x15u, 0xDCu, 0xF2u, 0x60u, 0x00u, 0xA8u, 0x01u, 0x75u, 0x04u, 0xC6u,
        0x04u, 0x24u, 0x7Au, 0x8Bu, 0xC7u, 0xC3u
      };
      writePatch((LPVOID)waterKillerPropAddr, codeWaterKillerPropPe2, sizeof(codeWaterKillerPropPe2));
      if (field<DWORD>(san9::injection2026::UpdateWaterKillerPropEnabled) != 0) {
        writeRelCall(0x50ED54u, waterKillerPropAddr);
      } else {
        static constexpr BYTE kOrigWaterKillerProp[5] = { 0xE8u, 0x27u, 0x49u, 0xF6u, 0xFFu };
        writePatch((LPVOID)0x50ED54u, kOrigWaterKillerProp, sizeof(kOrigWaterKillerProp));
      }

      // 26f. AlikeKillerLinkageEnabled & SecondKillerEnabled (PE2 0x0050AEB5 6B, 0x0050F119 5B, 0x00507DE5 5B, 0x00507694 5B)
      const bool alikeKillerLinkage = field<DWORD>(san9::injection2026::AlikeKillerLinkageEnabled) != 0;
      const bool secondKiller = field<DWORD>(san9::injection2026::SecondKillerEnabled) != 0;
      BYTE codeJudgeKillerLinkagePe2[37] = {
        0xEBu, 0x0Eu, 0x39u, 0x44u, 0x24u, 0x20u, 0x74u, 0x14u, 0x68u, 0x37u, 0xAFu, 0x50u,
        0x00u, 0xC2u, 0x04u, 0x00u, 0x8Bu, 0x50u, 0x54u, 0x8Bu, 0x4Cu, 0x24u, 0x20u, 0x39u,
        0x51u, 0x54u, 0x75u, 0xECu, 0x3Bu, 0x85u, 0xF8u, 0x00u, 0x00u, 0x00u, 0x75u, 0xE4u,
        0xC3u
      };
      codeJudgeKillerLinkagePe2[1] = alikeKillerLinkage ? 0x0Eu : 0x00u;
      writePatch((LPVOID)judgeKillerLinkageAddr, codeJudgeKillerLinkagePe2, sizeof(codeJudgeKillerLinkagePe2));
      if (alikeKillerLinkage || secondKiller) {
        writeRelCallNop6(0x50AEB5u, judgeKillerLinkageAddr);
      } else {
        static constexpr BYTE kOrigJudgeKillerLinkage[6] = { 0x39u, 0x44u, 0x24u, 0x1Cu, 0x75u, 0x7Cu };
        writePatch((LPVOID)0x50AEB5u, kOrigJudgeKillerLinkage, sizeof(kOrigJudgeKillerLinkage));
      }

      static constexpr BYTE codeKillerArrayCoefPe2[130] = {
        0xB8u, 0xCCu, 0xCCu, 0xCCu, 0x0Cu, 0x8Bu, 0x51u, 0x54u, 0x80u, 0xFAu, 0x04u, 0x75u,
        0x06u, 0x6Bu, 0xC0u, 0x08u, 0xC2u, 0x04u, 0x00u, 0x7Cu, 0x06u, 0x6Bu, 0xC0u, 0x05u,
        0xC2u, 0x04u, 0x00u, 0x8Bu, 0x4Cu, 0x24u, 0x04u, 0x80u, 0xFAu, 0x02u, 0x75u, 0x18u,
        0x8Au, 0x51u, 0x04u, 0x80u, 0xFAu, 0x02u, 0x74u, 0x0Au, 0x80u, 0xFAu, 0x05u, 0x74u,
        0x05u, 0x80u, 0xFAu, 0x10u, 0x75u, 0xDFu, 0x6Bu, 0xC0u, 0x0Au, 0xC2u, 0x04u, 0x00u,
        0x80u, 0xFAu, 0x03u, 0x75u, 0x14u, 0x8Au, 0x51u, 0x04u, 0x80u, 0xFAu, 0x04u, 0x74u,
        0xEDu, 0x80u, 0xFAu, 0x05u, 0x74u, 0xE8u, 0x80u, 0xFAu, 0x08u, 0x74u, 0xE3u, 0xEBu,
        0xC0u, 0x80u, 0xFAu, 0x01u, 0x75u, 0x19u, 0x8Au, 0x51u, 0x04u, 0x80u, 0xFAu, 0x02u,
        0x74u, 0xD4u, 0x80u, 0xFAu, 0x03u, 0x74u, 0xCFu, 0x80u, 0xFAu, 0x10u, 0x74u, 0xCAu,
        0x80u, 0xFAu, 0x11u, 0x74u, 0xC5u, 0xEBu, 0xA2u, 0x8Au, 0x51u, 0x04u, 0x80u, 0xFAu,
        0x00u, 0x74u, 0xBBu, 0x80u, 0xFAu, 0x01u, 0x74u, 0xB6u, 0xEBu, 0x93u
      };
      writePatch((LPVOID)killerArrayCoefAddr, codeKillerArrayCoefPe2, sizeof(codeKillerArrayCoefPe2));

      BYTE codeSecondKillerPe2[408] = {
        0xBFu, 0x00u, 0x00u, 0x00u, 0x00u, 0x8Bu, 0x4Eu, 0x38u, 0x8Bu, 0x49u, 0x08u, 0x3Bu,
        0x4Fu, 0xFCu, 0x75u, 0x64u, 0x8Bu, 0x1Fu, 0x85u, 0xDBu, 0x74u, 0x41u, 0x0Fu, 0xB6u,
        0x47u, 0x04u, 0x40u, 0x88u, 0x47u, 0x04u, 0x83u, 0xC0u, 0x05u, 0x0Fu, 0xB6u, 0x04u,
        0x38u, 0x50u, 0xB8u, 0x60u, 0x5Fu, 0x4Bu, 0x00u, 0xFFu, 0xD0u, 0x0Fu, 0xB6u, 0xD3u,
        0xC1u, 0xEBu, 0x08u, 0x85u, 0xC0u, 0x74u, 0xDBu, 0x4Au, 0x52u, 0xB8u, 0xC0u, 0x69u,
        0x45u, 0x00u, 0xFFu, 0xD0u, 0x5Au, 0x89u, 0x1Fu, 0x8Bu, 0x4Fu, 0xFCu, 0x8Bu, 0x99u,
        0xF8u, 0x00u, 0x00u, 0x00u, 0x89u, 0x81u, 0xF8u, 0x00u, 0x00u, 0x00u, 0xE9u, 0xE8u,
        0x00u, 0x00u, 0x00u, 0x8Du, 0x4Eu, 0x34u, 0xB8u, 0x10u, 0x94u, 0x43u, 0x00u, 0xFFu,
        0xD0u, 0x83u, 0x7Eu, 0x40u, 0x00u, 0x75u, 0x9Eu, 0x33u, 0xC0u, 0x89u, 0x47u, 0xFCu,
        0x68u, 0xEDu, 0xF0u, 0x50u, 0x00u, 0xC2u, 0x04u, 0x00u, 0x89u, 0x4Fu, 0xFCu, 0x33u,
        0xDBu, 0x89u, 0x1Fu, 0x88u, 0x5Fu, 0x04u, 0x8Bu, 0x81u, 0xF8u, 0x00u, 0x00u, 0x00u,
        0x85u, 0xC0u, 0x74u, 0xCFu, 0x8Bu, 0x40u, 0x54u, 0x83u, 0xF8u, 0x03u, 0x7Eu, 0x5Au,
        0x83u, 0xF8u, 0x08u, 0x7Fu, 0xC2u, 0x83u, 0xF8u, 0x06u, 0x7Cu, 0xBDu, 0x8Bu, 0x41u,
        0x50u, 0x6Bu, 0xC0u, 0x03u, 0xD1u, 0xE8u, 0x3Bu, 0x41u, 0x58u, 0x7Cu, 0x41u, 0x8Bu,
        0x81u, 0x00u, 0x01u, 0x00u, 0x00u, 0x51u, 0x33u, 0xC9u, 0x41u, 0x8Bu, 0x96u, 0x84u,
        0x00u, 0x00u, 0x00u, 0xF6u, 0x42u, 0x20u, 0x01u, 0xBAu, 0x00u, 0x00u, 0x00u, 0x00u,
        0x74u, 0x06u, 0xC1u, 0xE8u, 0x06u, 0x83u, 0xC1u, 0x06u, 0xA8u, 0x01u, 0x74u, 0x05u,
        0x88u, 0x0Cu, 0x1Fu, 0xB6u, 0x01u, 0xD1u, 0xE8u, 0x42u, 0x80u, 0xFAu, 0x03u, 0x7Cu,
        0x08u, 0xF6u, 0xC6u, 0x01u, 0x74u, 0x01u, 0x43u, 0x33u, 0xD2u, 0x41u, 0x80u, 0xF9u,
        0x0Cu, 0x7Eu, 0xE1u, 0x59u, 0xEBu, 0x55u, 0x8Bu, 0x41u, 0x58u, 0x6Bu, 0xC0u, 0x03u,
        0xD1u, 0xE8u, 0x3Bu, 0x41u, 0x50u, 0x7Cu, 0xF1u, 0x8Bu, 0x81u, 0x02u, 0x01u, 0x00u,
        0x00u, 0x8Bu, 0x96u, 0x84u, 0x00u, 0x00u, 0x00u, 0xF6u, 0x42u, 0x20u, 0x01u, 0x75u,
        0x0Au, 0xF6u, 0xC4u, 0x01u, 0x74u, 0x05u, 0xC6u, 0x04u, 0x1Fu, 0x19u, 0x43u, 0xF6u,
        0xC4u, 0x02u, 0x74u, 0x05u, 0xC6u, 0x04u, 0x1Fu, 0x1Au, 0x43u, 0xA8u, 0x80u, 0x74u,
        0x05u, 0xC6u, 0x04u, 0x1Fu, 0x18u, 0x43u, 0xF6u, 0xC4u, 0x08u, 0x74u, 0x05u, 0xC6u,
        0x04u, 0x1Fu, 0x1Cu, 0x43u, 0x80u, 0xFBu, 0x04u, 0x7Du, 0x0Au, 0xF6u, 0xC4u, 0x10u,
        0x74u, 0x05u, 0xC6u, 0x04u, 0x1Fu, 0x1Du, 0x43u, 0x83u, 0xFBu, 0x7Fu, 0x7Fu, 0x29u,
        0x85u, 0xDBu, 0x74u, 0x25u, 0x51u, 0x8Bu, 0x89u, 0xF8u, 0x00u, 0x00u, 0x00u, 0x8Bu,
        0x86u, 0x80u, 0x00u, 0x00u, 0x00u, 0xFFu, 0x70u, 0x6Cu, 0xB8u, 0x00u, 0x00u, 0x00u,
        0x00u, 0xFFu, 0xD0u, 0xC1u, 0xE8u, 0x1Du, 0x88u, 0x47u, 0x05u, 0x59u, 0xC7u, 0x47u,
        0x06u, 0x32u, 0x3Cu, 0x4Bu, 0x5Fu, 0x89u, 0x4Eu, 0x54u, 0x51u, 0x8Bu, 0xCEu, 0xB8u,
        0x40u, 0x9Fu, 0x50u, 0x00u, 0xFFu, 0xD0u, 0x83u, 0xFBu, 0x7Fu, 0x7Cu, 0x09u, 0x8Bu,
        0x4Fu, 0xFCu, 0x89u, 0x99u, 0xF8u, 0x00u, 0x00u, 0x00u, 0x85u, 0xC0u, 0x0Fu, 0x84u,
        0xC7u, 0xFEu, 0xFFu, 0xFFu, 0x68u, 0x3Bu, 0xF1u, 0x50u, 0x00u, 0xC2u, 0x04u, 0x00u
      };
      writeLe32(codeSecondKillerPe2 + 0x01, secondKillerIdAddr);
      writeLe32(codeSecondKillerPe2 + 0x159, killerArrayCoefAddr);
      writePatch((LPVOID)secondKillerAddr, codeSecondKillerPe2, sizeof(codeSecondKillerPe2));

      static constexpr BYTE codeSecondKillerIntervalPe2[54] = {
        0x50u, 0x8Bu, 0x43u, 0x3Cu, 0x85u, 0xC0u, 0x74u, 0x2Au, 0xF6u, 0x40u, 0x20u, 0x01u,
        0x75u, 0x1Bu, 0x8Bu, 0x96u, 0xF8u, 0x00u, 0x00u, 0x00u, 0x85u, 0xD2u, 0x74u, 0x1Au,
        0x8Au, 0x43u, 0x34u, 0x3Cu, 0x1Fu, 0x7Cu, 0x0Eu, 0x3Cu, 0x22u, 0x7Eu, 0x0Fu, 0x80u,
        0x7Au, 0x04u, 0x18u, 0x74u, 0x09u, 0xB1u, 0x02u, 0x58u, 0xC3u, 0x38u, 0x42u, 0x04u,
        0x75u, 0xF7u, 0xB1u, 0x01u, 0x58u, 0xC3u
      };
      writePatch((LPVOID)secondKillerIntervalAddr, codeSecondKillerIntervalPe2, sizeof(codeSecondKillerIntervalPe2));

      BYTE codeClearSecondKillerPersonPe2[13] = {
        0x33u, 0xC0u, 0xA3u, 0x00u, 0x00u, 0x00u, 0x00u, 0x68u, 0xD0u, 0x6Cu, 0x50u, 0x00u, 0xC3u
      };
      writeLe32(codeClearSecondKillerPersonPe2 + 0x03, secondKillerPersonAddr);
      writePatch((LPVOID)clearSecondKillerPersonAddr, codeClearSecondKillerPersonPe2, sizeof(codeClearSecondKillerPersonPe2));

      if (secondKiller) {
        writeRelCall(0x50F119u, secondKillerAddr);
        writeRelCall(0x507DE5u, secondKillerIntervalAddr);
        writeRelCall(0x507694u, clearSecondKillerPersonAddr);
      } else {
        static constexpr BYTE kOrigSecondKiller[5]         = { 0xE8u, 0xF2u, 0xA2u, 0xF2u, 0xFFu };
        static constexpr BYTE kOrigSecondKillerInterval[5] = { 0xB9u, 0x01u, 0x00u, 0x00u, 0x00u };
        static constexpr BYTE kOrigClearSecondKiller[5]    = { 0xE8u, 0x37u, 0xF6u, 0xFFu, 0xFFu };
        writePatch((LPVOID)0x50F119u, kOrigSecondKiller, sizeof(kOrigSecondKiller));
        writePatch((LPVOID)0x507DE5u, kOrigSecondKillerInterval, sizeof(kOrigSecondKillerInterval));
        writePatch((LPVOID)0x507694u, kOrigClearSecondKiller, sizeof(kOrigClearSecondKiller));
      }

      // 26g. AddKillerJianyuEnabled & DisableKillerJianlanEnabled (PE2 0x0050AC20 4B, 0x0050C3E7 5B, 0x004C0390 16B)
      const bool addKillerJianyu = field<DWORD>(san9::injection2026::AddKillerJianyuEnabled) != 0;
      const bool disableKillerJianlan = field<DWORD>(san9::injection2026::DisableKillerJianlanEnabled) != 0;

      static constexpr BYTE codeAddWaterKillerPe2[53] = {
        0x8Bu, 0x8Eu, 0x84u, 0x00u, 0x00u, 0x00u, 0x8Bu, 0x01u, 0xFFu, 0x90u, 0xB4u, 0x00u,
        0x00u, 0x00u, 0x85u, 0xC0u, 0x74u, 0x1Du, 0x8Bu, 0x0Fu, 0x8Bu, 0x86u, 0x84u, 0x00u,
        0x00u, 0x00u, 0x8Bu, 0x11u, 0x6Au, 0x01u, 0x50u, 0xFFu, 0x92u, 0xA8u, 0x00u, 0x00u,
        0x00u, 0x85u, 0xC0u, 0x74u, 0x06u, 0x68u, 0x05u, 0xABu, 0x50u, 0x00u, 0xC3u, 0x68u,
        0xCDu, 0xAAu, 0x50u, 0x00u, 0xC3u
      };
      writePatch((LPVOID)addWaterKillerAddr, codeAddWaterKillerPe2, sizeof(codeAddWaterKillerPe2));
      if (addKillerJianyu) {
        BYTE addWaterPtr[4] = {};
        writeLe32(addWaterPtr, addWaterKillerAddr);
        writePatch((LPVOID)0x50AC20u, addWaterPtr, sizeof(addWaterPtr));
      } else {
        static constexpr BYTE kOrigAddWaterKillerSwitch[4] = { 0x05u, 0xABu, 0x50u, 0x00u };
        writePatch((LPVOID)0x50AC20u, kOrigAddWaterKillerSwitch, sizeof(kOrigAddWaterKillerSwitch));
      }

      BYTE codeEnableWaterKillerPe2[16] = {
        0x83u, 0xF8u, 0x17u, 0x74u, 0x06u, 0x83u, 0xF8u, 0x15u,
        0x74u, 0x01u, 0xC3u, 0x80u, 0x04u, 0x24u, 0x04u, 0xC3u
      };
      codeEnableWaterKillerPe2[4] = disableKillerJianlan ? 0x05u : 0x06u;
      codeEnableWaterKillerPe2[9] = addKillerJianyu ? 0x01u : 0x05u;
      writePatch((LPVOID)enableWaterKillerAddr, codeEnableWaterKillerPe2, sizeof(codeEnableWaterKillerPe2));
      if (addKillerJianyu || disableKillerJianlan) {
        writeRelCall(0x50C3E7u, enableWaterKillerAddr);
      } else {
        static constexpr BYTE kOrigEnableWaterKiller[5] = { 0x83u, 0xF8u, 0x17u, 0x74u, 0x04u };
        writePatch((LPVOID)0x50C3E7u, kOrigEnableWaterKiller, sizeof(kOrigEnableWaterKiller));
      }

      if (disableKillerJianlan) {
        static constexpr BYTE kSwapWaterKillerOrder[16] = {
          0xDBu, 0x74u, 0x07u, 0xBFu, 0x16u, 0x00u, 0x00u, 0x00u,
          0xEBu, 0x14u, 0x85u, 0xEDu, 0x74u, 0x07u, 0xBFu, 0x17u
        };
        writePatch((LPVOID)0x4C0390u, kSwapWaterKillerOrder, sizeof(kSwapWaterKillerOrder));
      } else {
        static constexpr BYTE kOrigWaterKillerOrder[16] = {
          0xEDu, 0x74u, 0x07u, 0xBFu, 0x17u, 0x00u, 0x00u, 0x00u,
          0xEBu, 0x14u, 0x85u, 0xDBu, 0x74u, 0x07u, 0xBFu, 0x16u
        };
        writePatch((LPVOID)0x4C0390u, kOrigWaterKillerOrder, sizeof(kOrigWaterKillerOrder));
      }
    }
  }

  // 27. Dynamic Growth, Basic Ability & Troop Command (Phase 2D-3, allocBase + 0xB470..0xB54F)
  {
    if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
    {
      const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[5] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };
      const auto writeRelCallNop6 = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[6] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu),
          0x90u
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };

      const DWORD expGateAddr               = allocBase + 0x7300u; // 2B gate inside applyPersonConfiguration's cave
      const DWORD dynamicAddAbilityAddr     = allocBase + 0xB4A0u; // 79B (0xB4A0..0xB4EE)
      const DWORD trainBasicAbilityAddr     = allocBase + 0xB500u; // 47B (0xB500..0xB52E)
      const DWORD changeTroopCommandAddr    = allocBase + 0xB530u; // 32B (0xB530..0xB54F, result in edi)
      const DWORD changeTroopCommandEbpAddr = allocBase + 0xB550u; // 32B (0xB550..0xB56F, result in ebp)
      const DWORD previewTroopCommandAddr   = allocBase + 0xB570u; // 36B (0xB570..0xB593, dispatch preview -> eax)

      // 27a. DynamicAddProficiencyEnabled (toggles 2B gate at allocBase+0x7300 shared with applyPersonConfiguration)
      const bool dynProfEnabled = field<DWORD>(san9::injection2026::DynamicAddProficiencyEnabled) != 0;
      const BYTE expGate[2] = {
        dynProfEnabled ? static_cast<BYTE>(0x90u) : static_cast<BYTE>(0xEBu),
        dynProfEnabled ? static_cast<BYTE>(0x90u) : static_cast<BYTE>(0x30u)
      };
      writePatch((LPVOID)expGateAddr, expGate, sizeof(expGate));

      // 27b. DynamicAddAbilityEnabled (PE2 0x00453369, 6B reversible call+nop)
      static constexpr BYTE codeDynamicAddAbilityPe2[79] = {
        0x8Bu, 0x54u, 0x24u, 0x30u, 0x33u, 0xC0u, 0x83u, 0xFAu, 0x03u, 0x77u, 0x0Du, 0x85u,
        0xD2u, 0x75u, 0x05u, 0x8Bu, 0x46u, 0x64u, 0xEBu, 0x04u, 0x8Bu, 0x44u, 0xD6u, 0x44u,
        0x83u, 0xE8u, 0x23u, 0x85u, 0xC0u, 0x7Du, 0x02u, 0x33u, 0xC0u, 0x99u, 0xB9u, 0x0Fu,
        0x00u, 0x00u, 0x00u, 0xF7u, 0xF1u, 0x83u, 0xE8u, 0x05u, 0xF7u, 0xD8u, 0x85u, 0xC0u,
        0x7Fu, 0x05u, 0xB8u, 0x01u, 0x00u, 0x00u, 0x00u, 0x50u, 0x8Bu, 0xCEu, 0x8Bu, 0x01u,
        0xFFu, 0x50u, 0x3Cu, 0x85u, 0xC0u, 0x58u, 0x75u, 0x01u, 0x40u, 0x89u, 0x44u, 0x24u,
        0x04u, 0xFFu, 0x25u, 0xF0u, 0xF2u, 0x60u, 0x00u
      };
      writePatch((LPVOID)dynamicAddAbilityAddr, codeDynamicAddAbilityPe2, sizeof(codeDynamicAddAbilityPe2));
      if (field<DWORD>(san9::injection2026::DynamicAddAbilityEnabled) != 0) {
        writeRelCallNop6(0x453369u, dynamicAddAbilityAddr);
      } else {
        static constexpr BYTE kOrigDynamicAddAbility[6] = { 0xFFu, 0x15u, 0xF0u, 0xF2u, 0x60u, 0x00u };
        writePatch((LPVOID)0x453369u, kOrigDynamicAddAbility, sizeof(kOrigDynamicAddAbility));
      }

      // 27c. BasicAbilityCoef (PE2 0x0040C1EA, 5B reversible call; active when != 0)
      const DWORD basicAbilityCoef = field<DWORD>(san9::injection2026::BasicAbilityCoef);
      BYTE codeTrainBasicAbilityPe2[47] = {
        0x55u, 0x56u, 0xB8u, 0xA0u, 0x83u, 0x40u, 0x00u, 0xFFu, 0xD0u, 0xB0u, 0x00u, 0x84u,
        0xC0u, 0x74u, 0x1Du, 0x8Du, 0x56u, 0x4Cu, 0x6Au, 0x04u, 0x59u, 0x28u, 0x02u, 0x83u,
        0xC2u, 0x08u, 0x49u, 0x75u, 0xF8u, 0x8Du, 0x96u, 0x34u, 0x01u, 0x00u, 0x00u, 0x6Au,
        0x08u, 0x59u, 0x28u, 0x02u, 0x42u, 0x49u, 0x75u, 0xFAu, 0xC2u, 0x08u, 0x00u
      };
      codeTrainBasicAbilityPe2[0x0A] = static_cast<BYTE>((basicAbilityCoef * 3u) & 0xFFu);
      writePatch((LPVOID)trainBasicAbilityAddr, codeTrainBasicAbilityPe2, sizeof(codeTrainBasicAbilityPe2));
      if (basicAbilityCoef != 0u) {
        writeRelCall(0x40C1EAu, trainBasicAbilityAddr);
      } else {
        static constexpr BYTE kOrigTrainBasicAbility[5] = { 0xE8u, 0xB1u, 0xC1u, 0xFFu, 0xFFu };
        writePatch((LPVOID)0x40C1EAu, kOrigTrainBasicAbility, sizeof(kOrigTrainBasicAbility));
      }

      // 27d. ChangeTroopCommandEnabled (PE2 0x00462686 [CUnitData::GetCommand -> edi],
      //      inlined troop callers 0x00465D57 [GetAntiBuildingAttack -> edi] and
      //      0x00468135 [GetBaseCombatPower -> ebp], plus dispatch formation preview
      //      0x004F2867 [max command over [esi+0x730] -> eax], all 6B reversible call+nop)
      static constexpr BYTE codeChangeTroopCommandPe2[32] = {
        0x8Bu, 0x89u, 0x88u, 0x00u, 0x00u, 0x00u, 0x85u, 0xC9u, 0x74u, 0x13u, 0x8Bu, 0x51u,
        0x08u, 0x85u, 0xD2u, 0x74u, 0x08u, 0x39u, 0x7Au, 0x68u, 0x7Eu, 0x03u, 0x8Bu, 0x7Au,
        0x68u, 0x8Bu, 0x09u, 0xEBu, 0xE9u, 0x33u, 0xC0u, 0xC3u
      };
      static constexpr BYTE codeChangeTroopCommandEbpPe2[32] = {
        0x8Bu, 0x89u, 0x88u, 0x00u, 0x00u, 0x00u, 0x85u, 0xC9u, 0x74u, 0x13u, 0x8Bu, 0x51u,
        0x08u, 0x85u, 0xD2u, 0x74u, 0x08u, 0x39u, 0x6Au, 0x68u, 0x7Eu, 0x03u, 0x8Bu, 0x6Au,
        0x68u, 0x8Bu, 0x09u, 0xEBu, 0xE9u, 0x33u, 0xC0u, 0xC3u
      };
      static constexpr BYTE codePreviewTroopCommandPe2[36] = {
        0x8Bu, 0x8Eu, 0x30u, 0x07u, 0x00u, 0x00u, 0x85u, 0xC9u, 0x74u, 0x13u, 0x8Bu, 0x51u,
        0x08u, 0x85u, 0xD2u, 0x74u, 0x08u, 0x39u, 0x42u, 0x68u, 0x7Eu, 0x03u, 0x8Bu, 0x42u,
        0x68u, 0x8Bu, 0x09u, 0xEBu, 0xE9u, 0x8Bu, 0x8Eu, 0x08u, 0x07u, 0x00u, 0x00u, 0xC3u
      };
      writePatch((LPVOID)changeTroopCommandAddr, codeChangeTroopCommandPe2, sizeof(codeChangeTroopCommandPe2));
      writePatch((LPVOID)changeTroopCommandEbpAddr, codeChangeTroopCommandEbpPe2, sizeof(codeChangeTroopCommandEbpPe2));
      writePatch((LPVOID)previewTroopCommandAddr, codePreviewTroopCommandPe2, sizeof(codePreviewTroopCommandPe2));
      if (field<DWORD>(san9::injection2026::ChangeTroopCommandEnabled) != 0) {
        writeRelCallNop6(0x462686u, changeTroopCommandAddr);
        writeRelCallNop6(0x465D57u, changeTroopCommandAddr);
        writeRelCallNop6(0x468135u, changeTroopCommandEbpAddr);
        writeRelCallNop6(0x4F2867u, previewTroopCommandAddr);
      } else {
        static constexpr BYTE kOrigChangeTroopCommandEax[6] = { 0xFFu, 0x90u, 0xBCu, 0x00u, 0x00u, 0x00u };
        static constexpr BYTE kOrigChangeTroopCommandEdx[6] = { 0xFFu, 0x92u, 0xBCu, 0x00u, 0x00u, 0x00u };
        static constexpr BYTE kOrigPreviewTroopCommand[6]   = { 0x8Bu, 0x8Eu, 0x08u, 0x07u, 0x00u, 0x00u };
        writePatch((LPVOID)0x462686u, kOrigChangeTroopCommandEax, sizeof(kOrigChangeTroopCommandEax));
        writePatch((LPVOID)0x465D57u, kOrigChangeTroopCommandEdx, sizeof(kOrigChangeTroopCommandEdx));
        writePatch((LPVOID)0x468135u, kOrigChangeTroopCommandEax, sizeof(kOrigChangeTroopCommandEax));
        writePatch((LPVOID)0x4F2867u, kOrigPreviewTroopCommand, sizeof(kOrigPreviewTroopCommand));
      }
    }
  }

  // 28. Player Auto Domestic Process & Duel Animation Skip (Phase 2E, allocBase + 0xB620..0xB689)
  {
    // 28a. NotDisplaySlashEnabled (PE2 0x0050CF34, 2B reversible inline)
    if (field<DWORD>(san9::injection2026::NotDisplaySlashEnabled) != 0) {
      static constexpr BYTE kSkipSlashAnim[2] = { 0xEBu, 0x0Au };
      writePatch((LPVOID)0x50CF34u, kSkipSlashAnim, sizeof(kSkipSlashAnim));
    } else {
      static constexpr BYTE kOrigSlashAnim[2] = { 0x55u, 0x50u };
      writePatch((LPVOID)0x50CF34u, kOrigSlashAnim, sizeof(kOrigSlashAnim));
    }

    // 28b. PlayerAutoProcessEnabled (PE2 0x0051814C & 0x004C571E, 5B reversible calls)
    if (const DWORD allocBase = field<DWORD>(san9::layout2026::AllocationBase); allocBase != 0)
    {
      const auto writeRelCall = [&](DWORD patchAddress, DWORD targetAddress)
      {
        const DWORD rel = targetAddress - (patchAddress + 5u);
        const BYTE callPatch[5] = {
          0xE8u,
          static_cast<BYTE>(rel & 0xFFu),
          static_cast<BYTE>((rel >> 8u) & 0xFFu),
          static_cast<BYTE>((rel >> 16u) & 0xFFu),
          static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        writePatch((LPVOID)patchAddress, callPatch, sizeof(callPatch));
      };

      const DWORD playerAutoProcessAddr = allocBase + 0xB620u; // 59B (0xB620..0xB65A)
      const DWORD autoProcessTaskAddr   = allocBase + 0xB660u; // 42B (0xB660..0xB689)

      static constexpr BYTE codePlayerAutoProcessPe2[59] = {
        0x8Bu, 0x41u, 0x3Cu, 0x85u, 0xC0u, 0x74u, 0x2Eu, 0x8Bu, 0x40u, 0x08u, 0x85u, 0xC0u,
        0x74u, 0x27u, 0xF6u, 0x40u, 0x72u, 0x08u, 0x74u, 0x0Eu, 0x80u, 0x60u, 0x72u, 0xF7u,
        0x80u, 0x48u, 0x34u, 0x01u, 0xC6u, 0x40u, 0x24u, 0x00u, 0xEBu, 0x13u, 0xF6u, 0x40u,
        0x34u, 0x01u, 0x74u, 0x0Du, 0x80u, 0x48u, 0x72u, 0x08u, 0x80u, 0x60u, 0x34u, 0xFEu,
        0xC6u, 0x40u, 0x24u, 0x01u, 0xC3u, 0x68u, 0x70u, 0xF5u, 0x46u, 0x00u, 0xC3u
      };
      static constexpr BYTE codeAutoProcessTaskPe2[42] = {
        0x85u, 0xC9u, 0x74u, 0x0Cu, 0xF6u, 0x41u, 0x72u, 0x08u, 0x74u, 0x06u, 0x80u, 0x7Eu,
        0x44u, 0x00u, 0x74u, 0x06u, 0x68u, 0x30u, 0x00u, 0x44u, 0x00u, 0xC3u, 0xC7u, 0x46u,
        0x3Cu, 0x0Cu, 0x77u, 0x66u, 0x00u, 0xC6u, 0x46u, 0x40u, 0x07u, 0xC6u, 0x46u, 0x44u,
        0x02u, 0xC6u, 0x04u, 0x24u, 0x67u, 0xC3u
      };
      writePatch((LPVOID)playerAutoProcessAddr, codePlayerAutoProcessPe2, sizeof(codePlayerAutoProcessPe2));
      writePatch((LPVOID)autoProcessTaskAddr, codeAutoProcessTaskPe2, sizeof(codeAutoProcessTaskPe2));

      if (field<DWORD>(san9::injection2026::PlayerAutoProcessEnabled) != 0) {
        writeRelCall(0x51814Cu, playerAutoProcessAddr);
        writeRelCall(0x4C571Eu, autoProcessTaskAddr);
      } else {
        static constexpr BYTE kOrigPlayerAutoProcess[5] = { 0xE8u, 0x1Fu, 0x74u, 0xF5u, 0xFFu };
        static constexpr BYTE kOrigAutoProcessTask[5]   = { 0xE8u, 0x0Du, 0xA9u, 0xF7u, 0xFFu };
        writePatch((LPVOID)0x51814Cu, kOrigPlayerAutoProcess, sizeof(kOrigPlayerAutoProcess));
        writePatch((LPVOID)0x4C571Eu, kOrigAutoProcessTask, sizeof(kOrigAutoProcessTask));
      }
    }
  }

  // 29. Computer AI reward & attack delay timing
  applyComputerWorkTiming();
}

void Runtime2026::writeDescriptor(DWORD address, PatchSource2026 source)
{
  PatchDescriptor2026 descriptor{};
  dataOut(address, &descriptor, sizeof(descriptor));
  if (!descriptor.length) throw std::out_of_range("empty patch descriptor");
  const BYTE *bytes = source == PatchSource2026::CompanionAddress
      ? sourceVA(descriptor.source,descriptor.length) : nativeDataBytes(descriptor.source,descriptor.length);
  writePatch(descriptor.target, bytes, descriptor.length);
}

void Runtime2026::writeDescriptorRange(DWORD first, size_t count, PatchSource2026 source)
{
  dataBytes(first,imageRecordBytes2026(count,sizeof(PatchDescriptor2026)));
  for (size_t index = 0; index < count; ++index)
    writeDescriptor(first + DWORD(index * sizeof(PatchDescriptor2026)), source);
}

void Runtime2026::writeInlineRange(DWORD first, size_t count)
{
  dataBytes(first,imageRecordBytes2026(count,sizeof(InlinePatch2026)));
  for (size_t index = 0; index < count; ++index)
  {
    InlinePatch2026 descriptor{};
    dataOut(first + DWORD(index * sizeof(InlinePatch2026)), &descriptor, sizeof(descriptor));
    if (!descriptor.length || descriptor.length > descriptor.bytes.size()) throw std::out_of_range("inline patch length");
    writePatch(descriptor.target, descriptor.bytes.data(), descriptor.length);
  }
}
