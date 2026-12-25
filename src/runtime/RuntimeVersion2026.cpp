#include "Runtime2026.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace {

constexpr DWORD kGameImageBase = 0x00400000u;
constexpr WORD kDosSignature = 0x5A4Du;
constexpr DWORD kNtSignature = 0x00004550u;
constexpr WORD kOptionalHeader32Magic = 0x010Bu;
constexpr DWORD kResourceDirectoryIndex = 2u;
constexpr DWORD kRtVersionType = 16u;
constexpr DWORD kResourceSubdirFlag = 0x80000000u;
constexpr DWORD kFixedFileInfoSignature = 0xFEEF04BDu;
constexpr DWORD kExpectedFileVersionMS = 0x00010002u; // 1.2
constexpr DWORD kExpectedFileVersionLS = 0x00000000u; // 0.0

struct ResourceDirectoryHeader {
  WORD namedCount = 0;
  WORD idCount = 0;
};

struct ResourceDirectoryEntry {
  DWORD nameOrId = 0;
  DWORD offsetToData = 0;
};

struct SignatureSlice {
  DWORD address;
  const BYTE* bytes;
  SIZE_T size;
};

constexpr std::array<BYTE, 16> kSigWindowClass = {
  0x4B, 0x4F, 0x45, 0x49, 0x5F, 0x53, 0x41, 0x4E, 0x39, 0x57, 0x49, 0x4E, 0x44, 0x4F, 0x57, 0x00
};
constexpr std::array<BYTE, 8> kSigProductName = {
  0x53, 0x61, 0x6E, 0x39, 0x57, 0x50, 0x4B, 0x00
};
constexpr std::array<BYTE, 16> kSigPersonExpPrologue = {
  0x56, 0x8B, 0x74, 0x24, 0x08, 0x85, 0xF6, 0x57, 0x8B, 0xF9, 0x7C, 0x31, 0x83, 0xFE, 0x09, 0x7D
};
constexpr std::array<BYTE, 16> kSigSiegeBranchArea = {
  0x8B, 0x44, 0x82, 0x44, 0x83, 0xE0, 0x02, 0x0F, 0x85, 0xA5, 0x00, 0x00, 0x00, 0x6A, 0x00, 0x8D
};
constexpr std::array<BYTE, 16> kSigFriendshipArea = {
  0xBA, 0x02, 0x00, 0x00, 0x00, 0x6A, 0x00, 0x52, 0x8B, 0xC8, 0xE8, 0xC1, 0xAE, 0xF4, 0xFF, 0x8B
};
constexpr std::array<BYTE, 16> kSigPickerPrologue = {
  0x8B, 0x44, 0x24, 0x18, 0x8B, 0x4C, 0x24, 0x14, 0x8B, 0x54, 0x24, 0x10, 0x50, 0x8B, 0x44, 0x24
};

constexpr std::array<SignatureSlice, 6> kPe2Signatures = {{
  {0x00614E4Cu, kSigWindowClass.data(), kSigWindowClass.size()},
  {0x0062D1C0u, kSigProductName.data(), kSigProductName.size()},
  {0x0044F100u, kSigPersonExpPrologue.data(), kSigPersonExpPrologue.size()},
  {0x004BFF40u, kSigSiegeBranchArea.data(), kSigSiegeBranchArea.size()},
  {0x00508470u, kSigFriendshipArea.data(), kSigFriendshipArea.size()},
  {0x0057DA10u, kSigPickerPrologue.data(), kSigPickerPrologue.size()},
}};

} // namespace

// Evidence: 0x409840. Verify Steam PE2 resource version (1.2.0.0) and unpatched code/rdata fingerprints.
bool Runtime2026::checkVersion()
{
  const HANDLE process = field<HANDLE>(san9::layout2026::ProcessHandle);

  auto readDword = [&](DWORD address, DWORD& value) {
    readMemory(process, address, &value, sizeof(value), nullptr);
  };
  auto readWord = [&](DWORD address, WORD& value) {
    readMemory(process, address, &value, sizeof(value), nullptr);
  };
  auto readDirHeader = [&](DWORD address, ResourceDirectoryHeader& header) {
    readWord(address + 12, header.namedCount);
    readWord(address + 14, header.idCount);
  };
  auto readDirEntry = [&](DWORD address, ResourceDirectoryEntry& entry) {
    readDword(address, entry.nameOrId);
    readDword(address + 4, entry.offsetToData);
  };

  WORD dosMagic = 0;
  readWord(kGameImageBase, dosMagic);
  if (dosMagic != kDosSignature) return false;

  DWORD lfanew = 0;
  readDword(kGameImageBase + 0x3Cu, lfanew);
  if (lfanew < 0x40u || lfanew > 0x1000u) return false;

  const DWORD ntBase = kGameImageBase + lfanew;
  DWORD ntSig = 0;
  readDword(ntBase, ntSig);
  if (ntSig != kNtSignature) return false;

  WORD optMagic = 0;
  readWord(ntBase + 24u, optMagic);
  if (optMagic != kOptionalHeader32Magic) return false;

  DWORD rvaCount = 0;
  readDword(ntBase + 24u + 92u, rvaCount);
  if (rvaCount <= kResourceDirectoryIndex || rvaCount > 16u) return false;

  DWORD resourceRva = 0;
  DWORD resourceSize = 0;
  readDword(ntBase + 24u + 96u + kResourceDirectoryIndex * 8u, resourceRva);
  readDword(ntBase + 24u + 96u + kResourceDirectoryIndex * 8u + 4u, resourceSize);
  if (resourceRva == 0u || resourceSize < 16u) return false;

  const DWORD resourceBase = kGameImageBase + resourceRva;
  ResourceDirectoryHeader rootDir{};
  readDirHeader(resourceBase, rootDir);
  if (rootDir.namedCount > 64u || rootDir.idCount == 0u || rootDir.idCount > 64u) return false;

  DWORD versionDirOffset = 0;
  bool foundVersionType = false;
  const DWORD idStart = resourceBase + 16u + DWORD(rootDir.namedCount) * 8u;
  for (WORD i = 0; i < rootDir.idCount; ++i) {
    ResourceDirectoryEntry entry{};
    readDirEntry(idStart + DWORD(i) * 8u, entry);
    if (entry.nameOrId == kRtVersionType && (entry.offsetToData & kResourceSubdirFlag) != 0u) {
      versionDirOffset = entry.offsetToData & ~kResourceSubdirFlag;
      foundVersionType = true;
      break;
    }
  }
  if (!foundVersionType) return false;

  ResourceDirectoryHeader nameDir{};
  readDirHeader(resourceBase + versionDirOffset, nameDir);
  if (DWORD(nameDir.namedCount) + DWORD(nameDir.idCount) == 0u) return false;
  ResourceDirectoryEntry nameEntry{};
  readDirEntry(resourceBase + versionDirOffset + 16u, nameEntry);
  if ((nameEntry.offsetToData & kResourceSubdirFlag) == 0u) return false;

  const DWORD langDirOffset = nameEntry.offsetToData & ~kResourceSubdirFlag;
  ResourceDirectoryHeader langDir{};
  readDirHeader(resourceBase + langDirOffset, langDir);
  if (DWORD(langDir.namedCount) + DWORD(langDir.idCount) == 0u) return false;
  ResourceDirectoryEntry langEntry{};
  readDirEntry(resourceBase + langDirOffset + 16u, langEntry);
  if ((langEntry.offsetToData & kResourceSubdirFlag) != 0u) return false;

  const DWORD dataEntryAddr = resourceBase + langEntry.offsetToData;
  DWORD versionDataRva = 0;
  DWORD versionDataSize = 0;
  readDword(dataEntryAddr, versionDataRva);
  readDword(dataEntryAddr + 4u, versionDataSize);
  if (versionDataRva == 0u || versionDataSize < 52u || versionDataSize > 4096u) return false;

  const SIZE_T scanSize = (std::min<DWORD>)(versionDataSize, 128u);
  std::vector<BYTE> versionBytes(scanSize);
  readMemory(process, kGameImageBase + versionDataRva, versionBytes.data(), scanSize, nullptr);

  bool matchedFixedInfo = false;
  for (SIZE_T offset = 0; offset + 16u <= scanSize; offset += 4u) {
    DWORD signature = 0;
    std::memcpy(&signature, versionBytes.data() + offset, sizeof(signature));
    if (signature != kFixedFileInfoSignature) continue;
    DWORD fileVersionMS = 0;
    DWORD fileVersionLS = 0;
    std::memcpy(&fileVersionMS, versionBytes.data() + offset + 8u, sizeof(fileVersionMS));
    std::memcpy(&fileVersionLS, versionBytes.data() + offset + 12u, sizeof(fileVersionLS));
    if (fileVersionMS == kExpectedFileVersionMS && fileVersionLS == kExpectedFileVersionLS) {
      matchedFixedInfo = true;
      break;
    }
    return false;
  }
  if (!matchedFixedInfo) return false;

  std::array<BYTE, 16> actual{};
  for (const auto& sig : kPe2Signatures) {
    readMemory(process, sig.address, actual.data(), sig.size, nullptr);
    if (std::memcmp(actual.data(), sig.bytes, sig.size) != 0) return false;
  }

  for (DWORD index = 0; index < 50; ++index)
    field<DWORD>(san9::injection2026::CityAddresses + index * 4) = 19258264 + index * 496;
  for (DWORD index = 0; index < 200; ++index)
    field<DWORD>(san9::injection2026::ZoneAddresses + index * 4) = 19169464 + index * 444;
  initializeHookDescriptors(); // Disabled for Steam migration
  return true;
}

void Runtime2026::initializeHookDescriptors()
{
  struct Seed
  {
    DWORD destination, targets, lengths, code;
    unsigned count;
    int direction;
  };
  // Length addresses point to the first actual length, after the original index update.
  // The dispatch table traverses targets, lengths and code backwards, records forwards.
  static constexpr Seed seeds[] = {
    {0x42F700u, 0x4204B8u, 0x4204C0u, 0x4204C8u, 2, 1},
    {0x42F580u, 0x41F9A0u, 0x41F9A8u, 0x41F9B0u, 2, 1},
    {0x42F7B8u, 0x421098u, 0x4210A0u, 0x4210A8u, 2, 1},
    {0x42F598u, 0x41FAECu, 0x41FB00u, 0x41FB44u, 5, -1},
    {0x42F6C0u, 0x41FF18u, 0x41FF24u, 0x41FF30u, 3, 1},
    {0x42F7E8u, 0x421EA8u, 0x421EB0u, 0x421EB8u, 2, 1},
    {0x42F678u, 0x41FE30u, 0x41FE38u, 0x41FE40u, 2, 1},
    {0x42F790u, 0x420F88u, 0x420F94u, 0x420FA0u, 3, 1},
    {0x42F5D8u, 0x41FB80u, 0x41FB84u, 0x41FB88u, 1, 1},
    {0x42F6E8u, 0x41FFB0u, 0x41FFB8u, 0x41FFC0u, 2, 1},
    {0x42F5E8u, 0x41FBE8u, 0x41FBECu, 0x41FBF0u, 1, 1},
    {0x42F690u, 0x41FE88u, 0x41FE98u, 0x41FEA8u, 4, 1},
    {0x42F718u, 0x420548u, 0x420554u, 0x420560u, 3, 1},
    {0x42F768u, 0x420CA0u, 0x420CACu, 0x420CB8u, 3, 1},
    {0x42F5F8u, 0x41FC28u, 0x41FC2Cu, 0x41FC30u, 1, 1},
    {0x42F608u, 0x41FC68u, 0x41FC6Cu, 0x41FC70u, 1, 1},
    {0x42F618u, 0x41FCA8u, 0x41FCB8u, 0x41FCC8u, 4, 1},
    {0x42F7D0u, 0x421D80u, 0x421D88u, 0x421D90u, 2, 1},
    {0x42F660u, 0x41FDD8u, 0x41FDE0u, 0x41FDE8u, 2, 1},
    {0x42F648u, 0x41FD30u, 0x41FD38u, 0x41FD40u, 2, 1},
    {0x42F740u, 0x420B10u, 0x420B1Cu, 0x420B28u, 3, 1},
  };
  for (const auto &seed : seeds)
    for (unsigned index = 0; index < seed.count; ++index)
    {
      const int step = int(index) * seed.direction;
      const PatchDescriptor2026 descriptor{
        global<DWORD>(seed.targets + step * 4),
        global<DWORD>(seed.lengths + step * 4),
        reinterpret_cast<DWORD>(pointer<BYTE>(seed.code + step * 16))};
      dataIn(seed.destination + index * sizeof(descriptor), &descriptor, sizeof(descriptor));
    }
}
