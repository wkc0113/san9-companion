#include "Runtime2026.h"
#include <algorithm>

namespace {
namespace layout = san9::layout2026;
namespace names = san9::injection2026;
constexpr DWORD CitySkillBase = 0x125DBEA;
constexpr DWORD SkillIntervalBase = 0x150DB8C;
constexpr DWORD FormationGarrisonBase = 0x1510C14;
constexpr DWORD InitialFormationRanges = 0x42DB0C;
}

// Keep each recovered write's width and order: the journal owns partial writes,
// instruction-cache flushing and rollback. Transfer failures throw immediately.
void Runtime2026::writeGameValue(DWORD target, DWORD value, SIZE_T size) {
    writeMemory(field<HANDLE>(layout::ProcessHandle), target, &value, size, nullptr);
}

void Runtime2026::applyGameConfiguration(ModifyReason2026 reason) {
    applyCityConfiguration(reason);
    applySkillConfiguration();
    applyFormationConfiguration(reason);
    applyPersonConfiguration(reason);
    if (field<DWORD>(names::UpdateZoneCityEnabled))
        updateZone(field<DWORD>(names::UpdateZoneCityEnabled));
}

// Evidence: 0x409E10, former LABEL_2113..LABEL_2144.
void Runtime2026::applyCityConfiguration(ModifyReason2026 reason) {
    const bool automatic = field<DWORD>(layout::CityAutomatic) != 0;
    const bool pending = field<DWORD>(layout::CityPending) != 0;
    const bool confirmed = reason == ModifyReason2026::ParametersConfirmed;

    if (!automatic && !(pending && confirmed)) {
        if (reason == ModifyReason2026::TimerTick) {
            for (size_t index = 0; index < san9::CityConfig::Count; ++index) {
                const auto row = layout::CityLimits + index * san9::CityConfig::RecordSize;
                field<BYTE>(row + 1) = field<BYTE>(names::InitialCityMaxSoldier + index);
                field<BYTE>(row + 3) = field<BYTE>(names::InitialCityMaxPeopleHeart + index);
            }
            writeMemory(field<HANDLE>(layout::ProcessHandle), field<DWORD>(names::CityMaxSoldierAddress),
                        state_.data() + names::InitialCityMaxSoldier, san9::CityConfig::Count, nullptr);
            writeMemory(field<HANDLE>(layout::ProcessHandle), field<DWORD>(names::CityMaxPeopleHeartAddress),
                        state_.data() + names::InitialCityMaxPeopleHeart, san9::CityConfig::Count, nullptr);
            if (const DWORD relationAddr = field<DWORD>(4828); relationAddr != 0) {
                writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(relationAddr),
                            dataBytes(0x42D948u, 0x190u), 0x190u, nullptr);
            }
            if (const DWORD attackDayAddr = field<DWORD>(4832); attackDayAddr != 0) {
                writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(attackDayAddr),
                            dataBytes(0x42DAD8u, 0x32u), 0x32u, nullptr);
            }
        }
        return;
    }

    field<DWORD>(layout::CityPending) = 0;

    const auto writeCall = [this](DWORD site, DWORD destination) {
        const DWORD rel = destination - (site + 5);
        const BYTE callBytes[5] = {
            0xE8,
            static_cast<BYTE>(rel),
            static_cast<BYTE>(rel >> 8),
            static_cast<BYTE>(rel >> 16),
            static_cast<BYTE>(rel >> 24)
        };
        writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(site),
                    callBytes, sizeof(callBytes), nullptr);
    };

    const DWORD allocBase = field<DWORD>(layout::AllocationBase);
    const DWORD heartAddr = field<DWORD>(names::CityMaxPeopleHeartAddress);
    if (heartAddr != 0) {
        // 0x43C170..0x43C191 (34B): City::AddPeopleHeart(int amount)
        // 0x43C192..0x43C19F (14B): CanPatrol cmp helper (ecx = City*, eax = current heart)
        // 0x43C1A0..0x43C1AE (15B): City::GetMaxPeopleHeart(this=ecx) (vtable[0xEC])
        const BYTE heartMethods[63] = {
            // 0x43C170: City::AddPeopleHeart(int amount)
            0x8B, 0x91, 0xC4, 0x01, 0x00, 0x00,             // mov edx, [ecx+1C4h]
            0x03, 0x54, 0x24, 0x04,                         // add edx, [esp+4]
            0x79, 0x02,                                     // jns not_neg
            0x33, 0xD2,                                     // xor edx, edx
            // not_neg:
            0xE8, 0x1D, 0x00, 0x00, 0x00,                   // call 0x43C1A0
            0x3B, 0xD0,                                     // cmp edx, eax
            0x7D, 0x02,                                     // jge clamped
            0x8B, 0xC2,                                     // mov eax, edx
            // clamped:
            0x89, 0x81, 0xC4, 0x01, 0x00, 0x00,             // mov [ecx+1C4h], eax
            0xC2, 0x04, 0x00,                               // ret 4
            // 0x43C192: cmpHeartEaxWithEcx (preserves eax & ecx, sets EFLAGS for cmp eax, maxHeart)
            0x8B, 0xD0,                                     // mov edx, eax
            0xE8, 0x07, 0x00, 0x00, 0x00,                   // call 0x43C1A0
            0x3B, 0xD0,                                     // cmp edx, eax
            0x8B, 0xC2,                                     // mov eax, edx
            0xC3,                                           // ret
            0x90, 0x90,                                     // nop; nop
            // 0x43C1A0: City::GetMaxPeopleHeart(this=ecx)
            0x0F, 0xB6, 0x41, 0x04,                         // movzx eax, byte ptr [ecx+4]
            0x0F, 0xB6, 0x80,                               // movzx eax, byte ptr [eax + heartAddr]
            static_cast<BYTE>(heartAddr),
            static_cast<BYTE>(heartAddr >> 8),
            static_cast<BYTE>(heartAddr >> 16),
            static_cast<BYTE>(heartAddr >> 24),
            0x6B, 0xC0, 0x64,                               // imul eax, eax, 64h (100)
            0xC3                                            // ret
        };
        writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(0x43C170u),
                    heartMethods, sizeof(heartMethods), nullptr);

        // Hook CanPatrol "cmp eax, 3E8h" sites to call 0x43C192:
        writeCall(0x48EA09u, 0x43C192u);
        writeCall(0x4B1ACFu, 0x43C192u);
        writeCall(0x4C94C8u, 0x43C192u);

        if (allocBase != 0) {
            const DWORD pushThunkAddr = allocBase + 0x56D0u;
            const BYTE maxPeopleHeartPush[38] = {
                0x50, 0x51, 0x52,                           // push eax; push ecx; push edx
                0x8B, 0x44, 0x24, 0x0C,                     // mov eax, [esp+0Ch]
                0x3C, 0xCF,                                 // cmp al, 0CFh (0x5990CA -> ecx)
                0x74, 0x0A,                                 // je call_get
                0x3C, 0x58,                                 // cmp al, 58h (0x46DE53 -> edi)
                0x74, 0x04,                                 // je use_edi
                0x8B, 0xCE,                                 // mov ecx, esi (0x4D2280 -> esi)
                0xEB, 0x02,                                 // jmp call_get
                // use_edi:
                0x8B, 0xCF,                                 // mov ecx, edi
                // call_get:
                0xB8, 0xA0, 0xC1, 0x43, 0x00,               // mov eax, 0x43C1A0
                0xFF, 0xD0,                                 // call eax
                0x5A, 0x59,                                 // pop edx; pop ecx
                0x87, 0x44, 0x24, 0x04,                     // xchg [esp+4], eax
                0x87, 0x04, 0x24,                           // xchg [esp], eax
                0xC3                                        // ret
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(pushThunkAddr),
                        maxPeopleHeartPush, sizeof(maxPeopleHeartPush), nullptr);
            writeCall(0x4D2280u, pushThunkAddr);
            writeCall(0x5990CAu, pushThunkAddr);
            writeCall(0x46DE53u, pushThunkAddr);

            const DWORD movThunkAddr = allocBase + 0x5700u;
            const BYTE maxPeopleHeartMov[18] = {
                0x8B, 0xCE,                                 // mov ecx, esi
                0xB8, 0xA0, 0xC1, 0x43, 0x00,               // mov eax, 0x43C1A0
                0xFF, 0xD0,                                 // call eax
                0x80, 0x3C, 0x24, 0x04,                     // cmp byte ptr [esp], 04h (0x48EAFF)
                0x74, 0x02,                                 // je done
                0x8B, 0xC8,                                 // mov ecx, eax (0x48EB4A)
                // done:
                0xC3                                        // ret
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(movThunkAddr),
                        maxPeopleHeartMov, sizeof(maxPeopleHeartMov), nullptr);
            writeCall(0x48EAFFu, movThunkAddr);
            writeCall(0x48EB4Au, movThunkAddr);

            const DWORD basicThunkAddr = allocBase + 0x5718u;
            const BYTE maxPeopleHeartBasic[34] = {
                0x50,                                       // push eax
                0x8B, 0xCF,                                 // mov ecx, edi
                0xB8, 0xD0, 0xEA, 0x44, 0x00,               // mov eax, 0x44EAD0 (Person::GetBuilding)
                0xFF, 0xD0,                                 // call eax
                0x85, 0xC0,                                 // test eax, eax
                0x75, 0x07,                                 // jnz has_building
                0xB8, 0xE8, 0x03, 0x00, 0x00,               // mov eax, 3E8h
                0xEB, 0x09,                                 // jmp done
                // has_building:
                0x8B, 0xC8,                                 // mov ecx, eax
                0xB8, 0xA0, 0xC1, 0x43, 0x00,               // mov eax, 0x43C1A0
                0xFF, 0xD0,                                 // call eax
                // done:
                0x8B, 0xF0,                                 // mov esi, eax
                0x58,                                       // pop eax
                0xC3                                        // ret
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(basicThunkAddr),
                        maxPeopleHeartBasic, sizeof(maxPeopleHeartBasic), nullptr);
            writeCall(0x48E8B5u, basicThunkAddr);

            const DWORD cmpThunkAddr = allocBase + 0x1FD0u;
            const BYTE maxPeopleHeartCmp[19] = {
                0x51,                                       // push ecx
                0x8B, 0xCE,                                 // mov ecx, esi
                0xB8, 0xA0, 0xC1, 0x43, 0x00,               // mov eax, 0x43C1A0
                0xFF, 0xD0,                                 // call eax
                0x59,                                       // pop ecx
                0x3B, 0xD8,                                 // cmp ebx, eax
                0xB8, 0x00, 0x00, 0x00, 0x00,               // mov eax, 0
                0xC3                                        // ret
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(cmpThunkAddr),
                        maxPeopleHeartCmp, sizeof(maxPeopleHeartCmp), nullptr);
            const DWORD cmpRel = cmpThunkAddr - (0x48EAD3u + 5);
            const BYTE cmpCallBytes[6] = {
                0xE8,
                static_cast<BYTE>(cmpRel),
                static_cast<BYTE>(cmpRel >> 8),
                static_cast<BYTE>(cmpRel >> 16),
                static_cast<BYTE>(cmpRel >> 24),
                0x90
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(0x48EAD3u),
                        cmpCallBytes, sizeof(cmpCallBytes), nullptr);
        }
    }

    const DWORD soldierAddr = field<DWORD>(names::CityMaxSoldierAddress);
    if (soldierAddr != 0) {
        // 0x4376C4 (11B): UI push helper where [esi+2A70h] is Building*
        const BYTE buildingMaxSoldierPush[11] = {
            0x50, 0x51, 0x52,                               // push eax; push ecx; push edx
            0x8B, 0x8E, 0x70, 0x2A, 0x00, 0x00,             // mov ecx, [esi+2A70h]
            0xEB, 0x40                                      // jmp 0x43770F
        };
        writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(0x4376C4u),
                    buildingMaxSoldierPush, sizeof(buildingMaxSoldierPush), nullptr);

        // 0x4376E0..0x4376EF (16B): Building::GetMaxSoldier(this=ecx)
        // 0x4376F0..0x43770B (28B): maxSoldierFromEsi (esi = Building*, eax = type)
        // 0x43770C..0x43771D (18B): UI push helper where ecx is Building*
        const BYTE soldierMethods[62] = {
            // 0x4376E0: Building::GetMaxSoldier(this=ecx)
            0x56,                                           // push esi
            0x8B, 0xF1,                                     // mov esi, ecx
            0xE8, 0x48, 0xEF, 0xFF, 0xFF,                   // call 0x436630 (Building::GetType)
            0xE8, 0x03, 0x00, 0x00, 0x00,                   // call 0x4376F0 (maxSoldierFromEsi)
            0x5E,                                           // pop esi
            0xC3,                                           // ret
            0x90,                                           // nop
            // 0x4376F0: maxSoldierFromEsi
            0x85, 0xC0,                                     // test eax, eax
            0x75, 0x12,                                     // jnz non_city
            0x0F, 0xB6, 0x46, 0x04,                         // movzx eax, byte ptr [esi+4]
            0x0F, 0xB6, 0x80,                               // movzx eax, byte ptr [eax + soldierAddr]
            static_cast<BYTE>(soldierAddr),
            static_cast<BYTE>(soldierAddr >> 8),
            static_cast<BYTE>(soldierAddr >> 16),
            static_cast<BYTE>(soldierAddr >> 24),
            0x69, 0xC0, 0x10, 0x27, 0x00, 0x00,             // imul eax, eax, 2710h (10000)
            0xC3,                                           // ret
            // non_city:
            0xB8, 0x90, 0xD0, 0x03, 0x00,                   // mov eax, 3D090h (250000)
            0xC3,                                           // ret
            // 0x43770C: codeMaxSoldierPush
            0x50, 0x51, 0x52,                               // push eax; push ecx; push edx
            0xE8, 0xCC, 0xFF, 0xFF, 0xFF,                   // call 0x4376E0
            0x5A, 0x59,                                     // pop edx; pop ecx
            0x87, 0x44, 0x24, 0x04,                         // xchg [esp+4], eax
            0x87, 0x04, 0x24,                               // xchg [esp], eax
            0xC3                                            // ret
        };
        writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(0x4376E0u),
                    soldierMethods, sizeof(soldierMethods), nullptr);

        // Hook 9 inlined Building::GetMaxSoldier tails in PE2:
        constexpr DWORD esiInlineSites[] = {
            0x438A8Au, 0x438AD6u, 0x438B2Au, 0x438B76u, 0x438E9Au, 0x43937Bu, 0x4393B4u
        };
        for (const DWORD site : esiInlineSites) {
            const DWORD rel = 0x4376F0u - (site + 5);
            const BYTE patch[14] = {
                0xE8,
                static_cast<BYTE>(rel),
                static_cast<BYTE>(rel >> 8),
                static_cast<BYTE>(rel >> 16),
                static_cast<BYTE>(rel >> 24),
                0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(site),
                        patch, sizeof(patch), nullptr);
        }
        constexpr DWORD ediInlineSites[] = {0x43901Au, 0x439058u};
        for (const DWORD site : ediInlineSites) {
            const DWORD rel = 0x4376F0u - (site + 8);
            const BYTE patch[14] = {
                0x56,                                       // push esi
                0x8B, 0xF7,                                 // mov esi, edi
                0xE8,
                static_cast<BYTE>(rel),
                static_cast<BYTE>(rel >> 8),
                static_cast<BYTE>(rel >> 16),
                static_cast<BYTE>(rel >> 24),
                0x5E,                                       // pop esi
                0x90, 0x90, 0x90, 0x90, 0x90
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(site),
                        patch, sizeof(patch), nullptr);
        }

        // Hook UI max soldier display pushes and CanDraft check:
        writeCall(0x598B78u, 0x43770Cu);
        writeCall(0x599187u, 0x43770Cu);
        writeCall(0x5A4904u, 0x4376C4u);
        writeCall(0x5A6B0Au, 0x4376C4u);

        const DWORD canDraftRel = 0x4376E0u - (0x4A5FE8u + 5);
        const BYTE canDraftPatch[18] = {
            0x8B, 0xCE,                                     // mov ecx, esi
            0xE8,
            static_cast<BYTE>(canDraftRel),
            static_cast<BYTE>(canDraftRel >> 8),
            static_cast<BYTE>(canDraftRel >> 16),
            static_cast<BYTE>(canDraftRel >> 24),
            0x3B, 0xF8,                                     // cmp edi, eax
            0x0F, 0x9C, 0xC0,                               // setl al
            0x0F, 0xB6, 0xC0,                               // movzx eax, al
            0x5F, 0x5E, 0xC3                                // pop edi; pop esi; ret
        };
        writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(0x4A5FE6u),
                    canDraftPatch, sizeof(canDraftPatch), nullptr);
    }

    const DWORD relationAddr = field<DWORD>(4828);
    if (relationAddr != 0) {
        writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(relationAddr),
                    dataBytes(0x42D948u, 0x190u), 0x190u, nullptr);
        if (allocBase != 0) {
            const DWORD addRelThunkAddr = allocBase + 0x2A00u;
            const BYTE codeAddCityRelationPe2[92] = {
                0x57, 0x55, 0x53,                           // push edi; push ebp; push ebx
                0x8B, 0xF8,                                 // mov edi, eax
                0x0F, 0xB7, 0x6E, 0x04,                     // movzx ebp, word ptr [esi+4]
                0xC1, 0xE5, 0x03,                           // shl ebp, 3
                0x81, 0xC5,                                 // add ebp, relationAddr
                static_cast<BYTE>(relationAddr),
                static_cast<BYTE>(relationAddr >> 8),
                static_cast<BYTE>(relationAddr >> 16),
                static_cast<BYTE>(relationAddr >> 24),
                0x33, 0xDB,                                 // xor ebx, ebx
                // loop_city:
                0x0F, 0xB6, 0x45, 0x00,                     // movzx eax, byte ptr [ebp]
                0x50,                                       // push eax
                0xB8, 0x00, 0x25, 0x47, 0x00,               // mov eax, 0x472500 (GetCityByIndex)
                0xFF, 0xD0,                                 // call eax
                0x3B, 0xC6,                                 // cmp eax, esi
                0x74, 0x27,                                 // je next_city
                0x50,                                       // push eax
                0xB8, 0x60, 0x57, 0x40, 0x00,               // mov eax, 0x405760 (IsValidBuilding)
                0xFF, 0xD0,                                 // call eax
                0x85, 0xC0,                                 // test eax, eax
                0x58,                                       // pop eax
                0x74, 0x1A,                                 // je next_city
                0x50, 0x50,                                 // push eax; push eax
                0x8B, 0xCF,                                 // mov ecx, edi
                0xB8, 0x10, 0x39, 0x47, 0x00,               // mov eax, 0x473910 (ListContains)
                0xFF, 0xD0,                                 // call eax
                0x85, 0xC0,                                 // test eax, eax
                0x58,                                       // pop eax
                0x75, 0x0A,                                 // jne next_city
                0x50,                                       // push eax
                0x8B, 0xCF,                                 // mov ecx, edi
                0xB8, 0xE0, 0x3D, 0x47, 0x00,               // mov eax, 0x473DE0 (ListPushBack)
                0xFF, 0xD0,                                 // call eax
                // next_city:
                0x45,                                       // inc ebp
                0x43,                                       // inc ebx
                0x80, 0xFB, 0x08,                           // cmp bl, 8
                0x7C, 0xC2,                                 // jl loop_city
                0x5B, 0x5D, 0x5F,                           // pop ebx; pop ebp; pop edi
                0x58,                                       // pop eax
                0x68, 0xFB, 0xCC, 0x43, 0x00,               // push 0x43CCFB
                0xC3                                        // ret
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(addRelThunkAddr),
                        codeAddCityRelationPe2, sizeof(codeAddCityRelationPe2), nullptr);
            writeCall(0x43CCC0u, addRelThunkAddr);
        }
    }

    const DWORD attackDayAddr = field<DWORD>(4832);
    if (attackDayAddr != 0) {
        writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(attackDayAddr),
                    dataBytes(0x42DAD8u, 0x32u), 0x32u, nullptr);
        if (allocBase != 0) {
            const DWORD selectAtkThunkAddr = allocBase + 0x2900u;
            const BYTE codeSelectAttackBuildingPe2[131] = {
                0x56,                                       // push esi
                0xB8, 0x10, 0x39, 0x47, 0x00,               // mov eax, 0x473910 (ListContains)
                0xFF, 0xD0,                                 // call eax
                0x85, 0xC0,                                 // test eax, eax
                0x74, 0x03,                                 // je test_force
                // end:
                0xC2, 0x04, 0x00,                           // ret 4
                // test_force:
                0x8B, 0x4C, 0x24, 0x28,                     // mov ecx, [esp+28h] (Force*)
                0xF6, 0x41, 0x34, 0x04,                     // test byte ptr [ecx+34h], 4
                0x75, 0xF3,                                 // jne end
                0x8B, 0xCE,                                 // mov ecx, esi
                0xB8, 0x30, 0x66, 0x43, 0x00,               // mov eax, 0x436630 (Building::GetType)
                0xFF, 0xD0,                                 // call eax
                0xBA, 0x10, 0x27, 0x00, 0x00,               // mov edx, 2710h
                0x3C, 0x02,                                 // cmp al, 2
                0x7F, 0x06,                                 // jg check_soldier
                0x3C, 0x01,                                 // cmp al, 1
                0x74, 0x02,                                 // je check_soldier
                0xD1, 0xE2,                                 // shl edx, 1
                // check_soldier:
                0xB0, 0x01,                                 // mov al, 1
                0x39, 0x96, 0x88, 0x00, 0x00, 0x00,         // cmp [esi+88h], edx
                0x7C, 0xD1,                                 // jl end
                // Inner loop in caller overwrites ebp; reload source Building* from caller arg.
                0x8B, 0xAC, 0x24, 0x60, 0x01, 0x00, 0x00,   // mov ebp, [esp+160h]
                0x6A, 0x0C,                                 // push 0Ch
                0x81, 0xBD, 0x88, 0x00, 0x00, 0x00, 0xB8, 0x0B, 0x00, 0x00, // cmp dword ptr [ebp+88h], 0BB8h
                0x7F, 0x09,                                 // jg normal
                0x6A, 0x14,                                 // push 14h
                0xBF, 0x1E, 0x00, 0x00, 0x00,               // mov edi, 1Eh
                0xEB, 0x10,                                 // jmp calc_days
                // normal:
                0x6A, 0x0B,                                 // push 0Bh
                0x8B, 0x4D, 0x44,                           // mov ecx, [ebp+44h]
                0x0F, 0xB6, 0x51, 0x04,                     // movzx edx, byte ptr [ecx+4]
                0x0F, 0xB6, 0xBA,                           // movzx edi, byte ptr [edx + attackDayAddr]
                static_cast<BYTE>(attackDayAddr),
                static_cast<BYTE>(attackDayAddr >> 8),
                static_cast<BYTE>(attackDayAddr >> 16),
                static_cast<BYTE>(attackDayAddr >> 24),
                // calc_days:
                0x55,                                       // push ebp
                0x56,                                       // push esi
                0xB8, 0x60, 0xCF, 0x44, 0x00,               // mov eax, 0x44CF60 (CalcArriveDays)
                0xFF, 0xD0,                                 // call eax
                0x83, 0xC4, 0x10,                           // add esp, 10h
                0x33, 0xC9,                                 // xor ecx, ecx
                0x3B, 0xC7,                                 // cmp eax, edi
                0x0F, 0x9F, 0xC1,                           // setg cl
                0x8B, 0xC1,                                 // mov eax, ecx
                0x33, 0xFF,                                 // xor edi, edi
                0xC2, 0x04, 0x00                            // ret 4
            };
            writeMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPVOID>(selectAtkThunkAddr),
                        codeSelectAttackBuildingPe2, sizeof(codeSelectAttackBuildingPe2), nullptr);
            writeCall(0x4BC915u, selectAtkThunkAddr);
        }
    }

    for (DWORD index = 0; index < san9::CityConfig::Count; ++index) {
        const auto row = layout::CityLimits + index * san9::CityConfig::RecordSize;
        const DWORD target = CitySkillBase + index * san9::CityConfig::GameRecordSize;
        const BYTE flags = field<BYTE>(row);
        writeGameValue(field<DWORD>(names::CityMaxSoldierAddress) + index,
                       (std::min<DWORD>)(DWORD(field<BYTE>(row + 1)), 50u), 1);
        const DWORD maxHeart = 100 * (std::min<DWORD>)(DWORD(field<BYTE>(row + 3)), 10u);
        writeGameValue(field<DWORD>(names::CityMaxPeopleHeartAddress) + index,
                       (std::min<DWORD>)(DWORD(field<BYTE>(row + 3)), 10u), 1);

        // Replace the selected skill in the three-byte mask, preserving other flags.
        DWORD skills = 0;
        readMemory(field<HANDLE>(layout::ProcessHandle), target - 1, &skills, 3, nullptr);
        skills &= ~0x7F800Eu;
        const unsigned skill = flags & 0xF;
        if (skill < 11) skills |= 1u << (skill < 3 ? skill + 1 : skill + 12);
        writeGameValue(target - 1, skills, 1);
        writeGameValue(target, skills >> 8, 1);
        writeGameValue(target + 1, skills >> 16, 1);
        writeGameValue(target + 2, 8 * (flags & 0x10), 1);
        writeGameValue(target + 3, (flags & 0x20) != 0, 1);

        // Merchant residency is a reversible setting in bit 0, not a one-way OR.
        DWORD merchant = 0;
        readMemory(field<HANDLE>(layout::ProcessHandle), target + 398, &merchant, 1, nullptr);
        writeGameValue(target + 398, (merchant & ~1u) | ((flags >> 7) & 1u), 1);
        writeGameValue(target + 386, 100 * (std::min<DWORD>)(DWORD(field<BYTE>(row + 4)), 15u));
        writeGameValue(target + 390, 100 * (std::min<DWORD>)(DWORD(field<BYTE>(row + 5)), 15u));
        writeGameValue(target + 374, 100 * (std::min<DWORD>)(DWORD(field<BYTE>(row + 2)), 20u));

        // Enforce max people heart cap immediately if in-game value exceeds it
        DWORD currentHeart = 0;
        readMemory(field<HANDLE>(layout::ProcessHandle), reinterpret_cast<LPCVOID>(target + 370), &currentHeart, sizeof(DWORD), nullptr);
        if (currentHeart > maxHeart) {
            writeGameValue(target + 370, maxHeart, sizeof(DWORD));
        }
    }
}

// Evidence: 0x409E10, former LABEL_2144..LABEL_2166.
void Runtime2026::applySkillConfiguration() {
    const BYTE flags = field<BYTE>(layout::SkillFlags);
    if (!(flags & 3)) return;
    field<BYTE>(layout::SkillFlags) = flags & 0xFD;
    for (DWORD index = 0; index < san9::SkillConfig::Count; ++index) {
        const auto row = layout::SkillEntries + index * 4;
        const DWORD target = SkillIntervalBase + index * 140;
        writeGameValue(target - 24, (std::min<DWORD>)(DWORD(field<BYTE>(row)), 100u));
        writeGameValue(target, (std::min<DWORD>)(DWORD(field<BYTE>(row + 1)), 30u));
        writeGameValue(target - 36, (std::min<DWORD>)(DWORD(field<WORD>(row + 2)), 2500u));
    }
}

// Evidence: 0x409E10, former LABEL_2166..LABEL_2178.
void Runtime2026::applyFormationConfiguration(ModifyReason2026 reason) {
    const auto installFormationAttackRangeHook = [&]() {
        const HANDLE process = field<HANDLE>(layout::ProcessHandle);
        const DWORD allocBase = field<DWORD>(layout::AllocationBase);
        const DWORD rangeAddr = field<DWORD>(names::FormationAttackRangeAddress);
        if (allocBase == 0 || rangeAddr == 0) return;
        const DWORD codeGetArrayAttackRangeAddr = allocBase + 0x5380;
        const BYTE codeGetArrayAttackRangePe2[48] = {
            0x8A, 0x98,                                     // mov bl, byte ptr [eax + rangeAddr]
            static_cast<BYTE>(rangeAddr),
            static_cast<BYTE>(rangeAddr >> 8),
            static_cast<BYTE>(rangeAddr >> 16),
            static_cast<BYTE>(rangeAddr >> 24),
            0x83, 0xE8, 0x08,                               // sub eax, 8
            0x83, 0xF8, 0x12,                               // cmp eax, 12h
            0x77, 0x0E,                                     // ja set_terrain_flag
            0x8A, 0x80, 0xC8, 0x76, 0x46, 0x00,             // mov al, [0x4676C8 + eax]
            0x3C, 0x03,                                     // cmp al, 3
            0x74, 0x0B,                                     // je set_boat_flag
            0x3C, 0x02,                                     // cmp al, 2
            0x74, 0x0C,                                     // je end
            // set_terrain_flag:
            0xC6, 0x44, 0x24, 0x14, 0x01,                   // mov byte ptr [esp+14h], 1
            0xEB, 0x05,                                     // jmp end
            // set_boat_flag:
            0xC6, 0x44, 0x24, 0x18, 0x01,                   // mov byte ptr [esp+18h], 1
            // end:
            0x68, 0xD4, 0x75, 0x46, 0x00,                   // push 0x4675D4
            0xC2, 0x04, 0x00                                // ret 4
        };
        writeMemory(process, codeGetArrayAttackRangeAddr, codeGetArrayAttackRangePe2,
                    sizeof(codeGetArrayAttackRangePe2), nullptr);
        const DWORD rel = codeGetArrayAttackRangeAddr - (0x467598 + 5);
        const BYTE thunk[6] = {
            0xE8,
            static_cast<BYTE>(rel),
            static_cast<BYTE>(rel >> 8),
            static_cast<BYTE>(rel >> 16),
            static_cast<BYTE>(rel >> 24),
            0x40
        };
        writeMemory(process, 0x467598, thunk, sizeof(thunk), nullptr);
    };

    const BYTE flags = field<BYTE>(layout::FormationFlags);
    if (!(flags & 3)) {
        if (reason != ModifyReason2026::TimerTick) return;
        const BYTE* ranges = pointer<BYTE>(InitialFormationRanges);
        for (size_t index = 0; index < san9::FormationConfig::Count; ++index) {
            auto& rangeAndView = field<WORD>(layout::FormationEntries + index * 8 + 4);
            rangeAndView = (rangeAndView & 0xFFF0u) | (ranges[index] & 0xFu);
        }
        writeMemory(field<HANDLE>(layout::ProcessHandle), field<DWORD>(names::FormationAttackRangeAddress),
                    ranges, san9::FormationConfig::Count, nullptr);
        installFormationAttackRangeHook();
        return;
    }

    field<BYTE>(layout::FormationFlags) = flags & 0xFD;
    for (DWORD index = 0; index < san9::FormationConfig::Count; ++index) {
        const auto row = layout::FormationEntries + index * san9::FormationConfig::RecordSize;
        const DWORD target = FormationGarrisonBase + index * san9::FormationConfig::GameRecordSize;
        const DWORD abilities = field<DWORD>(row);
        const WORD rangeAndView = field<WORD>(row + 4);
        writeGameValue(target - 4, abilities & 0x3F, 1);
        writeGameValue(target, (abilities >> 6) & 0x3F, 1);
        writeGameValue(target + 4, (abilities >> 12) & 0x3F, 1);
        writeGameValue(target + 8, (abilities >> 18) & 0x3F, 1);
        writeGameValue(target - 8, (abilities >> 24) & 0x3F, 1);
        writeGameValue(field<DWORD>(names::FormationAttackRangeAddress) + index, rangeAndView & 0xF, 1);
        writeGameValue(target + 12, (rangeAndView >> 4) & 0xF, 1);
        writeGameValue(target + 16, (rangeAndView >> 8) & 0xF, 1);
        writeGameValue(target + 20, field<WORD>(row + 6), 2);
    }
    installFormationAttackRangeHook();
}


void Runtime2026::applyPersonConfiguration(ModifyReason2026 reason) {
    (void)reason;
    const HANDLE process = field<HANDLE>(layout::ProcessHandle);
    const DWORD allocBase = field<DWORD>(layout::AllocationBase);
    const DWORD personConfigAddr = field<DWORD>(3700);
    const DWORD maxExpAddr = field<DWORD>(4404);
    const WORD maxExp = field<WORD>(layout::MaxExperience);

    if (personConfigAddr != 0) {
        writeMemory(process, reinterpret_cast<LPVOID>(personConfigAddr),
                    state_.data() + layout::PersonLevels, layout::PersonLevelsSize, nullptr);
    }

    if (maxExp != 0) {
        if (maxExpAddr != 0) {
            writeGameValue(maxExpAddr, maxExp, 2);
        }
        writeGameValue(0x409522u, maxExp, 2);
        writeGameValue(0x409566u, maxExp, 2);
        writeGameValue(0x409598u, maxExp, 2);
    }

    const DWORD friendshipAddr = allocBase != 0 ? (allocBase + 0x7000u) : field<DWORD>(names::PersonFriendshipAddress);
    if (allocBase != 0) {
        field<DWORD>(names::PersonFriendshipAddress) = friendshipAddr;
    }
    if (friendshipAddr != 0) {
        writeMemory(process, reinterpret_cast<LPVOID>(friendshipAddr),
                    state_.data() + layout::PersonFriendships, layout::PersonFriendshipsSize, nullptr);
    }

    if (allocBase == 0 || personConfigAddr == 0) return;

    const auto writeCall = [this, process](DWORD site, DWORD destination, bool nop6 = false) {
        const DWORD rel = destination - (site + 5);
        BYTE bytes[6] = {
            0xE8,
            static_cast<BYTE>(rel),
            static_cast<BYTE>(rel >> 8),
            static_cast<BYTE>(rel >> 16),
            static_cast<BYTE>(rel >> 24),
            0x90
        };
        writeMemory(process, reinterpret_cast<LPVOID>(site), bytes, nop6 ? 6 : 5, nullptr);
    };

    // 1. GetPersonFriendship (PE2 0x5084C0..0x5084F8, 56B): reads 116 packed WORD[3] rows by Person::id ([person+4]).
    const BYTE codeGetPersonFriendshipPe2[56] = {
        0x33, 0xF6,                                     // xor esi, esi
        0xB9,                                           // mov ecx, friendshipAddr
        static_cast<BYTE>(friendshipAddr),
        static_cast<BYTE>(friendshipAddr >> 8),
        static_cast<BYTE>(friendshipAddr >> 16),
        static_cast<BYTE>(friendshipAddr >> 24),
        0x66, 0x8B, 0x47, 0x04,                         // mov ax, [edi+4]
        0x66, 0x8B, 0x53, 0x04,                         // mov dx, [ebx+4]
        0x66, 0x3B, 0x01,                               // cmp ax, [ecx]
        0x75, 0x06,                                     // jne +6
        0x66, 0x3B, 0x51, 0x02,                         // cmp dx, [ecx+2]
        0x74, 0x16,                                     // je found
        0x66, 0x3B, 0x11,                               // cmp dx, [ecx]
        0x75, 0x06,                                     // jne +6
        0x66, 0x3B, 0x41, 0x02,                         // cmp ax, [ecx+2]
        0x74, 0x0B,                                     // je found
        0x83, 0xC1, 0x06,                               // add ecx, 6
        0x46,                                           // inc esi
        0x83, 0xFE, 0x74,                               // cmp esi, 116
        0x7C, 0xE1,                                     // jl loop
        0xEB, 0x13,                                     // jmp 0x508503
        0x0F, 0xB6, 0x69, 0x04,                         // movzx ebp, byte ptr [ecx+4]
        0x5E,                                           // pop esi
        0x5B,                                           // pop ebx
        0xEB, 0x59                                      // jmp 0x508551
    };
    writeMemory(process, reinterpret_cast<LPVOID>(0x5084C0u),
                codeGetPersonFriendshipPe2, sizeof(codeGetPersonFriendshipPe2), nullptr);

    // 2. PersonExperience (PE2 0x44F124 AddProficiency & 0x45035C AddProficiencyWithBonus).
    // Both sites hold esi=skillId, edi=Person*, [esp+4]=cur, [esp+8]=delta, [esp+0Ch]=1000.
    // Byte [0..1] is the live DynamicAddProficiencyEnabled gate: 90 90 (ON) / EB 30 (OFF, skips 48B scaling to cmp esi,4).
    if (maxExpAddr != 0) {
        const DWORD expHookAddr = allocBase + 0x7300u;
        const bool dynProfEnabled = field<DWORD>(264) != 0;
        const BYTE codePersonExperiencePe2[102] = {
            dynProfEnabled ? static_cast<BYTE>(0x90u) : static_cast<BYTE>(0xEBu),
            dynProfEnabled ? static_cast<BYTE>(0x90u) : static_cast<BYTE>(0x30u),
            0x8B, 0x44, 0x24, 0x04,                     // mov eax, [esp+4]
            0x99,                                       // cdq
            0xB9, 0xFA, 0x00, 0x00, 0x00,               // mov ecx, 250
            0xF7, 0xF1,                                 // div ecx
            0x83, 0xE8, 0x04,                           // sub eax, 4
            0xF7, 0xD8,                                 // neg eax
            0x85, 0xC0,                                 // test eax, eax
            0x7F, 0x04,                                 // jg +4
            0x33, 0xC0,                                 // xor eax, eax
            0xB0, 0x01,                                 // mov al, 1
            0x3C, 0x04,                                 // cmp al, 4
            0x7E, 0x02,                                 // jle +2
            0xB0, 0x04,                                 // mov al, 4
            0x0F, 0xAF, 0x44, 0x24, 0x08,               // imul eax, [esp+8]
            0x99,                                       // cdq
            0xB9, 0x03, 0x00, 0x00, 0x00,               // mov ecx, 3
            0xF7, 0xF1,                                 // div ecx
            0x89, 0x44, 0x24, 0x08,                     // mov [esp+8], eax
            0x83, 0xFE, 0x04,                           // cmp esi, 4
            0x7F, 0x29,                                 // jg done
            0x0F, 0xB7, 0x47, 0x04,                     // movzx eax, word ptr [edi+4]
            0x3D, 0x20, 0x03, 0x00, 0x00,               // cmp eax, 800
            0x7D, 0x1E,                                 // jge done
            0x8B, 0x04, 0x85,                           // mov eax, [eax*4 + personConfigAddr]
            static_cast<BYTE>(personConfigAddr),
            static_cast<BYTE>(personConfigAddr >> 8),
            static_cast<BYTE>(personConfigAddr >> 16),
            static_cast<BYTE>(personConfigAddr >> 24),
            0x8B, 0xCE,                                 // mov ecx, esi
            0xD1, 0xE1,                                 // shl ecx, 1
            0xD3, 0xE8,                                 // shr eax, cl
            0x24, 0x03,                                 // and al, 3
            0x3C, 0x03,                                 // cmp al, 3
            0x75, 0x0B,                                 // jne done
            0x66, 0xA1,                                 // mov ax, word ptr [maxExpAddr]
            static_cast<BYTE>(maxExpAddr),
            static_cast<BYTE>(maxExpAddr >> 8),
            static_cast<BYTE>(maxExpAddr >> 16),
            static_cast<BYTE>(maxExpAddr >> 24),
            0x66, 0x89, 0x44, 0x24, 0x0C,               // mov [esp+0Ch], ax
            0xFF, 0x25, 0x0C, 0xF3, 0x60, 0x00          // jmp dword ptr ds:[0x60F30C]
        };
        writeMemory(process, reinterpret_cast<LPVOID>(expHookAddr),
                    codePersonExperiencePe2, sizeof(codePersonExperiencePe2), nullptr);
        writeCall(0x44F124u, expHookAddr, true);
        writeCall(0x45035Cu, expHookAddr, true);
    }

    // 3. PersonCharNum (PE2 0x454A45): prepends "☆  " / "◎  " when called from 0x57E205 (ret 0x57E208).
    // PE2 keeps codeId in ebp (whereas PE1 kept it in ebx).
    const DWORD charNumHookAddr = allocBase + 0x7380u;
    const BYTE codePersonCharNumPe2[161] = {
        0x8B, 0xCD,                                     // mov ecx, ebp
        0x8B, 0x2F,                                     // mov ebp, [edi]
        0xF6, 0xC1, 0x01,                               // test cl, 1
        0x0F, 0x85, 0x90, 0x00, 0x00, 0x00,             // jne done
        0xD0, 0xE9,                                     // shr cl, 1
        0x80, 0xF9, 0x31,                               // cmp cl, '1'
        0x0F, 0x8C, 0x85, 0x00, 0x00, 0x00,             // jl done
        0x80, 0xF9, 0x39,                               // cmp cl, '9'
        0x0F, 0x8F, 0x7C, 0x00, 0x00, 0x00,             // jg done
        0x81, 0x7C, 0x24, 0x2C, 0x08, 0xE2, 0x57, 0x00, // cmp dword ptr [esp+2Ch], 0x57E208
        0x75, 0x72,                                     // jne done
        0x83, 0x7D, 0xFC, 0x08,                         // cmp dword ptr [ebp-4], 8
        0x7C, 0x6C,                                     // jl done
        0x80, 0x44, 0x24, 0x5C, 0x04,                   // add byte ptr [esp+5Ch], 4
        0xBF, 0x20, 0x20, 0x20, 0x20,                   // mov edi, "    "
        0x80, 0xE9, 0x2E,                               // sub cl, 2Eh
        0x8B, 0x86, 0xE8, 0x00, 0x00, 0x00,             // mov eax, [esi+0E8h]
        0xD3, 0xE8,                                     // shr eax, cl
        0x24, 0x01,                                     // and al, 1
        0x74, 0x05,                                     // je +5
        0xBF, 0xA1, 0xB8, 0x20, 0x20,                   // mov edi, "☆  "
        0x80, 0xE9, 0x03,                               // sub cl, 3
        0x80, 0xF9, 0x04,                               // cmp cl, 4
        0x7F, 0x21,                                     // jg format_str
        0x0F, 0xB7, 0x46, 0x04,                         // movzx eax, word ptr [esi+4]
        0x3D, 0x20, 0x03, 0x00, 0x00,                   // cmp eax, 800
        0x7D, 0x16,                                     // jge format_str
        0x8B, 0x04, 0x85,                               // mov eax, [eax*4 + personConfigAddr]
        static_cast<BYTE>(personConfigAddr),
        static_cast<BYTE>(personConfigAddr >> 8),
        static_cast<BYTE>(personConfigAddr >> 16),
        static_cast<BYTE>(personConfigAddr >> 24),
        0xD0, 0xE1,                                     // shl cl, 1
        0xD3, 0xE8,                                     // shr eax, cl
        0x24, 0x03,                                     // and al, 3
        0x3C, 0x03,                                     // cmp al, 3
        0x75, 0x05,                                     // jne format_str
        0xBF, 0xA1, 0xB7, 0x20, 0x20,                   // mov edi, "◎  "
        // format_str:
        0x8B, 0x45, 0x00,                               // mov eax, [ebp+0]
        0x89, 0x7D, 0x00,                               // mov [ebp+0], edi
        0x8B, 0x4D, 0xF8,                               // mov ecx, [ebp-8]
        0x83, 0xE9, 0x04,                               // sub ecx, 4
        0xF7, 0xD9,                                     // neg ecx
        // pad_loop:
        0x85, 0xC9,                                     // test ecx, ecx
        0x7E, 0x08,                                     // jle pad_done
        0xC1, 0xE0, 0x08,                               // shl eax, 8
        0xB0, 0x20,                                     // mov al, ' '
        0x49,                                           // dec ecx
        0xEB, 0xF4,                                     // jmp pad_loop
        // pad_done:
        0x89, 0x45, 0x04,                               // mov [ebp+4], eax
        0xC6, 0x45, 0x08, 0x00,                         // mov byte ptr [ebp+8], 0
        0xC6, 0x45, 0xF8, 0x08,                         // mov byte ptr [ebp-8], 8
        // done:
        0x8B, 0x45, 0xF8,                               // mov eax, [ebp-8]
        0xC3                                            // ret
    };
    writeMemory(process, reinterpret_cast<LPVOID>(charNumHookAddr),
                codePersonCharNumPe2, sizeof(codePersonCharNumPe2), nullptr);
    writeCall(0x454A45u, charNumHookAddr);

    // 4. CheckPersonKillerLevel (PE2 0x4507E9, edi=Person*, esi=Killer*).
    // Rejects killers whose tier exceeds the officer's configured level for [esi+0x54].
    const DWORD killerHookAddr = allocBase + 0x7440u;
    const BYTE codeCheckPersonKillerLevelPe2[82] = {
        0x0F, 0xB7, 0x57, 0x04,                         // movzx edx, word ptr [edi+4]
        0x81, 0xFA, 0x20, 0x03, 0x00, 0x00,             // cmp edx, 800
        0x7D, 0x40,                                     // jge pass
        0x8B, 0x4E, 0x54,                               // mov ecx, [esi+54h]
        0x85, 0xC9,                                     // test ecx, ecx
        0x7C, 0x39,                                     // jl pass
        0x83, 0xF9, 0x09,                               // cmp ecx, 9
        0x7D, 0x34,                                     // jge pass
        0x8B, 0x14, 0x95,                               // mov edx, [edx*4 + personConfigAddr]
        static_cast<BYTE>(personConfigAddr),
        static_cast<BYTE>(personConfigAddr >> 8),
        static_cast<BYTE>(personConfigAddr >> 16),
        static_cast<BYTE>(personConfigAddr >> 24),
        0xD1, 0xE1,                                     // shl ecx, 1
        0xD3, 0xEA,                                     // shr edx, cl
        0x83, 0xE2, 0x03,                               // and edx, 3
        0x52,                                           // push edx
        0x0F, 0xB6, 0x46, 0x04,                         // movzx eax, byte ptr [esi+4]
        0x3C, 0x0F,                                     // cmp al, 15
        0x7D, 0x04,                                     // jge +4
        0xB1, 0x03,                                     // mov cl, 3
        0xEB, 0x04,                                     // jmp +4
        0x2C, 0x0F,                                     // sub al, 15
        0xB1, 0x04,                                     // mov cl, 4
        0x99,                                           // cdq
        0x0F, 0xB6, 0xC9,                               // movzx ecx, cl
        0xF7, 0xF1,                                     // div ecx
        0x58,                                           // pop eax
        0x3A, 0xD0,                                     // cmp dl, al
        0x7E, 0x0A,                                     // jle pass
        0x83, 0xC4, 0x04,                               // add esp, 4 (drop hook retaddr)
        0x5F,                                           // pop edi
        0x33, 0xC0,                                     // xor eax, eax
        0x5E,                                           // pop esi
        0xC2, 0x04, 0x00,                               // ret 4
        // pass:
        0x8B, 0x46, 0x54,                               // mov eax, [esi+54h]
        0x85, 0xC0,                                     // test eax, eax
        0xC3                                            // ret
    };
    writeMemory(process, reinterpret_cast<LPVOID>(killerHookAddr),
                codeCheckPersonKillerLevelPe2, sizeof(codeCheckPersonKillerLevelPe2), nullptr);
    writeCall(0x4507E9u, killerHookAddr);
}
