#include "../src/runtime/Runtime2026.h"
#include "../src/model/PatchImage.h"
#include "../src/model/PersonSnapshot.h"
#include "../src/runtime/GameText.h"
#include "../src/runtime/AppPaths.h"
#include "../src/app/application/Controller.h"
#include "../src/app/ui/RuntimeStatusText.h"
#include <unordered_map>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <crtdbg.h>
#include <fstream>
#include <sstream>
#include <memory>
void presentationSpeedMachineCodeTest();

// Explicit friend seam for recovered-layout regressions, unavailable to GUI clients.
struct RuntimeTestAccess2026 {
    Runtime2026& runtime;
    bool rebase() { return runtime.rebase(); }
    unsigned appliedPresentationSpeed() const { return runtime.appliedSpeed_; }
    template<class T> T& field(size_t offset) { return runtime.field<T>(offset); }
    void copyIn(size_t offset, const void* source, size_t size) { runtime.copyIn(offset, source, size); }
    void copyOut(size_t offset, void* destination, size_t size) { runtime.copyOut(offset, destination, size); }
    void dataIn(DWORD address, const void* source, size_t size) { runtime.dataIn(address, source, size); }
    void dataOut(DWORD address, void* destination, size_t size) { runtime.dataOut(address, destination, size); }
    bool operation(const std::function<void()>& action) { return runtime.runOperation(action); }
    void write(DWORD target, const void* bytes, size_t size) { runtime.writePatch(target, bytes, size); }
    void read(DWORD source, void* bytes, size_t size) { runtime.readMemory(runtime.session().process,source,bytes,size,nullptr); }
    const BYTE* source(DWORD address, size_t size) { return runtime.sourceVA(address,size); }
    const BYTE* nativeSource(std::uintptr_t address, size_t size) { return runtime.nativeDataBytes(address,size); }
    BYTE* stateBytes(size_t offset, size_t size) { return runtime.stateBytes(offset,size); }
    template<class T> T* pointer(DWORD address) { return runtime.pointer<T>(address); }
    void descriptor(DWORD address, PatchSource2026 source) { runtime.writeDescriptor(address,source); }
    void descriptorRange(DWORD address, size_t count, PatchSource2026 source) { runtime.writeDescriptorRange(address,count,source); }
    void inlineRange(DWORD address, size_t count) { runtime.writeInlineRange(address,count); }
    void capture(std::uintptr_t source, std::uintptr_t destination, size_t size) { runtime.captureGameBytes(source,destination,size); }
};
namespace app {
struct ControllerTestAccess {
    static Runtime2026& runtime(app::Controller& controller) { return controller.runtime_; }
};
}
namespace {
std::unordered_map<DWORD,BYTE> memory;
std::unordered_map<DWORD,BYTE> singleByteWrites;
size_t writes=0, reads=0, releases=0, closes=0;
std::vector<std::pair<DWORD,SIZE_T>>* recordedReads = nullptr;
std::ofstream memoryTrace;
void traceMemory(char operation, DWORD address, const void* bytes, SIZE_T size) {
    if (!memoryTrace.is_open()) return;
    const DWORD length=static_cast<DWORD>(size);
    memoryTrace.write(&operation,1);
    memoryTrace.write(reinterpret_cast<const char*>(&address),sizeof(address));
    memoryTrace.write(reinterpret_cast<const char*>(&length),sizeof(length));
    memoryTrace.write(static_cast<const char*>(bytes),length);
    if (!memoryTrace) throw std::runtime_error("cannot write memory trace");
}
bool present=true;
DWORD base=0x10000000;
std::unordered_map<DWORD,DWORD> protections;
bool allocated=false;
bool speedAllocated=false;
DWORD barrierEip=0;
unsigned barrierSuspended=0;
enum class BarrierFault { None, Snapshot, Open, Suspend, Context, Resume };
BarrierFault barrierFault=BarrierFault::None;
bool processAlive=true, identityAvailable=true;
DWORD processPid=123, windowPid=123, processCreated=1, windowHandle=42;
size_t exitAfterRead=0;
std::function<void()> writeCallback;
enum class Fault { None, Open, Read, Write, Flush, Query, Protect, Allocate, Release, Close, Resolve, Message, Count };
std::array<size_t,static_cast<size_t>(Fault::Count)> calls{};
Fault fault=Fault::None;
size_t faultAt=0;
bool fired=false, blockRecovery=false, partialFailure=false, shortSuccess=true;
bool fails(Fault kind) {
    const auto n=++calls[static_cast<size_t>(kind)];
    if (fired && blockRecovery && kind==Fault::Write) { SetLastError(ERROR_WRITE_FAULT); return true; }
    if (!fired && fault==kind && n==faultAt) { fired=true; SetLastError(ERROR_ACCESS_DENIED); return true; }
    return false;
}
SIZE_T WINAPI query(HANDLE,LPCVOID address,PMEMORY_BASIC_INFORMATION region,SIZE_T) {
    if (fails(Fault::Query)) return 0;
    const DWORD page=reinterpret_cast<DWORD>(address)&~0xFFFu;
    region->BaseAddress=reinterpret_cast<LPVOID>(page);
    region->RegionSize=0x1000; region->State=MEM_COMMIT;
    region->Protect=protections.count(page)?protections[page]:PAGE_READONLY;
    return sizeof(*region);
}
void check(bool ok,const char* message) {
    if (!ok) { std::fprintf(stderr,"FAILED: %s\n",message); std::exit(1); }
}
HWND WINAPI findWindow(LPCSTR,LPCSTR) {return present?reinterpret_cast<HWND>(windowHandle):nullptr;}
DWORD WINAPI windowProcess(HWND,LPDWORD pid) {if(fails(Fault::Resolve)) return 0; *pid=windowPid;return 1;}
DWORD WINAPI processId(HANDLE) { return identityAvailable?processPid:0; }
BOOL WINAPI processTimes(HANDLE,LPFILETIME created,LPFILETIME,LPFILETIME,LPFILETIME) {
    if(!identityAvailable) return FALSE;
    *created={processCreated,0};return TRUE;
}
DWORD WINAPI waitProcess(HANDLE,DWORD timeout) {
    check(timeout==0,"liveness check never blocks");
    return processAlive?WAIT_TIMEOUT:WAIT_OBJECT_0;
}
HANDLE WINAPI openProcess(DWORD access,BOOL,DWORD) {
    check((access&PROCESS_QUERY_INFORMATION)!=0,"query access requested for protection regions");
    check((access&SYNCHRONIZE)!=0,"synchronize access requested for exit detection");
    return fails(Fault::Open)?nullptr:reinterpret_cast<HANDLE>(43);
}
BOOL WINAPI closeHandle(HANDLE) {if(fails(Fault::Close)) return FALSE; ++closes;return TRUE;}
LPVOID WINAPI allocate(HANDLE,LPVOID,SIZE_T size,DWORD,DWORD) {
    if(fails(Fault::Allocate)) return nullptr;
    if (size==presentation2026::PayloadSize) { speedAllocated=true; return reinterpret_cast<LPVOID>(base+0x10000); }
    check(size==0x10000,"2026 allocation size");allocated=true;return reinterpret_cast<LPVOID>(base);
}
BOOL WINAPI release(HANDLE,LPVOID address,SIZE_T size,DWORD type) {
    if(fails(Fault::Release)) return FALSE;
    if (reinterpret_cast<DWORD>(address)==base+0x10000) {
        check(speedAllocated && size==0 && type==MEM_RELEASE,"speed allocation released once");
        speedAllocated=false; ++releases;
        for (DWORD i=0;i<presentation2026::PayloadSize;++i) memory.erase(base+0x10000+i);
        return TRUE;
    }
    check(allocated && reinterpret_cast<DWORD>(address)==base && size==0 && type==MEM_RELEASE,"owned allocation released once");
    allocated=false; ++releases;
    for(DWORD i=0;i<0x10000;++i) memory.erase(base+i);
    return TRUE;
}
BOOL WINAPI protect(HANDLE,LPVOID address,SIZE_T size,DWORD value,PDWORD old) {
    if(fails(Fault::Protect)) return FALSE;
    const DWORD page=reinterpret_cast<DWORD>(address);
    *old=protections.count(page)?protections[page]:PAGE_READONLY;
    for(SIZE_T i=0;i<size;i+=0x1000) protections[page+static_cast<DWORD>(i)]=value;
    return TRUE;
}
BOOL WINAPI read(HANDLE,LPCVOID address,LPVOID buffer,SIZE_T size,SIZE_T* count) {
    if(fails(Fault::Read)) {
        *count=partialFailure?size-1:0;
        if (*count) std::memset(buffer,0xE1,*count);
        return partialFailure && shortSuccess;
    }
    ++reads;
    check(size<0x10000 || size==san9::PersonSnapshot::Count*san9::PersonSnapshot::RecordSize,"bounded read");
    if(recordedReads) recordedReads->emplace_back(reinterpret_cast<DWORD>(address),size);
    auto p=static_cast<BYTE*>(buffer);
    for(size_t i=0;i<size;++i) p[i]=memory[reinterpret_cast<DWORD>(address)+static_cast<DWORD>(i)];
    traceMemory('R',reinterpret_cast<DWORD>(address),buffer,size);
    if(exitAfterRead && reads==exitAfterRead) { processAlive=false; allocated=false; }
    *count=size;return TRUE;
}
BOOL WINAPI write(HANDLE,LPVOID address,LPCVOID buffer,SIZE_T size,SIZE_T* count) {
    const bool failure=fails(Fault::Write);
    const DWORD failureError=failure?GetLastError():0;
    const SIZE_T requested=size;
    if(failure) size=partialFailure?size/2:0;
    if(failure && !size) { *count=0;return FALSE; }
    check(size>0 && size<0x10000,"bounded write");
    ++writes;
    const DWORD destination=reinterpret_cast<DWORD>(address);
    if (!((destination>=0x400000 && destination+size<=0x2000000)
        || (destination>=base && destination+size<=base+0x10000)
        || (speedAllocated && destination>=base+0x10000 && destination+size<=base+0x11000))) {
        std::fprintf(stderr,"invalid target: target=%p source=%p size=%zu write=%zu base=%08lX\n",address,buffer,size,writes,base);
    }
    check((destination>=0x400000 && destination+size<=0x2000000)
        || (destination>=base && destination+size<=base+0x10000)
        || (speedAllocated && destination>=base+0x10000 && destination+size<=base+0x11000),"write stays in game or allocation");
    MEMORY_BASIC_INFORMATION region{};
    if (!VirtualQuery(buffer,&region,sizeof(region)) || region.State!=MEM_COMMIT
        || (region.Protect & (PAGE_NOACCESS|PAGE_GUARD))) {
        std::fprintf(stderr,"invalid source: target=%p source=%p size=%zu write=%zu\n",address,buffer,size,writes);
        std::exit(1);
    }
    const auto p=static_cast<const BYTE*>(buffer);
    traceMemory('W',destination,buffer,size);
    if (size==1) singleByteWrites[destination]=p[0];
    for(size_t i=0;i<size;++i) memory[reinterpret_cast<DWORD>(address)+static_cast<DWORD>(i)]=p[i];
    *count=size;
    if (writeCallback) { auto callback=std::move(writeCallback); writeCallback={}; callback(); }
    if (failure) SetLastError(failureError);
    return failure?(partialFailure && shortSuccess):size==requested;
}
BOOL WINAPI flush(HANDLE,LPCVOID,SIZE_T) {return !fails(Fault::Flush);}
UINT WINAPI registerMessage(LPCSTR) {return fails(Fault::Message)?0:0xC001;}
HANDLE WINAPI snapshot(DWORD,DWORD) {
    if (barrierFault==BarrierFault::Snapshot) { SetLastError(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
    return reinterpret_cast<HANDLE>(77);
}
BOOL WINAPI threadFirst(HANDLE,LPTHREADENTRY32 entry) { entry->th32OwnerProcessID=processPid; entry->th32ThreadID=321; return TRUE; }
BOOL WINAPI threadNext(HANDLE,LPTHREADENTRY32) { SetLastError(ERROR_NO_MORE_FILES); return FALSE; }
HANDLE WINAPI openThread(DWORD,BOOL,DWORD) {
    if (barrierFault==BarrierFault::Open) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
    return reinterpret_cast<HANDLE>(78);
}
DWORD WINAPI suspendThread(HANDLE) {
    if (barrierFault==BarrierFault::Suspend) { SetLastError(ERROR_ACCESS_DENIED); return MAXDWORD; }
    return barrierSuspended++;
}
DWORD WINAPI resumeThread(HANDLE) {
    if (barrierFault==BarrierFault::Resume) { SetLastError(ERROR_ACCESS_DENIED); return MAXDWORD; }
    check(barrierSuspended>0,"barrier owns one suspension count"); return barrierSuspended--;
}
BOOL WINAPI threadContext(HANDLE,LPCONTEXT context) {
    if (barrierFault==BarrierFault::Context) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    context->Eip=barrierEip; return TRUE;
}
BOOL WINAPI moduleFirst(HANDLE,LPMODULEENTRY32W entry) {
    entry->modBaseAddr=reinterpret_cast<BYTE*>(0x70000000); entry->modBaseSize=0x100000;
    wcscpy_s(entry->szModule,L"winmm.dll"); return TRUE;
}
BOOL WINAPI moduleNext(HANDLE,LPMODULEENTRY32W) { SetLastError(ERROR_NO_MORE_FILES); return FALSE; }
ProcessApi2026 api() {
    return {findWindow,windowProcess,openProcess,closeHandle,allocate,release,protect,read,write,flush,registerMessage,query,
        processId,processTimes,waitProcess,snapshot,threadFirst,threadNext,openThread,suspendThread,resumeThread,
        threadContext,moduleFirst,moduleNext};
}
void store(DWORD address,DWORD value) {
    for(unsigned i=0;i<4;++i) memory[address+i]=static_cast<BYTE>(value>>(8*i));
}
DWORD load(DWORD address,unsigned size=4) {
    DWORD value=0;for(unsigned i=0;i<size;++i) value|=DWORD(memory[address+i])<<(8*i);return value;
}
void storeBytes(DWORD address, const BYTE* bytes, size_t size) {
    for(size_t i=0;i<size;++i) memory[address+static_cast<DWORD>(i)]=bytes[i];
}
void version(Runtime2026& runtime) {
    const DWORD resourceBase=RuntimeTestAccess2026{runtime}.field<DWORD>(6444);
    const DWORD fixedOffset=RuntimeTestAccess2026{runtime}.field<DWORD>(6448);
    const DWORD fixedInfoAddress=resourceBase+fixedOffset;
    const DWORD imageBase=0x00400000u;
    const DWORD ntBase=imageBase+0x80u;
    store(imageBase,0x00005A4Du);
    store(imageBase+0x3Cu,0x80u);
    store(ntBase,0x00004550u);
    store(ntBase+24u,0x010Bu);
    store(ntBase+24u+92u,16u);
    store(ntBase+24u+96u+2u*8u,resourceBase-imageBase);
    store(ntBase+24u+96u+2u*8u+4u,0x47368u);
    store(resourceBase+12u,0x00010000u);
    store(resourceBase+16u,16u);
    store(resourceBase+20u,0x80000020u);
    store(resourceBase+0x20u+12u,0x00010000u);
    store(resourceBase+0x20u+16u,1u);
    store(resourceBase+0x20u+20u,0x80000040u);
    store(resourceBase+0x40u+12u,0x00010000u);
    store(resourceBase+0x40u+16u,0x0404u);
    store(resourceBase+0x40u+20u,0x00000060u);
    store(resourceBase+0x60u,(fixedInfoAddress-40u)-imageBase);
    store(resourceBase+0x64u,0x370u);
    store(fixedInfoAddress,0xFEEF04BDu);
    store(fixedInfoAddress+8u,0x00010002u);
    store(fixedInfoAddress+12u,0x00000000u);
    static const BYTE sigWindowClass[] = {
        0x4B,0x4F,0x45,0x49,0x5F,0x53,0x41,0x4E,0x39,0x57,0x49,0x4E,0x44,0x4F,0x57,0x00
    };
    static const BYTE sigProductName[] = {0x53,0x61,0x6E,0x39,0x57,0x50,0x4B,0x00};
    static const BYTE sigPersonExp[] = {
        0x56,0x8B,0x74,0x24,0x08,0x85,0xF6,0x57,0x8B,0xF9,0x7C,0x31,0x83,0xFE,0x09,0x7D
    };
    static const BYTE sigSiegeBranch[] = {
        0x8B,0x44,0x82,0x44,0x83,0xE0,0x02,0x0F,0x85,0xA5,0x00,0x00,0x00,0x6A,0x00,0x8D
    };
    static const BYTE sigFriendship[] = {
        0xBA,0x02,0x00,0x00,0x00,0x6A,0x00,0x52,0x8B,0xC8,0xE8,0xC1,0xAE,0xF4,0xFF,0x8B
    };
    static const BYTE sigPicker[] = {
        0x8B,0x44,0x24,0x18,0x8B,0x4C,0x24,0x14,0x8B,0x54,0x24,0x10,0x50,0x8B,0x44,0x24
    };
    storeBytes(0x00614E4Cu,sigWindowClass,sizeof(sigWindowClass));
    storeBytes(0x0062D1C0u,sigProductName,sizeof(sigProductName));
    storeBytes(0x0044F100u,sigPersonExp,sizeof(sigPersonExp));
    storeBytes(0x004BFF40u,sigSiegeBranch,sizeof(sigSiegeBranch));
    storeBytes(0x00508470u,sigFriendship,sizeof(sigFriendship));
    storeBytes(0x0057DA10u,sigPicker,sizeof(sigPicker));
}
void rebaseTest() {
    Runtime2026 runtime(api());
    san9::PatchImage model;
    for(DWORD value:{0x10000000u,0x22000000u,0xA0000u}) {
        RuntimeTestAccess2026{runtime}.field<DWORD>(96)=value;
        check(RuntimeTestAccess2026{runtime}.rebase(),"rebase changes base");
        const auto changes=model.rebase(value);
        for(const auto& change:changes) {
            DWORD got;
            if(change.slot.objectField) got=RuntimeTestAccess2026{runtime}.field<DWORD>(change.slot.location);
            else RuntimeTestAccess2026{runtime}.dataOut(change.slot.location,&got,4);
            check(got==change.after,"all 969 runtime relocation slots match independent model");
        }
        RuntimeTestAccess2026{runtime}.dataIn(0x420050,&value,4);
    }
}
void branchTest(bool options, bool alternateTarget=false) {
    (void)alternateTarget;
    base=options?0x22000000:0x10000000;
    memory.clear(); singleByteWrites.clear(); writes=reads=releases=closes=0;
    Runtime2026 runtime(api());
    version(runtime);
    san9::ParameterConfig config;
    if(options) for(const auto& f:san9::ParameterConfig::fields()) if(f.mask) config.set(f.controlId,1);
    runtime.setParameters(config);
    if(options) {
        RuntimeTestAccess2026{runtime}.field<DWORD>(4412)=1; RuntimeTestAccess2026{runtime}.field<DWORD>(4416)=1;
        RuntimeTestAccess2026{runtime}.field<BYTE>(4836)=3; RuntimeTestAccess2026{runtime}.field<BYTE>(4994)=3;
    }
    for(int i=0;i<6;++i) {
        runtime.modify(ModifyReason2026::TimerTick);
    }
    check(RuntimeTestAccess2026{runtime}.field<DWORD>(140)==0,"initial injection branches report no errors");
    check(writes>150,"full injection path executed in fake memory");
    check(RuntimeTestAccess2026{runtime}.field<DWORD>(96)==base,"dynamic allocation used");
    if(options) {
        check(RuntimeTestAccess2026{runtime}.field<DWORD>(4416)==0,"city configuration applied");
        check((RuntimeTestAccess2026{runtime}.field<BYTE>(4836)&2)==0,"skill configuration applied");
        check((RuntimeTestAccess2026{runtime}.field<BYTE>(4994)&2)==0,"formation configuration applied");
    }
    check(load(4758309,2)==(options?59792u:33807u),"2026 disable NPC merge option");
    constexpr DWORD target=0x4BC1C3u;
    check(load(target+8,2)==(options?30089u:59011u),"2026 unlimited NPC troop option");
    config.set(1164,options?0:1); config.set(1165,options?0:1);
    runtime.setParameters(config);runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(load(4758309,2)==(options?33807u:59792u),"live configuration branch switches merge option");
    check(load(target+8,2)==(options?59011u:30089u),"live configuration branch switches troop option");
    runtime.modify(ModifyReason2026::GameNotification);runtime.modify(ModifyReason2026::GameDialogClosed);
    check(RuntimeTestAccess2026{runtime}.field<DWORD>(140)==0,"load/new-game/configuration branches report no errors");
    const auto injected=writes;
    runtime.undo();
    check(releases==1 && closes==1,"undo releases allocation and handle");
    check(RuntimeTestAccess2026{runtime}.field<HANDLE>(112)==nullptr,"undo resets process state");
    check(writes-injected>100,"complete recovered undo path executes");
    check(load(4758309,2)==0u,"undo restores actual pre-session bytes");
    check(runtime.session().journal.entries().empty(),"undo clears recovered journal");
    std::printf("options=%d alternateTarget=%d: %zu writes, %zu reads; undo=%zu writes\n",options,alternateTarget,writes,reads,writes-injected);
}
void unsupportedVersionTest() {
    auto assertRejected = [](const std::function<void(Runtime2026&)>& seedCase, const char* label) {
        memory.clear(); writes=reads=releases=closes=0;
        Runtime2026 runtime(api());
        seedCase(runtime);
        for(int i=0;i<6;++i) runtime.modify(ModifyReason2026::TimerTick);
        check(writes==0 && closes==1 && releases==0,label);
        check(RuntimeTestAccess2026{runtime}.field<HANDLE>(112)==nullptr,"unsupported game handle closed");
        check(runtime.status().kind==RuntimeStatusKind2026::UnsupportedVersion,"unsupported version status set");
    };
    assertRejected([](Runtime2026&) {},"blank target memory receives no writes");
    assertRejected([](Runtime2026& runtime) {
        version(runtime);
        const DWORD fixedInfoAddress=RuntimeTestAccess2026{runtime}.field<DWORD>(6444)+RuntimeTestAccess2026{runtime}.field<DWORD>(6448);
        store(fixedInfoAddress+8u,0x00010000u);
        store(fixedInfoAddress+12u,0x00010000u);
    },"PE1 1.0.1.0 version receives no writes");
    assertRejected([](Runtime2026& runtime) {
        version(runtime);
        memory[0x0044F100u]^=1u;
    },"mismatched PE2 code fingerprint receives no writes");
}
void resetBackend() {
    writeCallback = {};
    memory.clear(); singleByteWrites.clear(); protections.clear();
    writes=reads=releases=closes=0; allocated=false; present=true; base=0x10000000;
    speedAllocated=false; barrierEip=0; barrierSuspended=0; barrierFault=BarrierFault::None;
    calls.fill(0); fault=Fault::None; faultAt=0; fired=false; blockRecovery=false; partialFailure=false; shortSuccess=true;
    processAlive=identityAvailable=true;processPid=windowPid=123;processCreated=1;windowHandle=42;exitAfterRead=0;
}
void initialModify(Runtime2026& runtime) { for(int i=0;i<6;++i) runtime.modify(ModifyReason2026::TimerTick); }
void dispatchTest() {
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for(int i=0;i<5;++i) runtime.modify(ModifyReason2026::TimerTick);
    check(writes==0 && !allocated,"connection delay performs no injection");
    runtime.modify(ModifyReason2026::TimerTick);
    check(allocated && writes>150,"sixth tick installs the complete injection");
    const auto installedWrites=writes, installedReads=reads;
    for(int i=0;i<12;++i) runtime.modify(ModifyReason2026::TimerTick);
    check(writes==installedWrites && reads==installedReads,"connected timer only animates status");
    san9::ParameterConfig config;
    config.set(1164,1); runtime.setParameters(config);
    runtime.modify(ModifyReason2026::GameNotification);
    runtime.modify(ModifyReason2026::GameDialogClosed);
    check(load(4758309,2)==33807u,"game events do not apply unconfirmed parameter patches");
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(load(4758309,2)==59792u,"confirmation applies parameter patches");
    runtime.undo();
    base=0x22000000; version(runtime); initialModify(runtime);
    check(RuntimeTestAccess2026{runtime}.field<DWORD>(96)==base,
        "reconnection installs at the new allocation base");
    check(load(4758309,2)==59792u,"reconnection reapplies desired parameters");
    runtime.undo();
    check(releases==2 && closes==2,"both connected sessions clean up");
}
void checkRestored(const std::unordered_map<DWORD,BYTE>& before) {
    for(const auto& pair:memory) {
        const auto found=before.find(pair.first);
        check(pair.second==(found==before.end()?0:found->second),"all original bytes restored");
    }
    for(const auto& pair:before) check(memory[pair.first]==pair.second,"original nonzero bytes preserved");
    for(const auto& pair:protections) check(pair.second==PAGE_READONLY,"original page protection restored");
    check(!allocated,"no allocation remains");
}
void diagnosticsTest() {
    constexpr DWORD address=0x600000;
    const BYTE replacement[8]={8,7,6,5,4,3,2,1};
    for(bool success:{false,true}) {
        resetBackend();
        Runtime2026 runtime(api()); version(runtime); initialModify(runtime);
        store(address,0x12345678); store(address+4,0xABCDEF01);
        const auto baseline=memory;
        fault=Fault::Write; faultAt=calls[static_cast<size_t>(Fault::Write)]+1;
        partialFailure=true; shortSuccess=success; blockRecovery=true;
        auto access=RuntimeTestAccess2026{runtime};
        check(!access.operation([&]{access.write(address,replacement,sizeof(replacement));}),
            "partial write and failed recovery report failure");
        const auto failed=runtime.status();
        check(runtime.session().phase==SessionPhase2026::RecoveryRequired,
            "diagnostic failure retains pending recovery");
        check(failed.failure.operation==RuntimeOperation2026::Write && failed.failure.target==address
            && failed.failure.requested==8 && failed.failure.transferred==4,
            "original write diagnostic includes target and actual transfer");
        check(failed.failure.systemError==(success?0:ERROR_ACCESS_DENIED),
            "short success has no stale system error");
        check(failed.recoveryFailure.operation==RuntimeOperation2026::RestoreBytes
            && failed.recoveryFailure.target==address && failed.recoveryFailure.requested==8
            && failed.recoveryFailure.transferred==4
            && failed.recoveryFailure.systemError==(success?0:ERROR_WRITE_FAULT),
            "recovery failure is recorded independently with its own API error");
        const auto text=app::statusDetails(failed);
        check(text.find(L"0x00600000")!=std::wstring::npos && text.find(L"4/8")!=std::wstring::npos
            && text.find(L"復原失敗")!=std::wstring::npos,
            "presentation exposes address, short transfer and recovery cause");
        check(app::statusText(failed).find(L"0x00600000")==std::wstring::npos,
            "narrow status control keeps a summary while hover details retain diagnostics");
        const auto pending=runtime.session().journal.size();
        runtime.modify(ModifyReason2026::TimerTick);
        check(runtime.session().journal.size()==pending && runtime.status().failure.operation==RuntimeOperation2026::Write
            && runtime.status().recoveryFailure.operation==RuntimeOperation2026::RestoreBytes,
            "blocked modification retains both diagnostics and pending history");
        blockRecovery=false; partialFailure=false;
        SetLastError(ERROR_INVALID_DATA);
        check(runtime.retryRollback(),"diagnostic recovery can be retried");
        const auto restored=runtime.status();
        check(!restored.recoveryFailure && restored.failure.operation==failed.failure.operation
            && restored.failure.target==failed.failure.target && restored.failure.requested==8
            && restored.failure.transferred==4 && restored.failure.systemError==failed.failure.systemError,
            "successful retry clears recovery failure and retains the original cause");
        check(memory==baseline,"retry restores complete bytes after a partial recovery write");
        runtime.modify(ModifyReason2026::TimerTick);
        check(!runtime.status().failure && !runtime.status().recoveryFailure,
            "next operation clears previous diagnostics");
        check(runtime.undo(),"diagnostic session can be undone");
    }
    for(bool success:{false,true}) {
        resetBackend(); Runtime2026 runtime(api()); version(runtime); initialModify(runtime);
        fault=Fault::Read; faultAt=calls[static_cast<size_t>(Fault::Read)]+1;
        partialFailure=true; shortSuccess=success;
        auto access=RuntimeTestAccess2026{runtime};
        check(!access.operation([&]{access.write(address,replacement,sizeof(replacement));}),"preimage read failure rolls back");
        const auto diagnostic=runtime.status().failure;
        check(diagnostic.operation==RuntimeOperation2026::ReadOriginal && diagnostic.target==address
            && diagnostic.requested==8 && diagnostic.transferred==7
            && diagnostic.systemError==(success?0:ERROR_ACCESS_DENIED),
            "preimage read failure preserves transfer details without stale errors");
        check(!runtime.status().recoveryFailure && runtime.undo(),"preimage read failure needs no pending recovery");
    }
    resetBackend(); Runtime2026 runtime(api()); version(runtime); initialModify(runtime);
    fault=Fault::Flush; faultAt=calls[static_cast<size_t>(Fault::Flush)]+1;
    auto access=RuntimeTestAccess2026{runtime};
    check(!access.operation([&]{access.write(address,replacement,sizeof(replacement));}),"cache failure rolls back completed write");
    const auto diagnostic=runtime.status().failure;
    check(diagnostic.operation==RuntimeOperation2026::Flush && diagnostic.target==address
        && diagnostic.requested==8 && diagnostic.transferred==8 && diagnostic.systemError==ERROR_ACCESS_DENIED,
        "cache failure identifies fully transferred write and original API error");
    check(!runtime.status().recoveryFailure,"cache failure recovery succeeds");
    fault=Fault::Read; fired=false; faultAt=calls[static_cast<size_t>(Fault::Read)]+1;
    partialFailure=true; shortSuccess=false;
    BYTE snapshot[8]{};
    check(!access.operation([&]{access.read(address,snapshot,sizeof(snapshot));}),"snapshot read failure is structured");
    check(runtime.status().failure.operation==RuntimeOperation2026::Read
        && runtime.status().failure.target==address && runtime.status().failure.requested==8
        && runtime.status().failure.transferred==7 && runtime.status().failure.systemError==ERROR_ACCESS_DENIED,
        "snapshot read reports its own operation and partial transfer");
    runtime.modify(ModifyReason2026::TimerTick);
    partialFailure=false;
    fault=Fault::Flush; fired=false; faultAt=calls[static_cast<size_t>(Fault::Flush)]+1;
    check(!runtime.undo(),"undo cache failure retains recovery state");
    const auto recovery=runtime.status();
    check(!recovery.failure && recovery.recoveryFailure.operation==RuntimeOperation2026::RestoreFlush
        && recovery.recoveryFailure.requested>0
        && recovery.recoveryFailure.transferred==recovery.recoveryFailure.requested
        && recovery.recoveryFailure.systemError==ERROR_ACCESS_DENIED,
        "undo distinguishes restored bytes from failed cache flush without inventing an original failure");
    check(runtime.retryRollback() && !runtime.status().failure && !runtime.status().recoveryFailure,
        "successful undo retry clears the recovery diagnostic");
    resetBackend();
    std::puts("Structured failure causes, partial transfers, recovery retry and status text passed.");
}
void journalTest() {
    resetBackend();
    constexpr DWORD address=0x600000;
    for(DWORD i=0;i<12;++i) memory[address+i]=static_cast<BYTE>(i+1);
    const auto original=memory;
    std::vector<Change2026> history;
    auto change=[&](DWORD first,SIZE_T size,BYTE value) {
        Change2026 entry{ChangeKind2026::Bytes,reinterpret_cast<HANDLE>(43),reinterpret_cast<LPVOID>(first),size};
        for(SIZE_T i=0;i<size;++i) {
            entry.before.push_back(memory[first+static_cast<DWORD>(i)]);
            memory[first+static_cast<DWORD>(i)]=value;
        }
        entry.completed=true;entry.transferred=size;history.push_back(std::move(entry));
    };
    // Duplicate, contained, left/right overlap, and a write bridging covered islands.
    change(address+2,3,50);change(address+8,2,60);change(address+2,3,70);
    change(address,12,80);change(address+4,4,90);
    auto compact=compactCommittedChanges2026(history);
    size_t bytes=0;for(const auto& entry:compact) bytes+=entry.size;
    check(bytes==12,"overlapping commits retain each original byte once");
    check(compactCommittedChanges2026(compact).size()==compact.size(),"compaction is idempotent");
    Change2026 barrier{ChangeKind2026::Protection,reinterpret_cast<HANDLE>(43),reinterpret_cast<LPVOID>(address),12};
    barrier.completed=true;history.push_back(barrier);
    change(address+3,5,100);
    compact=compactCommittedChanges2026(history);
    check(compact.back().before==std::vector<BYTE>({80,90,90,90,90}),"resource barrier preserves intermediate restore bytes");
    check(compact[compact.size()-2].kind==ChangeKind2026::Protection,"resource ordering is preserved");
    for(auto entry=compact.rbegin();entry!=compact.rend();++entry) {
        if(entry->kind==ChangeKind2026::Bytes)
            for(SIZE_T i=0;i<entry->size;++i) memory[reinterpret_cast<DWORD>(entry->address)+static_cast<DWORD>(i)]=entry->before[i];
    }
    check(memory==original,"compacted overlapping history restores the original image");
    history.back().completed=false;
    bool rejected=false;try { compactCommittedChanges2026(history); } catch(const std::logic_error&) { rejected=true; }
    check(rejected && !history.back().completed,"unfinished history is rejected without mutation");
    history.back().completed=true;
    history.back().process=reinterpret_cast<HANDLE>(44);
    auto secondProcess=history.back();secondProcess.process=reinterpret_cast<HANDLE>(45);
    history.push_back(secondProcess);
    check(compactCommittedChanges2026(history).back().process==secondProcess.process,
        "matching addresses in different processes retain separate restore records");
    history.back().before.pop_back();
    rejected=false;try { compactCommittedChanges2026(history); } catch(const std::logic_error&) { rejected=true; }
    check(rejected,"malformed original byte range is rejected");

    ChangeJournal2026 journal;
    journal.begin();
    journal.append(barrier);
    journal.commit();
    const auto committedBoundary=journal.boundary();
    journal.begin();
    journal.append({ChangeKind2026::Bytes,reinterpret_cast<HANDLE>(43),reinterpret_cast<LPVOID>(address),8});
    rejected=false;try { journal.commit(); } catch(const std::logic_error&) { rejected=true; }
    check(rejected && journal.size()==2 && journal.boundary()==committedBoundary
        && journal.entries().front().completed && !journal.entries().back().completed,
        "failed journal commit preserves the committed boundary and pending records");
    journal.discardLast();
    journal.restoreAll();
    check(journal.boundary()==0 && journal.size()==1,"undo boundary retains owned resources until restored");
    journal.clear();
    check(journal.empty() && journal.boundary()==0,"cleared journal has no pending boundary");

    resetBackend();
    auto owned=std::make_unique<Runtime2026>(api());auto& runtime=*owned;
    version(runtime);store(0x483A36,0x12345678);
    const auto before=memory;
    initialModify(runtime);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    runtime.modify(ModifyReason2026::GameNotification);
    runtime.modify(ModifyReason2026::GameDialogClosed);
    const auto size=runtime.session().journal.entries().size();
    for(int i=0;i<1000;++i) {
        runtime.modify(ModifyReason2026::TimerTick);
        check(runtime.session().result==OperationResult2026::Committed && runtime.session().journal.entries().size()==size,
            "long-running timer journal stays bounded");
    }
    for(int i=0;i<20;++i) {
        san9::ParameterConfig config;config.set(1164,i%2);runtime.setParameters(config);
        runtime.modify(ModifyReason2026::ParametersConfirmed);
        runtime.modify(ModifyReason2026::GameNotification);
        runtime.modify(ModifyReason2026::GameDialogClosed);
        check(runtime.session().journal.entries().size()==size,"repeated configuration and game events stay bounded");
    }
    const auto committed=memory;
    fault=Fault::Write;faultAt=calls[static_cast<size_t>(Fault::Write)]+2;partialFailure=true;blockRecovery=true;
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(fired && runtime.session().phase==SessionPhase2026::RecoveryRequired,"compacted session retains failed operation for retry");
    const auto pending=runtime.session().journal.entries().size();
    runtime.modify(ModifyReason2026::TimerTick);
    check(runtime.session().journal.entries().size()==pending,"pending recovery is never compacted");
    blockRecovery=false;
    check(runtime.retryRollback() && runtime.session().journal.entries().size()==size,"retry restores committed compact baseline");
    for(const auto& pair:memory) {
        const auto found=committed.find(pair.first);
        check(pair.second==(found==committed.end()?0:found->second),"failed operation restores last committed bytes");
    }
    check(runtime.undo(),"long-running compacted session can undo");checkRestored(before);
    resetBackend();
    std::puts("Journal overlap, resource ordering, long-running commits and recovery checks passed.");
}
void appPathsTest() {
    wchar_t module[32768]{};
    const auto length=GetModuleFileNameW(nullptr,module,_countof(module));
    check(length>0 && length<_countof(module),"test executable path available");
    const auto expected=std::filesystem::path(module);
    struct WorkingDirectory {
        std::filesystem::path previous=std::filesystem::current_path();
        ~WorkingDirectory() { std::filesystem::current_path(previous); }
    } directory;
    std::filesystem::current_path(std::filesystem::temp_directory_path());
    const auto actual=san9::executableFile(expected.filename().c_str());
    check(actual==expected,"executable files are independent of working directory");
    std::ifstream file(actual,std::ios::binary);char signature[2]{};file.read(signature,2);
    check(file && signature[0]=='M' && signature[1]=='Z',"resolved path opens the actual executable");
    for(const wchar_t* name:{L"San9PKHardPara.txt",L"San9PKHardCity.txt",L"San9PKHardSkill.txt",
        L"San9PKHardArray.txt",L"San9PKHardPerson.txt",L"San9PKHardSettings.ini"})
        check(san9::executableFile(name)==expected.parent_path()/name,"all portable files share executable directory");
    std::puts("Portable file paths passed with a different working directory.");
}
void faultSweep() {
    resetBackend();
    Runtime2026 baseline(api()); version(baseline); initialModify(baseline);
    const auto totals=calls;
    check(baseline.undo(),"baseline undo");
    size_t cases=0;
    for(auto kind:{Fault::Open,Fault::Read,Fault::Write,Fault::Flush,Fault::Query,Fault::Protect,Fault::Allocate,Fault::Resolve,Fault::Message}) {
        const size_t count=totals[static_cast<size_t>(kind)];
        for(size_t index=1;index<=count;++index) {
            resetBackend();
            Runtime2026 runtime(api()); version(runtime); store(0x508195,0x78563412);
            const auto before=memory;
            fault=kind; faultAt=index;
            partialFailure=(kind==Fault::Write || kind==Fault::Read);
            initialModify(runtime);
            check(fired,"fault point reached");
            check(runtime.session().result==OperationResult2026::RolledBack,"failed operation rolled back");
            check(runtime.session().phase==SessionPhase2026::Idle,"failed initial session is idle");
            check(runtime.session().journal.entries().empty() && !runtime.session().process,"rollback releases ownership");
            checkRestored(before);
            check(runtime.undo(),"undo after failed modification is idempotent");
            ++cases;
        }
        std::printf("fault kind=%d: %zu points passed\n",static_cast<int>(kind),count);
    }
    std::printf("Exhaustive initial-operation fault sweep: %zu cases\n",cases);
    resetBackend();
}
void recoveryTest() {
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    const auto before=memory;
    fault=Fault::Write;faultAt=30;partialFailure=true;shortSuccess=false;blockRecovery=true;
    initialModify(runtime);
    check(runtime.session().phase==SessionPhase2026::RecoveryRequired,"rollback failure is explicit");
    check(allocated && closes==0 && releases==0 && !runtime.session().journal.entries().empty(),"failed rollback retains resources and log");
    const auto pending=runtime.session().journal.entries().size();
    const auto previousCalls=calls;
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(calls==previousCalls && runtime.session().journal.entries().size()==pending,"pending recovery blocks modifications");
    check(!runtime.undo(),"failed recovery prevents close/undo success");
    blockRecovery=false;
    check(runtime.retryRollback(),"rollback retry succeeds");
    checkRestored(before);
    check(runtime.undo() && releases==1 && closes==1,"repeated undo does not release twice");
    initialModify(runtime);
    check(runtime.session().phase==SessionPhase2026::Active,"retry injection after rollback succeeds");
    check(runtime.undo(),"retried injection undo");
    checkRestored(before);
    resetBackend();
}
void liveFailureTest() {
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);initialModify(runtime);
    const auto committed=memory;
    const auto journalSize=runtime.session().journal.entries().size();
    san9::ParameterConfig config;config.set(1164,1);runtime.setParameters(config);
    fault=Fault::Write;faultAt=calls[static_cast<size_t>(Fault::Write)]+15;partialFailure=true;
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(fired && runtime.session().result==OperationResult2026::RolledBack,"live failure rolls back one operation");
    check(runtime.session().phase==SessionPhase2026::Active && allocated && releases==0 && closes==0,"committed session retained");
    check(runtime.session().journal.entries().size()==journalSize,"committed log retained");
    for(const auto& pair:memory) {
        const auto found=committed.find(pair.first);
        check(pair.second==(found==committed.end()?0:found->second),"live rollback restores previous commit");
    }
    runtime.modify(ModifyReason2026::ParametersConfirmed);check(load(4758309,2)==59792u,"live retry commits requested configuration");
    check(runtime.undo(),"live session undo");
    resetBackend();
}
void undoFailureTest(Fault kind) {
    resetBackend();
    Runtime2026 runtime(api());version(runtime);
    const auto before=memory;
    initialModify(runtime);
    fault=kind;faultAt=calls[static_cast<size_t>(kind)]+1;partialFailure=true;
    check(!runtime.undo(),"undo failure reported");
    check(fired && runtime.session().phase==SessionPhase2026::RecoveryRequired,"undo keeps recovery state");
    check(runtime.session().process && !runtime.session().journal.entries().empty(),"undo failure retains pending ownership");
    if(kind==Fault::Write || kind==Fault::Flush) check(allocated && releases==0,"references prevent premature release");
    check(runtime.undo(),"undo retry finishes");
    check(runtime.session().journal.entries().empty() && closes==1 && releases==1,"undo cleanup exactly once");
    checkRestored(before);
    check(runtime.undo() && closes==1 && releases==1,"undo idempotence");
    resetBackend();
}
void protectionRegionTest(bool failSecondRegion) {
    resetBackend();
    Runtime2026 runtime(api());version(runtime);
    constexpr DWORD address=0x00401000u; // PE2 .text range spans multiple 4KB pages.
    protections[address]=PAGE_EXECUTE_READ;
    protections[address+0x1000]=PAGE_READWRITE;
    if(failSecondRegion) { fault=Fault::Query;faultAt=2; }
    initialModify(runtime);
    if(failSecondRegion) check(fired && runtime.session().result==OperationResult2026::RolledBack,"partial protection operation rolled back");
    else check(runtime.session().phase==SessionPhase2026::Active,"multi-region protection committed");
    check(runtime.undo(),"multi-region undo");
    check(protections[address]==PAGE_EXECUTE_READ && protections[address+0x1000]==PAGE_READWRITE,"heterogeneous original protections restored separately");
    resetBackend();
}
void windowChangeTest() {
    resetBackend();
    Runtime2026 runtime(api());version(runtime);initialModify(runtime);
    const auto count=writes;
    present=false;runtime.modify(ModifyReason2026::TimerTick);
    check(writes==count && allocated && runtime.session().process,"window disappearance cannot discard ownership or write");
    check(runtime.undo(),"cleanup uses owned process handle without window discovery");
    resetBackend();
}
void playerForceTest() {
    resetBackend();
    Runtime2026 runtime(api());version(runtime);
    constexpr DWORD flagAddress=0x1263C78+0x34;
    store(flagAddress,0x785634A4);
    check(!runtime.togglePlayerForce(0),"player force requires active session");
    initialModify(runtime);
    check(!runtime.togglePlayerForce(50),"player force index bounded");
    check(runtime.togglePlayerForce(0) && load(flagAddress)==0x785634A5,"player flag toggles one bit only");
    for(auto kind:{Fault::Read,Fault::Write,Fault::Flush}) {
        fault=kind;faultAt=calls[static_cast<size_t>(kind)]+1;fired=false;
        const auto journal=runtime.session().journal.entries().size();
        check(!runtime.togglePlayerForce(0),"player toggle failure reported");
        check(fired && load(flagAddress)==0x785634A5,"player toggle rolls back to prior commit");
        check(runtime.session().journal.entries().size()==journal,"player toggle uses same operation boundary");
    }
    check(runtime.undo() && load(flagAddress)==0x785634A4,"session undo restores original player flag");
    resetBackend();
}
size_t textCalls=0,textFailAt=0;
int WINAPI textDecode(UINT cp,DWORD flags,LPCCH source,int size,LPWSTR output,int capacity) {
    if(++textCalls==textFailAt) return 0;
    return ::MultiByteToWideChar(cp,flags,source,size,output,capacity);
}
int WINAPI textMap(LCID locale,DWORD flags,LPCWSTR source,int size,LPWSTR output,int capacity) {
    if(++textCalls==textFailAt) return 0;
    return ::LCMapStringW(locale,flags,source,size,output,capacity);
}
int WINAPI textEncode(UINT cp,DWORD flags,LPCWCH source,int size,LPSTR output,int capacity,LPCCH fallback,LPBOOL used) {
    if(++textCalls==textFailAt) return 0;
    return ::WideCharToMultiByte(cp,flags,source,size,output,capacity,fallback,used);
}
int WINAPI expandingMap(LCID,DWORD,LPCWSTR,int,LPWSTR output,int capacity) {
    if(output && capacity>=4) for(int i=0;i<4;++i) output[i]=L'A';
    return 4;
}
int WINAPI substitutingEncode(UINT,DWORD,LPCWCH,int,LPSTR,int,LPCCH,LPBOOL used) {
    *used=TRUE;return 1;
}
void stateBoundsTest() {
    Runtime2026 runtime(api());BYTE value=0xAB,result=0;
    const size_t end=san9::layout2026::StateSize;
    RuntimeTestAccess2026{runtime}.copyIn(end-1,&value,1);RuntimeTestAccess2026{runtime}.copyOut(end-1,&result,1);
    check(result==value,"last state byte accessible");
    RuntimeTestAccess2026{runtime}.copyIn(end,&value,0);RuntimeTestAccess2026{runtime}.copyOut(end,&result,0);
    const auto rejected=[](const std::function<void()>& operation) {
        try {operation();} catch(const std::out_of_range&) {return true;}
        return false;
    };
    const size_t maximum=static_cast<size_t>(-1);
    check(rejected([&] {RuntimeTestAccess2026{runtime}.field<DWORD>(maximum-1);}),"field offset addition cannot wrap");
    check(rejected([&] {RuntimeTestAccess2026{runtime}.field<DWORD>(end-1);}),"field width bounded");
    check(rejected([&] {RuntimeTestAccess2026{runtime}.copyIn(maximum,&value,2);})
        && rejected([&] {RuntimeTestAccess2026{runtime}.copyOut(maximum,&result,2);}),"copy offset addition cannot wrap");
    check(rejected([&] {RuntimeTestAccess2026{runtime}.copyIn(1,&value,maximum);})
        && rejected([&] {RuntimeTestAccess2026{runtime}.copyOut(1,&result,maximum);}),"copy size addition cannot wrap");
    std::puts("State buffer boundary and overflow checks passed.");
}
void imageBoundsTest() {
    resetBackend();
    Runtime2026 runtime(api());
    auto access=RuntimeTestAccess2026{runtime};
    constexpr DWORD first=0x41F000,end=0x430000,record=0x42FF00,remote=0x600000;
    const auto maximum=(std::numeric_limits<size_t>::max)();
    const auto rejected=[](const std::function<void()>& action) {
        try { action(); } catch(const std::out_of_range&) { return true; }
        return false;
    };
    BYTE value=0xAB,result=0;
    access.dataIn(end-1,&value,1); access.dataOut(end-1,&result,1);
    check(result==value && *access.source(end-1,1)==value,"last image byte can be copied and resolved");
    access.dataIn(end,nullptr,0); access.dataOut(end,nullptr,0);
    check(access.source(end,0)==access.source(end-1,1)+1,"empty companion range is valid at the end");
    check(rejected([&]{access.source(end,1);}) && rejected([&]{access.source(end-1,2);})
        && rejected([&]{access.source(first-1,1);}) && rejected([&]{access.source(first,maximum);})
        && rejected([&]{access.pointer<DWORD>(0xFFFFFFFE);}),
        "companion ranges reject crossings, underflow and address addition wrap");
    check(rejected([&]{access.dataIn(end-1,&value,2);}) && rejected([&]{access.dataOut(end-1,&result,2);})
        && rejected([&]{access.dataIn(0xFFFFFFFF,&value,maximum);}),
        "full copy ranges fail before accessing either buffer");
    const auto native=reinterpret_cast<std::uintptr_t>(access.source(first,1));
    check(access.nativeSource(native+end-first,0)==access.source(end,0),"empty native image range is valid at the end");
    check(rejected([&]{access.nativeSource(native+end-first-1,2);})
        && rejected([&]{access.nativeSource(native-1,1);})
        && rejected([&]{access.nativeSource((std::numeric_limits<std::uintptr_t>::max)(),8);}),
        "native image sources reject forged pointers and full-length overflow");
    check(imageRecordBytes2026(0,12)==0 && imageRecordBytes2026(2,12)==24
        && rejected([&]{imageRecordBytes2026(maximum,12);}),"record table sizes cannot multiply-wrap");
    access.descriptorRange(end,0,PatchSource2026::CompanionAddress);
    access.inlineRange(end,0);
    check(reads==0 && writes==0,"empty record tables do not access the process");
    version(runtime); initialModify(runtime);
    store(remote,0x12345678); store(remote+4,0xABCDEF01);
    const BYTE replacement[8]={8,7,6,5,4,3,2,1};
    for(unsigned scenario=0;scenario<14;++scenario) {
        PatchDescriptor2026 descriptor{remote+32,8,end-4};
        if (scenario==1) descriptor.source=static_cast<DWORD>(native+end-first-4);
        if (scenario==2) { descriptor.source=0xFFFFFFFE; descriptor.length=4; }
        if (scenario==3) { descriptor.source=1; descriptor.length=1; }
        if (scenario==12) descriptor.length=0;
        if (scenario==13) descriptor.source=first-1;
        access.dataIn(record,&descriptor,sizeof(descriptor));
        InlinePatch2026 inlined{remote+32,9,{}};
        access.dataIn(record+32,&inlined,sizeof(inlined));
        const auto before=memory;
        const auto originalCalls=calls;
        const auto beforeWrites=writes,beforeReads=reads,beforeJournal=runtime.session().journal.size();
        check(!access.operation([&] {
            access.write(remote,replacement,sizeof(replacement));
            switch(scenario) {
            case 0: case 2: case 12: case 13: access.descriptor(record,PatchSource2026::CompanionAddress);break;
            case 1: case 3: access.descriptor(record,PatchSource2026::HostPointer);break;
            case 4: access.descriptor(end-11,PatchSource2026::CompanionAddress);break;
            case 5: access.descriptorRange(end-12,2,PatchSource2026::CompanionAddress);break;
            case 6: access.descriptorRange(first,maximum,PatchSource2026::CompanionAddress);break;
            case 7: access.inlineRange(record+32,1);break;
            case 8: access.capture(remote,end-4,8);break;
            case 9: access.write(remote+32,access.stateBytes(san9::layout2026::StateSize-1,2),2);break;
            case 10: access.write(remote+32,access.source(end-4,4),8);break;
            case 11: access.read(remote,access.pointer<BYTE>(end-4),8);break;
            }
        }),"invalid image access aborts the transaction");
        check(memory==before && runtime.session().journal.size()==beforeJournal && runtime.hasGameSession()
            && runtime.session().result==OperationResult2026::RolledBack,
            "range failure restores prior writes and retains the committed session");
        check(writes==beforeWrites+2 && reads==beforeReads+1,
            "invalid image source or capture destination reaches no remote transfer");
        check(calls[static_cast<size_t>(Fault::Allocate)]==originalCalls[static_cast<size_t>(Fault::Allocate)]
            && allocated && closes==0 && releases==0,"range failure retains session resources");
    }
    store(remote,0x11223344);
    const auto readBefore=reads;
    check(access.operation([&]{access.capture(remote,end-4,4);}),"valid old-byte capture accepts the complete end range");
    DWORD captured=0;access.dataOut(end-4,&captured,sizeof(captured));
    check(captured==0x11223344 && reads==readBefore+1,"capture reads exactly the requested bytes into the image");
    auto before=memory;
    fault=Fault::Read;faultAt=calls[static_cast<size_t>(Fault::Read)]+2;
    partialFailure=true;shortSuccess=false;
    check(!access.operation([&] {
        access.write(remote,replacement,sizeof(replacement));
        access.capture(remote,end-4,4);
    }),"partial dynamic capture aborts its transaction");
    DWORD restored=0;access.dataOut(end-4,&restored,sizeof(restored));
    check(restored==captured && memory==before && runtime.hasGameSession(),
        "partial capture restores both host bytes and earlier game writes");
    check(runtime.status().failure.operation==RuntimeOperation2026::Read
        && runtime.status().failure.target==remote && runtime.status().failure.requested==4
        && runtime.status().failure.transferred==3,"partial capture keeps its transfer diagnostic");
    fault=Fault::Write;fired=false;partialFailure=false;
    faultAt=calls[static_cast<size_t>(Fault::Write)]+2;blockRecovery=true;
    PatchDescriptor2026 invalid{remote+32,8,end-4};access.dataIn(record,&invalid,sizeof(invalid));
    const auto committedBoundary=runtime.session().journal.size();
    check(!access.operation([&] {
        access.write(remote,replacement,sizeof(replacement));
        access.descriptor(record,PatchSource2026::CompanionAddress);
    }),"range failure with failed restoration retains recovery state");
    check(runtime.session().phase==SessionPhase2026::RecoveryRequired
        && runtime.session().journal.size()==committedBoundary+1
        && runtime.status().failure.operation==RuntimeOperation2026::RuntimeException
        && runtime.status().recoveryFailure.operation==RuntimeOperation2026::RestoreBytes,
        "local range failure and remote recovery failure retain separate causes and pending bytes");
    blockRecovery=false;
    check(runtime.retryRollback() && memory==before && runtime.session().journal.size()==committedBoundary,
        "range failure recovery retry restores the committed image and journal boundary");
    check(runtime.undo(),"image-boundary test session cleans up");
    resetBackend();
    std::puts("Complete image ranges, record overflow, capture bounds and transaction recovery passed.");
}
void gameTextTest() {
    using san9::TextResult;
    char empty[1]={0};check(san9::simplifyGameText(empty,1)==TextResult::success,"empty game name");
    char ascii[]="ABC";check(san9::simplifyGameText(ascii,sizeof(ascii))==TextResult::success && std::strcmp(ascii,"ABC")==0,"ASCII exact capacity");
    char unterminated[2]={'A','B'};
    check(san9::simplifyGameText(nullptr,1)==TextResult::invalidBuffer
        && san9::simplifyGameText(ascii,0)==TextResult::invalidBuffer
        && san9::simplifyGameText(unterminated,2)==TextResult::unterminated && unterminated[1]=='B',"invalid buffers never read beyond capacity");
    char invalid[]={char(0x81),0};
    check(san9::simplifyGameText(invalid,sizeof(invalid))==TextResult::decodeFailed && BYTE(invalid[0])==0x81,"incomplete Big5 sequence rejected atomically");
    char original[16]{};char expected[16]{};
    check(::WideCharToMultiByte(950,0,L"\u570B",-1,original,sizeof(original),nullptr,nullptr)>0,"traditional fixture encoding");
    check(::WideCharToMultiByte(936,0,L"\u56FD",-1,expected,sizeof(expected),nullptr,nullptr)>0,"simplified expected encoding");
    auto converted=std::array<char,16>{};std::memcpy(converted.data(),original,sizeof(original));
    check(san9::simplifyGameText(converted.data(),converted.size())==TextResult::success
        && std::strcmp(converted.data(),expected)==0,"Big5 traditional to GBK simplified");
    const san9::TextApi faultApi{textDecode,textMap,textEncode};
    for(size_t fail=1;fail<=6;++fail) {
        textCalls=0;textFailAt=fail;std::memcpy(converted.data(),original,sizeof(original));
        check(san9::simplifyGameText(converted.data(),converted.size(),faultApi)!=TextResult::success
            && std::memcmp(converted.data(),original,sizeof(original))==0 && textCalls==fail,"each conversion API failure preserves input");
    }
    char smallBuffer[]="A";san9::TextApi expanded;expanded.simplify=expandingMap;
    check(san9::simplifyGameText(smallBuffer,sizeof(smallBuffer),expanded)==TextResult::insufficientCapacity && std::strcmp(smallBuffer,"A")==0,"expanded conversion does not truncate");
    san9::TextApi lossy;lossy.encode=substitutingEncode;
    check(san9::simplifyGameText(smallBuffer,sizeof(smallBuffer),lossy)==TextResult::unrepresentable && std::strcmp(smallBuffer,"A")==0,"default-character substitution is explicit failure");
    // Big5 + Koei San9 F_Font.s9 custom gaiji decoding to UTF-16.
    auto checkDecode=[](std::initializer_list<unsigned char> raw,const std::wstring& expected,const char* label) {
        std::vector<char> buf;for (auto b:raw) buf.push_back(static_cast<char>(b));buf.push_back(0);
        std::wstring actual=L"sentinel";
        check(san9::decodeGameText(buf.data(),buf.size(),actual)==TextResult::success && actual==expected,label);
    };
    checkDecode({0xA4,0xD5,0xFA,0x40},L"\u5B54\u4F37","decodeGameText maps FA40 (Kong Zhou)");
    checkDecode({0xA5,0x71,0xB0,0xA8,0xFA,0x40},L"\u53F8\u99AC\u4F37","decodeGameText maps FA40 (Sima Zhou)");
    checkDecode({0xBC,0x42,0xFA,0x41},L"\u5289\u749D","decodeGameText maps FA41 (Liu Gui)");
    checkDecode({0xFA,0x42,0xC0,0x48},L"\u5BD7\u96A8","decodeGameText maps FA42 at leading position (Ning Sui)");
    checkDecode({0xAE,0x5D,0xFA,0x44},std::wstring{L'\x5B6B',L'\xD864',L'\xDD66'},"decodeGameText maps FA44 surrogate pair (Sun Wan)");
    checkDecode({0xA6,0xB6,0xFA,0x45},L"\u6731\u5101","decodeGameText maps FA45 (Zhu Jun)");
    checkDecode({0xB9,0x51,0xA4,0xA6},L"\u9112\u4E39","decodeGameText decodes standard Big5 Zou Dan");
    checkDecode({0xC1,0xFA,0xA5,0xC8},L"\u97D3\u7384","decodeGameText does not confuse trail byte 0xFA in Han Xuan");
    checkDecode({0xB0,0x4B,0xEF,0xFA},L"\u8881\u71FF","decodeGameText does not confuse trail byte 0xFA in Yuan Yao");
    std::wstring retained=L"keep";
    check(san9::decodeGameText(invalid,sizeof(invalid),retained)==TextResult::decodeFailed && retained==L"keep","decodeGameText preserves output on incomplete DBCS");
    std::puts("Game text encoding, capacity, Koei gaiji decoding and six API failure checks passed.");
}
void personSnapshotTest() {
    san9::PersonSnapshot snapshot;
    check(!snapshot.nextAbility(0,0,80),"offline search has no candidates");
    std::vector<BYTE> bytes(san9::PersonSnapshot::Count*san9::PersonSnapshot::RecordSize,0);
    auto* last=bytes.data()+799*san9::PersonSnapshot::RecordSize;
    std::memcpy(last+0x10,"ABCDEWXYZ",9); // Neither field has a terminator in its payload.
    last[0x84]=255;last[0x64]=255;last[0x4C]=128;last[0x54]=90;last[0x5C]=81;
    last[0xE8]=0xFF;last[0xE9]=0xFF;last[0xA4]=0xFF;last[0xA5]=0xFF;
    last[0xB4]=0x34;last[0xB5]=0x12;
    last[0x100]=0x12;last[0x101]=0x34;last[0x102]=0x56;last[0x103]=0x78;
    bytes[0x10]='A';bytes[0x11]=0;bytes[0x15]='B';bytes[0x84]=9;bytes[0x64]=253;
    bytes[san9::PersonSnapshot::RecordSize+0x64]=255;
    check(snapshot.decode(bytes.data(),bytes.size()) && snapshot.size()==800,"complete snapshot decodes");
    const auto& row=snapshot.at(799);
    check(std::strcmp(row.name.data(),"ABCDWXYZ")==0 && row.name.back()==0
        && std::strcmp(snapshot.at(0).name.data(),"AB")==0,"bounded name fields concatenate and terminate");
    check(row.status==10 && snapshot.at(0).status==9 && row.abilities[0]==255 && row.abilities[1]==128,
        "status bounds and unsigned abilities");
    check(row.good==0x1FF && row.proficiency[0]==65535 && row.proficiency[8]==0x1234 && row.learned==0x78563412,
        "snapshot skill fields use explicit little-endian decode");
    check(!snapshot.decode(nullptr,bytes.size()) && !snapshot.decode(bytes.data(),bytes.size()-1)
        && !snapshot.decode(bytes.data(),bytes.size()+1) && snapshot.at(799).learned==0x78563412,"invalid snapshot size preserves previous data");
    const auto wrapped=snapshot.nextAbility(799,0,255);
    check(wrapped && *wrapped==0,"ability search wraps and includes tolerance boundary");
    const auto next=snapshot.nextAbility(*wrapped,0,255);
    check(next && *next==1,"repeated search uses original target");
    check(!snapshot.nextAbility(800,0,80) && !snapshot.nextAbility(0,4,80) && !snapshot.nextAbility(0,0,-1)
        && !snapshot.nextAbility(0,0,256) && !snapshot.nextAbility(799,1,128),"invalid search and self-only matches terminate");
    const auto named=snapshot.next(0,[](const san9::PersonInfo& value) {return std::string(value.name.data()).find("WXYZ")!=std::string::npos;});
    check(named && *named==799,"text search reaches last record");
    for(const auto pair:std::array<std::pair<int,int>,12>{{{0,5},{30,5},{31,2},{50,2},{51,1},{60,1},{61,0},{80,0},{81,1},{90,1},{91,2},{255,2}}})
        check(san9::PersonSnapshot::abilityTolerance(pair.first)==pair.second,"sample search tolerance thresholds");
    std::puts("Person snapshot decoding, boundaries and bounded search checks passed.");
}
void personConfigTest(const char* path) {
    san9::PersonConfig config;
    check(config.valid() && config.maxExperience==1000 && config.levels.back()==0x3FEAA,"person defaults");
    std::ifstream fixture(path);check(bool(fixture),"person fixture exists");
    check(config.read(fixture).error==san9::PackedReadError::none,"917 person lines load");
    const auto levels=config.encodeLevels();const auto friendships=config.encodeFriendships();
    std::ostringstream output;check(config.write(output),"person save");
    san9::PersonConfig copy;std::istringstream input(output.str());
    check(copy.read(input).error==san9::PackedReadError::none && copy.encodeLevels()==levels
        && copy.encodeFriendships()==friendships && copy.maxExperience==config.maxExperience,"person round trip");
    auto replaceLine=[&](size_t index,const char* value) {
        std::istringstream original(output.str());std::ostringstream changed;std::string line;size_t current=0;
        while(std::getline(original,line)) {changed<<(current++==index?value:line.c_str())<<'\n';}
        return changed.str();
    };
    for(const auto& invalid:std::vector<std::string>{"", "\n", "12bad\n", "2147483648\n", "-1\n",
        replaceLine(799,"262144"),replaceLine(800,"800"),replaceLine(915,"63963136"),replaceLine(915,"67108864"),
        replaceLine(916,"999"),replaceLine(916,"3001"),replaceLine(916,""),output.str()+"1\n"}) {
        std::istringstream bad(invalid);
        check(config.read(bad).error!=san9::PackedReadError::none && config.encodeLevels()==levels
            && config.encodeFriendships()==friendships && config.maxExperience==copy.maxExperience,"invalid person file never partially commits");
    }
    config.levels.back()=0x3FFFF;config.friendships.back()={799,798,60};config.maxExperience=3000;
    const auto encoded=config.encodeFriendships();
    check(encoded[690]==0x1F && encoded[691]==3 && encoded[692]==0x1E && encoded[693]==3
        && encoded[694]==60 && encoded[695]==0,"friendships encode three little-endian WORDs");
    san9::PersonConfig decoded;decoded.decode(config.encodeLevels(),encoded,config.maxExperience);
    check(decoded.valid() && decoded.levels.back()==0x3FFFF && decoded.friendships.back()==config.friendships.back(),"person runtime byte round trip");
    decoded.friendships.back()[0]=800;std::ostringstream unchanged;unchanged<<"keep";
    check(!decoded.write(unchanged) && unchanged.str()=="keep","invalid person save writes nothing");
    resetBackend();Runtime2026 runtime(api());
    check(runtime.personConfig().valid(),"sample person defaults valid");
    runtime.setPersonConfig(config);version(runtime);initialModify(runtime);
    check(load(RuntimeTestAccess2026{runtime}.field<DWORD>(3700)+799*4)==0x3FFFF,"last person's nine limits applied");
    check(load(RuntimeTestAccess2026{runtime}.field<DWORD>(4400)+115*6,2)==799 && load(RuntimeTestAccess2026{runtime}.field<DWORD>(4400)+115*6+2,2)==798
        && load(RuntimeTestAccess2026{runtime}.field<DWORD>(4400)+115*6+4,2)==60,"last friendship applied as three words");
    check(load(RuntimeTestAccess2026{runtime}.field<DWORD>(4404),2)==3000,"maximum experience applied as WORD");
    check(memory[0x5084C0]==0x33 && memory[0x44F124]==0xE8 && memory[0x44F129]==0x90 && memory[0x45035C]==0xE8 && memory[0x450361]==0x90
        && memory[0x454A45]==0xE8 && memory[0x4507E9]==0xE8,"person friendship, proficiency, charnum, and killer hooks installed");
    config.levels[0]=0;config.friendships[0]={1,2,3};config.maxExperience=1000;
    runtime.setPersonConfig(config);runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(load(RuntimeTestAccess2026{runtime}.field<DWORD>(3700))==0 && load(RuntimeTestAccess2026{runtime}.field<DWORD>(4400)+4,2)==3
        && load(RuntimeTestAccess2026{runtime}.field<DWORD>(4404),2)==1000,"confirmed person settings apply on parameter update");
    check(runtime.undo() && memory[0x5084C0]==0 && memory[0x44F124]==0 && memory[0x45035C]==0 && memory[0x454A45]==0 && memory[0x4507E9]==0,
        "person settings and hooks use journal undo");
    resetBackend();Runtime2026 exiting(api());version(exiting);initialModify(exiting);exiting.setPersonConfig(config);
    processAlive=false;allocated=false;exiting.modify(ModifyReason2026::TimerTick);
    const auto preserved=exiting.personConfig();
    check(preserved.encodeLevels()==config.encodeLevels() && preserved.encodeFriendships()==config.encodeFriendships()
        && preserved.maxExperience==config.maxExperience,"exit preserves full person and 696-byte friendship tables");
    resetBackend();std::puts("Person file, encoding, application and exit preservation checks passed.");
}
void formationConfigTest(const char* path) {
    san9::FormationConfig config;
    check(config.valid(),"offline formation defaults valid");
    std::ifstream fixture(path);check(bool(fixture),"formation fixture exists");
    check(config.read(fixture).error==san9::PackedReadError::none,"54 formation lines load");
    const auto bytes=config.encode();
    check(config.entries[0].troop==15 && config.entries[0].range==2 && config.entries[0].expense==150
        && config.entries[26].range==1 && config.entries[26].garrison==30,"formation packed layout");
    std::ostringstream output;check(config.write(output),"formation save");
    san9::FormationConfig copy;std::istringstream input(output.str());
    check(copy.read(input).error==san9::PackedReadError::none && copy.encode()==bytes,"formation round trip");
    auto invalid=output.str();invalid.replace(0,invalid.find('\n'),"2147483647");
    for(const auto& bad:std::vector<std::string>{"203989967\n", "\n", "12oops\n", "2147483648\n",invalid,output.str()+"1\n"}) {
        std::istringstream stream(bad);
        check(config.read(stream).error!=san9::PackedReadError::none && config.encode()==bytes,"formation invalid input is atomic");
    }
    auto badBytes=bytes;badBytes[4]|=0x0F;copy.decode(badBytes);
    std::ostringstream untouched;untouched<<"keep";
    check(!copy.write(untouched) && untouched.str()=="keep","invalid formation save writes nothing");
    std::array<BYTE,san9::FormationConfig::GameRecordSize> game{};
    game[0x60]=50;game[0x64]=50;game[0x68]=60;game[0x6C]=30;game[0x5C]=50;
    game[0x70]=10;game[0x74]=8;game[0x78]=0x10;game[0x79]=0x27;
    copy=config;copy.entries.back().range=5;
    check(copy.importGame(26,game.data(),game.size()) && copy.entries.back().range==5
        && copy.entries.back().expense==10000,"game decode preserves companion range");
    const auto imported=copy.encode();game[0x60]=0xFF;
    check(!copy.importGame(26,game.data(),game.size()) && copy.encode()==imported,"invalid game value does not truncate or commit");
    check(!copy.importGame(27,game.data(),game.size()) && !copy.importGame(0,game.data(),1)
        && !copy.importGame(0,nullptr,game.size()),"formation input bounds");
    resetBackend();Runtime2026 runtime(api());version(runtime);initialModify(runtime);
    const auto seeded=runtime.formationConfig();
    check(seeded.valid() && seeded.entries[10].range==3 && seeded.entries[26].range==1
        && seeded.entries[0].angle==1,"range initialization retains valid view defaults");
    config.entries[26]={50,50,60,30,50,5,10,8,10000};
    runtime.setFormationConfig(config);
    const DWORD target=0x1510BB0+26*0x88;
    for(DWORD offset:{0x5Cu,0x60u,0x64u,0x68u,0x6Cu,0x70u,0x74u,0x78u}) store(target+offset,0xAABBCCDD);
    RuntimeTestAccess2026{runtime}.field<BYTE>(4994)=2;runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(RuntimeTestAccess2026{runtime}.field<BYTE>(4994)==0,"formation pending consumed");
    for(const auto pair:std::array<std::pair<DWORD,BYTE>,7>{{{0x60,50},{0x64,50},{0x68,60},{0x6C,30},{0x5C,50},{0x70,10},{0x74,8}}})
        check(load(target+pair.first)==(0xAABBCC00u|pair.second),"formation writes one byte and preserves neighbors");
    check(load(target+0x78)==0xAABB2710 && load(RuntimeTestAccess2026{runtime}.field<DWORD>(5212)+26,1)==5 && memory[0x467598]==0xE8,"expense word, independent range table, and attack range hook");
    RuntimeTestAccess2026{runtime}.field<BYTE>(4994)=3;runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(RuntimeTestAccess2026{runtime}.field<BYTE>(4994)==1,"formation file flag persists");
    check(runtime.undo() && load(target+0x78)==0xAABBCCDD,"formation changes undo through journal");
    resetBackend();Runtime2026 exiting(api());version(exiting);initialModify(exiting);
    exiting.setFormationConfig(config);RuntimeTestAccess2026{exiting}.field<BYTE>(4994)=1;
    processAlive=false;allocated=false;exiting.modify(ModifyReason2026::TimerTick);
    check(exiting.formationConfig().encode()==config.encode() && RuntimeTestAccess2026{exiting}.field<BYTE>(4994)==3,"exit preserves all 216 formation bytes and requeues file settings");
    resetBackend();
    std::puts("Formation format, invalid input, game decoding, application and exit preservation checks passed.");
}
void skillConfigTest(const char* path) {
    san9::SkillConfig config;
    std::ifstream fixture(path);check(bool(fixture),"skill fixture exists");
    check(config.read(fixture).error==san9::PackedReadError::none,"39 skill entries load");
    const auto bytes=config.encode();
    check(bytes[0]==13 && bytes[1]==9 && bytes[2]==150 && bytes[3]==0,"skill DWORD byte order");
    std::ostringstream output;check(config.write(output),"skill save");
    san9::SkillConfig copy;std::istringstream input(output.str());
    check(copy.read(input).error==san9::PackedReadError::none && copy.encode()==bytes,"skill round trip");
    for(const auto& bad:std::vector<std::string>{"1\n","\n","12oops\n","2147483648\n","255\n",output.str()+"1\n"}) {
        std::istringstream stream(bad);
        check(config.read(stream).error!=san9::PackedReadError::none && config.encode()==bytes,"invalid skill input never partially commits");
    }
    std::array<BYTE,san9::SkillConfig::GameRecordSize> game{};
    game[0x64]=100;game[0x7C]=30;game[0x58]=0xC4;game[0x59]=9;
    check(copy.importGame(38,game.data(),game.size()) && copy.entries.back().proficiency==2500,"skill game offsets and last entry");
    check(!copy.importGame(39,game.data(),game.size()) && !copy.importGame(0,game.data(),1),"skill input bounds");
    resetBackend();Runtime2026 runtime(api());version(runtime);initialModify(runtime);
    san9::ParameterConfig invalidParameters;invalidParameters.set(1020,-1);
    const auto beforeParameters=RuntimeTestAccess2026{runtime}.field<int>(san9::ParameterConfig::fields()[0].hostOffset);
    bool rejected=false;
    try { runtime.setParameters(invalidParameters); } catch(const std::invalid_argument&) { rejected=true; }
    check(rejected && RuntimeTestAccess2026{runtime}.field<int>(san9::ParameterConfig::fields()[0].hostOffset)==beforeParameters,"runtime rejects invalid parameters before any field changes");
    config.entries[0]={100,30,2500};runtime.setSkillConfig(config);RuntimeTestAccess2026{runtime}.field<BYTE>(4836)=2;runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(RuntimeTestAccess2026{runtime}.field<BYTE>(4836)==0,"one-shot skill pending flag consumed");
    check(load(0x150DB10+0x64)==100 && load(0x150DB10+0x7C)==30 && load(0x150DB10+0x58)==2500,"skill application matches UI limits");
    RuntimeTestAccess2026{runtime}.field<BYTE>(4836)=3;runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(RuntimeTestAccess2026{runtime}.field<BYTE>(4836)==1,"file-loaded flag persists after application");
    check(runtime.undo(),"skill edits use session undo");resetBackend();
    std::puts("Skill format, invalid input, game decoding and application checks passed.");
}
void cityConfigTest(const char* path) {
    san9::CityConfig config;
    std::ifstream fixture(path);
    check(bool(fixture),"city fixture exists");
    check(config.read(fixture).error==san9::CityReadError::none,"supplied 250-line city config loads");
    const auto bytes=config.encodeLimits();
    const BYTE first[]={0,50,6,10,6,4};
    check(std::memcmp(bytes.data(),first,6)==0,"first city's six bytes match input DWORD/WORD layout");
    std::ostringstream output;check(config.write(output),"canonical city serialization");
    std::istringstream linesInput(output.str());std::vector<std::string> lines;std::string line;
    while(std::getline(linesInput,line)) lines.push_back(line);
    check(lines.size()==250 && std::stoul(lines.at(1))==0x0406,"second line excludes next city's bytes");
    check(std::stoul(lines.at(99))<=65535,"last city's second line reads only its two bytes");
    san9::CityConfig restored;std::istringstream serialized(output.str());
    check(restored.read(serialized).error==san9::CityReadError::none && restored.encodeLimits()==bytes
        && restored.relations==config.relations && restored.attackDays==config.attackDays,"city round trip preserves fields");
    auto reject=[&](const std::string& text,san9::CityReadError error) {
        std::istringstream input(text);
        check(config.read(input).error==error,"city invalid input classified");
        check(config.encodeLimits()==bytes && config.relations==restored.relations
            && config.attackDays==restored.attackDays,"city parse failure leaves every field unchanged");
    };
    reject("1\n",san9::CityReadError::missingLine);
    reject("\n",san9::CityReadError::invalidInteger);
    reject("12oops\n",san9::CityReadError::invalidInteger);
    reject("2147483648\n",san9::CityReadError::integerOverflow);
    reject("0\n"+output.str().substr(output.str().find('\n')+1),san9::CityReadError::outOfRange);
    reject(output.str()+"99\n",san9::CityReadError::extraData);
    std::array<BYTE,san9::CityConfig::GameRecordSize> record{};
    auto put=[&](size_t at,DWORD value) {for(unsigned i=0;i<4;++i) record.at(at+i)=static_cast<BYTE>(value>>(8*i));};
    put(0x51,2);put(0x54,0x180);put(0x1E0,1);put(0x1C8,1200);put(0x1D4,1100);put(0x1D8,900);
    check(restored.importGameCity(49,record.data(),record.size()),"bounded unaligned game fields decode");
    const auto& last=restored.limits.back();
    check(last.flags==0xB0 && last.durability==12 && last.income==11 && last.harvest==9,"game field offsets and flags");
    check(!restored.importGameCity(50,record.data(),record.size()) && !restored.importGameCity(0,record.data(),1),"city index and record size bounded");
    put(0x51,0);
    check(restored.importGameCity(49,record.data(),record.size()) && (restored.limits.back().flags&15)==11,"no city skill maps to twelfth combo item");
    resetBackend();
    Runtime2026 runtime(api());version(runtime);runtime.setCityConfig(config);
    RuntimeTestAccess2026{runtime}.field<DWORD>(4416)=1;initialModify(runtime);
    check(RuntimeTestAccess2026{runtime}.field<DWORD>(4416)==1,"loaded city file does not enable automatic application");
    config.limits[0].durability=20;config.limits[0].income=15;config.limits[0].harvest=15;
    config.limits[0].peopleHeart=6;
    store(0x125DB98+0x1C4,1000);
    runtime.setCityConfig(config);RuntimeTestAccess2026{runtime}.field<DWORD>(4412)=1;runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(RuntimeTestAccess2026{runtime}.field<DWORD>(4416)==0,"successful automatic application consumes pending flag");
    check(load(0x125DB98+0x1C8)==2000 && load(0x125DB98+0x1D4)==1500
        && load(0x125DB98+0x1D8)==1500 && load(0x125DB98+0x1C4)==600,"city application matches UI limits and clamps civil heart");
    check(memory[0x43C170]==0x8B && memory[0x43C1A0]==0x0F && memory[0x48EA09]==0xE8
        && memory[0x4B1ACF]==0xE8 && memory[0x4C94C8]==0xE8,"city civil heart hooks installed in game memory");
    check(memory[0x4376E0]==0x56 && memory[0x4376F0]==0x85 && memory[0x43770C]==0x50
        && memory[0x438A8A]==0xE8 && memory[0x4A5FE6]==0x8B,"city max soldier hooks installed in game memory");
    check(memory[0x43CCC0]==0xE8 && memory[0x4BC915]==0xE8
        && memory[RuntimeTestAccess2026{runtime}.field<DWORD>(4828)]==config.relations[0][0]
        && memory[RuntimeTestAccess2026{runtime}.field<DWORD>(4832)]==config.attackDays[0],"city relations and attack days hooks and tables installed in game memory");
    // A new scenario/save can replace city records after the pending flag was consumed.
    constexpr DWORD durability=0x125DB98+0x1C8;
    for(auto reason:{ModifyReason2026::GameNotification,ModifyReason2026::GameDialogClosed}) {
        store(durability,600);
        runtime.modify(reason);
        check(load(durability)==2000,"automatic city configuration reapplies on game events without pending edits");
        check(RuntimeTestAccess2026{runtime}.field<DWORD>(4416)==0,"reapplication does not require rearming pending state");
    }
    store(durability,600);
    runtime.modify(ModifyReason2026::TimerTick);
    check(load(durability)==600,"ordinary timer ticks do not overwrite city data");
    RuntimeTestAccess2026{runtime}.field<DWORD>(4412)=0;
    for(auto reason:{ModifyReason2026::GameNotification,ModifyReason2026::GameDialogClosed}) {
        runtime.modify(reason);
        check(load(durability)==600,"disabled automatic city configuration remains untouched on game events");
    }
    RuntimeTestAccess2026{runtime}.field<DWORD>(4412)=1;
    runtime.modify(ModifyReason2026::GameNotification);
    check(load(durability)==2000,"reenabling automatic application does not require pending edits");
    constexpr DWORD merchant=0x125DB98+0x1E0;
    store(merchant,0x785634A4);
    for(bool enabled:{true,false,true,false}) {
        config.limits[0].flags=static_cast<BYTE>((config.limits[0].flags&~0x80u)|(enabled?0x80u:0));
        runtime.setCityConfig(config);RuntimeTestAccess2026{runtime}.field<DWORD>(4416)=1;runtime.modify(ModifyReason2026::ParametersConfirmed);
        check(load(merchant)==(enabled?0x785634A5u:0x785634A4u),"merchant setting toggles bit zero without changing other bits or adjacent bytes");
    }
    // All 12 x 12 transitions, including "none", must replace the whole selection.
    constexpr DWORD skillAddress=0x125DB98+0x51;
    constexpr DWORD skillMask=0x7F800E;
    const auto skillBit=[](unsigned index) -> DWORD { return index==11?0u:1u<<(index<3?index+1:index+12); };
    for(unsigned from=0;from<12;++from) for(unsigned to=0;to<12;++to) {
        constexpr DWORD unrelated=0x807FF1;
        store(skillAddress,unrelated|skillBit(from));
        config.limits[0].flags=static_cast<BYTE>((config.limits[0].flags&0xF0u)|to);
        runtime.setCityConfig(config);runtime.modify(ModifyReason2026::ParametersConfirmed);
        check(load(skillAddress,3)==(unrelated|skillBit(to)),"city skill transition preserves unrelated bits and clears old skills");
        check((load(skillAddress,3)&skillMask)==skillBit(to),"exactly the selected city skill remains");
    }
    check(runtime.undo(),"city application remains in session journal");
    resetBackend();
    std::puts("City format, invalid input, bounded game decoding and application checks passed.");
}
void lifecycleTest() {
    // Keep the five large runtime fixtures off the unoptimized Debug stack.
    resetBackend();
    {
        auto ownedRuntime = std::make_unique<Runtime2026>(api());
        auto& runtime = *ownedRuntime;
        version(runtime);
        DWORD initialBase=0;RuntimeTestAccess2026{runtime}.dataOut(0x420050,&initialBase,4);
        initialModify(runtime);
        RuntimeTestAccess2026{runtime}.field<DWORD>(120)=0x12345678;RuntimeTestAccess2026{runtime}.field<DWORD>(124)=0x87654321;RuntimeTestAccess2026{runtime}.field<DWORD>(128)=0xC3C3C3C3;
        RuntimeTestAccess2026{runtime}.field<DWORD>(132)=1;RuntimeTestAccess2026{runtime}.field<DWORD>(136)=4;RuntimeTestAccess2026{runtime}.field<DWORD>(140)=9;RuntimeTestAccess2026{runtime}.field<DWORD>(144)=3;
        san9::ParameterConfig config;config.set(1164,1);runtime.setParameters(config);
        const auto written=writes;
        processAlive=false;allocated=false;runtime.modify(ModifyReason2026::TimerTick);
        check(runtime.session().result==OperationResult2026::ProcessExited,"confirmed exit has distinct result");
        check(runtime.session().journal.entries().empty() && !runtime.session().process && closes==1,"exit clears old ownership");
        check(writes==written && releases==0,"exited address space is never restored or freed again");
        DWORD marker=0;RuntimeTestAccess2026{runtime}.dataOut(0x420050,&marker,4);
        check(marker==initialBase && !RuntimeTestAccess2026{runtime}.field<DWORD>(112) && !RuntimeTestAccess2026{runtime}.field<DWORD>(132),"exit restores local address/event baseline");
        check(RuntimeTestAccess2026{runtime}.field<DWORD>(120)==0x12345678 && RuntimeTestAccess2026{runtime}.field<DWORD>(124)==0x87654321
            && RuntimeTestAccess2026{runtime}.field<DWORD>(128)==0xC3C3C3C3,"exit preserves host callback fields");
        for(size_t offset:{108u,112u,116u,132u,136u,140u,144u})
            check(RuntimeTestAccess2026{runtime}.field<DWORD>(offset)==0,"exit resets each recovered lifecycle field");
        // Same HWND, PID and raw handle, but a new process creation time and allocation.
        processAlive=true;processCreated=2;base=0x22000000;memory.clear();protections.clear();
        initialModify(runtime);
        check(writes==written && !allocated && closes==2,"replacement must pass its own version check");
        version(runtime);initialModify(runtime);
        check(runtime.hasGameSession() && runtime.session().identity.created.dwLowDateTime==2,"replacement receives fresh identity");
        check(RuntimeTestAccess2026{runtime}.field<DWORD>(96)==base && load(4758309,2)==59792u,"replacement rebased to new allocation and retains latest options");
        check(runtime.undo() && closes==3 && releases==1,"replacement owns independent resources");
    }
    resetBackend();
    {
        auto ownedRuntime = std::make_unique<Runtime2026>(api());
        auto& runtime = *ownedRuntime;
        version(runtime);initialModify(runtime);
        const auto written=writes;
        exitAfterRead=reads+1;
        check(!runtime.togglePlayerForce(0),"exit between read and write aborts operation");
        check(writes==written && releases==0 && closes==1,"mid-operation exit retires without remote cleanup");
        check(runtime.session().journal.entries().empty() && runtime.session().result==OperationResult2026::ProcessExited,"mid-operation exit clears entire old session");
    }
    resetBackend();
    {
        auto ownedRuntime = std::make_unique<Runtime2026>(api());
        auto& runtime = *ownedRuntime;
        version(runtime);
        fault=Fault::Write;faultAt=30;blockRecovery=true;initialModify(runtime);
        check(runtime.session().phase==SessionPhase2026::RecoveryRequired,"setup pending recovery");
        const auto pending=runtime.session().journal.entries().size();const auto written=writes;
        processAlive=false;allocated=false;fault=Fault::Close;faultAt=calls[static_cast<size_t>(Fault::Close)]+1;fired=false;
        runtime.modify(ModifyReason2026::TimerTick);
        check(runtime.session().journal.entries().size()==pending && closes==0,"failed exited-handle close retains retry ownership");
        check(runtime.status().recoveryFailure.operation==RuntimeOperation2026::CloseExitedProcess
            && runtime.status().recoveryFailure.systemError==ERROR_ACCESS_DENIED
            && runtime.status().failure.operation==RuntimeOperation2026::Write,
            "exit cleanup failure retains the original failure and the separate close error");
        runtime.modify(ModifyReason2026::TimerTick);
        check(runtime.session().journal.entries().empty() && closes==1 && releases==0 && writes==written,"pending recovery can finish by confirmed exit");
        check(!runtime.status().recoveryFailure,"successful exit cleanup clears its recovery error");
        check(runtime.undo() && closes==1,"retired handle is not closed twice");
    }
    resetBackend();
    {
        auto ownedRuntime = std::make_unique<Runtime2026>(api());
        auto& runtime = *ownedRuntime;
        version(runtime);initialModify(runtime);
        const auto written=writes;const auto pending=runtime.session().journal.entries().size();
        identityAvailable=false;runtime.modify(ModifyReason2026::TimerTick);
        check(!runtime.undo() && runtime.session().processState==ProcessState2026::Unavailable,"unavailable identity does not imply exit");
        identityAvailable=true;processCreated=2;
        check(!runtime.undo() && runtime.session().processState==ProcessState2026::IdentityChanged,"reused handle/identity blocks recovery");
        check(writes==written && releases==0 && closes==0 && runtime.session().journal.entries().size()==pending,"unknown or foreign target receives no mutation or close");
        processCreated=1;
        check(runtime.undo(),"original identity allows recovery retry");
    }
    resetBackend();
    {
        auto ownedRuntime = std::make_unique<Runtime2026>(api());
        auto& runtime = *ownedRuntime;
        version(runtime);initialModify(runtime);
        windowHandle=44;runtime.modify(ModifyReason2026::TimerTick);
        check(runtime.session().identity.window==reinterpret_cast<HWND>(44) && closes==0,"same process may recreate its window");
        windowPid=456;runtime.modify(ModifyReason2026::TimerTick);
        check(!runtime.session().process && closes==1 && releases==1,"live old target is undone before switching processes");
        processPid=456;processCreated=2;base=0x22000000;memory.clear();protections.clear();version(runtime);initialModify(runtime);
        check(runtime.hasGameSession() && runtime.session().identity.pid==456,"new window target connects after old cleanup");
        check(runtime.undo(),"handover session cleanup");
    }
    resetBackend();
    std::puts("Five focused lifecycle scenarios passed.");
}
}
void siegeSelectionTest() {
    constexpr DWORD site=0x4BFF68;
    for (bool enabled : {false,true}) {
        resetBackend();
        Runtime2026 runtime(api());version(runtime);
        memory[site]=0x85;memory[site+1]=0xC0;
        runtime.setSkipDurabilitySiegeSelection(enabled);
        initialModify(runtime);
        check(memory[site]==(enabled?0x33:0x85),"siege option applies at startup");
        for (bool next : {!enabled,enabled,!enabled}) {
            runtime.setSkipDurabilitySiegeSelection(next);
            runtime.modify(ModifyReason2026::ParametersConfirmed);
            check(memory[site]==(next?0x33:0x85),"siege option changes live on confirmation");
            check(memory[site+1]==0xC0,"siege option preserves instruction second byte");
        }
        check(runtime.undo(),"siege option undo succeeds");
        check(memory[site]==0x85 && memory[site+1]==0xC0,"siege option undo restores session original");
    }
    std::puts("Focused siege-selection option checks passed; fake backend only.");
}
void soldierCultivationTest() {
    constexpr DWORD triggerSite=0x40D13F, seasonalSite=0x40C345;
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    memory[triggerSite-1]=0xF8; memory[triggerSite]=0x32; memory[triggerSite+1]=0x7D;
    memory[seasonalSite-1]=0xF8; memory[seasonalSite]=0x32; memory[seasonalSite+1]=0x0F;
    initialModify(runtime);
    check(memory[triggerSite]==50 && memory[seasonalSite]==50,"soldier cultivation defaults to vanilla limit (50)");
    san9::ParameterConfig config;
    check(config.get(1013)==1,"parameter 1013 defaults to enabled");
    config.set(1013,0);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[triggerSite]==0 && memory[seasonalSite]==0,"unchecking 1013 writes 0 to both cultivation limits");
    check(memory[triggerSite-1]==0xF8 && memory[triggerSite+1]==0x7D
        && memory[seasonalSite-1]==0xF8 && memory[seasonalSite+1]==0x0F,"cultivation patch preserves adjacent bytes");
    config.set(1013,1);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[triggerSite]==50 && memory[seasonalSite]==50,"re-enabling 1013 restores limit 50");
    check(runtime.undo(),"soldier cultivation undo succeeds");
    check(memory[triggerSite]==50 && memory[seasonalSite]==50,"soldier cultivation undo restores original limit");
    std::puts("Focused soldier cultivation checks passed; fake backend only.");
}
void warFogAndNpcMergeTest() {
    constexpr DWORD mergeSite=0x489B25, burnSite=0x505A0F, attackSite=0x4FE495, maskSite=0x454BFA;
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    store(mergeSite,0x03BE840Fu);
    store(mergeSite+4u,0xC4A10000u);
    store(burnSite-2u,0x0129840Fu);
    store(burnSite+2u,0x7C890000u);
    memory[attackSite-1u]=0x3Bu; memory[attackSite]=0xC3u;
    memory[maskSite-1u]=0x74u; memory[maskSite]=0x07u;
    initialModify(runtime);
    check(load(mergeSite,2)==0x840Fu && load(mergeSite+2u,4)==0x000003BEu,
        "parameter 1164 defaults to vanilla je and preserves target displacement");
    check(load(burnSite,4)==0x0129u && memory[attackSite]==0xC3u && memory[maskSite]==0x07u,
        "war fog defaults to vanilla explorer and position checks");
    san9::ParameterConfig config;
    config.set(1164,1);
    config.set(1059,1);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(load(mergeSite,2)==0xE990u && load(mergeSite+2u,4)==0x000003BEu,
        "enabling 1164 patches PE2 NPC merge check to nop jmp while preserving offset");
    check(load(burnSite,4)==0u && load(burnSite-2u,2)==0x840Fu && load(burnSite+4u,2)==0x7C89u,
        "enabling 1059 zeros all 4 rel32 bytes at 0x505A0F without touching adjacent opcodes");
    check(memory[attackSite-1u]==0x3Bu && memory[attackSite]==0xC0u,
        "enabling 1059 patches attack explorer check at 0x4FE495");
    check(memory[maskSite-1u]==0x74u && memory[maskSite]==0x00u,
        "enabling 1059 patches person mask check at 0x454BFA");
    config.set(1164,0);
    config.set(1059,0);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(load(mergeSite,2)==0x840Fu && load(burnSite,4)==0x0129u
        && memory[attackSite]==0xC3u && memory[maskSite]==0x07u,
        "disabling 1164 and 1059 live restores PE2 original instructions");
    config.set(1164,1);
    config.set(1059,1);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(),"war fog and NPC merge undo succeeds");
    check(load(mergeSite,2)==0x840Fu && load(burnSite,4)==0x0129u
        && memory[attackSite]==0xC3u && memory[maskSite]==0x07u,
        "undo restores pre-session PE2 instructions");
    std::puts("Focused war-fog and NPC-merge checks passed; fake backend only.");
}
void barbarianAndDraftTest() {
    constexpr DWORD draftTableSite=0x6676D8, draftPushImmSite=0x51D0EB;
    constexpr DWORD barbSite1=0x43A9B3, barbSite2=0x444078, barbSite3=0x4557ED;
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    memory[draftTableSite]=0x05u;
    memory[draftPushImmSite-1u]=0x6Au; memory[draftPushImmSite]=0x03u;
    for (const DWORD site : {barbSite1, barbSite2, barbSite3}) {
        memory[site]=0x85u; memory[site+1u]=0xC0u;
    }
    initialModify(runtime);
    check(memory[draftTableSite]==0x05u && memory[draftPushImmSite]==0x03u,
        "parameter 1056 defaults to vanilla municipal draft rules");
    check(load(barbSite1,2)==0xC085u && load(barbSite2,2)==0xC085u && load(barbSite3,2)==0xC085u,
        "parameter 1158 defaults to vanilla test eax,eax checks");
    san9::ParameterConfig config;
    config.set(1056,1);
    config.set(1158,1);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[draftTableSite]==0x04u && memory[draftPushImmSite-1u]==0x6Au && memory[draftPushImmSite]==0x0Fu,
        "enabling 1056 patches PE2 draft table entry and push 0x0F without touching opcode");
    check(load(barbSite1,2)==0xC033u && load(barbSite2,2)==0xC033u && load(barbSite3,2)==0xC033u,
        "enabling 1158 patches all 3 PE2 barbarian checks to xor eax,eax");
    config.set(1056,0);
    config.set(1158,0);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[draftTableSite]==0x05u && memory[draftPushImmSite]==0x03u
        && load(barbSite1,2)==0xC085u && load(barbSite2,2)==0xC085u && load(barbSite3,2)==0xC085u,
        "disabling 1056 and 1158 live restores PE2 originals");
    config.set(1056,1);
    config.set(1158,1);
    runtime.setParameters(config);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(),"barbarian and municipal draft undo succeeds");
    check(memory[draftTableSite]==0x05u && memory[draftPushImmSite]==0x03u
        && load(barbSite1,2)==0xC085u && load(barbSite2,2)==0xC085u && load(barbSite3,2)==0xC085u,
        "undo restores pre-session PE2 instructions for 1056 and 1158");
    std::puts("Focused barbarian-not-disappear and municipal-force-draft checks passed; fake backend only.");
}
void fixedRulePatchesTest() {
    struct FixedSite {
        DWORD address;
        DWORD before;
        DWORD after;
        DWORD size;
        DWORD guardAddress;
        BYTE guardByte;
        const char* label;
    };
    const FixedSite sites[] = {
        // Phase 1-2A
        {0x49D07Fu, 0x076A026Au, 0x076A14EBu, 4u, 0x49D083u, 0x8Bu, "BurnExperience"},
        {0x494307u, 0x076A026Au, 0x076A14EBu, 4u, 0x49430Bu, 0x8Bu, "RobExperience"},
        {0x4993F0u, 0x076A026Au, 0x076A14EBu, 4u, 0x4993F4u, 0x8Bu, "ReinforceExperience"},
        {0x490638u, 0x006A016Au, 0x006A35EBu, 4u, 0x49063Cu, 0x8Bu, "TrainExperience"},
        {0x48F93Du, 0x066A016Au, 0x066A14EBu, 4u, 0x48F941u, 0x8Bu, "RepairExperience"},
        {0x4A2962u, 0x06u,       0xFFu,       1u, 0x4A2961u, 0x6Au, "BuildExperience"},
        {0x4BDE27u, 0x2Du,       0x3Cu,       1u, 0x4BDE26u, 0x6Au, "SearchMinPolitics"},
        {0x4BA187u, 0x68u,       0x64u,       1u, 0x4BA188u, 0x3Cu, "OfficerBasicCommand"},
        {0x4BA2D8u, 0x584E8B60u, 0x5C4E8B54u, 4u, 0x4BA2D7u, 0x46u, "OfficerBasicInt"},
        {0x4AC241u, 0x05u,       0x01u,       1u, 0x4AC240u, 0x30u, "CounselorMinCandidate"},
        {0x498FADu, 0x1Eu,       0x32u,       1u, 0x498FACu, 0xE8u, "SaveBase"},
        {0x4864A8u, 0x0000015Eu, 0x7FFFFFFFu, 4u, 0x4864A7u, 0x3Du, "GameEndYear"},
        // Phase 1-2B
        {0x499D9Du, 0x07u,       0x06u,       1u, 0x499D9Cu, 0x6Au, "AlienateIntelligence"},
        {0x49A44Fu, 0x07u,       0x06u,       1u, 0x49A44Eu, 0x6Au, "GossipIntelligence"},
        {0x494CDEu, 0x07u,       0x06u,       1u, 0x494CDDu, 0x6Au, "InspireIntelligence"},
        {0x4953ECu, 0x08u,       0x06u,       1u, 0x4953EBu, 0x6Au, "CheatIntelligence"},
        {0x49744Bu, 0x08u,       0x06u,       1u, 0x49744Au, 0x6Au, "DisorderIntelligence"},
        {0x50DB92u, 0x10624DD3u, 0x0DA740DAu, 4u, 0x50DB91u, 0xB8u, "ChaosDay"},
        {0x507A1Au, 0x03u,       0x05u,       1u, 0x507A19u, 0xBEu, "LowerTrick"},
        {0x5078E0u, 0xC3u,       0xC0u,       1u, 0x5078DFu, 0x3Bu, "LowerTrick6480"},
        {0x507B3Eu, 0x03u,       0x05u,       1u, 0x507B3Du, 0xBEu, "LowerTrap"},
        {0x499BDAu, 0x74u,       0xEBu,       1u, 0x499BDBu, 0x51u, "AlienateForceName"},
        {0x49A3BCu, 0x74u,       0xEBu,       1u, 0x49A3BDu, 0x1Au, "Gossip6740"},
        {0x49A2EDu, 0x74u,       0xEBu,       1u, 0x49A2EEu, 0x21u, "GossipSubLoyalty"},
        {0x49C56Fu, 0x55u,       0x53u,       1u, 0x49C570u, 0x6Au, "InviteSubLoyaty"},
        {0x507843u, 0x1A75FF85u, 0x1A7FF83Bu, 4u, 0x507842u, 0x54u, "FootAntiElephant"},
        {0x437EBAu, 0x00010101u, 0x00000000u, 4u, 0x437EBEu, 0xCCu, "ShowCelueKiller"},
        {0x50AE20u, 0xF6u,       0x00u,       1u, 0x50AE1Fu, 0x75u, "EnableSecondKiller"},
        // Phase 1-2C
        {0x4C144Fu, 0x06u,       0x0Eu,       1u, 0x4C144Eu, 0x6Au, "DispatchArray"},
        {0x4C1476u, 0x14u,       0x19u,       1u, 0x4C1475u, 0x6Au, "DispatchShip"},
        {0x4A98D7u, 0x00004E20u, 0x00003000u, 4u, 0x4A98D6u, 0x3Du, "AntiAttackMinSoldier"},
        {0x4B7811u, 0xE4u,       0x00u,       1u, 0x4B7810u, 0x75u, "AntiAttackBarbarism"},
        {0x4AA415u, 0x00001F40u, 0x00001770u, 4u, 0x4AA414u, 0x3Du, "AntiMinTroopSoldier"},
        {0x4AAFDEu, 0x50u,       0x46u,       1u, 0x4AAFDDu, 0xF8u, "InspireMaxVigour"},
        {0x4BCE3Au, 0x75u,       0xEBu,       1u, 0x4BCE3Bu, 0x19u, "NullBulidingDanger"},
        {0x4BC7FCu, 0x016Au,     0x18EBu,     2u, 0x4BC7FEu, 0x8Du, "AvoidNearCity"},
        {0x469473u, 0x19u,       0x1Eu,       1u, 0x469472u, 0xADu, "RetreatMinVigour"},
        {0x4BF9C4u, 0x25u,       0x00u,       1u, 0x4BF9C3u, 0x74u, "SelectCleverKiller"},
        {0x4BBCD6u, 0x50u,       0xA0u,       1u, 0x4BBCD5u, 0x68u, "SameForceTroop1"},
        {0x4BB745u, 0x50u,       0xA0u,       1u, 0x4BB744u, 0x68u, "SameForceTroop2"},
        {0x4BF761u, 0x74u,       0xEBu,       1u, 0x4BF762u, 0x67u, "AttackIgnoreAntitrap"},
        {0x4AE22Du, 0x32u,       0x19u,       1u, 0x4AE22Cu, 0xF8u, "HomeForceDoor"},
        {0x4A5923u, 0x0Au,       0x19u,       1u, 0x4A5922u, 0xF8u, "AvoidInduceMaxDay"},
        {0x4B6ED6u, 0xFFF9F626u, 0xFFF9F586u, 4u, 0x4B6ED5u, 0xE8u, "GetTroopGoalBug"},
        {0x4A1FCDu, 0x98u,       0x9Cu,       1u, 0x4A1FCCu, 0x86u, "GoalToSourceDamage"},
        {0x508533u, 0x006205C0u, 0x00620408u, 4u, 0x508532u, 0x3Du, "BadBrothersArrayEnd"},
        {0x4ABE7Cu, 0x004AB9B0u, 0x004B32B0u, 4u, 0x4ABE7Bu, 0x68u, "FalseAntiTroop"},
        {0x4B3571u, 0x004B32B0u, 0x004AB9B0u, 4u, 0x4B3570u, 0x68u, "DisorderAntiTroop"},
        {0x513AE6u, 0x44u,       0x00u,       1u, 0x513AE5u, 0x74u, "DeclareAttackTroop"},
        {0x4BD0D7u, 0x3Cu,       0x04u,       1u, 0x4BD0D6u, 0x7Du, "LvbuAttackDoor"},
        {0x4BB57Fu, 0x004B78F0u, 0x004A50E0u, 4u, 0x4BB57Eu, 0x68u, "TroopGoalBuilding"},
        {0x4639B1u, 0x0000D64Bu, 0x0000C46Bu, 4u, 0x4639B0u, 0xE8u, "TransportGoalInfo"},
        {0x50E239u, 0x01u,       0x00u,       1u, 0x50E238u, 0x20u, "NoarrayToBuilding1"},
        {0x46859Fu, 0x01u,       0x00u,       1u, 0x46859Eu, 0x20u, "NoarrayToBuilding2"},
        {0x49AA20u, 0x85u,       0x33u,       1u, 0x49AA21u, 0xC0u, "SearchNoResult"},
        {0x4A93B2u, 0x50u,       0xF0u,       1u, 0x4A93B1u, 0x68u, "AttackBuildForce"},
        {0x4A934Du, 0x14u,       0x19u,       1u, 0x4A934Cu, 0xF8u, "BuildMaxArriveDay"},
        {0x43EC57u, 0x06u,       0x07u,       1u, 0x43EC56u, 0xF8u, "BuildMinBuilding_m32"},
        {0x43EC77u, 0x06u,       0x07u,       1u, 0x43EC76u, 0xF8u, "BuildMinBuilding"},
        {0x4AEA3Bu, 0x7Eu,       0xEBu,       1u, 0x4AEA3Cu, 0x65u, "UpdateGoalForce"},
        {0x4AEC09u, 0x08u,       0x0Cu,       1u, 0x4AEC08u, 0x6Au, "UpdateGoalProp"},
    };
    constexpr DWORD elephantCalcSite = 0x507857u;
    const BYTE elephantCalcBefore[7] = {0x5Fu, 0x5Eu, 0xB8u, 0x0Fu, 0x00u, 0x00u, 0x00u};
    const BYTE elephantCalcAfter[7]  = {0x2Cu, 0x04u, 0x2Bu, 0xC7u, 0x5Fu, 0x5Eu, 0x90u};
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites) {
        if (s.size==4u) store(s.address,s.before);
        else if (s.size==2u) {
            memory[s.address]=static_cast<BYTE>(s.before&0xFFu);
            memory[s.address+1u]=static_cast<BYTE>((s.before>>8u)&0xFFu);
        }
        else memory[s.address]=static_cast<BYTE>(s.before);
        memory[s.guardAddress]=s.guardByte;
    }
    for (DWORD i=0; i<7u; ++i) memory[elephantCalcSite+i]=elephantCalcBefore[i];
    memory[elephantCalcSite+7u]=0x5Bu;
    initialModify(runtime);
    for (const auto& s : sites) {
        check(load(s.address,s.size)==s.after, (std::string("Fixed rule patch applied for ")+s.label).c_str());
        check(memory[s.guardAddress]==s.guardByte, (std::string("Fixed rule patch preserves adjacent opcode for ")+s.label).c_str());
    }
    for (DWORD i=0; i<7u; ++i)
        check(memory[elephantCalcSite+i]==elephantCalcAfter[i], "FootAntiElephant companion calculation applied at 0x507857");
    check(memory[elephantCalcSite+7u]==0x5Bu, "FootAntiElephant companion calculation preserves pop ebx at 0x50785E");
    check(runtime.undo(), "Fixed rule patches undo succeeds");
    for (const auto& s : sites)
        check(load(s.address,s.size)==s.before, (std::string("Fixed rule patch undo restores ")+s.label).c_str());
    for (DWORD i=0; i<7u; ++i)
        check(memory[elephantCalcSite+i]==elephantCalcBefore[i], "FootAntiElephant companion calculation undo restores 0x507857");
    std::puts("Focused Phase 1-2A & 1-2B fixed rule patch checks passed; fake backend only.");
}
void multiSelectHooksTest() {
    constexpr DWORD cancelThunkSite = 0x4FA950u;
    constexpr DWORD okThunkSite = 0x4FDB00u;
    const BYTE cancelThunkBefore[11] = {0xE9u, 0x9Bu, 0x88u, 0xFDu, 0xFFu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu};
    const BYTE okThunkBefore[11]     = {0xE9u, 0xCBu, 0x56u, 0xFDu, 0xFFu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu};
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (DWORD i=0; i<11u; ++i) {
        memory[cancelThunkSite+i]=cancelThunkBefore[i];
        memory[okThunkSite+i]=okThunkBefore[i];
    }
    memory[cancelThunkSite+11u]=0xCCu;
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    const DWORD clearHookAddr = allocBase + 0x8290u;
    const DWORD relCall = clearHookAddr - (cancelThunkSite + 5u);
    const BYTE expectedStopPatch[11] = {
        0xE8u,
        static_cast<BYTE>(relCall & 0xFFu),
        static_cast<BYTE>((relCall >> 8u) & 0xFFu),
        static_cast<BYTE>((relCall >> 16u) & 0xFFu),
        static_cast<BYTE>((relCall >> 24u) & 0xFFu),
        0x68u, 0xF0u, 0x31u, 0x4Du, 0x00u,
        0xC3u
    };
    for (DWORD i=0; i<11u; ++i) {
        check(memory[cancelThunkSite+i]==expectedStopPatch[i], "Multi-select SearchStop patch writes call clearHookAddr + push 0x4D31F0 + ret at 0x4FA950");
        check(memory[okThunkSite+i]==okThunkBefore[i], "Multi-select SearchStop patch leaves unrelated OnOK thunk 0x4FDB00 untouched");
    }
    check(memory[cancelThunkSite+11u]==0xCCu, "Multi-select SearchStop patch preserves trailing padding at 0x4FA95B");
    check(runtime.undo(), "Multi-select hooks undo succeeds");
    for (DWORD i=0; i<11u; ++i) {
        check(memory[cancelThunkSite+i]==cancelThunkBefore[i], "Multi-select hooks undo restores 0x4FA950");
        check(memory[okThunkSite+i]==okThunkBefore[i], "Multi-select hooks undo leaves 0x4FDB00 untouched");
    }
    std::puts("Focused multi-select SearchStop hook checks passed; fake backend only.");
}
void bugFixHooksTest() {
    struct InlineSite {
        DWORD address;
        std::vector<BYTE> before;
        std::vector<BYTE> after;
        const char* label;
    };
    struct CallSite {
        DWORD address;
        std::array<BYTE, 5> before;
        DWORD caveOffset;
        const char* label;
    };
    const std::vector<InlineSite> inlineSites = {
        {0x58F472u, {0x19u}, {0x7Du}, "MediationReward1"},
        {0x58F4A5u,
         {0x8Bu, 0xF8u, 0xFFu, 0x92u, 0x80u, 0x00u, 0x00u, 0x00u, 0x3Bu, 0xF8u, 0x7Eu, 0x2Eu, 0x2Bu,
          0xF8u, 0x8Bu, 0x46u, 0x4Cu, 0x57u, 0x50u, 0xFFu, 0x15u, 0x08u, 0xF3u, 0x60u, 0x00u},
         {0x2Bu, 0x85u, 0x88u, 0x00u, 0x00u, 0x00u, 0x7Fu, 0x02u, 0x33u, 0xC0u, 0x8Bu, 0x7Eu, 0x4Cu,
          0x3Bu, 0xC7u, 0x7Eu, 0x02u, 0x8Bu, 0xC7u, 0x89u, 0x46u, 0x4Cu, 0x83u, 0xECu, 0x08u},
         "MediationReward2"},
        {0x58F594u,
         {0x3Bu, 0xC7u, 0x7Eu, 0x1Bu, 0x83u, 0xF8u, 0x02u, 0x0Fu, 0x85u, 0xA3u, 0x00u, 0x00u, 0x00u,
          0x8Bu, 0x4Eu, 0x40u, 0x50u},
         {0x83u, 0xF8u, 0x02u, 0x0Fu, 0x8Fu, 0xA7u, 0x00u, 0x00u, 0x00u, 0x8Bu, 0x4Eu, 0x40u, 0x6Au,
          0x02u, 0x48u, 0x7Eu, 0x0Eu},
         "MediationReward3"},
        {0x58F5B3u,
         {0x39u, 0x7Eu, 0x44u, 0x8Bu, 0x4Eu, 0x40u, 0x6Au, 0x02u},
         {0x39u, 0x7Eu, 0x48u, 0x75u, 0x7Cu, 0x39u, 0x7Eu, 0x44u},
         "MediationReward4"},
    };
    const std::vector<CallSite> callSites = {
        {0x438FF9u, {0x8Bu, 0xE8u, 0x8Bu, 0x47u, 0x48u}, 0x9000u, "LoadBuildingType"},
        {0x45ED8Au, {0xE8u, 0xF1u, 0x8Du, 0xFFu, 0xFFu}, 0x9020u, "AutoSaveDocname"},
        {0x49142Bu, {0xE8u, 0xA0u, 0x30u, 0x0Eu, 0x00u}, 0x9040u, "KillSubPrestige"},
        {0x4B1B9Fu, {0xE8u, 0x0Cu, 0x46u, 0xFCu, 0xFFu}, 0x9080u, "StopTaskVisit"},
        {0x4B24BFu, {0xE8u, 0xECu, 0x3Cu, 0xFCu, 0xFFu}, 0x9080u, "StopTaskCultivate"},
        {0x4B2A8Fu, {0xE8u, 0x1Cu, 0x37u, 0xFCu, 0xFFu}, 0x9080u, "StopTaskRepair"},
        {0x4B508Fu, {0xE8u, 0x1Cu, 0x11u, 0xFCu, 0xFFu}, 0x9080u, "StopTaskTrain"},
        {0x4BA9DFu, {0xE8u, 0xCCu, 0xB7u, 0xFBu, 0xFFu}, 0x9080u, "StopTaskCommerce"},
    };
    struct CaveExpectation {
        DWORD offset;
        std::vector<BYTE> bytes;
        const char* label;
    };
    const std::vector<CaveExpectation> caves = {
        {0x9000u,
         {0x8Bu, 0xE8u, 0x8Bu, 0x06u, 0x0Fu, 0xB6u, 0x40u, 0x17u, 0x50u, 0xB8u, 0x00u,
          0x6Au, 0x45u, 0x00u, 0xFFu, 0xD0u, 0x83u, 0xC4u, 0x04u, 0x89u, 0x47u, 0x48u, 0xC3u},
         "codeLoadBuildingTypePe2"},
        {0x9020u,
         {0xC7u, 0x46u, 0x02u, 0x53u, 0x61u, 0x76u, 0x30u, 0xC6u, 0x46u, 0x06u, 0x33u,
          0x80u, 0x46u, 0x07u, 0x05u, 0x68u, 0x80u, 0x7Bu, 0x45u, 0x00u, 0xC3u},
         "codeAutoSaveDocnamePe2"},
        {0x9040u,
         {0xB8u, 0xF0u, 0xF9u, 0x44u, 0x00u, 0xFFu, 0xD0u, 0x99u, 0x6Au, 0x0Cu, 0x59u, 0xF7u,
          0xF9u, 0x3Cu, 0x02u, 0x7Du, 0x02u, 0xB0u, 0x02u, 0x50u, 0x8Bu, 0xCBu, 0xB8u, 0x20u,
          0x11u, 0x44u, 0x00u, 0xFFu, 0xD0u, 0x6Au, 0x01u, 0x8Bu, 0xCBu, 0xB8u, 0x20u, 0x56u,
          0x44u, 0x00u, 0xFFu, 0xD0u, 0x68u, 0xD0u, 0x44u, 0x57u, 0x00u, 0xC3u},
         "codeKillSubPrestigePe2"},
        {0x9080u,
         {0xB8u, 0xB0u, 0x61u, 0x47u, 0x00u, 0xFFu, 0xD0u, 0x83u, 0x7Fu, 0x50u, 0x00u, 0x75u,
          0x01u, 0xC3u, 0x58u, 0x53u, 0x05u, 0x97u, 0xFFu, 0xFFu, 0xFFu, 0x50u, 0xC3u},
         "codeStopTaskBugPe2"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : inlineSites)
        for (size_t i=0; i<s.before.size(); ++i)
            memory[s.address+static_cast<DWORD>(i)] = s.before[i];
    for (const auto& s : callSites)
        for (DWORD i=0; i<5u; ++i)
            memory[s.address+i] = s.before[i];
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    for (const auto& c : caves) {
        for (size_t i=0; i<c.bytes.size(); ++i)
            check(memory[allocBase+c.offset+static_cast<DWORD>(i)] == c.bytes[i],
                  (std::string("Bug-fix cave uploaded for ")+c.label).c_str());
    }
    for (const auto& s : inlineSites) {
        for (size_t i=0; i<s.after.size(); ++i)
            check(memory[s.address+static_cast<DWORD>(i)] == s.after[i],
                  (std::string("Bug-fix inline patch applied for ")+s.label).c_str());
    }
    for (const auto& s : callSites) {
        const DWORD rel = (allocBase + s.caveOffset) - (s.address + 5u);
        const BYTE expected[5] = {
            0xE8u,
            static_cast<BYTE>(rel & 0xFFu),
            static_cast<BYTE>((rel >> 8u) & 0xFFu),
            static_cast<BYTE>((rel >> 16u) & 0xFFu),
            static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        for (DWORD i=0; i<5u; ++i)
            check(memory[s.address+i] == expected[i],
                  (std::string("Bug-fix call hook applied for ")+s.label).c_str());
    }
    check(runtime.undo(), "Bug-fix hooks undo succeeds");
    for (const auto& s : inlineSites)
        for (size_t i=0; i<s.before.size(); ++i)
            check(memory[s.address+static_cast<DWORD>(i)] == s.before[i],
                  (std::string("Bug-fix inline undo restores ")+s.label).c_str());
    for (const auto& s : callSites)
        for (DWORD i=0; i<5u; ++i)
            check(memory[s.address+i] == s.before[i],
                  (std::string("Bug-fix call undo restores ")+s.label).c_str());
    std::puts("Focused Phase 2A bug-fix hook checks passed; fake backend only.");
}
void warFogHooksTest() {
    struct HookSite {
        DWORD address;
        std::vector<BYTE> orig;
        DWORD caveOffset; // 0 for inline SaveTroopDisplayObject
        const char* label;
    };
    const std::vector<HookSite> sites = {
        {0x53B9CBu, {0x0Fu, 0xBFu, 0x46u, 0x22u, 0x89u, 0x47u, 0x50u}, 0x9380u, "DisplayTroopCondition"},
        {0x53A689u, {0x8Bu, 0xF9u, 0x8Bu, 0x4Eu, 0x54u},               0x9420u, "DisplayBuildingCondition"},
        {0x53D9BBu, {0xE8u, 0x40u, 0xEDu, 0xFFu, 0xFFu},               0x98E0u, "SaveTroopDisplayObject"},
        {0x59F7FFu, {0xE8u, 0xDCu, 0x88u, 0xECu, 0xFFu},               0x9540u, "TroopAtSmallMap"},
        {0x434C1Du, {0x8Bu, 0x0Du, 0x7Cu, 0x83u, 0x23u, 0x01u},        0x9580u, "PersonSmallDialog"},
        {0x475E3Eu, {0xE8u, 0x7Du, 0xBEu, 0xFEu, 0xFFu},               0x95E0u, "JourneyGoalTroop1"},
        {0x475F6Fu, {0xE8u, 0x4Cu, 0xBDu, 0xFEu, 0xFFu},               0x95E0u, "JourneyGoalTroop2"},
        {0x47A473u, {0xE8u, 0x78u, 0x97u, 0xFCu, 0xFFu},               0x9630u, "FalseGoalTroop1"},
        {0x47A5D9u, {0xE8u, 0x12u, 0x96u, 0xFCu, 0xFFu},               0x9630u, "FalseGoalTroop2"},
        {0x534A07u, {0xE8u, 0xD4u, 0x39u, 0xF0u, 0xFFu},               0x9680u, "HideDutyPersonNum1"},
        {0x535297u, {0xE8u, 0x44u, 0x31u, 0xF0u, 0xFFu},               0x9680u, "HideDutyPersonNum2"},
        {0x51D76Bu, {0xE8u, 0x60u, 0xC3u, 0xFFu, 0xFFu},               0x96C0u, "HideInfoMenu"},
        {0x511BF3u, {0xE8u, 0x48u, 0x7Bu, 0x02u, 0x00u},               0x9710u, "DamageNumberDown"},
        {0x51140Au, {0xE8u, 0x11u, 0x7Bu, 0x02u, 0x00u},               0x9760u, "HideDownStone"},
        {0x44D2C5u, {0xE8u, 0x66u, 0x7Eu, 0xFEu, 0xFFu},               0x97B0u, "HideSpecialState"},
        {0x534532u, {0xC6u, 0x44u, 0x24u, 0x78u, 0x0Bu},               0x9800u, "HideCityMorale"},
        {0x5345E6u, {0x8Bu, 0xCFu, 0xFFu, 0x50u, 0x18u},               0x9840u, "HideCityIncome"},
        {0x5346B2u, {0x8Bu, 0xCFu, 0xFFu, 0x52u, 0x18u},               0x9840u, "HideCityHarvest"},
        {0x51ED40u, {0xE8u, 0xCBu, 0x4Bu, 0xF5u, 0xFFu},               0x9880u, "CounselorReportProp"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address+static_cast<DWORD>(i)] = s.orig[i];
    auto setParams = [&](bool enabled, DWORD city, DWORD bld, DWORD troop, DWORD err, DWORD coef) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::WarFogEnabled) = enabled ? 1u : 0u;
        access.field<DWORD>(san9::injection2026::CityViewRange) = city;
        access.field<DWORD>(san9::injection2026::BuildingViewRange) = bld;
        access.field<DWORD>(san9::injection2026::TroopViewRange) = troop;
        access.field<DWORD>(san9::injection2026::SoldierDisplayError) = err;
        access.field<DWORD>(san9::injection2026::CounselorReportCoef) = coef;
    };
    setParams(true, 6u, 5u, 4u, 30u, 7u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    const DWORD warFogDataAddr = allocBase + 0x9100u;
    check(memory[warFogDataAddr+0u] == 4u, "WarFog TroopViewRange written");
    check(memory[warFogDataAddr+1u] == 5u, "WarFog BuildingViewRange written");
    check(memory[warFogDataAddr+2u] == 6u, "WarFog CityViewRange written");
    check(memory[warFogDataAddr+3u] == 30u, "WarFog SoldierDisplayError written");
    check(memory[warFogDataAddr+4u] == 7u, "WarFog CounselorReportCoef written");
    check(load(warFogDataAddr+8u, 4u) == 0xFFFFFFFFu, "WarFog savedTroopDisplayObj initialized to 0xFFFFFFFF");
    // Verify master gate ON (33 D2) and key PE2 targets inside caves
    check(memory[allocBase+0x9110u] == 0x33u && memory[allocBase+0x9111u] == 0xD2u, "WarFog master gate ON (xor edx, edx)");
    check(load(allocBase+0x9170u+0x2Du, 4u) == 0x0060F31Cu, "codeGetDistancePe2 uses PE2 SanCalc sqr IAT 0x0060F31C");
    check(load(allocBase+0x92C0u+0x03u, 4u) == 0x01555EA4u, "codeTestPlayerViewRangePe2 uses PE2 DisplayInfoArray 0x01555EA4");
    check(load(allocBase+0x9360u+0x0Bu, 4u) == 0x0155DBA4u, "codeGetTroopViewStatePe2 uses PE2 TroopDisplayInfoArray 0x0155DBA4");
    check(load(allocBase+0x9420u+0x85u, 4u) == 0x012426DCu, "codeDisplayBuildingConditionPe2 uses PE2 GameDate 0x012426DC");
    check(memory[allocBase+0x9800u+0x03u] == 0x7Cu && memory[allocBase+0x9800u+0x17u] == 0x8Bu && memory[allocBase+0x9800u+0x18u] == 0x07u,
          "codeHideCityMoralePe2 writes [esp+0x7C] and restores mov eax, [edi]");
    check(memory[allocBase+0x9880u+0x2Au] == 0x55u, "codeCounselorReportPropPe2 pushes ebp for PE2 counselor Person*");
    check(load(allocBase+0x9220u+0x3Du, 4u) == 0x004792E0u, "codeCheckPlayerViewRangePe2 calls PE2 GetObjByUnifiedIndex 0x004792E0");
    check(load(allocBase+0x9680u+0x10u, 4u) == 0x004369C0u, "codeHideDutyPersonNumPe2 calls PE2 Building::IsSameForce 0x004369C0");
    check(load(allocBase+0x9880u+0x20u, 4u) == 0x004369C0u, "codeCounselorReportPropPe2 calls PE2 Building::IsSameForce 0x004369C0");
    check(memory[allocBase+0x9380u+0x39u] == 0x85u && memory[allocBase+0x9380u+0x3Au] == 0xC0u &&
          memory[allocBase+0x9380u+0x3Bu] == 0x74u && memory[allocBase+0x9380u+0x3Cu] == 0x13u,
          "codeDisplayTroopConditionPe2 null-guards GetTroopById before reading [eax+0x48]");
    check(load(allocBase+0x98E0u+0x09u, 4u) == warFogDataAddr + 8u &&
          load(allocBase+0x98E0u+0x0Eu, 4u) == 0x0053C700u,
          "codeSaveTroopObjPe2 saves permanent viewport and tail-jumps to 0x0053C700");
    check(memory[allocBase+0x9420u+0x6Fu] == 0x7Eu,
          "codeDisplayBuildingConditionPe2 uses jle (0x7E) to guard both 0 and 0xFFFFFFFF");
    // Verify all 19 hook sites installed
    for (const auto& s : sites) {
        const DWORD rel = (allocBase + s.caveOffset) - (s.address + 5u);
        const BYTE exp[5] = {
            0xE8u,
            static_cast<BYTE>(rel & 0xFFu), static_cast<BYTE>((rel >> 8u) & 0xFFu),
            static_cast<BYTE>((rel >> 16u) & 0xFFu), static_cast<BYTE>((rel >> 24u) & 0xFFu)
        };
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address+static_cast<DWORD>(i)] == (i < 5u ? exp[i] : 0x90u),
                  (std::string("WarFog hook installed for ")+s.label).c_str());
    }
    // Live update while ON preserves live savedTroopDisplayObj pointer
    store(warFogDataAddr+8u, 0x12345678u);
    setParams(true, 80u, 60u, 2u, 10u, 5u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[warFogDataAddr+0u] == 2u && memory[warFogDataAddr+3u] == 10u, "WarFog live parameter update applied");
    check(load(warFogDataAddr+8u, 4u) == 0x12345678u, "WarFog live update preserves savedTroopDisplayObj");
    // Toggle OFF restores all 19 sites and flips master gate to EB 16
    setParams(false, 80u, 60u, 2u, 10u, 5u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[allocBase+0x9110u] == 0xEBu && memory[allocBase+0x9111u] == 0x16u, "WarFog master gate OFF (jmp +0x16)");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address+static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("WarFog OFF restores original PE2 bytes for ")+s.label).c_str());
    // Re-enable ON and verify runtime.undo() restores all 19 sites
    setParams(true, 80u, 60u, 40u, 50u, 5u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(), "WarFog hooks undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address+static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("WarFog undo restores original PE2 bytes for ")+s.label).c_str());
    std::puts("Focused Phase 2B War Fog hook checks passed; fake backend only.");
}
void economyDraftHooksTest() {
    struct HookSite {
        DWORD address;
        std::vector<BYTE> orig;
        DWORD caveOffset; // 0 for direct 1-byte NoOfficialSalary
        bool togglePopCoef;
        bool toggleFightSub;
        const char* label;
    };
    const std::vector<HookSite> sites = {
        {0x44FD2Fu, {0x01u},                                     0u,      false, false, "NoOfficialSalary"},
        {0x43C2E0u, {0xB8u, 0xD3u, 0x4Du, 0x62u, 0x10u},        0x9A30u, false, false, "Income"},
        {0x43C382u, {0xB8u, 0xD3u, 0x4Du, 0x62u, 0x10u},        0x9AC0u, false, false, "Harvest"},
        {0x43D047u, {0xFFu, 0x92u, 0xE8u, 0x00u, 0x00u, 0x00u}, 0x9D80u, true,  false, "CityPopulationCoef1"},
        {0x43D12Bu, {0xFFu, 0x92u, 0xE8u, 0x00u, 0x00u, 0x00u}, 0x9D80u, true,  false, "CityPopulationCoef2"},
        {0x43D138u, {0xFFu, 0x15u, 0x2Cu, 0xF3u, 0x60u, 0x00u}, 0x9B60u, false, false, "ShowCityDraft"},
        {0x485CABu, {0xFFu, 0x92u, 0xE8u, 0x00u, 0x00u, 0x00u}, 0x9D80u, true,  false, "CityPopulationCoef3"},
        {0x485DBDu, {0xFFu, 0x90u, 0xE8u, 0x00u, 0x00u, 0x00u}, 0x9D80u, true,  false, "CityPopulationCoef4"},
        {0x485DD0u, {0xE8u, 0x9Bu, 0x62u, 0xFBu, 0xFFu},        0x9BF0u, false, false, "AddCityDraft"},
        {0x45BDACu, {0xE8u, 0xAFu, 0x52u, 0xFEu, 0xFFu},        0x9CE0u, false, true,  "RobFood"},
        {0x4A22CAu, {0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u},        0x9E00u, false, true,  "FightSubIncome1"},
        {0x4A22F2u, {0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u},        0x9E00u, false, true,  "FightSubIncome2"},
        {0x4A231Au, {0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u},        0x9E00u, false, true,  "FightSubIncome3"},
        {0x5185E1u, {0xE8u, 0x5Au, 0x6Eu, 0xF5u, 0xFFu},        0x9EC0u, false, true,  "BeforeGo"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address+static_cast<DWORD>(i)] = s.orig[i];
    auto setEconParams = [&](DWORD m1, DWORD m2, DWORD m3,
                             DWORD f1, DWORD f2, DWORD f3,
                             DWORD d1, DWORD d2, DWORD d3,
                             DWORD addNpc, DWORD notAddDraft, DWORD npcAutoDraft,
                             DWORD subRobFood, DWORD fightSub, DWORD nullCitySub,
                             DWORD popCoef, DWORD noSalary) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::MoneyCut1) = m1;
        access.field<DWORD>(san9::injection2026::MoneyCut2) = m2;
        access.field<DWORD>(san9::injection2026::MoneyCut3) = m3;
        access.field<DWORD>(san9::injection2026::FoodCut1) = f1;
        access.field<DWORD>(san9::injection2026::FoodCut2) = f2;
        access.field<DWORD>(san9::injection2026::FoodCut3) = f3;
        access.field<DWORD>(san9::injection2026::DraftCut1) = d1;
        access.field<DWORD>(san9::injection2026::DraftCut2) = d2;
        access.field<DWORD>(san9::injection2026::DraftCut3) = d3;
        access.field<DWORD>(san9::injection2026::AddNpcMoneyFoodEnabled) = addNpc;
        access.field<DWORD>(san9::injection2026::NotAddDraftEnabled) = notAddDraft;
        access.field<DWORD>(san9::injection2026::NpcAutoDraftEnabled) = npcAutoDraft;
        access.field<DWORD>(san9::injection2026::SubRobFoodEnabled) = subRobFood;
        access.field<DWORD>(san9::injection2026::FightSubIncomeCoef) = fightSub;
        access.field<DWORD>(san9::injection2026::NullCitySubMunicipalEnabled) = nullCitySub;
        access.field<DWORD>(san9::injection2026::EnableCityPopulationCoefEnabled) = popCoef;
        access.field<DWORD>(san9::injection2026::NoOfficialSalary) = noSalary;
    };
    setEconParams(10u, 20u, 30u, 11u, 22u, 33u, 12u, 24u, 36u, 1u, 1u, 1u, 1u, 3u, 1u, 1u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    const DWORD econData = allocBase + 0x9900u;
    const BYTE expectedData[15] = {10u, 20u, 30u, 11u, 22u, 33u, 12u, 24u, 36u, 1u, 1u, 1u, 1u, 3u, 1u};
    for (DWORD i=0; i<15u; ++i)
        check(memory[econData + i] == expectedData[i], "Economy data block uploaded");
    check(memory[0x44FD2Fu] == 0u, "NoOfficialSalary direct patch applied");
    // Verify key PE2 targets inside all 10 caves
    check(load(allocBase + 0x9980u + 0x05u, 4) == 0x00440A00u &&
          load(allocBase + 0x9980u + 0x10u, 4) == 0x00440B60u &&
          load(allocBase + 0x9980u + 0x1Bu, 4) == 0x00442A50u, "codeGetForceMilitaryPopPe2 targets");
    check(load(allocBase + 0x99C0u + 0x03u, 4) == 0x00440700u &&
          load(allocBase + 0x99C0u + 0x16u, 4) == 0x00458070u &&
          load(allocBase + 0x99C0u + 0x2Fu, 4) == 0x00472710u &&
          load(allocBase + 0x99C0u + 0x37u, 4) == 0x004735D0u, "codeCheckDraftFoodPe2 targets");
    check(load(allocBase + 0x9A30u + 0x33u, 4) == 0x00444FD0u, "codeIncomePe2 target");
    check(load(allocBase + 0x9AC0u + 0x27u, 4) == 0x004458E0u &&
          load(allocBase + 0x9AC0u + 0x30u, 4) == 0x004452F0u, "codeHarvestPe2 targets");
    check(load(allocBase + 0x9B60u + 0x03u, 4) == 0x0060F32Cu &&
          load(allocBase + 0x9B60u + 0x0Du, 4) == allocBase + 0x9B74u &&
          memory[allocBase + 0x9B60u + 0x1Fu] == 0x3Au &&
          load(allocBase + 0x9B60u + 0x29u, 4) == allocBase + 0x9980u, "codeShowCityDraftPe2 targets");
    check(load(allocBase + 0x9BF0u + 0x02u, 4) == allocBase + 0x9B74u &&
          load(allocBase + 0x9BF0u + 0x51u, 4) == allocBase + 0x99C0u &&
          load(allocBase + 0x9BF0u + 0x6Bu, 4) == 0x004376E0u, "codeAddCityDraftPe2 targets");
    check(memory[allocBase + 0x9CE0u + 0x00u] == 0x8Bu &&
          memory[allocBase + 0x9CE0u + 0x01u] == 0x43u &&
          memory[allocBase + 0x9CE0u + 0x02u] == 0x74u &&
          memory[allocBase + 0x9CE0u + 0x05u] == 0x74u &&
          load(allocBase + 0x9CE0u + 0x0Cu, 4) == 0x00441060u &&
          load(allocBase + 0x9CE0u + 0x39u, 4) == allocBase + 0x9980u, "codeRobFoodPe2 null-guard & targets");
    check(memory[allocBase + 0x9D80u + 0x06u] == 0x0Fu &&
          load(allocBase + 0x9D80u + 0x0Du, 4) == allocBase + 0x9DA4u, "codeCityPopulationCoefPe2 ON");
    check(load(allocBase + 0x9E00u + 0x17u, 4) == econData + 0x10u &&
          memory[allocBase + 0x9E00u + 0x22u] == 0xCFu &&
          load(allocBase + 0x9E00u + 0x45u, 4) == 0x012426DCu, "codeFightSubIncomePe2 targets");
    check(load(allocBase + 0x9EC0u + 0x05u, 4) == econData + 0x10u &&
          load(allocBase + 0x9EC0u + 0x18u, 4) == 0x0125DB98u &&
          load(allocBase + 0x9EC0u + 0x39u, 4) == 0x00438D30u &&
          load(allocBase + 0x9EC0u + 0x8Bu, 4) == allocBase + 0xA6B0u &&
          load(allocBase + 0x9EC0u + 0x92u, 4) == allocBase + 0xA850u &&
          load(allocBase + 0x9EC0u + 0x9Bu, 4) == 0x0046F440u, "codeBeforeGoEconPe2 targets");
    // Verify all 13 call hook sites installed
    for (const auto& s : sites) {
        if (s.caveOffset == 0u) continue;
        const DWORD rel = (allocBase + s.caveOffset) - (s.address + 5u);
        check(memory[s.address] == 0xE8u && load(s.address + 1u, 4) == rel,
              (std::string("Economy/Draft call hook installed for ") + s.label).c_str());
        if (s.orig.size() == 6u)
            check(memory[s.address + 5u] == 0x90u, (std::string("6-byte hook NOP pad for ") + s.label).c_str());
    }
    // Live update: toggle popCoef OFF and fightSubCoef = 0; seed cityFightCount and confirm preserved
    memory[econData + 0x10u + 7u] = 0x05u;
    setEconParams(40u, 50u, 60u, 41u, 51u, 61u, 42u, 52u, 62u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[econData + 0u] == 40u && memory[econData + 13u] == 0u && memory[0x44FD2Fu] == 1u,
          "Live parameter update applies new cuts/flags");
    check(memory[econData + 0x10u + 7u] == 0x05u, "Live update preserves cityFightCount");
    check(memory[allocBase + 0x9D80u + 0x06u] == 0xC3u, "codeCityPopulationCoefPe2 disabled byte = 0xC3");
    for (const auto& s : sites) {
        if (s.togglePopCoef || s.toggleFightSub) {
            for (size_t i=0; i<s.orig.size(); ++i)
                check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                      (std::string("Toggle OFF restores original PE2 bytes for ") + s.label).c_str());
        }
    }
    // Re-enable toggles and verify runtime.undo() restores all 14 sites
    setEconParams(10u, 20u, 30u, 11u, 22u, 33u, 12u, 24u, 36u, 1u, 1u, 1u, 1u, 2u, 1u, 1u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(), "Economy/Draft hooks undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Economy/Draft undo restores original PE2 bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2C-1 economy/draft hook checks passed; fake backend only.");
}
void aiCoreHooksTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x4312A3u, {0x84u},                                                                         "YearTableInvalidFlag"},
        {0x44DB75u, {0x66u, 0x8Bu, 0x44u, 0x02u, 0x0Cu},                                             "YearTableInfo"},
        {0x4312EEu, {0xE8u, 0xBDu, 0x5Eu, 0x19u, 0x00u},                                             "MonthTableInfo"},
        {0x4BA102u, {0x3Cu},                                                                         "CommandOfficerEndFlag"},
        {0x4BA251u, {0x34u},                                                                         "IntelligenceOfficerEndFlag"},
        {0x4BA0B7u, {0x90u, 0x9Du, 0x4Bu, 0x00u},                                                    "CommandOfficerParaImm"},
        {0x4BA1FFu, {0x40u, 0x9Eu, 0x4Bu, 0x00u},                                                    "IntelligenceOfficerParaImm"},
        {0x4BA084u, {0xE8u, 0x57u, 0x9Du, 0xFBu, 0xFFu},                                             "DeleteMaxOfficer"},
        {0x4C57FDu, {0xE8u, 0xDEu, 0xFCu, 0xFFu, 0xFFu},                                             "NotGetPersonQuotaNop5"},
        {0x4B09EAu, {0xE8u, 0x01u, 0xFEu, 0xFFu, 0xFFu},                                             "GetPersonQuota"},
        {0x4B060Cu, {0xA0u, 0x6Au, 0x47u, 0x00u},                                                    "FilterPersonMoveImm"},
        {0x4B062Cu, {0x68u, 0x00u, 0x1Au, 0x47u, 0x00u},                                             "SelectBuildingPred1"},
        {0x4B0881u, {0x68u, 0xB0u, 0x19u, 0x47u, 0x00u},                                             "SelectBuildingPred2"},
        {0x4B064Au, {0xE8u, 0x61u, 0x04u, 0xF9u, 0xFFu},                                             "SelectSoldierSum"},
        {0x4B7200u, {0x03u, 0xC6u, 0x5Eu, 0xC3u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},         "CounselorIntPriority_S1"},
        {0x46760Cu, {0x33u, 0xC0u},                                                                  "MeleeShipReplacedPort_S2"},
        {0x4C5DA2u, {0x53u, 0x8Du},                                                                  "DiplomacyRankPreserve_S8"},
        {0x49F6B6u, {0xE8u, 0x45u, 0x39u, 0xFAu, 0xFFu},                                             "GiftDiplomacy_S9"},
        {0x49F72Bu, {0x00u},                                                                         "GiftDiplomacyMin_S9"},
        {0x4978BCu, {0x8Bu, 0x3Du, 0x30u, 0xF3u, 0x60u, 0x00u},                                      "SurrenderCompat_S9"},
        {0x4BD11Cu, {0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u},                                             "PersonalityAttack_S25"},
        {0x4C5E00u, {0x03u, 0xD1u, 0x83u, 0xFAu, 0x04u},                                             "StrategyGroup_S25"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    // Verify scratch flag & key resolved addresses in all 15 caves
    check(memory[allocBase + 0xA140u] == 0x01u, "personQuotaFlagAddr initialized to 1");
    check(load(allocBase + 0xA020u + 0x18u, 4) == 0x006298BCu &&
          load(allocBase + 0xA020u + 0x1Du, 4) == 0x005C71B0u, "codeMonthTableInfoPe2 targets");
    check(load(allocBase + 0xA080u + 0x0Au, 4) == allocBase + 0xA050u &&
          load(allocBase + 0xA0B0u + 0x0Au, 4) == allocBase + 0xA050u, "OfficerPara -> GetOfficerType");
    check(load(allocBase + 0xA0F0u + 0x40u, 4) == 0x005C7F80u &&
          load(allocBase + 0xA0F0u + 0x49u, 4) == 0x00473DE0u, "codeDeleteMaxOfficerPe2 targets");
    check(load(allocBase + 0xA150u + 0x02u, 4) == allocBase + 0xA140u &&
          load(allocBase + 0xA150u + 0x51u, 4) == allocBase + 0xA140u &&
          load(allocBase + 0xA150u + 0x5Au, 4) == 0x004C54E0u &&
          load(allocBase + 0xA150u + 0x63u, 4) == 0x004B07F0u, "codeGetPersonQuotaPe2 targets");
    check(load(allocBase + 0xA1C0u + 0x0Au, 4) == 0x004652C0u &&
          load(allocBase + 0xA1C0u + 0x26u, 4) == allocBase + 0xA140u, "codeFilterPersonMovePe2 targets");
    check(load(allocBase + 0xA210u + 0x03u, 4) == allocBase + 0xA140u &&
          load(allocBase + 0xA210u + 0x0Bu, 4) == 0x00471A00u &&
          load(allocBase + 0xA210u + 0x12u, 4) == 0x00471940u, "codeSelectBuildingPredPe2 (§3) targets");
    check(load(allocBase + 0xA230u + 0x02u, 4) == allocBase + 0xA140u &&
          load(allocBase + 0xA230u + 0x0Au, 4) == 0x00440AB0u &&
          load(allocBase + 0xA230u + 0x10u, 4) == 0x00440A00u, "codeSelectSoldierSumPe2 targets");
    check(load(allocBase + 0xA2A0u + 0x09u, 4) == (allocBase + 0xA260u) - (allocBase + 0xA2ADu) &&
          load(allocBase + 0xA2A0u + 0x13u, 4) == 0x00443000u, "codeGiftDiplomacyPe2 (§9) targets");
    check(load(allocBase + 0xA2D0u + 0x05u, 4) == (allocBase + 0xA260u) - (allocBase + 0xA2D9u) &&
          load(allocBase + 0xA2D0u + 0x25u, 4) == 0x0060F330u &&
          load(allocBase + 0xA2D0u + 0x33u, 4) == 0x00497914u &&
          load(allocBase + 0xA2D0u + 0x39u, 4) == 0x004978D9u, "codeSurrenderCompatPe2 (§9) targets");
    check(load(allocBase + 0xA320u + 0x2Au, 4) == 0x004BD0E3u &&
          load(allocBase + 0xA320u + 0x30u, 4) == 0x004BD12Eu &&
          load(allocBase + 0xA360u + 0x35u, 4) == allocBase + 0xA327u, "§25 personality & strategy targets");
    // Verify all 22 PE2 hook & inline sites patched
    check(memory[0x4312A3u] == 0x8Cu, "YearTableInvalidFlag patched");
    check(memory[0x4BA102u] == 0x08u && memory[0x4BA251u] == 0x08u, "Officer end flags patched");
    check(load(0x4BA0B7u, 4) == allocBase + 0xA080u &&
          load(0x4BA1FFu, 4) == allocBase + 0xA0B0u &&
          load(0x4B060Cu, 4) == allocBase + 0xA1C0u, "imm32 callback pointers patched");
    for (DWORD i=0; i<5u; ++i)
        check(memory[0x4C57FDu + i] == 0x90u, "NotGetPersonQuota 5B NOP applied");
    check(memory[0x4B7200u] == 0x0Fu && memory[0x4B7209u] == 0xC3u, "§1 counselor int priority applied");
    check(memory[0x46760Cu] == 0x8Bu && memory[0x46760Du] == 0xC3u, "§2 melee ship replaced port applied");
    check(memory[0x4C5DA2u] == 0xEBu && memory[0x4C5DA3u] == 0x08u, "§8 diplomacy rank preserve applied");
    check(memory[0x49F72Bu] == 0xF1u, "§9 gift diplomacy min -15 applied");
    auto checkRel = [&](DWORD addr, BYTE opcode, DWORD caveOff, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == opcode && load(addr + 1u, 4) == rel, lbl);
    };
    checkRel(0x44DB75u, 0xE8u, 0xA000u, "YearTableInfo call");
    checkRel(0x4312EEu, 0xE8u, 0xA020u, "MonthTableInfo call");
    checkRel(0x4BA084u, 0xE8u, 0xA0F0u, "DeleteMaxOfficer call");
    checkRel(0x4B09EAu, 0xE8u, 0xA150u, "GetPersonQuota call");
    checkRel(0x4B062Cu, 0xE8u, 0xA210u, "SelectBuildingPred1 call");
    checkRel(0x4B0881u, 0xE8u, 0xA210u, "SelectBuildingPred2 call");
    checkRel(0x4B064Au, 0xE8u, 0xA230u, "SelectSoldierSum call");
    checkRel(0x49F6B6u, 0xE8u, 0xA2A0u, "GiftDiplomacy call");
    checkRel(0x4978BCu, 0xE9u, 0xA2D0u, "SurrenderCompat jmp");
    check(memory[0x4978BCu + 5u] == 0x90u, "SurrenderCompat 6B NOP pad");
    checkRel(0x4BD11Cu, 0xE9u, 0xA320u, "PersonalityAttack jmp");
    checkRel(0x4C5E00u, 0xE8u, 0xA360u, "StrategyGroup call");
    // Verify runtime.undo() cleanly restores all 22 PE2 sites
    check(runtime.undo(), "AI core hooks undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("AI core undo restores original PE2 bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2C-2 AI core hook checks passed; fake backend only.");
}
void aiStrategyParamsTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x4C20F0u, {0x85u},                                     "DisableBurn"},
        {0x4B83E0u, {0x8Bu, 0x44u, 0x24u},                       "DisableAlienate"},
        {0x49C4FCu, {0x4Bu},                                     "InviteAddLoyaty"},
        {0x46A804u, {0xE8u, 0x57u, 0xAFu, 0xF9u, 0xFFu},         "NotSureCaptive"},
        {0x511CC0u, {0x8Bu, 0x44u, 0x24u, 0x04u, 0x53u},         "SubCounsellorJudge"},
        {0x53186Du, {0xE8u, 0x7Cu, 0x12u, 0x0Bu, 0x00u},         "DisplayYear"},
        {0x499AC0u, {0x5Eu, 0x89u, 0x44u, 0x24u, 0x08u},         "PhaseErrorAlienate"},
        {0x49BA6Bu, {0x8Bu, 0xDAu, 0xC1u, 0xEBu, 0x1Fu},         "PhaseErrorInvite"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    memory[0x49C3FCu] = 0xF6u; // Guard against 0x49C3FC (-0x100) regression inside call 0x405760
    auto setParams = [&](DWORD burn, DWORD alienate, DWORD captive, DWORD judge, DWORD yearDiff, DWORD friendAlienate) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::DisableBurnEnabled) = burn;
        access.field<DWORD>(san9::injection2026::DisableAlienateEnabled) = alienate;
        access.field<DWORD>(san9::injection2026::NotSureCaptiveEnabled) = captive;
        access.field<DWORD>(san9::injection2026::SubCounsellorJudgeEnabled) = judge;
        access.field<DWORD>(san9::injection2026::YearDifference) = yearDiff;
        access.field<DWORD>(san9::injection2026::FriendToAlienateEnabled) = friendAlienate;
    };
    // 1. Default / OFF state
    setParams(0u, 0u, 0u, 0u, 0u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    check(memory[0x4C20F0u] == 0x85u, "DisableBurn OFF");
    check(memory[0x4B83E0u] == 0x8Bu && memory[0x4B83E1u] == 0x44u && memory[0x4B83E2u] == 0x24u, "DisableAlienate OFF");
    check(memory[0x49C4FCu] == 0x4Bu, "InviteAddLoyaty OFF");
    check(load(allocBase + 0xA3C0u + 0x0Cu, 4) == 0x004505B0u &&
          memory[allocBase + 0xA3C0u + 0x23u] == 5u &&
          memory[allocBase + 0xA3C0u + 0x3Fu] == 1u, "SubCounsellorJudge OFF");
    check(load(allocBase + 0xA00Cu, 4) == 0u, "YearDifference 0");
    for (const auto& s : sites) {
        if (s.address == 0x511CC0u) continue;
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3A default OFF keeps vanilla bytes for ") + s.label).c_str());
    }
    // 2. Enable all 6 parameters
    setParams(1u, 1u, 1u, 1u, 291u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[0x4C20F0u] == 0x33u, "DisableBurn ON");
    check(memory[0x4B83E0u] == 0x33u && memory[0x4B83E1u] == 0xC0u && memory[0x4B83E2u] == 0xC3u, "DisableAlienate ON");
    check(memory[0x49C4FCu] == 0x2Du, "InviteAddLoyaty ON (45)");
    check(memory[0x49C3FCu] == 0xF6u, "0x49C3FC call 0x405760 byte untouched");
    check(memory[allocBase + 0xA3C0u + 0x23u] == 9u && memory[allocBase + 0xA3C0u + 0x3Fu] == 3u, "SubCounsellorJudge ON");
    check(load(allocBase + 0xA00Cu, 4) == 291u && load(allocBase + 0xA410u + 0x02u, 4) == 291u, "YearDifference 291");
    check(load(allocBase + 0xA3A0u + 0x0Bu, 4) == 0x00405760u, "codeNotSureCaptivePe2 target");
    check(load(allocBase + 0xA410u + 0x0Fu, 4) == 0x005E2AEEu, "codeDisplayYearPe2 sprintf target");
    check(load(allocBase + 0xA440u + 0x1Cu, 4) == 0x0044F670u, "codePhaseErrorAlienatePe2 target");
    auto checkRel = [&](DWORD addr, BYTE opcode, DWORD caveOff, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == opcode && load(addr + 1u, 4) == rel, lbl);
    };
    checkRel(0x46A804u, 0xE8u, 0xA3A0u, "NotSureCaptive call ON");
    checkRel(0x511CC0u, 0xE9u, 0xA3C0u, "SubCounsellorJudge jmp");
    checkRel(0x53186Du, 0xE8u, 0xA410u, "DisplayYear call ON");
    checkRel(0x499AC0u, 0xE8u, 0xA440u, "PhaseErrorAlienate call ON");
    checkRel(0x49BA6Bu, 0xE8u, 0xA490u, "PhaseErrorInvite call ON");
    // 3. Toggle all back OFF
    setParams(0u, 0u, 0u, 0u, 0u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[allocBase + 0xA3C0u + 0x23u] == 5u && memory[allocBase + 0xA3C0u + 0x3Fu] == 1u, "SubCounsellorJudge toggled OFF");
    for (const auto& s : sites) {
        if (s.address == 0x511CC0u) continue;
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3A toggle OFF restores vanilla bytes for ") + s.label).c_str());
    }
    // 4. Re-enable and verify runtime.undo() restores all 8 sites
    setParams(1u, 1u, 1u, 1u, 291u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(), "Phase 2C-3A undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3A undo restores vanilla bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2C-3A AI strategy parameter checks passed; fake backend only.");
}
void aiMilitaryParamsTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x4BC1C3u, {0x8Bu, 0x46u, 0x0Cu, 0x33u, 0xC9u, 0x85u, 0xC0u, 0x0Fu, 0x9Fu, 0xC1u,
                     0xC7u, 0x84u, 0x24u, 0x34u, 0x04u, 0x00u, 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x8Bu, 0xF1u}, "Parameter1165"},
        {0x4BEBD1u, {0xE8u, 0x2Au, 0x77u, 0xFFu, 0xFFu}, "TryInviteCaptive"},
        {0x4A9BBDu, {0xE8u, 0x4Eu, 0xAEu, 0xFCu, 0xFFu}, "MainForceDispatch"},
        {0x4BD789u, {0xE8u, 0xD2u, 0xA0u, 0xFFu, 0xFFu}, "TestNotNullCity"},
        {0x4BD874u, {0xD8u, 0xD7u, 0xFFu, 0xFFu},        "GoalNullCity"},
        {0x5185E1u, {0xE8u, 0x5Au, 0x6Eu, 0xF5u, 0xFFu}, "BeforeGo"},
        {0x4AD59Du, {0x85u},                             "KillPersonProp"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    memory[0x4AD548u] = 0x85u; // Guard against old wrong KillPersonPropAddr 0x4AD548 (IsKindOf check)
    auto setParams = [&](DWORD param1165, DWORD friendAlienate, DWORD municipalDraft, DWORD attackDisorder, DWORD natureAttract) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::Parameter1165) = param1165;
        access.field<DWORD>(san9::injection2026::FriendToAlienateEnabled) = friendAlienate;
        access.field<DWORD>(san9::injection2026::MunicipalDraftEnabled) = municipalDraft;
        access.field<DWORD>(san9::injection2026::NpcAttackDisorder) = attackDisorder;
        access.field<DWORD>(san9::injection2026::NatureAttractCoef) = natureAttract;
        access.field<DWORD>(san9::injection2026::DisableKillPersonEnabled) = param1165;
        access.field<DWORD>(san9::injection2026::FightSubIncomeCoef) = 0u;
        access.field<DWORD>(san9::injection2026::NullCitySubMunicipalEnabled) = 0u;
        access.field<DWORD>(san9::injection2026::NpcAllieAttackEnabled) = 0u;
        access.field<DWORD>(san9::injection2026::EnableRelayDispatchEnabled) = 0u;
    };
    // 1. Default / OFF state
    setParams(0u, 0u, 0u, 0u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    check(memory[0x4BC1C3u + 8u] == 0x83u && memory[0x4BC1C3u + 9u] == 0xE6u, "Parameter1165 OFF (and esi, 0)");
    for (size_t i=0; i<5u; ++i)
        check(memory[0x4BEBD1u + static_cast<DWORD>(i)] == sites[1].orig[i], "TryInviteCaptive OFF keeps vanilla bytes");
    check(memory[allocBase + 0xA550u + 0x33u] == 0x03u, "MunicipalDraftEnabled OFF (+0x33 == 0x03)");
    check(memory[allocBase + 0xA4A0u] == 0u, "NpcAttackDisorder 0 -> npcAttackIntensive 0");
    check(memory[allocBase + 0xA4A1u] == 0u, "NatureAttractCoef 0");
    check(load(0x4BD874u, 4) == 0xFFFFFE98u, "GoalNullCity applied (-360)");
    auto checkRel = [&](DWORD addr, DWORD caveOff, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == 0xE8u && load(addr + 1u, 4) == rel, lbl);
    };
    checkRel(0x4A9BBDu, 0xA550u, "MainForceDispatch call");
    checkRel(0x4BD789u, 0xA5C0u, "TestNotNullCity call");
    for (size_t i=0; i<5u; ++i)
        check(memory[0x5185E1u + static_cast<DWORD>(i)] == sites[5].orig[i], "BeforeGo untouched when all 3 triggers OFF");
    // 2. Enable / custom values
    setParams(1u, 1u, 1u, 3u, 6u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[0x4BC1C3u + 8u] == 0x89u && memory[0x4BC1C3u + 9u] == 0x75u, "Parameter1165 ON (mov [ebp+0], esi)");
    check(memory[0x4AD59Du] == 0x33u && memory[0x4AD548u] == 0x85u, "DisableKillPersonEnabled ON patches 0x4AD59D and leaves 0x4AD548 untouched");
    checkRel(0x4BEBD1u, 0xA4B0u, "TryInviteCaptive call ON");
    check(memory[allocBase + 0xA550u + 0x33u] == 0x00u, "MunicipalDraftEnabled ON (+0x33 == 0x00)");
    check(memory[allocBase + 0xA4A0u] == 7u, "NpcAttackDisorder 3 -> npcAttackIntensive 7");
    check(memory[allocBase + 0xA4A1u] == 6u, "NatureAttractCoef 6");
    checkRel(0x5185E1u, 0x9EC0u, "BeforeGo hooked when NatureAttractCoef != 0");
    check(load(allocBase + 0xA5C0u + 0x22u, 4) == allocBase + 0xA600u &&
          load(allocBase + 0xA600u + 0x60u, 4) == allocBase + 0xA4A0u &&
          load(allocBase + 0xA6B0u + 0x03u, 4) == allocBase + 0xA4A1u, "Phase 2C-3B1 cave fixups");
    // 3. Toggle back OFF
    setParams(0u, 0u, 0u, 0u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[0x4BC1C3u + 8u] == 0x83u && memory[0x4BC1C3u + 9u] == 0xE6u, "Parameter1165 toggled OFF");
    check(memory[0x4AD59Du] == 0x85u && memory[0x4AD548u] == 0x85u, "DisableKillPersonEnabled OFF restores 0x4AD59D");
    check(memory[allocBase + 0xA550u + 0x33u] == 0x03u, "MunicipalDraftEnabled toggled OFF");
    check(memory[allocBase + 0xA4A0u] == 0u && memory[allocBase + 0xA4A1u] == 0u, "Disorder & NatureAttract reset to 0");
    for (size_t i=0; i<5u; ++i) {
        check(memory[0x4BEBD1u + static_cast<DWORD>(i)] == sites[1].orig[i], "TryInviteCaptive toggle OFF restored");
        check(memory[0x5185E1u + static_cast<DWORD>(i)] == sites[5].orig[i], "BeforeGo toggle OFF restored");
    }
    // 4. Re-enable and verify runtime.undo() restores all seeded PE2 sites
    setParams(1u, 1u, 1u, 3u, 6u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(), "Phase 2C-3B1 undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3B1 undo restores vanilla bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2C-3B1 AI military parameter checks passed; fake backend only.");
}
void aiAllieAndBaramTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x5185E1u, {0xE8u, 0x5Au, 0x6Eu, 0xF5u, 0xFFu},        "BeforeGo"},
        {0x4BD83Du, {0xE8u, 0x6Eu, 0xFCu, 0xFFu, 0xFFu},        "GetPlayerCity"},
        {0x4BB64Au, {0x3Bu, 0x87u, 0xB8u, 0x00u, 0x00u, 0x00u}, "AllieAttack"},
        {0x4690D1u, {0xE8u, 0xAAu, 0xC0u, 0xFFu, 0xFFu},        "NotAttackNearTroop"},
        {0x4BC1DEu, {0xE8u, 0x0Du, 0x54u, 0xFBu, 0xFFu},        "UseBaramArray"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    auto setParams = [&](DWORD allieAttack, DWORD baramArray) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::NpcAllieAttackEnabled) = allieAttack;
        access.field<DWORD>(san9::injection2026::EnableBaramArrayEnabled) = baramArray;
        access.field<DWORD>(san9::injection2026::FightSubIncomeCoef) = 0u;
        access.field<DWORD>(san9::injection2026::NullCitySubMunicipalEnabled) = 0u;
        access.field<DWORD>(san9::injection2026::NatureAttractCoef) = 0u;
        access.field<DWORD>(san9::injection2026::EnableRelayDispatchEnabled) = 0u;
    };
    // 1. Default / OFF state
    setParams(0u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3B2A default OFF keeps vanilla bytes for ") + s.label).c_str());
    // 2. Enable both
    setParams(1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    auto checkRel = [&](DWORD addr, DWORD caveOff, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == 0xE8u && load(addr + 1u, 4) == rel, lbl);
    };
    checkRel(0x5185E1u, 0x9EC0u, "BeforeGo hooked when NpcAllieAttackEnabled ON");
    checkRel(0x4BD83Du, 0xA8D0u, "GetPlayerCity hooked ON");
    checkRel(0x4BB64Au, 0xA990u, "AllieAttack hooked ON");
    check(memory[0x4BB64Au + 5u] == 0x90u, "AllieAttack 6B NOP pad");
    checkRel(0x4690D1u, 0xA9D0u, "NotAttackNearTroop hooked ON");
    checkRel(0x4BC1DEu, 0xAA30u, "UseBaramArray hooked ON");
    check(load(allocBase + 0xA850u + 0x04u, 4) == allocBase + 0xA750u &&
          load(allocBase + 0xA850u + 0x12u, 4) == allocBase + 0xAC00u &&
          load(allocBase + 0xA850u + 0x1Cu, 4) == allocBase + 0xA750u &&
          load(allocBase + 0xA8D0u + 0x5Cu, 4) == allocBase + 0xA750u &&
          load(allocBase + 0xA8D0u + 0x87u, 4) == allocBase + 0xA750u + 50u &&
          load(allocBase + 0xA9D0u + 0x39u, 4) == 0x004435D0u &&
          load(allocBase + 0xAA30u + 0x66u, 4) == 0x004715F0u, "Phase 2C-3B2A cave targets");
    // 3. Toggle both OFF
    setParams(0u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3B2A toggle OFF restores vanilla bytes for ") + s.label).c_str());
    // 4. Re-enable and verify runtime.undo() restores all 5 sites
    setParams(1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(), "Phase 2C-3B2A undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3B2A undo restores vanilla bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2C-3B2A AI allie-attack & baram-array checks passed; fake backend only.");
}
void aiRelayAndDefenseTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x4C39F0u, {0x9Cu, 0x32u, 0xFAu, 0xFFu},        "TroopFromBuilding"},
        {0x4AA322u, {0xE8u, 0xE9u, 0x9Au, 0xFCu},        "AntiAttackAssistant"},
        {0x4C3A8Du, {0xE8u, 0x8Eu, 0x2Cu, 0x04u, 0x00u}, "DispatchToPlayer"},
        {0x4AA080u, {0xE8u, 0x6Bu, 0x75u, 0xFCu, 0xFFu}, "RelayFailedDispatch"},
        {0x5185E1u, {0xE8u, 0x5Au, 0x6Eu, 0xF5u, 0xFFu}, "BeforeGo"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    auto setParams = [&](DWORD dispatchPlayer, DWORD relayDispatch) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::DispatchSoldierToPlayerEnabled) = dispatchPlayer;
        access.field<DWORD>(san9::injection2026::EnableRelayDispatchEnabled) = relayDispatch;
        access.field<DWORD>(san9::injection2026::FightSubIncomeCoef) = 0u;
        access.field<DWORD>(san9::injection2026::NullCitySubMunicipalEnabled) = 0u;
        access.field<DWORD>(san9::injection2026::NatureAttractCoef) = 0u;
        access.field<DWORD>(san9::injection2026::NpcAllieAttackEnabled) = 0u;
    };
    // 1. Default / OFF state
    setParams(0u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    const DWORD cityRelAddr = RuntimeTestAccess2026{runtime}.field<DWORD>(4828u);
    check(cityRelAddr != 0u, "cityRelationAddr rebased non-zero");
    check(load(0x4C39F0u, 4) == 0xFFF631BCu, "TroopFromBuilding unconditional fixed rule applied");
    check(load(0x4AA322u, 4) == 0x01EB5858u, "AntiAttackAssistant unconditional fixed rule applied");
    for (size_t idx = 2u; idx < sites.size(); ++idx)
        for (size_t i=0; i<sites[idx].orig.size(); ++i)
            check(memory[sites[idx].address + static_cast<DWORD>(i)] == sites[idx].orig[i],
                  (std::string("Phase 2C-3B2B default OFF keeps vanilla bytes for ") + sites[idx].label).c_str());
    // 2. Enable both
    setParams(1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    auto checkRel = [&](DWORD addr, DWORD caveOff, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == 0xE8u && load(addr + 1u, 4) == rel, lbl);
    };
    checkRel(0x4C3A8Du, 0xAAA0u, "DispatchToPlayer hooked ON");
    checkRel(0x4AA080u, 0xAB30u, "RelayFailedDispatch hooked ON");
    checkRel(0x5185E1u, 0x9EC0u, "BeforeGo hooked when EnableRelayDispatchEnabled ON");
    check(load(allocBase + 0xAAA0u + 0x25u, 4) == cityRelAddr &&
          load(allocBase + 0xAB30u + 0x2Au, 4) == allocBase + 0xAC00u &&
          load(allocBase + 0xAB30u + 0x33u, 4) == allocBase + 0xAC00u &&
          load(allocBase + 0xAB30u + 0x3Fu, 4) == cityRelAddr &&
          load(allocBase + 0xAB30u + 0x51u, 4) == allocBase + 0xAC00u &&
          load(allocBase + 0xAB30u + 0x79u, 4) == allocBase + 0xAC00u, "Phase 2C-3B2B cave fixups");
    // 3. Toggle both OFF
    setParams(0u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    for (size_t idx = 2u; idx < sites.size(); ++idx)
        for (size_t i=0; i<sites[idx].orig.size(); ++i)
            check(memory[sites[idx].address + static_cast<DWORD>(i)] == sites[idx].orig[i],
                  (std::string("Phase 2C-3B2B toggle OFF restores vanilla bytes for ") + sites[idx].label).c_str());
    // 4. Re-enable and verify runtime.undo() restores all 5 sites
    setParams(1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(), "Phase 2C-3B2B undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2C-3B2B undo restores vanilla bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2C-3B2B AI relay & defense checks passed; fake backend only.");
}
void combatDurabilityCaptiveTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x50777Bu, {0x14u},                                     "OnePersonKillerProp"},
        {0x507783u, {0x0Eu},                                     "TwoPersonKillerProp"},
        {0x50778Bu, {0x0Au},                                     "ThreePersonKillerProp"},
        {0x507793u, {0x09u},                                     "FourPersonKillerProp"},
        {0x50779Bu, {0x08u},                                     "FivePersonKillerProp"},
        {0x4A05F9u, {0xFFu, 0x15u, 0x08u, 0xF3u, 0x60u, 0x00u},  "MinDurabilityZero"},
        {0x51393Fu, {0xE8u, 0xACu, 0x26u, 0xF4u, 0xFFu},         "LowDurabilityChaos"},
        {0x46A6DBu, {0x8Bu, 0x85u, 0x90u, 0x00u, 0x00u, 0x00u},  "SetMaxCaptive"},
        {0x46A9B3u, {0xE8u, 0xF8u, 0x73u, 0xFEu, 0xFFu},         "GetMaxCaptive"},
        {0x4A1F47u, {0xE8u, 0xD4u, 0xF5u, 0xFFu, 0xFFu},         "LeaderInspire"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    auto setParams = [&](DWORD k1, DWORD k2, DWORD k3, DWORD k4, DWORD k5,
                         DWORD minDur, DWORD lowDur, DWORD maxCap, DWORD leader) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::OnePersonKillerProp) = k1;
        access.field<DWORD>(san9::injection2026::TwoPersonKillerProp) = k2;
        access.field<DWORD>(san9::injection2026::ThreePersonKillerProp) = k3;
        access.field<DWORD>(san9::injection2026::FourPersonKillerProp) = k4;
        access.field<DWORD>(san9::injection2026::FivePersonKillerProp) = k5;
        access.field<DWORD>(san9::injection2026::MinDurabilityZeroEnabled) = minDur;
        access.field<DWORD>(san9::injection2026::LowDurabilityChaosEnabled) = lowDur;
        access.field<DWORD>(san9::injection2026::MaxCaptiveCoef) = maxCap;
        access.field<DWORD>(san9::injection2026::LeaderInspireEnabled) = leader;
    };
    // 1. Default / vanilla state (MinDurabilityZeroEnabled defaults to 1 = vanilla 0-durability capture)
    setParams(20u, 14u, 10u, 9u, 8u, 1u, 0u, 10u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2D-1 default keeps vanilla bytes for ") + s.label).c_str());
    check(memory[allocBase + 0xAD04u] == 10u, "maxCaptiveCoefAddr default 10");
    check(memory[allocBase + 0xAD10u + 0x0Du] == 0xFFu, "codeMinDurabilityPe2 uses 32-bit dec dword ptr [esp+4]");
    check(load(allocBase + 0xAE30u + 0xC4u, 4) == 0x00511680u, "codeLeaderInspirePe2 calls 0x00511680 (Unit*, Unit*, int)");
    check(load(allocBase + 0xADD0u + 0x12u, 4) == allocBase + 0xAD04u &&
          load(allocBase + 0xADD0u + 0x28u, 4) == allocBase + 0xAD00u &&
          load(allocBase + 0xAE10u + 0x06u, 4) == allocBase + 0xAD00u, "Phase 2D-1 captive cave fixups");
    // 2. Activate all hooks (MinDurabilityZeroEnabled=0 installs clamp-to-1 hook) & custom killer props
    setParams(25u, 18u, 12u, 11u, 9u, 0u, 1u, 5u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(memory[0x50777Bu] == 25u && memory[0x507783u] == 18u && memory[0x50778Bu] == 12u &&
          memory[0x507793u] == 11u && memory[0x50779Bu] == 9u, "Custom killer props applied");
    check(memory[allocBase + 0xAD04u] == 5u, "maxCaptiveCoefAddr updated to 5");
    auto checkRel = [&](DWORD addr, DWORD caveOff, bool nop6, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == 0xE8u && load(addr + 1u, 4) == rel, lbl);
        if (nop6) check(memory[addr + 5u] == 0x90u, lbl);
    };
    checkRel(0x4A05F9u, 0xAD10u, true,  "MinDurabilityZero=0 installs clamp-to-1 hook");
    checkRel(0x51393Fu, 0xAD30u, false, "LowDurabilityChaos hooked ON");
    checkRel(0x46A6DBu, 0xADD0u, true,  "SetMaxCaptive hooked ON");
    checkRel(0x46A9B3u, 0xAE10u, false, "GetMaxCaptive hooked ON");
    checkRel(0x4A1F47u, 0xAE30u, false, "LeaderInspire hooked ON");
    // 3. Toggle all back to vanilla defaults
    setParams(20u, 14u, 10u, 9u, 8u, 1u, 0u, 10u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2D-1 toggle default restores vanilla bytes for ") + s.label).c_str());
    // 4. Re-activate hooks and verify runtime.undo() restores all sites + releases 0x10000 allocation
    setParams(25u, 18u, 12u, 11u, 9u, 0u, 1u, 5u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo(), "Phase 2D-1 undo succeeds");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2D-1 undo restores vanilla bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2D-1 combat/durability/captive/leader checks passed; fake backend only.");
}
void killerSystemParamsTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x507C57u, {0xBEu, 0x0Au, 0x00u, 0x00u, 0x00u},                                                 "UpdateKillerDamage"},
        {0x50BC11u, {0xB8u, 0x1Fu, 0x85u, 0xEBu, 0x51u},                                                 "BlockProp"},
        {0x5077C0u, {0xFFu, 0x15u, 0x08u, 0xF3u, 0x60u, 0x00u},                                          "AbilityKillerProp"},
        {0x4A173Fu, {0xFFu, 0x15u, 0xF0u, 0xF2u, 0x60u, 0x00u},                                          "FightToKiller"},
        {0x50ED54u, {0xE8u, 0x27u, 0x49u, 0xF6u, 0xFFu},                                                 "WaterKillerProp"},
        {0x50AEB5u, {0x39u, 0x44u, 0x24u, 0x1Cu, 0x75u, 0x7Cu},                                          "JudgeKillerLinkage"},
        {0x50F119u, {0xE8u, 0xF2u, 0xA2u, 0xF2u, 0xFFu},                                                 "SecondKiller"},
        {0x507DE5u, {0xB9u, 0x01u, 0x00u, 0x00u, 0x00u},                                                 "SecondKillerInterval"},
        {0x507694u, {0xE8u, 0x37u, 0xF6u, 0xFFu, 0xFFu},                                                 "ClearSecondKiller"},
        {0x50AC20u, {0x05u, 0xABu, 0x50u, 0x00u},                                                        "AddWaterKillerSwitch"},
        {0x50C3E7u, {0x83u, 0xF8u, 0x17u, 0x74u, 0x04u},                                                 "EnableWaterKiller"},
        {0x4C0390u, {0xEDu, 0x74u, 0x07u, 0xBFu, 0x17u, 0x00u, 0x00u, 0x00u,
                     0xEBu, 0x14u, 0x85u, 0xDBu, 0x74u, 0x07u, 0xBFu, 0x16u},                            "WaterKillerOrder"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    auto setParams = [&](DWORD powerCoef, DWORD blockCoef, DWORD ability, DWORD fight, DWORD waterProp,
                         DWORD weakenLong, DWORD alikeLink, DWORD secondKiller, DWORD addJianyu, DWORD disableJianlan) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::KillerPowerCoef) = powerCoef;
        access.field<DWORD>(san9::injection2026::BlockPropCoef) = blockCoef;
        access.field<DWORD>(san9::injection2026::AbilityKillerPropEnabled) = ability;
        access.field<DWORD>(san9::injection2026::FightKillerPropEnabled) = fight;
        access.field<DWORD>(san9::injection2026::UpdateWaterKillerPropEnabled) = waterProp;
        access.field<DWORD>(san9::injection2026::WeakenLongRangeKillerEnabled) = weakenLong;
        access.field<DWORD>(san9::injection2026::AlikeKillerLinkageEnabled) = alikeLink;
        access.field<DWORD>(san9::injection2026::SecondKillerEnabled) = secondKiller;
        access.field<DWORD>(san9::injection2026::AddKillerJianyuEnabled) = addJianyu;
        access.field<DWORD>(san9::injection2026::DisableKillerJianlanEnabled) = disableJianlan;
    };
    auto checkRel = [&](DWORD allocBase, DWORD addr, DWORD caveOff, bool nop6, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == 0xE8u && load(addr + 1u, 4) == rel, lbl);
        if (nop6) check(memory[addr + 5u] == 0x90u, lbl);
    };
    // 1. Default / OFF state
    setParams(10u, 5u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    checkRel(allocBase, 0x50BC11u, 0xAFB0u, false, "BlockProp hooked always-on in default state");
    check(memory[allocBase + 0xAFB0u + 0x08u] == 30u, "BlockPropCoef=5 -> divisor 30 (0x1E)");
    for (size_t idx = 0; idx < sites.size(); ++idx) {
        if (sites[idx].address == 0x50BC11u) continue;
        for (size_t i = 0; i < sites[idx].orig.size(); ++i)
            check(memory[sites[idx].address + static_cast<DWORD>(i)] == sites[idx].orig[i],
                  (std::string("Phase 2D-2 default keeps vanilla bytes for ") + sites[idx].label).c_str());
    }
    check(load(allocBase + 0xB430u + 0x06u, 4) == allocBase + 0xB3C0u, "updateKillerDamageAddr +0x06 fixup (soldierCommandKiller)");
    check(load(allocBase + 0xB430u + 0x11u, 4) == allocBase + 0xAF20u, "updateKillerDamageAddr +0x11 fixup (weakenLongRangeKiller)");
    check(load(allocBase + 0xB180u + 0x01u, 4) == allocBase + 0xAF14u, "secondKillerAddr +0x01 fixup");
    check(load(allocBase + 0xB180u + 0x159u, 4) == allocBase + 0xB0F0u, "secondKillerAddr +0x159 fixup");
    check(load(allocBase + 0xB360u + 0x03u, 4) == allocBase + 0xAF10u, "clearSecondKillerPersonAddr +0x03 fixup");
    check(memory[allocBase + 0xAF20u] == 0xC3u, "weakenLongRangeKillerAddr[0] == 0xC3 when OFF");
    check(memory[allocBase + 0xB0C0u + 1u] == 0x00u, "judgeKillerLinkageAddr[1] == 0x00 when OFF");
    // 2. Enable all 8 bools + custom KillerPowerCoef=7, BlockPropCoef=8 (divisor 24)
    setParams(7u, 8u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    checkRel(allocBase, 0x507C57u, 0xB430u, false, "UpdateKillerDamage hooked ON");
    checkRel(allocBase, 0x50BC11u, 0xAFB0u, false, "BlockProp hooked ON");
    checkRel(allocBase, 0x5077C0u, 0xAFE0u, true,  "AbilityKillerProp hooked ON");
    checkRel(allocBase, 0x4A173Fu, 0xB040u, true,  "FightToKiller hooked ON");
    checkRel(allocBase, 0x50ED54u, 0xB060u, false, "WaterKillerProp hooked ON");
    checkRel(allocBase, 0x50AEB5u, 0xB0C0u, true,  "JudgeKillerLinkage hooked ON");
    checkRel(allocBase, 0x50F119u, 0xB180u, false, "SecondKiller hooked ON");
    checkRel(allocBase, 0x507DE5u, 0xB320u, false, "SecondKillerInterval hooked ON");
    checkRel(allocBase, 0x507694u, 0xB360u, false, "ClearSecondKiller hooked ON");
    check(load(0x50AC20u, 4) == allocBase + 0xB370u, "AddWaterKiller switch entry patched ON");
    checkRel(allocBase, 0x50C3E7u, 0xB3B0u, false, "EnableWaterKiller hooked ON");
    static constexpr BYTE kExpectedSwapWater[16] = {
        0xDBu, 0x74u, 0x07u, 0xBFu, 0x16u, 0x00u, 0x00u, 0x00u,
        0xEBu, 0x14u, 0x85u, 0xEDu, 0x74u, 0x07u, 0xBFu, 0x17u
    };
    for (size_t i = 0; i < 16u; ++i)
        check(memory[0x4C0390u + static_cast<DWORD>(i)] == kExpectedSwapWater[i], "WaterKillerOrder swapped ON");
    check(memory[allocBase + 0xB430u + 0x1Du] == 7u, "KillerPowerCoef=7 immediate");
    check(memory[allocBase + 0xAF20u] == 0x56u, "weakenLongRangeKillerAddr[0] == 0x56 when ON");
    check(memory[allocBase + 0xAFB0u + 0x08u] == 24u, "BlockPropCoef=8 -> divisor 24");
    check(memory[allocBase + 0xB0C0u + 1u] == 0x0Eu, "judgeKillerLinkageAddr[1] == 0x0E when ON");
    check(memory[allocBase + 0xB3B0u + 4u] == 0x05u, "enableWaterKillerAddr[4] == 0x05 when DisableJianlan ON");
    check(memory[allocBase + 0xB3B0u + 9u] == 0x01u, "enableWaterKillerAddr[9] == 0x01 when AddJianyu ON");
    // 3. Toggle all back to defaults
    setParams(10u, 5u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    for (size_t idx = 0; idx < sites.size(); ++idx) {
        if (sites[idx].address == 0x50BC11u) continue;
        for (size_t i = 0; i < sites[idx].orig.size(); ++i)
            check(memory[sites[idx].address + static_cast<DWORD>(i)] == sites[idx].orig[i],
                  (std::string("Phase 2D-2 toggle default restores vanilla bytes for ") + sites[idx].label).c_str());
    }
    check(memory[allocBase + 0xAFB0u + 0x08u] == 30u, "BlockPropCoef reset to 5 -> divisor 30");
    // 4. Re-enable all, call runtime.undo(), verify ALL 12 sites restored and allocation released
    setParams(7u, 8u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo() && !allocated, "Phase 2D-2 undo succeeds and releases allocation");
    for (const auto& s : sites)
        for (size_t i=0; i<s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2D-2 undo restores vanilla bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2D-2 killer probability/linkage/damage/water checks passed; fake backend only.");
}
void growthAndCommandParamsTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x507C57u, {0xBEu, 0x0Au, 0x00u, 0x00u, 0x00u},        "UpdateKillerDamage"},
        {0x453369u, {0xFFu, 0x15u, 0xF0u, 0xF2u, 0x60u, 0x00u}, "DynamicAddAbility"},
        {0x40C1EAu, {0xE8u, 0xB1u, 0xC1u, 0xFFu, 0xFFu},        "BasicAbilityCoef"},
        {0x462686u, {0xFFu, 0x90u, 0xBCu, 0x00u, 0x00u, 0x00u}, "ChangeTroopCommandUnit"},
        {0x465D57u, {0xFFu, 0x92u, 0xBCu, 0x00u, 0x00u, 0x00u}, "ChangeTroopCommandSiege"},
        {0x468135u, {0xFFu, 0x90u, 0xBCu, 0x00u, 0x00u, 0x00u}, "ChangeTroopCommandBase"},
        {0x4F2867u, {0x8Bu, 0x8Eu, 0x08u, 0x07u, 0x00u, 0x00u}, "ChangeTroopCommandPreview"},
    };
    const BYTE origAddProf[6] = {0xFFu, 0x15u, 0x0Cu, 0xF3u, 0x60u, 0x00u};
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    for (const auto& s : sites)
        for (size_t i = 0; i < s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    for (size_t i = 0; i < sizeof(origAddProf); ++i)
        memory[0x44F124u + static_cast<DWORD>(i)] = origAddProf[i];
    auto setParams = [&](DWORD dynProf, DWORD dynAbil, DWORD basicCoef,
                         DWORD soldierCmd, DWORD soldierSub, DWORD changeCmd) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::KillerPowerCoef) = 10u;
        access.field<DWORD>(san9::injection2026::WeakenLongRangeKillerEnabled) = 0u;
        access.field<DWORD>(san9::injection2026::DynamicAddProficiencyEnabled) = dynProf;
        access.field<DWORD>(san9::injection2026::DynamicAddAbilityEnabled) = dynAbil;
        access.field<DWORD>(san9::injection2026::BasicAbilityCoef) = basicCoef;
        access.field<DWORD>(san9::injection2026::SoldierCommandKillerEnabled) = soldierCmd;
        access.field<DWORD>(san9::injection2026::SoldierSubKillerEnabled) = soldierSub;
        access.field<DWORD>(san9::injection2026::ChangeTroopCommandEnabled) = changeCmd;
    };
    auto checkRel = [&](DWORD allocBase, DWORD addr, DWORD caveOff, bool nop6, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == 0xE8u && load(addr + 1u, 4) == rel, lbl);
        if (nop6) check(memory[addr + 5u] == 0x90u, lbl);
    };
    // 1. Default / OFF state
    setParams(0u, 0u, 0u, 0u, 0u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    for (const auto& s : sites)
        for (size_t i = 0; i < s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2D-3 default keeps vanilla bytes for ") + s.label).c_str());
    checkRel(allocBase, 0x44F124u, 0x7300u, true, "0x44F124 retains shared PersonExperience hook when DynamicAddProficiency OFF");
    check(memory[allocBase + 0x7300u] == 0xEBu && memory[allocBase + 0x7301u] == 0x30u,
          "DynamicAddProficiency gate skips scaling (EB 30) when OFF");
    check(memory[allocBase + 0xB3C0u + 0x25u] == 0xEBu && memory[allocBase + 0xB3C0u + 0x26u] == 0x02u,
          "codeSoldierCommandKillerPe2[0x25..0x26] == {0xEB, 0x02} when SoldierSubKiller OFF");
    check(memory[allocBase + 0xB3C0u + 0x60u] == 0xC8u,
          "codeSoldierCommandKillerPe2[0x60] == 0xC8 when SoldierCommandKiller OFF");
    check(memory[allocBase + 0xB500u + 0x0Au] == 0u, "codeTrainBasicAbilityPe2[0x0A] == 0 when BasicAbilityCoef=0");
    // 2. Enable all 6 parameters
    setParams(1u, 1u, 5u, 1u, 1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    checkRel(allocBase, 0x507C57u, 0xB430u, false, "UpdateKillerDamage hooked when SoldierCommand/SubKiller ON");
    checkRel(allocBase, 0x44F124u, 0x7300u, true,  "0x44F124 keeps shared PersonExperience hook when DynamicAddProficiency ON");
    check(memory[allocBase + 0x7300u] == 0x90u && memory[allocBase + 0x7301u] == 0x90u,
          "DynamicAddProficiency gate enables scaling (90 90) when ON");
    checkRel(allocBase, 0x453369u, 0xB4A0u, true,  "DynamicAddAbility hooked ON");
    checkRel(allocBase, 0x40C1EAu, 0xB500u, false, "BasicAbilityCoef hooked ON");
    checkRel(allocBase, 0x462686u, 0xB530u, true,  "ChangeTroopCommand unit hooked ON");
    checkRel(allocBase, 0x465D57u, 0xB530u, true,  "ChangeTroopCommand siege hooked ON");
    checkRel(allocBase, 0x468135u, 0xB550u, true,  "ChangeTroopCommand base hooked ON");
    checkRel(allocBase, 0x4F2867u, 0xB570u, true,  "ChangeTroopCommand preview hooked ON");
    check(memory[allocBase + 0xB3C0u + 0x25u] == 0xF7u && memory[allocBase + 0xB3C0u + 0x26u] == 0xF1u,
          "codeSoldierCommandKillerPe2[0x25..0x26] == {0xF7, 0xF1} when SoldierSubKiller ON");
    check(memory[allocBase + 0xB3C0u + 0x60u] == 0xC6u,
          "codeSoldierCommandKillerPe2[0x60] == 0xC6 when SoldierCommandKiller ON");
    check(memory[allocBase + 0xB500u + 0x0Au] == 15u, "codeTrainBasicAbilityPe2[0x0A] == 15 when BasicAbilityCoef=5");
    // 3. Toggle all 6 back to defaults (0)
    setParams(0u, 0u, 0u, 0u, 0u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    for (const auto& s : sites)
        for (size_t i = 0; i < s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2D-3 toggle default restores vanilla bytes for ") + s.label).c_str());
    check(memory[allocBase + 0x7300u] == 0xEBu && memory[allocBase + 0x7301u] == 0x30u,
          "DynamicAddProficiency gate returns to skip (EB 30) when toggled OFF");
    // 4. Re-enable all 6, call runtime.undo(), verify all sites restored and allocation released
    setParams(1u, 1u, 5u, 1u, 1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo() && !allocated, "Phase 2D-3 undo succeeds and releases allocation");
    for (const auto& s : sites)
        for (size_t i = 0; i < s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2D-3 undo restores vanilla bytes for ") + s.label).c_str());
    for (size_t i = 0; i < sizeof(origAddProf); ++i)
        check(memory[0x44F124u + static_cast<DWORD>(i)] == origAddProf[i],
              "Phase 2D-3 undo restores 0x44F124");
    std::puts("Focused Phase 2D-3 growth/basic-ability/troop-command checks passed; fake backend only.");
}
void notificationAndAutoProcessTest() {
    struct Site {
        DWORD address;
        std::vector<BYTE> orig;
        const char* label;
    };
    const std::vector<Site> sites = {
        {0x56E931u, {0x8Bu, 0xF1u, 0x8Bu, 0x46u, 0x2Cu}, "ChangeInterface"},
        {0x519FE1u, {0xE8u, 0xDAu, 0x49u, 0xF4u, 0xFFu}, "UpdateEnd1"},
        {0x56D65Eu, {0xE8u, 0x5Du, 0x13u, 0xEFu, 0xFFu}, "UpdateEnd2"},
        {0x51814Cu, {0xE8u, 0x1Fu, 0x74u, 0xF5u, 0xFFu}, "PlayerAutoProcess"},
        {0x4C571Eu, {0xE8u, 0x0Du, 0xA9u, 0xF7u, 0xFFu}, "AutoProcessTask"},
        {0x50CF34u, {0x55u, 0x50u},                      "NotDisplaySlash"},
    };
    resetBackend();
    Runtime2026 runtime(api()); version(runtime);
    const HWND endpoint = reinterpret_cast<HWND>(0x12345678);
    runtime.setCallbackWindow(endpoint);
    for (const auto& s : sites)
        for (size_t i = 0; i < s.orig.size(); ++i)
            memory[s.address + static_cast<DWORD>(i)] = s.orig[i];
    auto setParams = [&](DWORD autoProc, DWORD skipSlash) {
        RuntimeTestAccess2026 access{runtime};
        access.field<DWORD>(san9::injection2026::PlayerAutoProcessEnabled) = autoProc;
        access.field<DWORD>(san9::injection2026::NotDisplaySlashEnabled) = skipSlash;
    };
    auto checkRel = [&](DWORD allocBase, DWORD addr, DWORD caveOff, const char* lbl) {
        const DWORD rel = (allocBase + caveOff) - (addr + 5u);
        check(memory[addr] == 0xE8u && load(addr + 1u, 4) == rel, lbl);
    };
    // 1. Default / OFF state
    setParams(0u, 0u);
    initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    check(load(allocBase + 0xB5A0u) == 0x12345678u &&
          load(allocBase + 0xB5A4u) == 0xC001u &&
          load(allocBase + 0xB5A8u) == 0xC3C3C3C3u,
          "installNotificationBridge writes OwnerWindow/MessageId/CallbackReturnStub at allocBase + 0xB5A0");
    check(load(allocBase + 0xB5B0u + 0x01u) == allocBase + 0xB5A0u &&
          load(allocBase + 0xB5D0u + 0x08u) == allocBase + 0xB5B0u &&
          load(allocBase + 0xB5F0u + 0x13u) == allocBase + 0xB5B0u,
          "Notification bridge cave fixups");
    checkRel(allocBase, 0x56E931u, 0xB5D0u, "ChangeInterface hooked to PE2 cave");
    checkRel(allocBase, 0x519FE1u, 0xB5F0u, "UpdateEnd1 hooked to PE2 cave");
    checkRel(allocBase, 0x56D65Eu, 0xB5F0u, "UpdateEnd2 hooked to PE2 cave");
    for (DWORD pe1Addr = 0x43F7A7u; pe1Addr <= 0x43F86Du; ++pe1Addr)
        check(memory.find(pe1Addr) == memory.end(), "PE1 notification range 0x43F7A7..0x43F86D untouched");
    for (DWORD pe1Addr = 0x60E7E4u; pe1Addr < 0x60E7F0u; ++pe1Addr)
        check(memory.find(pe1Addr) == memory.end(), "PE1 notification data 0x60E7E4 untouched");
    for (size_t idx = 3; idx < sites.size(); ++idx)
        for (size_t i = 0; i < sites[idx].orig.size(); ++i)
            check(memory[sites[idx].address + static_cast<DWORD>(i)] == sites[idx].orig[i],
                  (std::string("Phase 2E default OFF keeps vanilla bytes for ") + sites[idx].label).c_str());
    // 2. Enable PlayerAutoProcessEnabled & NotDisplaySlashEnabled
    setParams(1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    checkRel(allocBase, 0x51814Cu, 0xB620u, "PlayerAutoProcess hooked ON");
    checkRel(allocBase, 0x4C571Eu, 0xB660u, "AutoProcessTask hooked ON");
    check(memory[0x50CF34u] == 0xEBu && memory[0x50CF35u] == 0x0Au, "NotDisplaySlash patched ON (EB 0A)");
    // 3. Toggle both back OFF
    setParams(0u, 0u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    for (size_t idx = 3; idx < sites.size(); ++idx)
        for (size_t i = 0; i < sites[idx].orig.size(); ++i)
            check(memory[sites[idx].address + static_cast<DWORD>(i)] == sites[idx].orig[i],
                  (std::string("Phase 2E toggle OFF restores vanilla bytes for ") + sites[idx].label).c_str());
    // 4. Re-enable both, call runtime.undo(), verify ALL 6 sites restored and allocation released
    setParams(1u, 1u);
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(runtime.undo() && !allocated, "Phase 2E undo succeeds and releases allocation");
    for (const auto& s : sites)
        for (size_t i = 0; i < s.orig.size(); ++i)
            check(memory[s.address + static_cast<DWORD>(i)] == s.orig[i],
                  (std::string("Phase 2E undo restores vanilla bytes for ") + s.label).c_str());
    std::puts("Focused Phase 2E notification-bridge & auto-process/duel-skip checks passed; fake backend only.");
}
void computerWorkTimingTest() {
    constexpr DWORD reward=0x667490, attack=0x667460;
    for (bool improve : {false,true}) for (bool skip : {false,true}) {
        resetBackend();
        Runtime2026 runtime(api()); version(runtime);
        memory[reward]=90; memory[reward+1]=30; memory[reward+2]=1;
        memory[attack]=120; memory[attack+1]=0; memory[attack+2]=255;
        memory[0x6675F8]=120; // Work code 60 has its own independent delay.
        if (improve || skip) runtime.setComputerWorkTiming({improve,skip});
        initialModify(runtime);
        check(load(reward,2)==(improve?60u:0x1E5Au) && load(attack,1)==(skip?0u:120u),
              "computer timing defaults and all startup combinations apply");
        for (auto next : {ComputerWorkTiming2026{!improve,!skip}, {improve,skip}}) {
            runtime.setComputerWorkTiming(next);
            runtime.modify(ModifyReason2026::ParametersConfirmed);
            check(load(reward,2)==(next.improveRewards?60u:0x1E5Au) &&
                  load(attack,1)==(next.skipAttackStartDelay?0u:120u),
                  "computer timing options switch independently on live confirmation");
            check(load(reward+2,1)==1 && load(attack+1,2)==0xFF00 && load(0x6675F8,1)==120,
                  "timing changes preserve permissions, budgets and other work delays");
        }
        check(runtime.undo() && load(reward,2)==0x1E5A && load(attack,1)==120,
              "undo restores both original timing entries");
        version(runtime); initialModify(runtime);
        check(load(reward,2)==(improve?60u:0x1E5Au) && load(attack,1)==(skip?0u:120u),
              "reconnection retains both timing choices");
        check(runtime.undo(),"timing reconnection cleanup succeeds");
    }
    resetBackend();
    Runtime2026 runtime(api()); version(runtime); initialModify(runtime);
    runtime.setComputerWorkTiming({true,true});
    std::function<void()> failAfterReward;
    failAfterReward=[&] {
        if (load(reward,2)==60u) {
            fault=Fault::Write; faultAt=calls[static_cast<size_t>(Fault::Write)]+1;
        } else writeCallback=failAfterReward;
    };
    writeCallback=failAfterReward;
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(fired && runtime.session().result==OperationResult2026::RolledBack &&
          load(reward,2)==0x1E5Au && load(attack,1)==120u,
          "failure between timing writes rolls both choices back to committed state");
    fault=Fault::None;
    runtime.modify(ModifyReason2026::ParametersConfirmed);
    check(load(reward,2)==60u && load(attack,1)==0u,"timing confirmation succeeds after rollback");
    check(runtime.undo(),"timing failure cleanup succeeds");
    resetBackend();
    std::puts("Computer work timing startup, live changes, isolation, rollback and reconnection passed.");
}
void coreBoundaryTest() {
    resetBackend();
    auto owned = std::make_unique<Runtime2026>(api());
    auto& runtime = *owned;
    check(runtime.status().kind == RuntimeStatusKind2026::None, "core starts without presentation state");
    check(!runtime.handleGameMessage(0, 1, 1), "unregistered/offline message ignored");
    const ConfigurationState2026 input{true, true, true, true, true, true};
    runtime.setConfigurationState(input);
    auto state = runtime.configurationState();
    check(state.cityAutomatic && state.cityPending && state.skillLoaded && state.skillPending
        && state.formationLoaded && state.formationPending, "typed configuration flags round-trip");
    runtime.setConfigurationState({});
    const HWND endpoint = reinterpret_cast<HWND>(0x12345678);
    runtime.setCallbackWindow(endpoint);
    check(!runtime.isGameMessage(0xC001), "registered message requires an active session");
    present = false;
    runtime.modify(ModifyReason2026::TimerTick);
    check(runtime.status().kind == RuntimeStatusKind2026::WaitingForGame, "missing game reported without a UI control");
    present = true;
    version(runtime); initialModify(runtime);
    const DWORD allocBase = RuntimeTestAccess2026{runtime}.field<DWORD>(san9::layout2026::AllocationBase);
    check(load(allocBase + 0xB5A0u) == 0x12345678u && load(allocBase + 0xB5A4u) == 0xC001u
        && load(allocBase + 0xB5A8u) == 0xC3C3C3C3u, "callback endpoint retains the recovered three-DWORD ABI");
    check(runtime.status().kind == RuntimeStatusKind2026::Connected && runtime.status().errorCount == 0,
        "connection status is structured");
    check(runtime.isGameMessage(0xC001) && !runtime.isGameMessage(0), "only the registered game message accepted");
    auto before = calls;
    check(!runtime.handleGameMessage(0xC002, 1, 1) && calls == before, "unrelated message performs no process operations");
    runtime.handleGameMessage(0xC001, 1, 0);
    check(calls == before, "empty game notification ignored");
    runtime.handleGameMessage(0xC001, 2, 1020);
    runtime.handleGameMessage(0xC001, 1, 1);
    runtime.handleGameMessage(0xC001, 2, 1003);
    runtime.handleGameMessage(0xC001, 2, 0);
    check(calls == before, "cancelled dialog sequence performs no modification");
    runtime.setConfigurationState({true, false, false, false, false, false});
    runtime.handleGameMessage(0xC001, 2, 1020);
    runtime.handleGameMessage(0xC001, 2, 0);
    check(writes > before[static_cast<size_t>(Fault::Write)] && runtime.session().result == OperationResult2026::Committed,
        "completed dialog dispatches its configuration transaction");
    before = calls;
    runtime.handleGameMessage(0xC001, 1, 1);
    check(calls[static_cast<size_t>(Fault::Write)] > before[static_cast<size_t>(Fault::Write)],
        "game notification dispatches its configuration transaction");
    const auto committed = memory;
    const auto committedProtections = protections;
    fault = Fault::Write; faultAt = calls[static_cast<size_t>(Fault::Write)] + 1;
    partialFailure = true; shortSuccess = false;
    runtime.handleGameMessage(0xC001, 1, 1);
    check(fired && runtime.session().result == OperationResult2026::RolledBack
        && runtime.status().kind == RuntimeStatusKind2026::ModificationRolledBack,
        "message-triggered failure returns rollback status without GUI code");
    check(protections == committedProtections && runtime.hasGameSession() && allocated
        && releases == 0 && closes == 0, "message rollback retains the committed session and protection state");
    for (const auto& pair : memory) {
        const auto found = committed.find(pair.first);
        check(pair.second == (found == committed.end() ? 0 : found->second), "message rollback restores committed bytes");
    }
    check(runtime.undo() && runtime.status().kind == RuntimeStatusKind2026::Restored,
        "headless caller can undo and observe completion");
    check(!runtime.isGameMessage(0xC001), "game messages ignored after undo");
    resetBackend();
    std::puts("Core typed state, callback ABI, message dispatch and headless status checks passed.");
}

void gameSnapshotsTest() {
    resetBackend();
    auto owned = std::make_unique<Runtime2026>(api()); auto& runtime=*owned;
    SkillSnapshot2026 skill; skill.names[0][0]='X';
    check(!runtime.readSkillSnapshot(skill) && skill.names[0][0]=='X', "offline snapshot leaves output untouched");
    version(runtime); initialModify(runtime); runtime.setConfigurationState({});
    const auto writeCount=writes;
    for(DWORD i=0;i<san9::SkillConfig::Count;++i) {
        const DWORD row=0x150DB10+i*0x8C; memory[row+0x64]=17;memory[row+0x7C]=6;
        store(row+0x58,1234);memory[row+0x10]='S';memory[row+0x11]='K';memory[row+0x12]=0;
    }
    const auto savedSkill=runtime.skillConfig().encode();
    check(runtime.readSkillSnapshot(skill) && !skill.invalidRow && skill.config.entries.back().power==17
        && skill.config.entries.back().interval==6 && skill.config.entries.back().proficiency==1234
        && std::strcmp(skill.names[0].data(),"SK")==0, "skill snapshot decodes fields and names");
    check(runtime.skillConfig().encode()==savedSkill, "snapshot import remains an editor draft");
    memory[0x150DB10+38*0x8C+0x64]=255;
    check(runtime.readSkillSnapshot(skill) && skill.invalidRow==38 && skill.config.encode()==savedSkill,
        "invalid final skill row discards all preceding imported rows");
    runtime.setConfigurationState({false,false,true,false,false,false});
    check(runtime.readSkillSnapshot(skill) && !skill.invalidRow && skill.config.encode()==savedSkill,
        "file-loaded skill settings suppress game import");
    runtime.setConfigurationState({});
    san9::FormationConfig savedFormation;for(auto& row:savedFormation.entries)row.range=4;runtime.setFormationConfig(savedFormation);
    for(DWORD i=0;i<san9::FormationConfig::Count;++i){const DWORD row=0x1510BB0+i*0x88;
        for(DWORD offset:{0x60u,0x64u,0x68u,0x6Cu,0x5Cu})memory[row+offset]=12;
        memory[row+0x70]=2;memory[row+0x74]=3;store(row+0x78,500);memory[row+0x10]='F';memory[row+0x11]=0;}
    FormationSnapshot2026 formation;
    check(runtime.readFormationSnapshot(formation)&&!formation.invalidRow&&formation.config.entries.back().troop==12
        &&formation.config.entries.back().expense==500&&formation.config.entries.back().range==4,"formation snapshot retains companion range");
    memory[0x1510BB0+26*0x88+0x60]=61;
    check(runtime.readFormationSnapshot(formation)&&formation.invalidRow==26&&formation.config.encode()==savedFormation.encode(),"formation import rejects entire invalid draft");
    runtime.setConfigurationState({false,false,false,false,false,true});
    check(runtime.readFormationSnapshot(formation)&&!formation.invalidRow&&formation.config.encode()==savedFormation.encode(),"pending formation settings suppress import");
    runtime.setConfigurationState({});
    for(DWORD i=0;i<san9::CityConfig::Count;++i){const DWORD row=0x125DB98+i*0x1F0;store(row+0x1C8,700);store(row+0x1D4,900);store(row+0x1D8,1100);memory[row+0x20]='C';memory[row+0x21]=0;}
    const auto savedCity=runtime.cityConfig(); CitySnapshot2026 city;
    check(runtime.readCitySnapshot(city)&&!city.invalidRow&&city.config.limits.back().income==9
        &&city.config.limits.back().harvest==11&&city.config.relations==savedCity.relations,"city snapshot imports only editable game fields");
    store(0x125DB98+49*0x1F0+0x1D4,999999);
    check(runtime.readCitySnapshot(city)&&city.invalidRow==49&&city.config.encodeLimits()==savedCity.encodeLimits(),"city import is atomic");
    for(auto flags:{ConfigurationState2026{true,false,false,false,false,false},ConfigurationState2026{false,true,false,false,false,false}}){runtime.setConfigurationState(flags);check(runtime.readCitySnapshot(city)&&!city.invalidRow&&city.config.encodeLimits()==savedCity.encodeLimits(),"automatic or pending city settings suppress import");}
    san9::PersonSnapshot persons;
    const DWORD personBase=0x1268F20;
    memory[personBase+0x10]='A';memory[personBase+0x11]='B';memory[personBase+0x12]=0;
    memory[personBase+0x15]='C';memory[personBase+0x16]='D';memory[personBase+0x17]=0;
    memory[personBase+0x84]=255;memory[personBase+0x64]=98;
    check(runtime.readPersonSnapshot(persons)&&persons.size()==800&&std::strcmp(persons.at(0).name.data(),"ABCD")==0
        &&persons.at(0).status==10&&persons.at(0).abilities[0]==98,"person bulk snapshot uses bounded model decoding");
    const DWORD forceBase=0x1263C78;
    for(DWORD i=0;i<50*0xD4;++i)memory[forceBase+i]=0;
    auto setForce=[&](unsigned index,BYTE flag,DWORD owner,DWORD leader){const DWORD row=forceBase+index*0xD4;memory[row+0x34]=flag;store(row+0xB8,owner);store(row+0xBC,leader);};
    setForce(0,1,forceBase,personBase);setForce(1,4,forceBase+0xD4,personBase);
    setForce(2,0,forceBase+2*0xD4,personBase+0x128);setForce(3,0,forceBase,personBase);
    setForce(4,0,forceBase+4*0xD4,0);memory[personBase+0x128+0x10]='E';memory[personBase+0x128+0x11]=0;
    std::vector<std::pair<DWORD,SIZE_T>> requests; recordedReads=&requests;
    std::vector<PlayerForce2026> forces;
    check(runtime.readPlayerForces(forces)&&forces.size()==2&&forces[0].index==0&&forces[0].player
        &&forces[1].index==2&&!forces[1].player&&std::strcmp(forces[0].leaderName.data(),"ABCD")==0,"force snapshot filters barbarians, subordinate and leaderless forces");
    recordedReads=nullptr;
    const std::vector<std::pair<DWORD,SIZE_T>> expected{{forceBase,50*0xD4},{personBase,0x128},{personBase+0x128,0x128}};
    check(requests==expected,"force snapshot preserves original bulk/leader read order and widths");
    fault=Fault::Read;faultAt=calls[static_cast<size_t>(Fault::Read)]+3;partialFailure=true;
    check(!runtime.readPlayerForces(forces)&&fired&&forces.size()==2&&forces[0].index==0,"partial force read never publishes an incomplete list");
    check(writes==writeCount,"all game snapshots perform no remote writes");
    fault=Fault::None;fired=false;processAlive=false;allocated=false;
    check(!runtime.readSkillSnapshot(skill)&&runtime.session().result==OperationResult2026::ProcessExited
        &&runtime.session().journal.entries().empty(),"snapshot reads retire exited sessions through the common lifecycle");
    check(runtime.undo(),"snapshot exit cleanup remains idempotent");resetBackend();
    std::puts("Typed game snapshots, import flags, atomic invalid rows, force read order and exit checks passed.");
}

void controllerTest(const std::filesystem::path &configurationDirectory) {
    using app::ConfigurationSource;
    resetBackend();
    app::Controller controller(api());
    auto& runtime = app::ControllerTestAccess::runtime(controller);
    auto skills = controller.configuration().skills;
    skills.entries[0].power = 91;
    check(controller.configuration().skills.entries[0].power != 91, "editing a value draft does not submit it");
    check(controller.commitSkills(skills), "disconnected skill confirmation accepted");
    auto invalid = skills; invalid.entries[0].power = 101;
    check(!controller.commitSkills(invalid) && controller.configuration().skills.entries[0].power == 91,
          "invalid confirmation leaves desired state unchanged");
    present = false;
    controller.poll();
    check(writes == 0 && controller.configuration().skills.entries[0].power == 91,
          "waiting for a game preserves confirmed child configuration");
    present = true; version(runtime);
    for (int i=0; i<6; ++i) controller.poll();
    check(controller.hasGameSession() && load(0x150DB10+0x64)==91, "initial connection applies disconnected edits");
    check(!controller.state().runtimeConfiguration.skillPending, "core owns consumption of pending state");
    auto effective = runtime.skillConfig(); effective.entries[0].power = 70;
    runtime.setSkillConfig(effective);
    memory[0x150DB10+0x64] = 255;
    SkillSnapshot2026 snapshot;
    const auto snapshotWrites = writes;
    check(controller.skillSnapshot(snapshot) && snapshot.invalidRow == 0 && snapshot.config.entries[0].power == 70,
          "invalid game import falls back to the effective core configuration");
    check(controller.configuration().skills.entries[0].power == 91 && runtime.skillConfig().entries[0].power == 70 &&
          writes == snapshotWrites, "snapshot neither stages desired values nor overwrites them");
    const auto desiredCitySoldiers = controller.configuration().cities.limits[0].soldiers;
    auto effectiveCity = runtime.cityConfig(); effectiveCity.limits[0].soldiers = 17;
    runtime.setCityConfig(effectiveCity);
    CitySnapshot2026 citySnapshot;
    check(controller.citySnapshot(citySnapshot) && citySnapshot.invalidRow && citySnapshot.config.limits[0].soldiers==17 &&
          controller.configuration().cities.limits[0].soldiers==desiredCitySoldiers,
          "derived default fallback is a snapshot view, not a replacement for desired city input");
    check(controller.undo() && controller.state().inputsQueued && controller.configuration().skills.entries[0].power == 91,
          "undo retains desired inputs and rearms the next session");
    version(runtime);
    for (int i=0; i<6; ++i) controller.poll();
    check(controller.hasGameSession() && load(0x150DB10+0x64)==91, "reconnect restores the confirmed input, not derived state");
    auto retriedParameters = controller.configuration().parameters; retriedParameters.set(1164,1);
    check(controller.commitParameters(retriedParameters,true,{}), "parameter confirmation before recoverable failure");
    fault=Fault::Write; faultAt=calls[static_cast<size_t>(Fault::Write)]+3; partialFailure=true;
    controller.applyConfirmedConfiguration();
    check(controller.state().result==OperationResult2026::RolledBack && controller.state().confirmationPending &&
          controller.configuration().parameters.get(1164)==1, "successful rollback does not acknowledge unapplied parameters");
    controller.poll();
    check(!controller.state().confirmationPending && load(4758309,2)==59792,
          "next poll retries a failed parameter confirmation instead of reporting idle success");
    auto inFlight = controller.configuration().parameters; inFlight.set(1164,0);
    check(controller.commitParameters(inFlight,true,{}), "submit first in-flight parameter revision");
    writeCallback = [&] {
        check(controller.state().phase==SessionPhase2026::Applying, "confirmation callback runs during application");
        inFlight.set(1164,1);
        check(controller.commitParameters(inFlight,true,{}), "new revision accepted during Applying");
    };
    controller.applyConfirmedConfiguration();
    check(controller.state().inputsQueued && controller.state().confirmationPending && load(4758309,2)==33807,
          "committing the older operation cannot acknowledge the newer queued confirmation");
    controller.poll();
    check(!controller.state().inputsQueued && !controller.state().confirmationPending && load(4758309,2)==59792,
          "next poll stages and applies the in-flight confirmation");
    check(controller.undo(), "close first controller scenario");

    resetBackend();
    app::Controller recovery(api());
    auto& core = app::ControllerTestAccess::runtime(recovery);
    check(recovery.load(configurationDirectory, true, true,{}).empty(), "controller loads all configuration fixtures");
    check(recovery.configuration().sources.skills == ConfigurationSource::File, "file origin is explicit");
    version(core);
    for (int i=0; i<6; ++i) recovery.poll();
    check(recovery.hasGameSession() && !recovery.state().confirmationPending, "successful connection acknowledges parameters");
    auto parameters = recovery.configuration().parameters; parameters.set(1164,1);
    check(recovery.commitParameters(parameters,true,{}), "first parameter confirmation");
    fault=Fault::Write; faultAt=calls[static_cast<size_t>(Fault::Write)]+15;
    partialFailure=true; blockRecovery=true;
    recovery.applyConfirmedConfiguration();
    check(fired && recovery.state().phase==SessionPhase2026::RecoveryRequired && recovery.state().confirmationPending,
          "failed live application remains pending until recovery and commit");
    const auto retainedSkill = core.skillConfig().encode();
    const auto retainedPerson = core.personConfig().encodeLevels();
    const auto retainedCity = core.cityConfig().encodeLimits();
    const auto retainedFormation = core.formationConfig().encode();
    const auto pendingChanges = core.session().journal.entries().size();
    parameters.set(1164,0);
    auto latestSkills = recovery.configuration().skills; latestSkills.entries[0].power = 77;
    auto latestPersons = recovery.configuration().persons; latestPersons.levels[0] = 1;
    auto latestCities = recovery.configuration().cities; latestCities.limits[0].income = 11;
    auto latestFormations = recovery.configuration().formations; latestFormations.entries[0].range = 4;
    check(recovery.commitParameters(parameters,false,{false,true}) && recovery.commitSkills(latestSkills) &&
          recovery.commitPersons(latestPersons) && recovery.commitCities(latestCities,true) &&
          recovery.commitFormations(latestFormations), "all five configuration groups can queue during recovery");
    check(core.skillConfig().encode()==retainedSkill && core.personConfig().encodeLevels()==retainedPerson &&
          core.cityConfig().encodeLimits()==retainedCity && core.formationConfig().encode()==retainedFormation &&
          core.session().journal.entries().size()==pendingChanges && recovery.state().inputsQueued,
          "queued edits cannot touch the failed host projection or journal");
    const auto priorWrites = writes;
    recovery.poll();
    check(!recovery.skillSnapshot(snapshot) && writes==priorWrites && recovery.configuration().skills.entries[0].power==77,
          "blocked polling and snapshot reads retain newer confirmations without writes");
    check(!recovery.undo() && recovery.configuration().persons.levels[0]==1,
          "failed close retains both recovery and latest desired inputs");
    blockRecovery=false; fault=Fault::None;
    check(recovery.retryRecovery() && !recovery.state().inputsQueued && core.skillConfig().entries[0].power==77,
          "successful recovery stages queued changes only after rollback");
    check(recovery.configuration().sources.skills==ConfigurationSource::ConfirmedFile &&
          recovery.state().runtimeConfiguration.skillLoaded && recovery.state().runtimeConfiguration.skillPending,
          "confirming file-backed edits retains continuous policy and schedules application");
    check(core.cityConfig().limits[0].income==11 && core.formationConfig().entries[0].range==4 &&
          recovery.state().runtimeConfiguration.cityPending && recovery.state().runtimeConfiguration.formationPending,
          "recovery stages latest city and formation confirmations with pending state");
    recovery.poll();
    check(recovery.hasGameSession() && !recovery.state().confirmationPending && load(4758309,2)==33807 &&
          load(0x4BFF68,1)==0x85 && load(0x150DB10+0x64)==77 &&
          load(0x667490,2)==0x1E5A && load(0x667460,1)==0,
          "post-recovery retry commits the newest parameters, extension and skill values");
    const auto rangeAddress = RuntimeTestAccess2026{core}.field<DWORD>(san9::injection2026::FormationAttackRangeAddress);
    check(load(0x125DB98+0x1D4)==1100 && load(rangeAddress,1)==4 &&
          !recovery.state().runtimeConfiguration.cityPending && !recovery.state().runtimeConfiguration.formationPending,
          "successful retry applies city and formation changes and consumes their pending state");
    const auto message = runtime.isGameMessage(0xC001); // Earlier closed session must not leak its callback.
    check(!message && recovery.gameMessage(0xC001,1,1), "game messages route only through the active controller");
    check(recovery.configuration().persons.levels[0]==1 && recovery.configuration().skills.entries[0].power==77,
          "game notification cannot replace desired input with effective state");
    const auto epoch = core.configurationEpoch();
    processAlive=false; allocated=false;
    check(!recovery.skillSnapshot(snapshot) && core.configurationEpoch()!=epoch && recovery.state().inputsQueued,
          "read-triggered process exit queues desired state for reconnection");
    check(recovery.configuration().skills.entries[0].power==77 && recovery.configuration().persons.levels[0]==1,
          "exit cleanup retains confirmations from the recovery interval");
    processAlive=true; ++processCreated; version(core);
    for (int i=0; i<6; ++i) recovery.poll();
    check(recovery.hasGameSession() && load(0x150DB10+0x64)==77 && load(0x4BFF68,1)==0x85 &&
          recovery.configuration().sources.skills==ConfigurationSource::ConfirmedFile &&
          load(0x667490,2)==0x1E5A && load(0x667460,1)==0,
          "new process receives the newest inputs with their original application policy");
    const auto reconnectedRange = RuntimeTestAccess2026{core}.field<DWORD>(san9::injection2026::FormationAttackRangeAddress);
    check(load(0x125DB98+0x1D4)==1100 && load(reconnectedRange,1)==4,
          "new process reapplies queued city and formation confirmations");
    const auto sources = recovery.configuration().sources.skills;
    check(recovery.load(configurationDirectory / "absent", true, false,{}).size()==5 &&
          recovery.configuration().sources.skills==sources && recovery.configuration().skills.entries[0].power==77,
          "failed reload preserves configuration and source policy");
    check(recovery.undo(), "final controller session restores successfully");
    resetBackend();
    std::puts("Controller drafts, typed confirmations, snapshots, recovery queues, file policies and reconnection passed.");
}

void presentationSpeedRuntimeTest() {
    auto seed=[] {
        store(0x60F4D0,0x70001000);
        for (const auto& hook:presentation2026::hooks())
            for (size_t i=0;i<hook.original.size();++i) memory[hook.site+DWORD(i)]=hook.original[i];
    };
    auto connected=[&](Runtime2026& runtime) { version(runtime); initialModify(runtime); seed(); };
    auto clean=[] { check(barrierSuspended==0,"all acquired suspension counts are released"); };
    resetBackend();
    {
        auto owner=std::make_unique<Runtime2026>(api()); auto& runtime=*owner; connected(runtime);
        const auto before=memory;
        runtime.setPresentationSpeed(2); runtime.modify(ModifyReason2026::PresentationSpeed);
        check(RuntimeTestAccess2026{runtime}.appliedPresentationSpeed()==2 && speedAllocated,"speed installation commits"); clean();
        for (const auto& hook:presentation2026::hooks()) {
            auto patch=presentation2026::redirect(hook,base+0x10000);
            for (size_t i=0;i<patch.size();++i) check(memory[hook.site+DWORD(i)]==patch[i],"all five owned detours installed");
        }
        const auto journalSize=runtime.session().journal.size();
        for (unsigned i=0;i<12;++i) {
            runtime.setPresentationSpeed(i%2?4:1); runtime.modify(ModifyReason2026::PresentationSpeed);
            check(RuntimeTestAccess2026{runtime}.appliedPresentationSpeed()==(i%2?4u:1u),"live switch commits requested multiplier"); clean();
        }
        check(runtime.session().journal.size()==journalSize,"switching does not grow journal history");
        const auto writeCount=writes, readCount=reads;
        runtime.modify(ModifyReason2026::TimerTick);
        check(writes==writeCount && reads==readCount && barrierSuspended==0,"idle speed polling performs no remote changes");
        check(runtime.undo() && !speedAllocated && !allocated,"undo frees both allocations"); clean();
        for (const auto& hook:presentation2026::hooks())
            for (size_t i=0;i<hook.original.size();++i) check(memory[hook.site+DWORD(i)]==before.at(hook.site+DWORD(i)),"undo restores original instruction bytes");
        check(load(0x60F4D0)==0x70001000,"clock import was never modified");
    }
    // Partial installation, partial writes, rollback failures and retry must keep executable memory owned.
    for (unsigned point=1;point<=6;++point) {
        resetBackend(); auto owner=std::make_unique<Runtime2026>(api()); auto& runtime=*owner; connected(runtime);
        fault=Fault::Write; faultAt=calls[static_cast<size_t>(Fault::Write)]+point;
        partialFailure=true; shortSuccess=false;
        runtime.setPresentationSpeed(2); runtime.modify(ModifyReason2026::PresentationSpeed);
        check(fired && runtime.session().result==OperationResult2026::RolledBack && !speedAllocated,
              "failed speed installation rolls back payload and every partial detour"); clean();
        check(RuntimeTestAccess2026{runtime}.appliedPresentationSpeed()==1,"failed installation preserves applied multiplier");
        fault=Fault::None;
        runtime.modify(ModifyReason2026::TimerTick);
        check(RuntimeTestAccess2026{runtime}.appliedPresentationSpeed()==2 && speedAllocated,"poll retries desired speed after rollback");
        check(runtime.undo(),"recovered speed installation restores"); clean();
    }
    for (auto kind:{BarrierFault::Snapshot,BarrierFault::Open,BarrierFault::Suspend,BarrierFault::Context}) {
        resetBackend(); auto owner=std::make_unique<Runtime2026>(api()); auto& runtime=*owner; connected(runtime);
        barrierFault=kind;
        runtime.setPresentationSpeed(2); runtime.modify(ModifyReason2026::PresentationSpeed);
        check(RuntimeTestAccess2026{runtime}.appliedPresentationSpeed()==1 && !speedAllocated,"failed thread barrier prevents speed writes"); clean();
        barrierFault=BarrierFault::None;
        runtime.modify(ModifyReason2026::TimerTick);
        check(RuntimeTestAccess2026{runtime}.appliedPresentationSpeed()==2,"barrier failure retries");
        check(runtime.undo(),"barrier retry closes"); clean();
    }
    resetBackend();
    {
        auto owner=std::make_unique<Runtime2026>(api()); auto& runtime=*owner; connected(runtime);
        barrierEip=presentation2026::hooks()[0].site+1;
        runtime.setPresentationSpeed(2); runtime.modify(ModifyReason2026::PresentationSpeed);
        check(runtime.status().failure.operation==RuntimeOperation2026::SpeedBusy && !speedAllocated,
              "instruction boundary conflict prevents install"); clean();
        barrierEip=0;
        runtime.modify(ModifyReason2026::TimerTick);
        barrierEip=base+0x10040;
        check(!runtime.undo() && speedAllocated,"active payload prevents release during undo"); clean();
        barrierEip=0;
        check(runtime.undo() && !speedAllocated,"busy undo retries safely"); clean();
    }
    resetBackend();
    {
        auto owner=std::make_unique<Runtime2026>(api()); auto& runtime=*owner; connected(runtime);
        runtime.setPresentationSpeed(2); runtime.modify(ModifyReason2026::PresentationSpeed);
        runtime.setPresentationSpeed(4);
        barrierFault=BarrierFault::Resume;
        runtime.modify(ModifyReason2026::PresentationSpeed);
        check(runtime.session().phase==SessionPhase2026::RecoveryRequired && barrierSuspended==1,
              "resume failure preserves suspended thread ownership and blocks operations");
        check(!runtime.retryRollback(),"persistent resume failure cannot discard recovery");
        barrierFault=BarrierFault::None;
        check(runtime.retryRollback() && RuntimeTestAccess2026{runtime}.appliedPresentationSpeed()==2,"resume retry rolls back incomplete live switch"); clean();
        check(runtime.undo(),"resume failure ultimately restores"); clean();
    }
    resetBackend();
    {
        auto owner=std::make_unique<Runtime2026>(api()); auto& runtime=*owner; connected(runtime);
        store(0x60F4D0,0x71001000);
        runtime.setPresentationSpeed(2); runtime.modify(ModifyReason2026::PresentationSpeed);
        check(!speedAllocated && runtime.status().failure.operation==RuntimeOperation2026::ValidateSpeed,
              "toolkit or other external clock hook is rejected");
        store(0x60F4D0,0x70001000);
        memory[presentation2026::hooks()[0].site]=0xE9;
        runtime.modify(ModifyReason2026::TimerTick);
        check(!speedAllocated && runtime.status().failure.operation==RuntimeOperation2026::ValidateSpeed,
              "foreign instruction detour is rejected");
        check(runtime.undo(),"foreign entry rejection leaves ordinary session recoverable"); clean();
    }
    resetBackend();
    presentationSpeedMachineCodeTest();
    std::puts("Presentation session: installation, live switching, rollback, thread barriers, foreign ownership and undo passed.");
}

void configFilesTest();
int main(int argc, char** argv) {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    _set_invalid_parameter_handler([](const wchar_t* expression,const wchar_t* function,const wchar_t* file,unsigned line,uintptr_t) {
        std::fwprintf(stderr,L"CRT invalid parameter: %ls in %ls (%ls:%u)\n",expression?expression:L"?",function?function:L"?",file?file:L"?",line);
        std::exit(2);
    });
    try {
        // Record actual addresses, lengths and contents for before/after refactoring.
        // Native source pointers and filenames are deliberately absent.
        if(argc==4 && std::strcmp(argv[1],"--memory-trace")==0) {
            memoryTrace.open(argv[2],std::ios::binary|std::ios::trunc);
            if (!memoryTrace) throw std::runtime_error("cannot open memory trace");
            resetBackend();
            branchTest(false);branchTest(true);branchTest(false,true);branchTest(true,true);
            unsupportedVersionTest();siegeSelectionTest();
            const auto root=std::filesystem::absolute(argv[3]);
            personConfigTest((root/"San9PKHardPerson.txt").string().c_str());
            formationConfigTest((root/"San9PKHardArray.txt").string().c_str());
            skillConfigTest((root/"San9PKHardSkill.txt").string().c_str());
            cityConfigTest((root/"San9PKHardCity.txt").string().c_str());
            memoryTrace.close();
            return 0;
        }
        const std::pair<const char*,void(*)()> focused[] = {
            {"--presentation-speed",presentationSpeedRuntimeTest},
            {"--config-files",configFilesTest},
            {"--journal",journalTest},{"--diagnostics",diagnosticsTest},{"--app-paths",appPathsTest},{"--core-boundary",coreBoundaryTest},{"--game-snapshots",gameSnapshotsTest},
            {"--siege-selection",siegeSelectionTest},{"--soldier-cultivation",soldierCultivationTest},{"--war-fog-and-npc-merge",warFogAndNpcMergeTest},{"--war-fog-hooks",warFogHooksTest},{"--economy-draft-hooks",economyDraftHooksTest},{"--ai-core-hooks",aiCoreHooksTest},{"--ai-strategy-params",aiStrategyParamsTest},{"--ai-military-params",aiMilitaryParamsTest},{"--ai-allie-baram",aiAllieAndBaramTest},{"--ai-relay-defense",aiRelayAndDefenseTest},{"--combat-durability-captive",combatDurabilityCaptiveTest},{"--killer-system-params",killerSystemParamsTest},{"--growth-and-command",growthAndCommandParamsTest},{"--notification-and-auto-process",notificationAndAutoProcessTest},{"--barbarian-and-draft",barbarianAndDraftTest},{"--fixed-rule-patches",fixedRulePatchesTest},{"--multi-select-hooks",multiSelectHooksTest},{"--bug-fix-hooks",bugFixHooksTest},{"--state-bounds",stateBoundsTest},{"--image-bounds",imageBoundsTest},
            {"--computer-work-timing",computerWorkTimingTest},
            {"--game-text",gameTextTest},{"--person-snapshot",personSnapshotTest},
            {"--lifecycle",lifecycleTest}
        };
        const struct ConfigCheck {
            const char* option;
            const char* file;
            void(*run)(const char*);
        } configurations[] = {
            {"--person","San9PKHardPerson.txt",personConfigTest},
            {"--formation","San9PKHardArray.txt",formationConfigTest},
            {"--skill","San9PKHardSkill.txt",skillConfigTest},
            {"--city","San9PKHardCity.txt",cityConfigTest}
        };
        for(const auto& entry:focused)
            if(argc==2 && std::strcmp(argv[1],entry.first)==0) { entry.second();return 0; }
        for(const auto& entry:configurations)
            if(argc==3 && std::strcmp(argv[1],entry.option)==0) { entry.run(argv[2]);return 0; }
        if(argc==2 && std::strcmp(argv[1],"--dispatch")==0) {
            branchTest(false);branchTest(true);unsupportedVersionTest();dispatchTest();return 0;
        }
        if(argc==3 && std::strcmp(argv[1],"--controller")==0) { controllerTest(std::filesystem::absolute(argv[2])); return 0; }
        const bool all=argc==3 && std::strcmp(argv[1],"--all")==0;
        const bool quick=argc==3 && std::strcmp(argv[1],"--quick")==0;
        const bool configurationsRequested=all || quick;
        if(argc!=1 && !configurationsRequested) {
            std::fputs("Unknown arguments; use --all/--quick <configuration directory> or a supported focused check.\n",stderr);
            return 2;
        }
        const auto configRoot=configurationsRequested?std::filesystem::absolute(argv[2]):std::filesystem::path{};
        if(configurationsRequested) for(const auto& entry:configurations)
            if(!std::filesystem::is_regular_file(configRoot/entry.file))
                throw std::runtime_error("missing configuration fixture: "+(configRoot/entry.file).string());
        resetBackend();
        std::puts("Checking runtime relocation...");rebaseTest();
        std::puts("Checking runtime branches...");
        branchTest(false);branchTest(true);unsupportedVersionTest();
        branchTest(false,true);branchTest(true,true);dispatchTest();
        std::puts("Checking transaction failures...");
        recoveryTest();liveFailureTest();
        protectionRegionTest(false);protectionRegionTest(true);windowChangeTest();
        playerForceTest();
        for(auto kind:{Fault::Write,Fault::Flush,Fault::Protect,Fault::Release,Fault::Close}) undoFailureTest(kind);
        if (!quick) faultSweep();
        lifecycleTest();
        journalTest();
        diagnosticsTest();
        if(configurationsRequested) {
            presentationSpeedRuntimeTest();
            configFilesTest(); controllerTest(configRoot);
            coreBoundaryTest();gameSnapshotsTest();appPathsTest();stateBoundsTest();imageBoundsTest();gameTextTest();personSnapshotTest();siegeSelectionTest();soldierCultivationTest();warFogAndNpcMergeTest();warFogHooksTest();economyDraftHooksTest();aiCoreHooksTest();aiStrategyParamsTest();aiMilitaryParamsTest();aiAllieAndBaramTest();aiRelayAndDefenseTest();combatDurabilityCaptiveTest();killerSystemParamsTest();growthAndCommandParamsTest();notificationAndAutoProcessTest();barbarianAndDraftTest();fixedRulePatchesTest();multiSelectHooksTest();bugFixHooksTest();computerWorkTimingTest();
            for(const auto& entry:configurations) entry.run((configRoot/entry.file).string().c_str());
        }
    } catch(const std::exception& error) {
        std::fprintf(stderr,"runtime exception at write %zu: %s\n",writes,error.what());
        return 3;
    }
    std::puts("2026 offline runtime checks passed; no game process or GUI was accessed.");
}
