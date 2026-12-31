// The lifecycle driver supplies the signed fixture, sanitized environment and cwd.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdio>
#include <cwchar>
#include <filesystem>
#include <string>
#include <vector>

namespace {
constexpr DWORD kTimeout = 124;
constexpr DWORD kLauncherError = 125;

struct Failure {
  const char* operation;
  DWORD code;
  const char* stage = "";
};

void Check(BOOL ok, const char* operation) {
  if (!ok) throw Failure{operation, GetLastError()};
}

void Require(bool ok, const char* operation) {
  if (!ok) throw Failure{operation, 0};
}

struct Handle {
  explicit Handle(HANDLE handle = nullptr) : value(handle) {}
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  ~Handle() {
    if (value) CloseHandle(value);
  }
  HANDLE value;
};

std::vector<BYTE> TokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS kind) {
  DWORD size = 0;
  if (GetTokenInformation(token, kind, nullptr, 0, &size) ||
      GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
    throw Failure{"GetTokenInformation size", GetLastError()};
  }
  std::vector<BYTE> data(size);
  Check(GetTokenInformation(token, kind, data.data(), size, &size),
        "GetTokenInformation");
  return data;
}

DWORD Integrity(HANDLE token) {
  const auto data = TokenInfo(token, TokenIntegrityLevel);
  PSID sid = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(data.data())->Label.Sid;
  Require(IsValidSid(sid) && *GetSidSubAuthorityCount(sid) == 1,
          "invalid integrity SID");
  return *GetSidSubAuthority(sid, 0);
}

bool IsPrivilegedGroup(PSID sid) {
  return IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
         IsWellKnownSid(sid, WinBuiltinPowerUsersSid) ||
         IsWellKnownSid(sid, WinLocalAccountAndAdministratorSid);
}

void Restrict(HANDLE caller, Handle& restricted) {
  const auto data = TokenInfo(caller, TokenGroups);
  const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(data.data());
  std::vector<SID_AND_ATTRIBUTES> disable;
  for (DWORD i = 0; i < groups->GroupCount; ++i) {
    PSID sid = groups->Groups[i].Sid;
    if (IsPrivilegedGroup(sid)) disable.push_back({sid, 0});
  }
  Check(CreateRestrictedToken(caller, LUA_TOKEN | DISABLE_MAX_PRIVILEGE,
                              static_cast<DWORD>(disable.size()),
                              disable.empty() ? nullptr : disable.data(),
                              0, nullptr, 0, nullptr, &restricted.value),
        "CreateRestrictedToken");

  const DWORD integrity = Integrity(restricted.value);
  Require(Integrity(caller) >= SECURITY_MANDATORY_MEDIUM_RID &&
              integrity >= SECURITY_MANDATORY_MEDIUM_RID,
          "refusing to raise integrity");
  if (integrity == SECURITY_MANDATORY_MEDIUM_RID) return;
  struct {
    TOKEN_MANDATORY_LABEL label;
    DWORD sid[SECURITY_MAX_SID_SIZE / sizeof(DWORD)];
  } medium{};
  DWORD size = sizeof(medium.sid);
  Check(CreateWellKnownSid(WinMediumLabelSid, nullptr, medium.sid, &size),
        "create medium integrity SID");
  medium.label.Label = {medium.sid, SE_GROUP_INTEGRITY};
  Check(SetTokenInformation(restricted.value, TokenIntegrityLevel, &medium,
                            static_cast<DWORD>(sizeof(medium.label)) + size),
        "set medium integrity");
}

void Verify(HANDLE caller, HANDLE token, const char* stage) try {
  const auto original = TokenInfo(caller, TokenUser);
  const auto actual = TokenInfo(token, TokenUser);
  Require(EqualSid(reinterpret_cast<const TOKEN_USER*>(original.data())->User.Sid,
                   reinterpret_cast<const TOKEN_USER*>(actual.data())->User.Sid) != FALSE,
          "account changed");
  Require(Integrity(token) == SECURITY_MANDATORY_MEDIUM_RID,
          "expected medium integrity");
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  Check(GetTokenInformation(token, TokenElevation, &elevation,
                            sizeof(elevation), &returned),
        "GetTokenInformation elevation");
  Require(returned == sizeof(elevation), "invalid elevation size");
  Require(elevation.TokenIsElevated == 0, "elevated token");
  const auto data = TokenInfo(token, TokenGroups);
  const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(data.data());
  for (DWORD i = 0; i < groups->GroupCount; ++i) {
    const auto& group = groups->Groups[i];
    if (IsPrivilegedGroup(group.Sid)) {
      constexpr DWORD mask = SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_ENABLED |
                             SE_GROUP_ENABLED_BY_DEFAULT;
      Require((group.Attributes & mask) == SE_GROUP_USE_FOR_DENY_ONLY,
              "privileged group not deny-only");
    }
  }
  LUID change_notify{};
  Check(LookupPrivilegeValueW(nullptr, L"SeChangeNotifyPrivilege", &change_notify),
        "lookup change notify privilege");
  const auto privilege_data = TokenInfo(token, TokenPrivileges);
  const auto* privileges =
      reinterpret_cast<const TOKEN_PRIVILEGES*>(privilege_data.data());
  for (DWORD i = 0; i < privileges->PrivilegeCount; ++i) {
    const auto& luid = privileges->Privileges[i].Luid;
    Require(luid.LowPart == change_notify.LowPart &&
                luid.HighPart == change_notify.HighPart,
            "unexpected token privilege");
  }
} catch (Failure& error) {
  error.stage = stage;
  throw;
}

std::wstring CommandLine(int argc, wchar_t** argv) {
  std::wstring command;
  for (int i = 4; i < argc; ++i) {
    if (!command.empty()) command += L' ';
    command += L'"';
    // The Windows CRT consumes pairs of backslashes before a quote.
    size_t slashes = 0;
    for (const wchar_t* p = argv[i]; *p; ++p) {
      if (*p == L'\\') {
        ++slashes;
      } else {
        command.append(*p == L'"' ? 2 * slashes + 1 : slashes, L'\\');
        command += *p;
        slashes = 0;
      }
    }
    command.append(2 * slashes, L'\\');
    command += L'"';
  }
  return command;
}

struct Attributes {
  LPPROC_THREAD_ATTRIBUTE_LIST list;
  ~Attributes() { DeleteProcThreadAttributeList(list); }
};

void Start(HANDLE token, HANDLE job, const wchar_t* exe, std::wstring& command,
           PROCESS_INFORMATION& child) {
  const DWORD ids[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
  Handle copies[3];
  HANDLE streams[3];
  for (size_t i = 0; i < 3; ++i) {
    const HANDLE source = GetStdHandle(ids[i]);
    Require(source && source != INVALID_HANDLE_VALUE &&
                GetFileType(source) != FILE_TYPE_UNKNOWN,
            "invalid standard stream");
    Check(DuplicateHandle(GetCurrentProcess(), source,
                          GetCurrentProcess(), &copies[i].value, 0, TRUE,
                          DUPLICATE_SAME_ACCESS),
          "duplicate standard stream");
    streams[i] = copies[i].value;
  }

  // Assign the job at creation so even a killed launcher cannot orphan a
  // suspended process. Only the three standard streams cross into the app.
  SIZE_T size = 0;
  InitializeProcThreadAttributeList(nullptr, 2, 0, &size);
  Require(size != 0, "attribute list size");
  std::vector<BYTE> storage(size);
  auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
  Check(InitializeProcThreadAttributeList(list, 2, 0, &size), "attribute list");
  Attributes attributes{list};
  Check(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                  &job, sizeof(job), nullptr, nullptr),
        "set child job");
  Check(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                  streams, sizeof(streams), nullptr, nullptr),
        "set child streams");
  STARTUPINFOEXW startup{};
  startup.lpAttributeList = attributes.list;
  startup.StartupInfo.cb = sizeof(startup);
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdInput = streams[0];
  startup.StartupInfo.hStdOutput = streams[1];
  startup.StartupInfo.hStdError = streams[2];
  Check(CreateProcessAsUserW(token, exe, command.data(), nullptr, nullptr, TRUE,
                             CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                             nullptr, nullptr, &startup.StartupInfo, &child),
        "CreateProcessAsUserW");
}

DWORD Launch(const wchar_t* exe, std::wstring command, DWORD timeout) {
  Handle caller, restricted;
  // The restricted handle needs these rights to set its label and launch.
  constexpr DWORD access = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT |
                           TOKEN_ASSIGN_PRIMARY;
  Check(OpenProcessToken(GetCurrentProcess(), access, &caller.value),
        "open caller token");
  Restrict(caller.value, restricted);
  Verify(caller.value, restricted.value, "candidate ");
  Handle job(CreateJobObjectW(nullptr, nullptr));
  Check(job.value != nullptr, "CreateJobObjectW");
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
  limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  Check(SetInformationJobObject(job.value, JobObjectExtendedLimitInformation,
                                &limits, sizeof(limits)),
        "set job limits");

  PROCESS_INFORMATION child{};
  Start(restricted.value, job.value, exe, command, child);
  Handle process(child.hProcess), thread(child.hThread), actual;
  Check(OpenProcessToken(process.value, TOKEN_QUERY, &actual.value),
        "open suspended child token");
  Verify(caller.value, actual.value, "child ");
  Require(std::fputs("STANDARD_USER_VERIFIED same_user=1 admin=0 elevated=0 "
                     "integrity=medium\n", stderr) != EOF &&
              std::fflush(stderr) == 0,
          "write verification");
  const DWORD suspended = ResumeThread(thread.value);
  Check(suspended != static_cast<DWORD>(-1), "ResumeThread");
  Require(suspended == 1, "unexpected child suspension count");
  const DWORD result = WaitForSingleObject(process.value, timeout);
  Check(result == WAIT_OBJECT_0 || result == WAIT_TIMEOUT, "wait for child");
  DWORD code = kTimeout;
  if (result == WAIT_OBJECT_0) {
    Check(GetExitCodeProcess(process.value, &code), "read child exit code");
    Require(code != kTimeout && code != kLauncherError, "reserved child exit code");
  } else {
    std::fputs("STANDARD_USER_TIMEOUT\n", stderr);
  }
  Check(TerminateJobObject(job.value, kTimeout), "terminate child tree");
  const ULONGLONG deadline = GetTickCount64() + 5000;
  for (;;) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
    Check(QueryInformationJobObject(job.value, JobObjectBasicAccountingInformation,
                                    &info, sizeof(info), nullptr),
          "query child tree");
    if (info.ActiveProcesses == 0) return code;
    Require(GetTickCount64() < deadline, "child tree cleanup timed out");
    Sleep(10);
  }
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  try {
    Require(argc >= 5 && std::wcscmp(argv[1], L"--timeout-ms") == 0 &&
                std::wcscmp(argv[3], L"--") == 0,
            "expected --timeout-ms N -- <absolute-exe> [args...]");
    DWORD timeout = 0;
    for (const wchar_t* p = argv[2]; *p; ++p) {
      Require(*p >= L'0' && *p <= L'9', "invalid timeout");
      const DWORD digit = static_cast<DWORD>(*p - L'0');
      Require(timeout <= (INFINITE - 1 - digit) / 10, "timeout out of range");
      timeout = timeout * 10 + digit;
    }
    Require(timeout != 0, "timeout must be positive");
    const std::filesystem::path exe(argv[4]);
    Require(exe.is_absolute() && _wcsicmp(exe.extension().c_str(), L".exe") == 0,
            "expected absolute .exe path");
    return static_cast<int>(Launch(argv[4], CommandLine(argc, argv), timeout));
  } catch (const Failure& error) {
    std::fprintf(stderr, "STANDARD_USER_ERROR %s%s (win32=%lu)\n",
                 error.stage, error.operation, error.code);
  } catch (...) {
    std::fputs("STANDARD_USER_ERROR unexpected launcher failure\n", stderr);
  }
  return kLauncherError;
}
