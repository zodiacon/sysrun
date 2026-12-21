// sysrun.cpp : Defines the entry point for the console application.
//

#include "stdafx.h"

#pragma comment(lib, "wtsapi32")
#pragma comment(lib, "userenv")

int Usage() {
	printf("Usage: sysrun [-u|--user <[domain\\]user>] <executable> [arguments]*\n");
	printf("  Runs <executable> as local SYSTEM, or as the given user with -u/--user.\n");
	return 1;
}

BOOL IsSystemSid(PSID sid) {
	return ::IsWellKnownSid(sid, WinLocalSystemSid);
}

// resolve an account name ([domain\]user) to a SID; caller frees the result with free()

PSID LookupUserSid(PCWSTR name) {
	DWORD sidLen = 0, domLen = 0;
	SID_NAME_USE use;
	::LookupAccountName(nullptr, name, nullptr, &sidLen, nullptr, &domLen, &use);
	if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER)
		return nullptr;

	auto sid = static_cast<PSID>(::malloc(sidLen));
	auto domain = static_cast<PWSTR>(::malloc(domLen * sizeof(wchar_t)));
	BOOL ok = sid && domain && ::LookupAccountName(nullptr, name, sid, &sidLen, domain, &domLen, &use);
	::free(domain);
	if (!ok) {
		::free(sid);
		return nullptr;
	}
	return sid;
}

// find first process whose owner matches targetSid (null => local SYSTEM in session 0) with a usable token

HANDLE OpenMatchingProcessToken(PSID targetSid) {
	PWTS_PROCESS_INFO pInfo;
	DWORD count;
	if (!::WTSEnumerateProcesses(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pInfo, &count)) {
		printf("Error enumerating processes (are you running elevated?) (error=%d)\n", ::GetLastError());
		return nullptr;
	}

	HANDLE hToken{};
	for (DWORD i = 0; i < count && !hToken; i++) {
		if (!pInfo[i].pUserSid)
			continue;
		bool match = targetSid
			? (::EqualSid(pInfo[i].pUserSid, targetSid) == TRUE)
			: (pInfo[i].SessionId == 0 && IsSystemSid(pInfo[i].pUserSid));
		if (match) {
			auto hProcess = ::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pInfo[i].ProcessId);
			if (hProcess) {
				::OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_IMPERSONATE, &hToken);
				::CloseHandle(hProcess);
			}
		}
	}

	::WTSFreeMemory(pInfo);
	return hToken;
}

BOOL SetPrivilege(HANDLE hToken, PCTSTR lpszPrivilege, bool bEnablePrivilege) {
	TOKEN_PRIVILEGES tp;
	LUID luid;

	if (!::LookupPrivilegeValue(nullptr, lpszPrivilege, &luid))
		return FALSE;

	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	if (bEnablePrivilege)
		tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	else
		tp.Privileges[0].Attributes = 0;

	// Enable the privilege or disable all privileges.

	if (!::AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), nullptr, nullptr)) {
		return FALSE;
	}

	if (::GetLastError() == ERROR_NOT_ALL_ASSIGNED)
		return FALSE;

	return TRUE;
}

BOOL EnableDebugPrivilege(void) {
	HANDLE hToken;
	BOOL result;
	if (!::OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
		return FALSE;
	}
	result = SetPrivilege(hToken, SE_DEBUG_NAME, TRUE);
	::CloseHandle(hToken);
	return result;
}

int wmain(int argc, const wchar_t* argv[]) {
	int first = 1;
	PCWSTR userName = nullptr;
	if (argc > 1 && (::wcscmp(argv[1], L"-u") == 0 || ::wcscmp(argv[1], L"--user") == 0)) {
		if (argc < 4)	// need: -u <user> <executable>
			return Usage();
		userName = argv[2];
		first = 3;
	}

	if (first >= argc)
		return Usage();

	if (FALSE == EnableDebugPrivilege()) {
		printf("EnableDebugPrivilege failed: Access denied (are you running elevated?)\n");
		return 1;
	}

	// a SYSTEM token supplies the privilege context for CreateProcessAsUser and,
	// once impersonated (below), lets us open another user's process token.
	auto hSystemToken = OpenMatchingProcessToken(nullptr);
	if (!hSystemToken) {
		printf("OpenMatchingProcessToken(SYSTEM) failed: Access denied (are you running elevated?)\n");
		return 1;
	}

	// Impersonate SYSTEM on this thread BEFORE stealing the target user's token.
	// As plain admin we cannot open another user's token (access denied, which
	// surfaces as "No accessible process is running as ..."); as SYSTEM we can.
	HANDLE hDupToken = nullptr;
	::DuplicateTokenEx(hSystemToken, TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
		nullptr, SecurityImpersonation, TokenImpersonation, &hDupToken);
	if (!hDupToken) {
		printf("Failed to create impersonation token (are you running elevated?) (error=%d)\n", ::GetLastError());
		return 1;
	}

	BOOL impersonated = ::SetThreadToken(nullptr, hDupToken);
	assert(impersonated);
	if (!impersonated) {
		printf("SetThreadToken failed: Access denied (are you running elevated?)\n");
		return 1;
	}

	if (!SetPrivilege(hDupToken, SE_ASSIGNPRIMARYTOKEN_NAME, TRUE) ||
		!SetPrivilege(hDupToken, SE_DEBUG_NAME, TRUE) ||
		!SetPrivilege(hDupToken, SE_INCREASE_QUOTA_NAME, TRUE)) {
		printf("SetPrivilege failed: Insufficient privileges\n");
		return 1;
	}

	// the new process runs as SYSTEM, or as the requested user when -u is given;
	// the steal below now runs in the SYSTEM impersonation context established above
	HANDLE hPrimarySource = hSystemToken;
	if (userName) {
		PSID userSid = LookupUserSid(userName);
		if (!userSid) {
			printf("Could not resolve user '%ws' (error=%d)\n", userName, ::GetLastError());
			return 1;
		}
		hPrimarySource = OpenMatchingProcessToken(userSid);
		::free(userSid);
		if (!hPrimarySource) {
			printf("No accessible process is running as '%ws' (error=%d)\n", userName, ::GetLastError());
			return 1;
		}
	}

	HANDLE hPrimary = nullptr;
	::DuplicateTokenEx(hPrimarySource, TOKEN_ALL_ACCESS, nullptr, SecurityImpersonation, TokenPrimary, &hPrimary);
	::CloseHandle(hSystemToken);
	if (hPrimarySource != hSystemToken)
		::CloseHandle(hPrimarySource);

	if (hPrimary == nullptr) {
		printf("Failed to create token (are you running elevated?) (error=%d)\n", ::GetLastError());
		return 1;
	}

	using namespace std;

	wstring commandLine;
	for (int i = first; i < argc; i++)
		(commandLine += argv[i]) += L" ";

	STARTUPINFO si = { sizeof(si) };
	si.lpDesktop = L"Winsta0\\default";

	PROCESS_INFORMATION pi;

	HANDLE hCurrentToken;
	DWORD session = 0, len = sizeof(session);
	::OpenProcessToken(::GetCurrentProcess(), TOKEN_ALL_ACCESS, &hCurrentToken);
	::GetTokenInformation(hCurrentToken, TokenSessionId, &session, len, &len);
	::CloseHandle(hCurrentToken);

	BOOL ok = ::SetTokenInformation(hPrimary, TokenSessionId, &session, sizeof(session));

	if (!userName) {
		// default: run as SYSTEM, fire-and-forget (behaviour unchanged)
		if (!::CreateProcessAsUser(hPrimary, nullptr, commandLine.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
			printf("Failed to create process (error=%d)\n", ::GetLastError());
		}
		else {
			printf("Process created: %d\n", pi.dwProcessId);
			::CloseHandle(pi.hProcess);
			::CloseHandle(pi.hThread);
		}
		return 0;
	}

	// -u: launch with the target user's own profile + environment so that
	// per-user installs resolve HKCU / %APPDATA% to that user. Then wait and
	// return the child's exit code, so the profile can be unloaded safely.

	// LoadUserProfile needs backup/restore to mount a hive; best-effort, since a
	// user who is already logged on has their hive mounted already.
	SetPrivilege(hDupToken, SE_RESTORE_NAME, TRUE);
	SetPrivilege(hDupToken, SE_BACKUP_NAME, TRUE);

	// LoadUserProfile's lpUserName is the bare account name (strip any domain)
	PCWSTR profileUserName = userName;
	if (const wchar_t* bs = ::wcsrchr(userName, L'\\'))
		profileUserName = bs + 1;

	PROFILEINFO profile = { sizeof(profile) };
	profile.lpUserName = const_cast<PWSTR>(profileUserName);
	if (!::LoadUserProfile(hPrimary, &profile)) {
		printf("LoadUserProfile('%ws') failed (error=%d); continuing without a loaded profile\n", profileUserName, ::GetLastError());
		profile.hProfile = nullptr;
	}

	LPVOID env = nullptr;
	DWORD creationFlags = 0;
	if (::CreateEnvironmentBlock(&env, hPrimary, FALSE))
		creationFlags |= CREATE_UNICODE_ENVIRONMENT;
	else {
		printf("CreateEnvironmentBlock failed (error=%d); using the caller's environment\n", ::GetLastError());
		env = nullptr;
	}

	// run from the user's profile directory, if we can determine it
	PWSTR profileDir = nullptr;
	DWORD dirLen = 0;
	::GetUserProfileDirectory(hPrimary, nullptr, &dirLen);
	if (dirLen) {
		profileDir = static_cast<PWSTR>(::malloc(dirLen * sizeof(wchar_t)));
		if (profileDir && !::GetUserProfileDirectory(hPrimary, profileDir, &dirLen)) {
			::free(profileDir);
			profileDir = nullptr;
		}
	}

	DWORD exitCode = 1;
	if (!::CreateProcessAsUser(hPrimary, nullptr, commandLine.data(), nullptr, nullptr, FALSE, creationFlags, env, profileDir, &si, &pi)) {
		printf("Failed to create process (error=%d)\n", ::GetLastError());
	}
	else {
		printf("Process created: %d\n", pi.dwProcessId);
		::WaitForSingleObject(pi.hProcess, INFINITE);
		if (!::GetExitCodeProcess(pi.hProcess, &exitCode))
			exitCode = 1;
		printf("Process exited: %d\n", exitCode);
		::CloseHandle(pi.hProcess);
		::CloseHandle(pi.hThread);
	}

	if (env)
		::DestroyEnvironmentBlock(env);
	if (profile.hProfile)
		::UnloadUserProfile(hPrimary, profile.hProfile);
	::free(profileDir);
	::CloseHandle(hPrimary);
	::CloseHandle(hDupToken);

	return (int)exitCode;
}

