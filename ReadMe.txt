Run any executable as local SYSTEM or a named user (no service needed).

Usage: sysrun [-u|--user <[domain\]user>] <executable> [arguments]

Must run from an elevated process.

sysrun steals an access token from a running process and launches
<executable> with it. Without -u it uses a session-0 SYSTEM token and
returns immediately. With -u it impersonates SYSTEM (needed to open
another user's token), steals a token from a process owned by <user>,
loads that user's hive and environment block (so HKCU and %APPDATA% /
%USERPROFILE% / %TEMP% resolve to the target, not the caller), runs from
the user's profile dir, then waits and returns the child's exit code.

Notes:
  * -u needs <user> to own a running process (logged-on or a service
    account); otherwise it fails with "No accessible process ...".
  * With no interactive desktop (session 0 / SSH) some binaries abort
    with 0xC0000142 (e.g. whoami.exe); cmd.exe, reg.exe and normal
    installers work.
