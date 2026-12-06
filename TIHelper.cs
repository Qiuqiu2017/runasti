// TIHelper.cs
// Native Win32 helper for the "TrustedInstaller" local account.
//
//   --shell  [command line]  spawn a process with the TrustedInstaller token on the
//                            caller's desktop (use when already running as SYSTEM on
//                            the target desktop, e.g. the sign-in screen).
//   --inject [command line]  duplicate the TrustedInstaller token, move it into the
//                            active console session and start a process there.
//                            Requires SYSTEM (SeTcbPrivilege).
//   --grant  <account>       grant the TrustedInstaller privilege set to a local account
//   --revoke <account>       remove all explicitly granted privileges from a local account
//   --test   <outfile>       spawn `whoami /user` as TrustedInstaller, write to <outfile>
//   --probe                  window visibility self test
//   --diag                   environment / token diagnostics
//
// No third-party code. Build with the in-box .NET Framework compiler:
//   csc.exe /target:winexe /r:System.ServiceProcess.dll TIHelper.cs

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;

internal static class Program
{
    #region constants

    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_ALL_ACCESS = 0x000F01FF;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    private const uint CREATE_NEW_CONSOLE = 0x00000010;
    private const uint CREATE_SUSPENDED = 0x00000004;
    private const int TokenPrimary = 1;
    private const int SecurityImpersonation = 2;
    private const int TokenPrivilegesClass = 3;
    private const int TokenSessionId = 12;
    private const uint POLICY_ALL_ACCESS = 0x000F0FFF;
    private const int ERROR_NOT_ALL_ASSIGNED = 1300;
    private const uint INVALID_SESSION = 0xFFFFFFFF;
    private const uint PIPE_ACCESS_DUPLEX = 0x00000003;
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;

    private const string DefaultShell =
        "cmd.exe /k \"title TrustedInstaller Shell && whoami /user && whoami /priv\"";

    private const string PipeName = "TrustedInstallerLauncher";

    #endregion

    private static readonly string BaseDir = ResolveBaseDir();
    private static readonly object LogLock = new object();

    private static string ResolveBaseDir()
    {
        try
        {
            string loc = Assembly.GetExecutingAssembly().Location;
            if (!string.IsNullOrEmpty(loc))
            {
                string dir = Path.GetDirectoryName(loc);
                if (!string.IsNullOrEmpty(dir)) return dir;
            }
        }
        catch { }
        return @"C:\ProgramData\TrustedInstallerShell";
    }

    private static void Log(string message)
    {
        try
        {
            lock (LogLock)
            {
                string file = Path.Combine(BaseDir, "TIHelper.log");
                try
                {
                    FileInfo fi = new FileInfo(file);
                    if (fi.Exists && fi.Length > 512 * 1024)
                        File.Move(file, Path.Combine(BaseDir, "TIHelper.old.log"));
                }
                catch { }
                File.AppendAllText(file,
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message + Environment.NewLine,
                    Encoding.UTF8);
            }
        }
        catch { }
    }

    private static string LastError()
    {
        int err = Marshal.GetLastWin32Error();
        string msg = "";
        try { msg = new Win32Exception(err).Message; } catch { }
        return "win32=" + err + " (" + msg + ")";
    }

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0) { Log("no arguments"); return 2; }

            // sethc.exe hijack: Windows starts us as
            //   TIHelper.exe C:\Windows\System32\sethc.exe
            if (args[0].IndexOf("sethc.exe", StringComparison.OrdinalIgnoreCase) >= 0)
                return DoSticky();

            switch (args[0].ToLowerInvariant())
            {
                case "--sticky": return DoSticky();
                case "--ask": return DoAsk();
                case "--serve": return DoServe();
                case "--send": return DoSend(args);
                case "--shell": return DoShell(args);
                case "--inject": return DoInject(args);
                case "--grant": return DoGrant(args[1]);
                case "--addright": return DoAddRight(args[1], args[2]);
                case "--revoke": return DoRevoke(args[1]);
                case "--test": return DoTest(args.Length > 1 ? args[1] : Path.Combine(BaseDir, "ti-whoami.txt"));
                case "--probe": return DoProbe();
                case "--diag": return DoDiag();
                default:
                    Log("unknown mode: " + args[0]);
                    return 2;
            }
        }
        catch (Exception ex)
        {
            Log("FATAL: " + ex);
            return 1;
        }
    }

    #region modes

    private static string JoinArgs(string[] args)
    {
        if (args.Length > 1) return string.Join(" ", args, 1, args.Length - 1);
        return DefaultShell;
    }

    private static int DoShell(string[] args)
    {
        string commandLine = JoinArgs(args);
        int pid;
        string err;
        bool ok = SpawnInPlace(commandLine, false, out pid, out err);
        Log("shell: ok=" + ok + " pid=" + pid + " cmd=" + commandLine + (ok ? "" : " err=" + err));
        return ok ? 0 : 1;
    }

    // Ask the agent for the default console in the active console session. Used by the
    // logon task, which itself runs in session 0 and therefore cannot name the session.
    private static int DoAsk()
    {
        string reply;
        if (TrySendToAgent("[console] " + DefaultShell, out reply))
        {
            Log("ask: ok [" + reply + "]");
            return 0;
        }

        int pid;
        string err;
        bool ok = SpawnInActiveSession(DefaultShell, false, out pid, out err);
        Log("ask: agent unavailable, fallback ok=" + ok + " pid=" + pid + (ok ? "" : " err=" + err));
        return ok ? 0 : 1;
    }

    private static int DoInject(string[] args)
    {
        string commandLine = JoinArgs(args);
        int pid;
        string err;
        bool ok = SpawnInActiveSession(commandLine, false, out pid, out err);
        Log("inject: ok=" + ok + " pid=" + pid + " cmd=" + commandLine + (ok ? "" : " err=" + err));
        return ok ? 0 : 1;
    }

    // sethc.exe shortcut. At the sign-in / lock screen sethc.exe runs as SYSTEM, so the
    // TrustedInstaller token is reachable and the child stays on the secure desktop.
    // Inside a non-elevated user session the jump is impossible; the normal sticky-keys
    // dialog is started instead so the shortcut keeps working.
    private static int DoSticky()
    {
        Log("sticky: invoked");
        int pid;
        string err;
        bool ok = SpawnInPlace(DefaultShell, false, out pid, out err);
        if (ok)
        {
            Log("sticky: spawned TI cmd pid=" + pid);
            return 0;
        }

        Log("sticky: TI spawn failed (" + err + "), falling back to the normal dialog");
        try
        {
            string backup = Path.Combine(BaseDir, "sethc-real.exe");
            if (File.Exists(backup))
            {
                Process.Start(backup);
                return 0;
            }
            Log("sticky: sethc-real.exe missing, nothing to fall back to");
        }
        catch (Exception ex)
        {
            Log("sticky: fallback failed: " + ex.Message);
        }
        return 1;
    }

    private static int DoTest(string outFile)
    {
        string commandLine = "cmd.exe /c whoami /all > \"" + outFile + "\" 2>&1";
        int pid;
        string err;
        bool ok = SpawnInPlace(commandLine, true, out pid, out err);

        int waited = 0;
        while (ok && waited < 100 && (!File.Exists(outFile) || new FileInfo(outFile).Length == 0))
        {
            Thread.Sleep(100);
            waited += 100;
        }

        Log("test: ok=" + ok + " pid=" + pid + " out=" + outFile + " exists=" + File.Exists(outFile) +
            (ok ? "" : " err=" + err));
        return ok ? 0 : 1;
    }

    private static int DoProbe()
    {
        string marker = "TI_PROBE_" + Guid.NewGuid().ToString("N").Substring(0, 8);
        string commandLine = "cmd.exe /c \"title " + marker + " & ping -n 6 127.0.0.1 >nul\"";
        string file = Path.Combine(BaseDir, "probe.txt");

        int pid;
        string err;
        bool ok = SpawnInPlace(commandLine, false, out pid, out err);
        if (!ok)
        {
            try { File.WriteAllText(file, "spawn=0" + Environment.NewLine + "error=" + err + Environment.NewLine); }
            catch { }
            Log("probe: spawn failed " + err);
            return 1;
        }

        Thread.Sleep(2500);
        StringBuilder sb = new StringBuilder();
        sb.AppendLine("spawn=1");
        sb.AppendLine("pid=" + pid);
        try
        {
            using (Process p = Process.GetProcessById(pid))
            {
                p.Refresh();
                sb.AppendLine("session=" + p.SessionId);
                sb.AppendLine("mainwindow=0x" + p.MainWindowHandle.ToInt64().ToString("X"));
                sb.AppendLine("title=" + p.MainWindowTitle);
            }
        }
        catch (Exception ex) { sb.AppendLine("inspect_error=" + ex.Message); }

        bool found = false;
        try
        {
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    string t = p.MainWindowTitle;
                    if (!string.IsNullOrEmpty(t) && t.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        sb.AppendLine("visible_window=1 owner=" + p.ProcessName + " pid=" + p.Id +
                                      " session=" + p.SessionId + " title=" + t);
                        found = true;
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
        if (!found) sb.AppendLine("visible_window=0");

        try { File.WriteAllText(file, sb.ToString()); } catch { }
        Log("probe: pid=" + pid + " visible=" + found);
        try { using (Process p = Process.GetProcessById(pid)) p.Kill(); } catch { }
        return found ? 0 : 1;
    }

    private static int DoDiag()
    {
        StringBuilder sb = new StringBuilder();
        try
        {
            WindowsIdentity id = WindowsIdentity.GetCurrent();
            sb.AppendLine("user=" + id.Name);
            sb.AppendLine("elevated=" + new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator));
            sb.AppendLine("session=" + Process.GetCurrentProcess().SessionId);
            sb.AppendLine("active_console_session=" + WTSGetActiveConsoleSessionId());

            ServiceController sc = new ServiceController("TrustedInstaller");
            sb.AppendLine("service.before=" + sc.Status);
            try
            {
                if (sc.Status != ServiceControllerStatus.Running)
                {
                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                }
                sb.AppendLine("service.after=" + sc.Status);
            }
            catch (Exception ex) { sb.AppendLine("service.error=" + ex.Message); }
            finally { sc.Dispose(); }

            sb.AppendLine("priv.SeDebug=" + EnablePrivilege("SeDebugPrivilege"));
            sb.AppendLine("priv.SeTcb=" + EnablePrivilege("SeTcbPrivilege"));
            sb.AppendLine("priv.SeAssignPrimaryToken=" + EnablePrivilege("SeAssignPrimaryTokenPrivilege"));
            sb.AppendLine("priv.SeIncreaseQuota=" + EnablePrivilege("SeIncreaseQuotaPrivilege"));
            sb.AppendLine("priv.SeImpersonate=" + EnablePrivilege("SeImpersonatePrivilege"));

            try
            {
                IntPtr src = GetTrustedInstallerToken(TOKEN_QUERY);
                try { DumpToken(src, "token.source", sb); }
                finally { CloseHandle(src); }
            }
            catch (Exception ex) { sb.AppendLine("token.source.error=" + ex.Message); }

            for (int round = 0; round < 6; round++)
            {
                Process[] procs = Process.GetProcessesByName("TrustedInstaller");
                sb.AppendLine("round" + round + ".count=" + procs.Length);
                if (procs.Length > 0)
                {
                    int pid = procs[0].Id;
                    IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
                    sb.AppendLine("  pid=" + pid + " openProcess=" + (h != IntPtr.Zero) + " " +
                                  (h == IntPtr.Zero ? LastError() : ""));
                    if (h != IntPtr.Zero)
                    {
                        IntPtr t;
                        bool q = OpenProcessToken(h, TOKEN_QUERY, out t);
                        int eq = Marshal.GetLastWin32Error();
                        sb.AppendLine("  openToken(QUERY)=" + q + (q ? "" : " " + eq));
                        if (q) CloseHandle(t);

                        IntPtr d;
                        bool dup = OpenProcessToken(h, TOKEN_DUPLICATE | TOKEN_QUERY, out d);
                        int ed = Marshal.GetLastWin32Error();
                        sb.AppendLine("  openToken(DUP)=" + dup + " err=" + ed);
                        if (dup) CloseHandle(d);
                        CloseHandle(h);
                    }
                }
                Thread.Sleep(500);
            }

            int childPid;
            string err;
            bool injected = SpawnInActiveSession(
                "cmd.exe /c \"title TI_DIAG_INJECT & ping -n 8 127.0.0.1 >nul\"", false, out childPid, out err);
            sb.AppendLine("inject.ok=" + injected + " pid=" + childPid + (injected ? "" : " " + err));
            if (injected)
            {
                try
                {
                    using (Process p = Process.GetProcessById(childPid))
                        sb.AppendLine("inject.child.session=" + p.SessionId);
                }
                catch (Exception ex) { sb.AppendLine("inject.child.error=" + ex.Message); }
                try { using (Process p = Process.GetProcessById(childPid)) p.Kill(); } catch { }
            }
        }
        catch (Exception ex) { sb.AppendLine("FATAL " + ex); }

        try { File.WriteAllText(Path.Combine(BaseDir, "diag.txt"), sb.ToString()); } catch { }
        Log("diag done");
        return 0;
    }

    #endregion

    #region spawning

    // Caller-session spawn: the child inherits the caller's window station/desktop and
    // CreateProcessWithTokenW grants the token access to them. Works when the caller is
    // already sitting on the desktop that should receive the window (SYSTEM at the
    // sign-in screen, or an interactive session).
    private static bool SpawnInPlace(string commandLine, bool wait, out int pid, out string error)
    {
        pid = 0;
        error = "";

        EnablePrivilege("SeDebugPrivilege");
        EnablePrivilege("SeImpersonatePrivilege");

        IntPtr hPrimary = IntPtr.Zero;
        try
        {
            string tokenKind;
            hPrimary = CreateSpawnToken(out tokenKind);
            if (hPrimary == IntPtr.Zero)
            {
                error = "no token";
                return false;
            }

            STARTUPINFO si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
            si.dwFlags = 0x00000001;
            si.wShowWindow = 1;

            PROCESS_INFORMATION pi;
            StringBuilder cmd = new StringBuilder(commandLine);
            if (!CreateProcessWithTokenW(hPrimary, 0, null, cmd,
                    CREATE_NEW_CONSOLE | CREATE_SUSPENDED, IntPtr.Zero, null, ref si, out pi))
            {
                error = "CreateProcessWithTokenW " + LastError();
                return false;
            }

            pid = pi.dwProcessId;
            try
            {
                string privInfo;
                if (tokenKind == "synthetic")
                {
                    privInfo = "enabled at creation";
                }
                else
                {
                    int enabled, total;
                    EnableAllPrivilegesInProcess(pi.hProcess, out enabled, out total);
                    privInfo = enabled + "/" + total;
                }
                Log("spawn.place: pid=" + pid + " token=" + tokenKind + " privileges=" + privInfo);
            }
            finally
            {
                ResumeThread(pi.hThread);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (wait) WaitFor(pid);
            return true;
        }
        finally
        {
            if (hPrimary != IntPtr.Zero) CloseHandle(hPrimary);
        }
    }

    // Session-0 spawn: move the duplicated token into the active console session and
    // create the process on winsta0\default there.
    private static bool SpawnInActiveSession(string commandLine, bool wait, out int pid, out string error)
    {
        uint session = WTSGetActiveConsoleSessionId();
        if (session == INVALID_SESSION)
        {
            pid = 0;
            error = "no active console session";
            return false;
        }
        return SpawnInSession(session, commandLine, wait, out pid, out error);
    }

    private static bool SpawnInSession(uint session, string commandLine, bool wait, out int pid, out string error)
    {
        pid = 0;
        error = "";

        EnablePrivilege("SeDebugPrivilege");
        EnablePrivilege("SeTcbPrivilege");
        EnablePrivilege("SeAssignPrimaryTokenPrivilege");
        EnablePrivilege("SeIncreaseQuotaPrivilege");

        IntPtr hPrimary = IntPtr.Zero;
        try
        {
            string tokenKind;
            hPrimary = CreateSpawnToken(out tokenKind);
            if (hPrimary == IntPtr.Zero)
            {
                error = "no token";
                return false;
            }

            if (!SetTokenInformation(hPrimary, TokenSessionId, ref session, sizeof(uint)))
            {
                error = "SetTokenInformation(TokenSessionId) " + LastError();
                return false;
            }

            STARTUPINFO si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
            si.lpDesktop = "winsta0\\default";
            si.dwFlags = 0x00000001;
            si.wShowWindow = 1;

            PROCESS_INFORMATION pi;
            StringBuilder cmd = new StringBuilder(commandLine);
            if (!CreateProcessAsUser(hPrimary, null, cmd, IntPtr.Zero, IntPtr.Zero, false,
                    CREATE_NEW_CONSOLE | CREATE_SUSPENDED, IntPtr.Zero, null, ref si, out pi))
            {
                error = "CreateProcessAsUser " + LastError();
                return false;
            }

            pid = pi.dwProcessId;
            try
            {
                string privInfo;
                if (tokenKind == "synthetic")
                {
                    privInfo = "enabled at creation";
                }
                else
                {
                    int enabled, total;
                    EnableAllPrivilegesInProcess(pi.hProcess, out enabled, out total);
                    privInfo = enabled + "/" + total;
                }
                Log("spawn.inject: pid=" + pid + " session=" + session + " token=" + tokenKind +
                    " privileges=" + privInfo);
            }
            finally
            {
                ResumeThread(pi.hThread);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (wait) WaitFor(pid);
            return true;
        }
        finally
        {
            if (hPrimary != IntPtr.Zero) CloseHandle(hPrimary);
        }
    }

    private static void WaitFor(int pid)
    {
        try
        {
            using (Process child = Process.GetProcessById(pid)) child.WaitForExit();
        }
        catch { }
    }

    // The child is created suspended, every privilege its token carries is switched on,
    // then it is resumed. Processes started from it inherit the same enabled state.
    private static void EnableAllPrivilegesInProcess(IntPtr hProcess, out int enabled, out int total)
    {
        enabled = 0;
        total = 0;
        IntPtr hToken;
        if (!OpenProcessToken(hProcess, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hToken))
        {
            Log("enable-all: OpenProcessToken " + LastError());
            return;
        }
        try
        {
            int size = 0;
            GetTokenInformation(hToken, TokenPrivilegesClass, IntPtr.Zero, 0, out size);
            if (size <= 0) { Log("enable-all: size " + LastError()); return; }

            int capacity = size;
            IntPtr buffer = Marshal.AllocHGlobal(capacity);
            IntPtr updated = IntPtr.Zero;
            try
            {
                if (!GetTokenInformation(hToken, TokenPrivilegesClass, buffer, capacity, out size))
                {
                    Log("enable-all: read " + LastError());
                    return;
                }

                int count = Marshal.ReadInt32(buffer);
                total = count;
                int newSize = 4 + count * 12;
                updated = Marshal.AllocHGlobal(newSize);
                Marshal.WriteInt32(updated, 0, count);
                for (int i = 0; i < count; i++)
                {
                    int offset = 4 + i * 12;
                    long luid = Marshal.ReadInt64(buffer, offset);
                    Marshal.WriteInt64(updated, offset, luid);
                    Marshal.WriteInt32(updated, offset + 8, (int)SE_PRIVILEGE_ENABLED);
                }

                AdjustTokenPrivilegesRaw(hToken, false, updated, (uint)newSize, IntPtr.Zero, IntPtr.Zero);
                int err = Marshal.GetLastWin32Error();
                if (err != 0) Log("enable-all: AdjustTokenPrivileges err=" + err);

                int after = 0;
                if (GetTokenInformation(hToken, TokenPrivilegesClass, buffer, capacity, out size))
                {
                    int c2 = Marshal.ReadInt32(buffer);
                    for (int i = 0; i < c2; i++)
                    {
                        uint attributes = (uint)Marshal.ReadInt32(buffer, 4 + i * 12 + 8);
                        if ((attributes & SE_PRIVILEGE_ENABLED) != 0) after++;
                    }
                }
                enabled = after;
            }
            finally
            {
                if (updated != IntPtr.Zero) Marshal.FreeHGlobal(updated);
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally { CloseHandle(hToken); }
    }

    #endregion

    #region TrustedInstaller token

    private static IntPtr GetTrustedInstallerToken(uint access)
    {
        ServiceController sc = new ServiceController("TrustedInstaller");
        try
        {
            if (sc.Status != ServiceControllerStatus.Running &&
                sc.Status != ServiceControllerStatus.StartPending)
            {
                Log("service: starting TrustedInstaller");
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
            }
        }
        catch (Exception ex)
        {
            Log("service: start failed " + ex.Message);
            throw;
        }
        finally { sc.Dispose(); }

        Process target = null;
        for (int i = 0; i < 100 && target == null; i++)
        {
            Process[] found = Process.GetProcessesByName("TrustedInstaller");
            if (found.Length > 0) target = found[0];
            else Thread.Sleep(100);
        }
        if (target == null) throw new Exception("TrustedInstaller.exe process not found");

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, false, target.Id);
        if (hProcess == IntPtr.Zero)
            throw new Exception("OpenProcess(TrustedInstaller) " + LastError());

        try
        {
            IntPtr hToken;
            if (!OpenProcessToken(hProcess, access, out hToken))
                throw new Exception("OpenProcessToken(TrustedInstaller, 0x" + access.ToString("X") + ") " + LastError());
            return hToken;
        }
        finally { CloseHandle(hProcess); }
    }

    private static List<string> GetTrustedInstallerPrivileges()
    {
        IntPtr hToken = GetTrustedInstallerToken(TOKEN_QUERY);
        try
        {
            int size = 0;
            GetTokenInformation(hToken, TokenPrivilegesClass, IntPtr.Zero, 0, out size);
            if (size <= 0) throw new Exception("GetTokenInformation(size) " + LastError());

            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                if (!GetTokenInformation(hToken, TokenPrivilegesClass, buffer, size, out size))
                    throw new Exception("GetTokenInformation " + LastError());

                int count = Marshal.ReadInt32(buffer);
                List<string> names = new List<string>();
                IntPtr cursor = (IntPtr)((long)buffer + 4);
                int stride = Marshal.SizeOf(typeof(LUID_AND_ATTRIBUTES));
                for (int i = 0; i < count; i++)
                {
                    LUID luid = (LUID)Marshal.PtrToStructure(cursor, typeof(LUID));
                    names.Add(LookupPrivilegeName(luid));
                    cursor = (IntPtr)((long)cursor + stride);
                }
                return names;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseHandle(hToken); }
    }

    private static string LookupPrivilegeName(LUID luid)
    {
        int len = 0;
        LookupPrivilegeName(null, ref luid, null, ref len);
        if (len <= 0) return "?" + luid.HighPart.ToString("X8") + luid.LowPart.ToString("X8");
        StringBuilder sb = new StringBuilder(len + 1);
        if (!LookupPrivilegeName(null, ref luid, sb, ref len)) return "?" + luid.HighPart.ToString("X8");
        return sb.ToString();
    }

    private static string SidToString(IntPtr sidPtr)
    {
        if (sidPtr == IntPtr.Zero) return "(null)";
        IntPtr strPtr;
        if (!ConvertSidToStringSid(sidPtr, out strPtr)) return "(bad sid)";
        try { return Marshal.PtrToStringUni(strPtr); }
        finally { LocalFree(strPtr); }
    }

    private static string TokenSidOf(IntPtr hToken, int infoClass)
    {
        int size = 0;
        GetTokenInformation(hToken, infoClass, IntPtr.Zero, 0, out size);
        if (size <= 0) return "(size error)";
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(hToken, infoClass, buf, size, out size)) return "(read error)";
            return SidToString(Marshal.ReadIntPtr(buf));
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static void DumpToken(IntPtr hToken, string label, StringBuilder sb)
    {
        sb.AppendLine(label + ".user=" + TokenSidOf(hToken, 1));
        sb.AppendLine(label + ".owner=" + TokenSidOf(hToken, 4));

        int size = 0;
        GetTokenInformation(hToken, 2, IntPtr.Zero, 0, out size);
        if (size <= 0) { sb.AppendLine(label + ".groups=(unavailable)"); return; }
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(hToken, 2, buf, size, out size)) { sb.AppendLine(label + ".groups=(read error)"); return; }
            int count = Marshal.ReadInt32(buf);
            List<string> list = new List<string>();
            IntPtr p = (IntPtr)((long)buf + 8);
            int stride = Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES));
            for (int i = 0; i < count && i < 40; i++)
            {
                list.Add(SidToString(Marshal.ReadIntPtr(p)));
                p = (IntPtr)((long)p + stride);
            }
            sb.AppendLine(label + ".groupcount=" + count);
            sb.AppendLine(label + ".groups=" + string.Join(",", list.ToArray()));
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    #endregion

    #region LSA account rights

    private static int DoGrant(string account)
    {
        EnablePrivilege("SeDebugPrivilege");

        List<string> privileges = GetTrustedInstallerPrivileges();
        Log("grant: TrustedInstaller holds " + privileges.Count + " privileges: " + string.Join(", ", privileges.ToArray()));

        SecurityIdentifier sid = (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        byte[] sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);
        Log("grant: account " + account + " sid=" + sid.Value);

        IntPtr hPolicy = OpenPolicy();
        List<string> granted = new List<string>();
        List<string> failed = new List<string>();
        try
        {
            foreach (string privilege in privileges)
            {
                if (AddAccountRight(hPolicy, sidBytes, privilege)) granted.Add(privilege);
                else failed.Add(privilege);
            }
        }
        finally { LsaClose(hPolicy); }

        try
        {
            List<string> lines = new List<string>();
            lines.Add("account=" + account);
            lines.Add("sid=" + sid.Value);
            lines.Add("granted=" + granted.Count);
            lines.Add("failed=" + failed.Count);
            lines.AddRange(granted);
            if (failed.Count > 0) lines.Add("-- failed --");
            lines.AddRange(failed);
            File.WriteAllLines(Path.Combine(BaseDir, "granted-privileges.txt"), lines.ToArray(), Encoding.UTF8);
        }
        catch { }

        Log("grant: ok=" + granted.Count + " failed=" + failed.Count);
        return failed.Count == 0 ? 0 : 3;
    }

    private static int DoAddRight(string account, string privilege)
    {
        SecurityIdentifier sid = (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        byte[] sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);

        IntPtr hPolicy = OpenPolicy();
        try
        {
            bool ok = AddAccountRight(hPolicy, sidBytes, privilege);
            Log("addright: " + account + " " + privilege + " ok=" + ok);
            return ok ? 0 : 1;
        }
        finally { LsaClose(hPolicy); }
    }

    private static int DoRevoke(string account)
    {
        SecurityIdentifier sid = (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        byte[] sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);

        IntPtr hPolicy = OpenPolicy();
        try
        {
            uint status = LsaRemoveAccountRights(hPolicy, sidBytes, true, null, 0);
            Log("revoke: " + account + " (" + sid.Value + ") status=" + status);
            return status == 0 ? 0 : 4;
        }
        finally { LsaClose(hPolicy); }
    }

    private static IntPtr OpenPolicy()
    {
        LSA_OBJECT_ATTRIBUTES oa = new LSA_OBJECT_ATTRIBUTES();
        oa.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
        IntPtr handle;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref oa, POLICY_ALL_ACCESS, out handle);
        if (status != 0)
            throw new Exception("LsaOpenPolicy status=0x" + status.ToString("X8") +
                                " win32=" + LsaNtStatusToWinError(status));
        return handle;
    }

    private static bool AddAccountRight(IntPtr hPolicy, byte[] sid, string right)
    {
        LSA_UNICODE_STRING[] rights = new LSA_UNICODE_STRING[1];
        rights[0].Buffer = Marshal.StringToHGlobalUni(right);
        rights[0].Length = (ushort)(right.Length * 2);
        rights[0].MaximumLength = (ushort)((right.Length + 1) * 2);
        try
        {
            uint status = LsaAddAccountRights(hPolicy, sid, rights, 1);
            if (status != 0)
            {
                Log("  add right failed: " + right + " status=0x" + status.ToString("X8") +
                    " win32=" + LsaNtStatusToWinError(status));
                return false;
            }
            return true;
        }
        finally { Marshal.FreeHGlobal(rights[0].Buffer); }
    }

    #endregion

    #region agent (machine-wide "run as TrustedInstaller" launcher)

    // Client: ask the resident SYSTEM agent to start the target with the TI token.
    private static int DoSend(string[] args)
    {
        if (args.Length < 2) { Log("send: no target"); return 2; }

        StringBuilder cl = new StringBuilder();
        for (int i = 1; i < args.Length; i++)
        {
            if (i > 1) cl.Append(' ');
            string a = args[i];
            if (a.IndexOf(' ') >= 0 && !a.StartsWith("\""))
                cl.Append('"').Append(a).Append('"');
            else
                cl.Append(a);
        }
        string commandLine = cl.ToString();

        string reply;
        if (TrySendToAgent(commandLine, out reply))
        {
            Log("send: ok [" + reply + "] cmd=" + commandLine);
            return 0;
        }

        Log("send: agent unreachable, launching normally: " + commandLine);
        try
        {
            ProcessStartInfo psi = new ProcessStartInfo("cmd.exe",
                "/c start \"\" " + commandLine);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            Process.Start(psi);
            return 0;
        }
        catch (Exception ex)
        {
            Log("send: fallback failed " + ex.Message);
            return 1;
        }
    }

    private static bool TrySendToAgent(string commandLine, out string reply)
    {
        reply = "";
        string pipePath = @"\\.\pipe\" + PipeName;
        if (!WaitNamedPipeW(pipePath, 3000)) return false;

        IntPtr h = CreateFileW(pipePath, GENERIC_READ | GENERIC_WRITE, 0,
            IntPtr.Zero, 3 /*OPEN_EXISTING*/, 0, IntPtr.Zero);
        if (h == INVALID_HANDLE_VALUE) return false;

        try
        {
            byte[] payload = Encoding.UTF8.GetBytes(commandLine);
            byte[] lenBuf = BitConverter.GetBytes(payload.Length);
            uint written;
            if (!WriteFile(h, lenBuf, 4, out written, IntPtr.Zero)) return false;
            if (!WriteFile(h, payload, (uint)payload.Length, out written, IntPtr.Zero)) return false;

            MemoryStream ms = new MemoryStream();
            byte[] buffer = new byte[256];
            uint read;
            while (ReadFile(h, buffer, (uint)buffer.Length, out read, IntPtr.Zero) && read > 0)
                ms.Write(buffer, 0, (int)read);

            reply = Encoding.UTF8.GetString(ms.ToArray());
            return reply.StartsWith("OK");
        }
        catch (Exception ex)
        {
            Log("send: pipe error " + ex.Message);
            return false;
        }
        finally { CloseHandle(h); }
    }

    // Server: runs as SYSTEM, accepts a command line, starts it with the TI token in the
    // session of the requesting process.
    private static int DoServe()
    {
        Log("agent: starting on \\\\.\\pipe\\" + PipeName);

        try
        {
            string kind;
            IntPtr probe = CreateSpawnToken(out kind);
            if (probe != IntPtr.Zero)
            {
                CloseHandle(probe);
                Log("agent: token test ok (" + kind + ")");
            }
            else
            {
                Log("agent: token test failed");
            }
        }
        catch (Exception ex) { Log("agent: token test failed " + ex.Message); }

        IntPtr sd;
        uint sdSize;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                "D:(A;;GA;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)", 1, out sd, out sdSize))
        {
            Log("agent: SDDL failed " + LastError());
            return 1;
        }

        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = false;
        IntPtr pSa = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)));
        Marshal.StructureToPtr(sa, pSa, false);

        while (true)
        {
            IntPtr hPipe = CreateNamedPipeW(@"\\.\pipe\" + PipeName,
                PIPE_ACCESS_DUPLEX, 0, 16, 8192, 8192, 0, pSa);
            if (hPipe == INVALID_HANDLE_VALUE)
            {
                Log("agent: CreateNamedPipe failed " + LastError());
                Thread.Sleep(5000);
                continue;
            }

            try
            {
                ConnectNamedPipe(hPipe, IntPtr.Zero);
                HandleRequest(hPipe);
            }
            catch (Exception ex) { Log("agent: request failed " + ex.Message); }
            finally
            {
                DisconnectNamedPipe(hPipe);
                CloseHandle(hPipe);
            }
        }
    }

    private static void HandleRequest(IntPtr hPipe)
    {
        uint clientPid;
        uint session = 0;
        if (GetNamedPipeClientProcessId(hPipe, out clientPid))
        {
            try
            {
                using (Process p = Process.GetProcessById((int)clientPid))
                    session = (uint)p.SessionId;
            }
            catch { }
        }

        byte[] lenBuf = new byte[4];
        if (!ReadAll(hPipe, lenBuf, 4)) return;
        int len = BitConverter.ToInt32(lenBuf, 0);
        if (len <= 0 || len > 65536) return;

        byte[] payload = new byte[len];
        if (!ReadAll(hPipe, payload, len)) return;
        string commandLine = Encoding.UTF8.GetString(payload);

        if (commandLine.StartsWith("[console]"))
        {
            commandLine = commandLine.Substring(9).TrimStart();
            session = WTSGetActiveConsoleSessionId();
        }

        int pid;
        string err;
        bool ok = SpawnInSession(session, commandLine, false, out pid, out err);

        // Documents / non-executables: let the shell open them with their handler, still
        // under the TrustedInstaller token.
        if (!ok)
        {
            int pid2;
            string err2;
            if (SpawnInSession(session, "cmd.exe /c start \"\" " + commandLine, false, out pid2, out err2))
            {
                ok = true;
                pid = pid2;
                err = "";
            }
        }

        string reply = ok ? ("OK " + pid) : ("ERR " + err);
        Log("agent: client=" + clientPid + " session=" + session + " ok=" + ok + " pid=" + pid +
            " cmd=" + commandLine + (ok ? "" : " err=" + err));

        byte[] outBytes = Encoding.UTF8.GetBytes(reply);
        uint written;
        WriteFile(hPipe, outBytes, (uint)outBytes.Length, out written, IntPtr.Zero);
    }

    private static bool ReadAll(IntPtr h, byte[] buffer, int count)
    {
        int offset = 0;
        while (offset < count)
        {
            byte[] chunk = new byte[count - offset];
            uint read;
            if (!ReadFile(h, chunk, (uint)(count - offset), out read, IntPtr.Zero) || read == 0)
                return false;
            Buffer.BlockCopy(chunk, 0, buffer, offset, (int)read);
            offset += (int)read;
        }
        return true;
    }

    #endregion

    #region token construction

    private const string TiSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    // Prefer a token whose *user* SID is the TrustedInstaller service SID, so every
    // place that displays the account shows "TrustedInstaller". Falls back to the
    // duplicated token of the running service when minting is not permitted.
    private static IntPtr CreateSpawnToken(out string method)
    {
        method = "";
        EnablePrivilege("SeDebugPrivilege");
        EnablePrivilege("SeTcbPrivilege");
        EnablePrivilege("SeCreateTokenPrivilege");
        EnablePrivilege("SeAssignPrimaryTokenPrivilege");
        EnablePrivilege("SeIncreaseQuotaPrivilege");

        IntPtr hTi = GetTrustedInstallerToken(TOKEN_QUERY);
        try
        {
            IntPtr hSynth = BuildSyntheticToken(hTi);
            if (hSynth != IntPtr.Zero)
            {
                method = "synthetic";
                return hSynth;
            }
        }
        finally { CloseHandle(hTi); }

        IntPtr hReal = GetTrustedInstallerToken(TOKEN_DUPLICATE | TOKEN_QUERY);
        try
        {
            IntPtr hDup;
            if (!DuplicateTokenEx(hReal, TOKEN_ALL_ACCESS, IntPtr.Zero,
                    SecurityImpersonation, TokenPrimary, out hDup))
                throw new Exception("DuplicateTokenEx " + LastError());
            method = "real";
            return hDup;
        }
        finally { CloseHandle(hReal); }
    }

    private static IntPtr BuildSyntheticToken(IntPtr hTi)
    {
        List<LUID> privileges;
        try { privileges = ReadPrivilegeLuids(hTi); }
        catch (Exception ex) { Log("synthetic: privileges " + ex.Message); return IntPtr.Zero; }

        LUID authId = ReadAuthenticationId(hTi);

        string[] groupSids = new string[]
        {
            "S-1-5-18",       // SYSTEM, keeps every SYSTEM-owned resource reachable
            "S-1-5-32-544",   // Administrators
            "S-1-1-0",        // Everyone
            "S-1-5-32-545",   // Users
            "S-1-5-6",        // SERVICE
            "S-1-5-11",       // Authenticated Users
            "S-1-2-1",        // CONSOLE LOGON
            "S-1-2-0",        // LOCAL
            "S-1-16-16384"    // System mandatory level
        };
        uint[] groupAttrs = new uint[] { 7, 7, 7, 7, 7, 7, 7, 7, 0x60 };

        List<IntPtr> allocated = new List<IntPtr>();
        try
        {
            IntPtr pUserSid = MakeSid(TiSid);
            allocated.Add(pUserSid);

            IntPtr[] pGroups = new IntPtr[groupSids.Length];
            for (int i = 0; i < groupSids.Length; i++)
            {
                pGroups[i] = MakeSid(groupSids[i]);
                allocated.Add(pGroups[i]);
            }

            IntPtr pUser = Marshal.AllocHGlobal(16);
            allocated.Add(pUser);
            Marshal.WriteIntPtr(pUser, 0, pUserSid);
            Marshal.WriteInt32(pUser, 8, 0);

            int n = groupSids.Length;
            IntPtr pGroupsStruct = Marshal.AllocHGlobal(8 + n * 16);
            allocated.Add(pGroupsStruct);
            Marshal.WriteInt32(pGroupsStruct, 0, n);
            for (int i = 0; i < n; i++)
            {
                Marshal.WriteIntPtr(pGroupsStruct, 8 + i * 16, pGroups[i]);
                Marshal.WriteInt32(pGroupsStruct, 8 + i * 16 + 8, (int)groupAttrs[i]);
            }

            int pn = privileges.Count;
            IntPtr pPrivs = Marshal.AllocHGlobal(4 + pn * 12);
            allocated.Add(pPrivs);
            Marshal.WriteInt32(pPrivs, 0, pn);
            for (int i = 0; i < pn; i++)
            {
                Marshal.WriteInt32(pPrivs, 4 + i * 12, (int)privileges[i].LowPart);
                Marshal.WriteInt32(pPrivs, 4 + i * 12 + 4, privileges[i].HighPart);
                Marshal.WriteInt32(pPrivs, 4 + i * 12 + 8, (int)SE_PRIVILEGE_ENABLED);
            }

            IntPtr pOwner = Marshal.AllocHGlobal(8);
            allocated.Add(pOwner);
            Marshal.WriteIntPtr(pOwner, 0, pUserSid);

            IntPtr pPrimary = Marshal.AllocHGlobal(8);
            allocated.Add(pPrimary);
            Marshal.WriteIntPtr(pPrimary, 0, pUserSid);

            IntPtr pDacl = BuildDefaultDacl(hTi,
                new IntPtr[] { pGroups[0], pGroups[1], pUserSid, pGroups[2] }, allocated);
            if (pDacl == IntPtr.Zero)
            {
                Log("synthetic: no default dacl");
                return IntPtr.Zero;
            }

            IntPtr pSource = Marshal.AllocHGlobal(16);
            allocated.Add(pSource);
            byte[] name = new byte[8];
            Encoding.ASCII.GetBytes("TIShell").CopyTo(name, 0);
            Marshal.Copy(name, 0, pSource, 8);
            Marshal.WriteInt32(pSource, 8, 0x54534954);
            Marshal.WriteInt32(pSource, 12, 1);

            long expiration = 0;
            IntPtr hOut;
            int status = MintToken(authId, expiration, pUser, pGroupsStruct, pPrivs,
                pOwner, pPrimary, pDacl, pSource, out hOut);
            if (status != 0)
            {
                Log("synthetic: NtCreateToken status=0x" + status.ToString("X8"));
                return IntPtr.Zero;
            }
            return hOut;
        }
        finally
        {
            foreach (IntPtr p in allocated) Marshal.FreeHGlobal(p);
        }
    }

    private static int MintToken(LUID authId, long expiration, IntPtr pUser, IntPtr pGroups,
        IntPtr pPrivs, IntPtr pOwner, IntPtr pPrimary, IntPtr pDacl, IntPtr pSource, out IntPtr hOut)
    {
        hOut = IntPtr.Zero;
        IntPtr hBorrow = IntPtr.Zero;
        IntPtr hImp = IntPtr.Zero;
        bool impersonating = false;
        try
        {
            // Fast path: our own token already carries the privilege.
            if (EnablePrivilege("SeCreateTokenPrivilege"))
            {
                return NtCreateToken(out hOut, TOKEN_ALL_ACCESS, IntPtr.Zero, TokenPrimary,
                    ref authId, ref expiration, pUser, pGroups, pPrivs, pOwner, pPrimary, pDacl, pSource);
            }

            hBorrow = FindTokenWithPrivilege("SeCreateTokenPrivilege");
            if (hBorrow == IntPtr.Zero)
            {
                Log("synthetic: no token holding SeCreateTokenPrivilege");
            }
            else if (DuplicateTokenEx(hBorrow, TOKEN_ALL_ACCESS, IntPtr.Zero,
                         SecurityImpersonation, 2 /*TokenImpersonation*/, out hImp))
            {
                EnablePrivilegeOnToken(hImp, "SeCreateTokenPrivilege");
                impersonating = ImpersonateLoggedOnUser(hImp);
                if (!impersonating) Log("synthetic: ImpersonateLoggedOnUser " + LastError());
            }

            return NtCreateToken(out hOut, TOKEN_ALL_ACCESS, IntPtr.Zero, TokenPrimary,
                ref authId, ref expiration, pUser, pGroups, pPrivs, pOwner, pPrimary, pDacl, pSource);
        }
        finally
        {
            if (impersonating) RevertToSelf();
            if (hImp != IntPtr.Zero) CloseHandle(hImp);
            if (hBorrow != IntPtr.Zero) CloseHandle(hBorrow);
        }
    }

    // Service and task tokens lack SeCreateTokenPrivilege, so borrow one that has it.
    private static IntPtr FindTokenWithPrivilege(string privilege)
    {
        LUID target;
        if (!LookupPrivilegeValue(null, privilege, out target)) return IntPtr.Zero;

        string[] names = { "winlogon", "services", "lsass", "smss", "csrss", "svchost" };
        foreach (string name in names)
        {
            Process[] procs = Process.GetProcessesByName(name);
            foreach (Process p in procs)
            {
                IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION, false, p.Id);
                if (hProc == IntPtr.Zero)
                {
                    Log("borrow: open " + name + " pid=" + p.Id + " failed " + LastError());
                    continue;
                }
                try
                {
                    IntPtr hTok;
                    if (!OpenProcessToken(hProc, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES, out hTok))
                    {
                        Log("borrow: token " + name + " pid=" + p.Id + " failed " + LastError());
                        continue;
                    }
                    bool has = TokenHasPrivilege(hTok, target);
                    Log("borrow: " + name + " pid=" + p.Id + " hasPriv=" + has);
                    if (has)
                    {
                        Log("synthetic: borrowing token of " + name + " pid=" + p.Id);
                        return hTok;
                    }
                    CloseHandle(hTok);
                }
                finally { CloseHandle(hProc); }
            }
        }
        return IntPtr.Zero;
    }

    private static bool TokenHasPrivilege(IntPtr hToken, LUID target)
    {
        int size = 0;
        GetTokenInformation(hToken, TokenPrivilegesClass, IntPtr.Zero, 0, out size);
        if (size <= 0) return false;

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(hToken, TokenPrivilegesClass, buffer, size, out size)) return false;
            int count = Marshal.ReadInt32(buffer);
            for (int i = 0; i < count; i++)
            {
                LUID luid = (LUID)Marshal.PtrToStructure((IntPtr)((long)buffer + 4 + i * 12), typeof(LUID));
                if (luid.LowPart == target.LowPart && luid.HighPart == target.HighPart) return true;
            }
            return false;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static bool EnablePrivilegeOnToken(IntPtr hToken, string name)
    {
        LUID luid;
        if (!LookupPrivilegeValue(null, name, out luid)) return false;

        TOKEN_PRIVILEGES_1 state = new TOKEN_PRIVILEGES_1();
        state.PrivilegeCount = 1;
        state.Privileges.Luid = luid;
        state.Privileges.Attributes = SE_PRIVILEGE_ENABLED;

        bool ok = AdjustTokenPrivileges(hToken, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
        return ok && Marshal.GetLastWin32Error() != ERROR_NOT_ALL_ASSIGNED;
    }

    // The real token's default DACL is known to be compatible with everything Windows
    // does at process start-up; synthesise an equivalent one only as a fallback.
    private static IntPtr BuildDefaultDacl(IntPtr hTi, IntPtr[] keySids, List<IntPtr> allocated)
    {
        try
        {
            int size = 0;
            GetTokenInformation(hTi, 6 /*TokenDefaultDacl*/, IntPtr.Zero, 0, out size);
            if (size > 0)
            {
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    if (GetTokenInformation(hTi, 6, buffer, size, out size))
                    {
                        IntPtr pAclSrc = Marshal.ReadIntPtr(buffer);
                        if (pAclSrc != IntPtr.Zero)
                        {
                            int aclSize = Marshal.ReadInt16(pAclSrc, 2) & 0xFFFF;
                            if (aclSize > 0)
                            {
                                IntPtr pAclCopy = Marshal.AllocHGlobal(aclSize);
                                allocated.Add(pAclCopy);
                                byte[] bytes = new byte[aclSize];
                                Marshal.Copy(pAclSrc, bytes, 0, aclSize);
                                Marshal.Copy(bytes, 0, pAclCopy, aclSize);

                                IntPtr pDacl = Marshal.AllocHGlobal(8);
                                allocated.Add(pDacl);
                                Marshal.WriteIntPtr(pDacl, 0, pAclCopy);
                                return pDacl;
                            }
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }
        catch (Exception ex) { Log("synthetic: default dacl " + ex.Message); }

        IntPtr pAcl = Marshal.AllocHGlobal(512);
        allocated.Add(pAcl);
        if (!InitializeAcl(pAcl, 512, 2))
        {
            Log("synthetic: InitializeAcl " + LastError());
            return IntPtr.Zero;
        }
        AddAce(pAcl, 0x10000000, keySids[0], "SYSTEM");
        AddAce(pAcl, 0x10000000, keySids[1], "Administrators");
        AddAce(pAcl, 0x10000000, keySids[2], "TrustedInstaller");
        AddAce(pAcl, 0xA0000000, keySids[3], "Everyone");

        IntPtr pResult = Marshal.AllocHGlobal(8);
        allocated.Add(pResult);
        Marshal.WriteIntPtr(pResult, 0, pAcl);
        return pResult;
    }

    private static void AddAce(IntPtr pAcl, uint mask, IntPtr pSid, string label)
    {
        if (!AddAccessAllowedAce(pAcl, 2, mask, pSid))
            Log("synthetic: AddAccessAllowedAce(" + label + ") " + LastError());
    }

    private static IntPtr MakeSid(string value)
    {
        SecurityIdentifier sid = new SecurityIdentifier(value);
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        IntPtr p = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, p, bytes.Length);
        return p;
    }

    private static List<LUID> ReadPrivilegeLuids(IntPtr hToken)
    {
        int size = 0;
        GetTokenInformation(hToken, TokenPrivilegesClass, IntPtr.Zero, 0, out size);
        if (size <= 0) throw new Exception("size " + LastError());

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(hToken, TokenPrivilegesClass, buffer, size, out size))
                throw new Exception("read " + LastError());
            int count = Marshal.ReadInt32(buffer);
            List<LUID> list = new List<LUID>();
            for (int i = 0; i < count; i++)
                list.Add((LUID)Marshal.PtrToStructure((IntPtr)((long)buffer + 4 + i * 12), typeof(LUID)));
            return list;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static LUID ReadAuthenticationId(IntPtr hToken)
    {
        int size = 0;
        GetTokenInformation(hToken, 10, IntPtr.Zero, 0, out size);
        if (size <= 0) return new LUID();
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(hToken, 10, buffer, size, out size)) return new LUID();
            return (LUID)Marshal.PtrToStructure((IntPtr)((long)buffer + 8), typeof(LUID));
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    #endregion

    #region native

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES
    {
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES_1
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privileges;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public int Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess,
        IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(IntPtr TokenHandle, int TokenInformationClass,
        ref uint TokenInformation, uint TokenInformationLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUser(IntPtr hToken, string lpApplicationName,
        StringBuilder lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
        bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessWithTokenW(IntPtr hToken, uint dwLogonFlags,
        string lpApplicationName, StringBuilder lpCommandLine, uint dwCreationFlags,
        IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr hThread);

    [DllImport("advapi32.dll", EntryPoint = "AdjustTokenPrivileges", SetLastError = true)]
    private static extern bool AdjustTokenPrivilegesRaw(IntPtr TokenHandle, bool DisableAllPrivileges,
        IntPtr NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES_1 NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeName(string lpSystemName, ref LUID lpLuid,
        StringBuilder lpName, ref int cchName);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass,
        IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertSidToStringSid(IntPtr Sid, out IntPtr StringSid);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateNamedPipeW(string lpName, uint dwOpenMode, uint dwPipeMode,
        uint nMaxInstances, uint nOutBufferSize, uint nInBufferSize, uint nDefaultTimeOut,
        IntPtr lpSecurityAttributes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ConnectNamedPipe(IntPtr hNamedPipe, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DisconnectNamedPipe(IntPtr hNamedPipe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr Pipe, out uint ClientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToRead,
        out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite,
        out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WaitNamedPipeW(string lpNamedPipeName, uint nTimeOut);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string StringSecurityDescriptor, uint StringSDRevision, out IntPtr SecurityDescriptor,
        out uint SecurityDescriptorSize);

    private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    [DllImport("advapi32.dll")]
    private static extern uint LsaOpenPolicy(IntPtr SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
        uint DesiredAccess, out IntPtr PolicyHandle);

    [DllImport("advapi32.dll")]
    private static extern uint LsaAddAccountRights(IntPtr PolicyHandle, byte[] AccountSid,
        LSA_UNICODE_STRING[] UserRights, uint CountOfRights);

    [DllImport("advapi32.dll")]
    private static extern uint LsaRemoveAccountRights(IntPtr PolicyHandle, byte[] AccountSid,
        bool AllRights, LSA_UNICODE_STRING[] UserRights, uint CountOfRights);

    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);

    [DllImport("advapi32.dll")]
    private static extern uint LsaNtStatusToWinError(uint Status);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ImpersonateLoggedOnUser(IntPtr hToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool RevertToSelf();

    [DllImport("ntdll.dll")]
    private static extern int NtCreateToken(out IntPtr TokenHandle, uint DesiredAccess,
        IntPtr ObjectAttributes, int TokenType, ref LUID AuthenticationId, ref long ExpirationTime,
        IntPtr User, IntPtr Groups, IntPtr Privileges, IntPtr Owner, IntPtr PrimaryGroup,
        IntPtr DefaultDacl, IntPtr TokenSource);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool InitializeAcl(IntPtr pAcl, uint nAclLength, uint dwAclRevision);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AddAccessAllowedAce(IntPtr pAcl, uint dwAceRevision,
        uint AccessMask, IntPtr pSid);

    private static bool EnablePrivilege(string name)
    {
        IntPtr hToken = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hToken))
            {
                Log("privilege " + name + ": OpenProcessToken " + LastError());
                return false;
            }

            LUID luid;
            if (!LookupPrivilegeValue(null, name, out luid))
            {
                Log("privilege " + name + ": LookupPrivilegeValue " + LastError());
                return false;
            }

            TOKEN_PRIVILEGES_1 state = new TOKEN_PRIVILEGES_1();
            state.PrivilegeCount = 1;
            state.Privileges.Luid = luid;
            state.Privileges.Attributes = SE_PRIVILEGE_ENABLED;

            bool ok = AdjustTokenPrivileges(hToken, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
            int err = Marshal.GetLastWin32Error();
            if (!ok || err == ERROR_NOT_ALL_ASSIGNED)
            {
                Log("privilege " + name + ": not held (err=" + err + ")");
                return false;
            }
            return true;
        }
        finally
        {
            if (hToken != IntPtr.Zero) CloseHandle(hToken);
        }
    }

    #endregion
}
