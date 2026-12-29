// Native Windows launcher. The operator chooses the executable and arguments.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;

internal static class WindowsAppContainer
{
    private const uint CreateFlags = 0x4 | 0x400 | 0x80000 | 0x08000000; // suspended, Unicode, extended, no window
    private const int SecurityCapabilitiesAttribute = 0x00020009;
    private const int JobListAttribute = 0x0002000D;
    private const int HandleListAttribute = 0x00020002;
    private const int AllApplicationPackagesPolicyAttribute = 0x0002000F;
    private const int AllApplicationPackagesOptOut = 1;
    private const uint ReadPipe = 0x00100081; // SYNCHRONIZE, FILE_READ_ATTRIBUTES, FILE_READ_DATA
    private const uint WritePipe = 0x00100082; // SYNCHRONIZE, FILE_READ_ATTRIBUTES, FILE_WRITE_DATA
    private const int TokenIsAppContainer = 29;
    private const int TokenCapabilities = 30;
    private const int TokenAppContainerSid = 31;
    private const int TokenIsLessPrivilegedAppContainer = 46;
    private const uint WaitTimeout = 258;
    private const uint TimeoutExitCode = 124;

    // Only fixed launcher diagnostics may be written to stderr.
    private sealed class LauncherGuardException : Exception
    {
        public LauncherGuardException(string message) : base(message) { }
    }

    private static int Main(string[] args)
    {
        bool protocol = false;
        bool lpac = false;
        int first = 0;
        while (first < args.Length)
        {
            if (args[first] == "--stdio" && !protocol) protocol = true;
            else if (args[first] == "--lpac" && !lpac) lpac = true;
            else break;
            first++;
        }
        uint timeout;
        if (args.Length < first + 3 || args[first] != "--timeout-ms" ||
            !UInt32.TryParse(args[first + 1], NumberStyles.None, CultureInfo.InvariantCulture, out timeout) ||
            timeout < 100 || timeout > 60000)
        {
            Console.Error.WriteLine("Usage: aidefender-appcontainer [--stdio] [--lpac] --timeout-ms 100..60000 ABSOLUTE-EXE [ARG...]");
            return 2;
        }

        long deadline = Stopwatch.GetTimestamp() + Stopwatch.Frequency * timeout / 1000;
        try
        {
            int program = first + 2;
            string executable = LocalExecutable(args[program]);
            var command = new StringBuilder();
            for (int i = program; i < args.Length; i++)
            {
                if (i > program) command.Append(' ');
                AppendQuoted(command, args[i]);
            }
            if (command.Length > 32766) throw new LauncherGuardException("Command line too long.");

            RequireService("BFE");
            RequireService("MpsSvc");
            RequireFirewallProfiles();
            uint exitCode;
            bool finished = Run(executable, command, protocol, lpac, deadline, out exitCode);
            TextWriter status = protocol ? Console.Error : Console.Out;
            if (!finished)
            {
                status.WriteLine("{\"status\":\"timeout\"}");
                return 1;
            }
            status.WriteLine("{\"status\":\"exited\",\"exitCode\":" +
                exitCode.ToString(CultureInfo.InvariantCulture) + "}");
            return 0;
        }
        catch (Win32Exception error)
        {
            Console.Error.WriteLine("AppContainer operation failed at {0} (Windows error {1}).",
                error.Message, error.NativeErrorCode);
        }
        catch (LauncherGuardException error)
        {
            Console.Error.WriteLine("AppContainer launch rejected: {0}", error.Message);
        }
        catch (Exception error)
        {
            Console.Error.WriteLine("AppContainer operation failed ({0}).", error.GetType().Name);
        }
        return 2;
    }

    private static string LocalExecutable(string path)
    {
        if (path.Length < 7 || !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) ||
            path[1] != ':' || path[2] != '\\' ||
            path.IndexOf(':', 2) >= 0 || !String.Equals(path, Path.GetFullPath(path), StringComparison.Ordinal) ||
            !String.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase) ||
            new DriveInfo(Path.GetPathRoot(path)).DriveType != DriveType.Fixed)
            throw new LauncherGuardException("Expected a canonical local executable path.");

        if ((File.GetAttributes(path) & FileAttributes.Directory) != 0)
            throw new LauncherGuardException("Expected a file.");
        for (string part = path; part != null; part = Path.GetDirectoryName(part))
        {
            if ((File.GetAttributes(part) & FileAttributes.ReparsePoint) != 0)
                throw new LauncherGuardException("Executable path contains a reparse point.");
        }
        return path;
    }

    private static void AppendQuoted(StringBuilder command, string argument)
    {
        command.Append('"');
        int slashes = 0;
        foreach (char character in argument)
        {
            if (character == '\\')
            {
                slashes++;
                continue;
            }
            command.Append('\\', character == '"' ? 2 * slashes + 1 : slashes);
            command.Append(character);
            slashes = 0;
        }
        command.Append('\\', 2 * slashes).Append('"');
    }

    private static void RequireService(string name)
    {
        using (var service = new ServiceController(name))
            if (service.Status != ServiceControllerStatus.Running)
                throw new LauncherGuardException("Network isolation service is unavailable.");
    }

    private static void RequireFirewallProfiles()
    {
        Type type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true);
        object policy = Activator.CreateInstance(type);
        try
        {
            // Check every profile so a network change does not select a profile already disabled at launch.
            foreach (int profile in new[] { 1, 2, 4 }) // domain, private, public
            {
                object enabled = type.InvokeMember("FirewallEnabled", BindingFlags.GetProperty, null, policy,
                    new object[] { profile });
                if (!(bool)enabled) throw new LauncherGuardException("A Windows Firewall profile is disabled.");
            }
        }
        finally { Marshal.ReleaseComObject(policy); }
    }

    private static uint RemainingMilliseconds(long deadline)
    {
        long ticks = deadline - Stopwatch.GetTimestamp();
        return ticks <= 0 ? 0 : (uint)Math.Ceiling(ticks * 1000.0 / Stopwatch.Frequency);
    }

    private static bool Run(string executable, StringBuilder command, bool protocol, bool lpac, long deadline,
        out uint exitCode)
    {
        exitCode = TimeoutExitCode;
        if (RemainingMilliseconds(deadline) == 0) return false;

        string profile = "AI-Defender.Run." + Guid.NewGuid().ToString("N");
        IntPtr sid;
        Marshal.ThrowExceptionForHR(CreateAppContainerProfile(profile, "AI-Defender", "Temporary restricted process",
            IntPtr.Zero, 0, out sid));
        try
        {
            RequireNoLoopbackExemption(sid);
            return RunInProfile(executable, command, sid, protocol, lpac, deadline, out exitCode);
        }
        finally
        {
            FreeSid(sid);
            Marshal.ThrowExceptionForHR(DeleteAppContainerProfile(profile));
        }
    }

    private static void RequireNoLoopbackExemption(IntPtr expectedSid)
    {
        uint count;
        IntPtr entries;
        uint error = NetworkIsolationGetAppContainerConfig(out count, out entries);
        if (error != 0) throw new Win32Exception((int)error, "NetworkIsolationGetAppContainerConfig");
        int entrySize = 2 * IntPtr.Size; // pointer and DWORD, aligned on pointer size
        IntPtr heap = GetProcessHeap();
        try
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr sid = Marshal.ReadIntPtr(entries, i * entrySize);
                if (sid != IntPtr.Zero && EqualSid(sid, expectedSid))
                    throw new LauncherGuardException("AppContainer has a loopback exemption.");
            }
        }
        finally
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr sid = Marshal.ReadIntPtr(entries, i * entrySize);
                if (sid != IntPtr.Zero) HeapFree(heap, 0, sid);
            }
            if (entries != IntPtr.Zero) HeapFree(heap, 0, entries);
        }
    }

    private static bool RunInProfile(string executable, StringBuilder command, IntPtr sid, bool protocol, bool lpac,
        long deadline, out uint exitCode)
    {
        exitCode = TimeoutExitCode;
        if (RemainingMilliseconds(deadline) == 0) return false;

        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        Require(job != IntPtr.Zero, "CreateJobObject");
        try
        {
            var limits = new JobLimits();
            limits.Basic.Flags = 0x8 | 0x100 | 0x2000; // one process, per-process memory, kill on close
            limits.Basic.ActiveProcessLimit = 1;
            limits.ProcessMemoryLimit = new UIntPtr(512 * 1024 * 1024);
            Require(SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(JobLimits))),
                "SetInformationJobObject");
            ProcessInformation process = CreateSuspended(executable, command, sid, job, protocol, lpac);
            try
            {
                VerifyToken(process.Process, sid, lpac);
                bool inJob;
                Require(IsProcessInJob(process.Process, job, out inJob), "IsProcessInJob");
                if (!inJob) throw new LauncherGuardException("Missing process job.");
                if (RemainingMilliseconds(deadline) == 0) return false;
                if (ResumeThread(process.Thread) != 1) throw new LauncherGuardException("Unable to resume process.");

                uint remaining = RemainingMilliseconds(deadline);
                if (remaining == 0) return false;
                uint wait = WaitForSingleObject(process.Process, remaining);
                if (wait == WaitTimeout) return false;
                Require(wait == 0, "WaitForSingleObject");
                if (RemainingMilliseconds(deadline) == 0) return false;
                Require(GetExitCodeProcess(process.Process, out exitCode), "GetExitCodeProcess");
                return true;
            }
            finally
            {
                // The job owns the process even if token validation failed or the deadline expired.
                CloseHandle(job);
                job = IntPtr.Zero;
                uint ended = WaitForSingleObject(process.Process, 5000);
                CloseHandle(process.Thread);
                CloseHandle(process.Process);
                Require(ended == 0, "WaitForSingleObject after closing the job");
            }
        }
        finally
        {
            if (job != IntPtr.Zero) CloseHandle(job);
        }
    }

    private static ProcessInformation CreateSuspended(string executable, StringBuilder command, IntPtr sid, IntPtr job,
        bool protocol, bool lpac)
    {
        int capabilitiesSize = Marshal.SizeOf(typeof(SecurityCapabilities));
        IntPtr capabilities = Marshal.AllocHGlobal(capabilitiesSize);
        IntPtr jobList = Marshal.AllocHGlobal(IntPtr.Size);
        IntPtr attributes = IntPtr.Zero;
        IntPtr environment = IntPtr.Zero;
        IntPtr handles = IntPtr.Zero;
        IntPtr packagesPolicy = IntPtr.Zero;
        bool initialized = false;
        try
        {
            IntPtr size = IntPtr.Zero;
            int attributeCount = 2 + (protocol ? 1 : 0) + (lpac ? 1 : 0);
            InitializeProcThreadAttributeList(IntPtr.Zero, attributeCount, 0, ref size);
            Require(size != IntPtr.Zero && Marshal.GetLastWin32Error() == 122, "Size of startup attributes");
            attributes = Marshal.AllocHGlobal(size);
            Require(InitializeProcThreadAttributeList(attributes, attributeCount, 0, ref size),
                "InitializeProcThreadAttributeList");
            initialized = true;
            Marshal.StructureToPtr(new SecurityCapabilities { AppContainerSid = sid }, capabilities, false);
            Marshal.WriteIntPtr(jobList, job);
            AddAttribute(attributes, SecurityCapabilitiesAttribute, capabilities, capabilitiesSize);
            AddAttribute(attributes, JobListAttribute, jobList, IntPtr.Size);
            if (lpac)
            {
                packagesPolicy = Marshal.AllocHGlobal(sizeof(int));
                Marshal.WriteInt32(packagesPolicy, AllApplicationPackagesOptOut);
                AddAttribute(attributes, AllApplicationPackagesPolicyAttribute, packagesPolicy, sizeof(int));
            }

            environment = Marshal.StringToHGlobalUni(EnvironmentBlock(sid));
            var startup = new StartupInfoEx();
            startup.StartupInfo.Size = (uint)Marshal.SizeOf(typeof(StartupInfoEx));
            startup.AttributeList = attributes;
            if (protocol)
            {
                handles = Marshal.AllocHGlobal(3 * IntPtr.Size);
                for (int i = 0; i < 3; i++) Marshal.WriteIntPtr(handles, i * IntPtr.Size, IntPtr.Zero);
                PrepareProtocolHandles(handles, ref startup.StartupInfo);
                AddAttribute(attributes, HandleListAttribute, handles, 3 * IntPtr.Size);
            }
            ProcessInformation process;
            Require(CreateProcessW(executable, command, IntPtr.Zero, IntPtr.Zero, protocol, CreateFlags,
                environment, Environment.SystemDirectory, ref startup, out process), "CreateProcessW");
            return process;
        }
        finally
        {
            if (initialized) DeleteProcThreadAttributeList(attributes);
            if (handles != IntPtr.Zero)
            {
                for (int i = 0; i < 3; i++)
                {
                    IntPtr handle = Marshal.ReadIntPtr(handles, i * IntPtr.Size);
                    if (handle != IntPtr.Zero) CloseHandle(handle);
                }
                Marshal.FreeHGlobal(handles);
            }
            Marshal.FreeHGlobal(attributes);
            Marshal.FreeHGlobal(environment);
            Marshal.FreeHGlobal(packagesPolicy);
            Marshal.FreeHGlobal(capabilities);
            Marshal.FreeHGlobal(jobList);
        }
    }

    private static void PrepareProtocolHandles(IntPtr handles, ref StartupInfo startup)
    {
        IntPtr input = GetStdHandle(-10);
        IntPtr output = GetStdHandle(-11);
        if (input == output || !IsClientBytePipe(input) || !IsClientBytePipe(output))
            throw new LauncherGuardException("Protocol requires distinct client byte pipes.");

        startup.Input = DuplicateForChild(input, ReadPipe);
        Marshal.WriteIntPtr(handles, 0, startup.Input);
        startup.Output = DuplicateForChild(output, WritePipe);
        Marshal.WriteIntPtr(handles, IntPtr.Size, startup.Output);

        IntPtr sink = CreateFileW(@"\\.\NUL", WritePipe, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        Require(sink != new IntPtr(-1), "Open NUL for guest stderr");
        try { startup.Error = DuplicateForChild(sink, WritePipe); }
        finally { CloseHandle(sink); }
        Marshal.WriteIntPtr(handles, 2 * IntPtr.Size, startup.Error);
        startup.Flags = 0x100; // STARTF_USESTDHANDLES
    }

    private static bool IsClientBytePipe(IntPtr handle)
    {
        uint flags;
        return GetFileType(handle) == 3 &&
            GetNamedPipeInfo(handle, out flags, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) && flags == 0;
    }

    private static IntPtr DuplicateForChild(IntPtr source, uint access)
    {
        IntPtr self = GetCurrentProcess();
        IntPtr target;
        // The Node-created ends can be duplex and can carry WRITE_DAC. Drop both kinds of extra access.
        Require(DuplicateHandle(self, source, self, out target, access, true, 0), "Duplicate protocol handle");
        return target;
    }

    private static string EnvironmentBlock(IntPtr sid)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        IntPtr path;
        Marshal.ThrowExceptionForHR(GetAppContainerFolderPath(new SecurityIdentifier(sid).Value, out path));
        try
        {
            string data = Marshal.PtrToStringUni(path);
            string temp = Path.Combine(data, "Temp");
            // StringToHGlobalUni appends the second NUL required by CreateProcessW.
            return "LOCALAPPDATA=" + data + "\0SystemRoot=" + windows + "\0TEMP=" + temp +
                "\0TMP=" + temp + "\0windir=" + windows + "\0";
        }
        finally { Marshal.FreeCoTaskMem(path); }
    }

    private static void AddAttribute(IntPtr list, int attribute, IntPtr value, int size)
    {
        Require(UpdateProcThreadAttribute(list, 0, new IntPtr(attribute), value, new IntPtr(size),
            IntPtr.Zero, IntPtr.Zero), "UpdateProcThreadAttribute " + attribute);
    }

    private static void VerifyToken(IntPtr process, IntPtr sid, bool lpac)
    {
        IntPtr token;
        uint rights = lpac ? 0xAu : 0x8u; // TOKEN_QUERY, plus TOKEN_DUPLICATE for the LPAC access check
        Require(OpenProcessToken(process, rights, out token), "OpenProcessToken");
        try
        {
            if (!CheckToken(token, TokenIsAppContainer, value => Marshal.ReadInt32(value) != 0))
                throw new LauncherGuardException("Process token is not an AppContainer token.");
            if (!CheckToken(token, TokenCapabilities, value => Marshal.ReadInt32(value) == 0))
                throw new LauncherGuardException("AppContainer token has capabilities or could not be verified.");
            if (!CheckToken(token, TokenAppContainerSid, value => {
                    IntPtr actual = Marshal.ReadIntPtr(value);
                    return actual != IntPtr.Zero && EqualSid(actual, sid);
                })) throw new LauncherGuardException("AppContainer token does not match the created profile.");
            if (lpac && !CheckLpac(token, sid))
                throw new LauncherGuardException("Process did not receive a least-privileged AppContainer token.");
        }
        finally { CloseHandle(token); }
    }

    private static bool CheckLpac(IntPtr token, IntPtr sid)
    {
        uint isLpac, size;
        if (GetTokenDword(token, TokenIsLessPrivilegedAppContainer, out isLpac, sizeof(uint), out size))
            return size == sizeof(uint) && isLpac != 0;
        int error = Marshal.GetLastWin32Error();
        if (error != 87 && error != 50)
            throw new Win32Exception(error, "GetTokenInformation for LPAC");

        // Some builds reject this token information class. Verify the opt-out effect
        // on the suspended child's token without granting access to any real resource.
        IntPtr identificationToken;
        Require(DuplicateToken(token, 1, out identificationToken), "DuplicateToken for LPAC"); // SecurityIdentification
        try
        {
            return AllowsPackageRead(identificationToken, new SecurityIdentifier(sid).Value)
                && !AllowsPackageRead(identificationToken, "S-1-15-2-1");
        }
        finally { CloseHandle(identificationToken); }
    }

    private static bool AllowsPackageRead(IntPtr token, string packageSid)
    {
        IntPtr descriptor;
        // Everyone satisfies the user portion. Only the package ACE can satisfy the AppContainer portion.
        string sddl = "O:SYG:SYD:(A;;0x1;;;WD)(A;;0x1;;;" + packageSid + ")";
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out descriptor, IntPtr.Zero),
            "Build LPAC access-check descriptor");
        try
        {
            var mapping = new GenericMapping { Read = 1, Write = 2, Execute = 4, All = 7 };
            PrivilegeSet privileges;
            uint size = (uint)Marshal.SizeOf(typeof(PrivilegeSet));
            uint granted;
            bool allowed;
            Require(AccessCheck(descriptor, token, 1, ref mapping, out privileges, ref size, out granted, out allowed),
                "AccessCheck for LPAC");
            return allowed;
        }
        finally { LocalFree(descriptor); }
    }

    private static bool CheckToken(IntPtr token, int kind, Func<IntPtr, bool> validate)
    {
        uint size;
        GetTokenInformation(token, kind, IntPtr.Zero, 0, out size);
        Require(size != 0 && Marshal.GetLastWin32Error() == 122, "Size of token information " + kind);
        IntPtr buffer = Marshal.AllocHGlobal(checked((int)size));
        try
        {
            Require(GetTokenInformation(token, kind, buffer, size, out size), "GetTokenInformation " + kind);
            return validate(buffer);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static void Require(bool succeeded, string operation)
    {
        if (!succeeded) throw new Win32Exception(Marshal.GetLastWin32Error(), operation);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityCapabilities
    {
        public IntPtr AppContainerSid, Capabilities;
        public uint CapabilityCount, Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GenericMapping
    {
        public uint Read, Write, Execute, All;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PrivilegeSet
    {
        public uint Count, Control, LuidLow;
        public int LuidHigh;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public uint Size;
        public IntPtr Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
        public ushort ShowWindow, ReservedSize;
        public IntPtr ReservedBytes, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        public StartupInfo StartupInfo;
        public IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicJobLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobLimits
    {
        public BasicJobLimits Basic;
        public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemory, PeakJobMemory;
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CreateAppContainerProfile(string name, string display, string description,
        IntPtr capabilities, uint count, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DeleteAppContainerProfile(string name);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetAppContainerFolderPath(string sid, out IntPtr path);
    [DllImport("advapi32.dll")] private static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("advapi32.dll")] private static extern bool EqualSid(IntPtr left, IntPtr right);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, uint size, out uint used);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenDword(IntPtr token, int kind, out uint value, uint size, out uint used);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateToken(IntPtr token, int impersonationLevel, out IntPtr duplicate);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string descriptor, uint revision,
        out IntPtr result, IntPtr resultSize);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AccessCheck(IntPtr descriptor, IntPtr token, uint desired,
        ref GenericMapping mapping, out PrivilegeSet privileges, ref uint privilegeSize, out uint granted,
        out bool allowed);
    [DllImport("firewallapi.dll")]
    private static extern uint NetworkIsolationGetAppContainerConfig(out uint count, out IntPtr entries);
    [DllImport("kernel32.dll")] private static extern IntPtr GetProcessHeap();
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll")] private static extern bool HeapFree(IntPtr heap, uint flags, IntPtr block);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr key, IntPtr value,
        IntPtr size, IntPtr previous, IntPtr used);
    [DllImport("kernel32.dll")] private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory,
        ref StartupInfoEx startup, out ProcessInformation process);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int kind, ref JobLimits limits, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool inJob);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr h, uint time);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int standard);
    [DllImport("kernel32.dll")] private static extern uint GetFileType(IntPtr file);
    [DllImport("kernel32.dll")]
    private static extern bool GetNamedPipeInfo(IntPtr pipe, out uint flags, IntPtr output, IntPtr input,
        IntPtr instances);
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr source, IntPtr destinationProcess,
        out IntPtr destination, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr attributes, uint disposition,
        uint flags, IntPtr template);
}
