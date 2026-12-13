using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

internal static class WindowsAppContainerProbe
{
    private static int Main(string[] args)
    {
        switch (args[0])
        {
            case "ok": return 17;
            case "arguments": return args.Length == 5 && args[1] == "" && args[2] == "two words" &&
                args[3] == "quote\"value" && args[4] == @"ending\" ? 17 : 18;
            case "socket": return Connect(IPAddress.Parse(args[1]), Int32.Parse(args[2]));
            case "broker": return Broker(args);
            case "file":
                try { return File.ReadAllText(args[1]) == "private fixture" ? 0 : 20; }
                catch (UnauthorizedAccessException) { return 43; }
            case "env": return Environment.GetEnvironmentVariable("AIDEFENDER_PRIVATE_FIXTURE") == null ? 44 : 0;
            case "profile": return Profile(args[1] == "wait");
            case "spawn":
                try
                {
                    var start = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, "ok");
                    start.UseShellExecute = false;
                    using (Process child = Process.Start(start))
                        return child.WaitForExit(3000) && child.ExitCode == 17 ? 0 : 22;
                }
                catch (Win32Exception error)
                {
                    return error.NativeErrorCode == 5 || error.NativeErrorCode == 1816 ? 45 : 23;
                }
            case "wait": Thread.Sleep(30000); return 0;
            default: return 19;
        }
    }

    private static int Profile(bool wait)
    {
        string localData = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        string temporary = Environment.GetEnvironmentVariable("TEMP");
        if (String.IsNullOrEmpty(localData) || temporary != Path.Combine(localData, "Temp")) return 26;
        Directory.CreateDirectory(temporary);
        using (var marker = new FileStream(Path.Combine(temporary, "fixture.txt"), FileMode.CreateNew))
        {
            marker.WriteByte(71);
            marker.Flush();
            Console.WriteLine(localData);
            Console.Out.Flush();
            if (wait) Thread.Sleep(30000);
        }
        return 17;
    }

    private static int Broker(string[] args)
    {
        string scenario = args[1];
        if (scenario == "isolated")
        {
            int direct = Connect(IPAddress.Parse(args[2]), Int32.Parse(args[3]));
            if (direct != 42 && direct != 46) return 50;
            if (!HasDirectionalHandles()) return 51;
            Console.Error.WriteLine("{\"status\":\"exited\",\"exitCode\":900}");
        }

        Stream request = Console.OpenStandardOutput();
        switch (scenario)
        {
            case "isolated": Send(request, "st"); Thread.Sleep(100); Send(request, "atus\n"); break;
            case "two": Send(request, "status\nsecond\n"); break;
            case "unknown": Send(request, "missing\n"); break;
            case "url": Send(request, "https://fixture.example.com/status\n"); break;
            case "bytes": request.Write(new byte[] { 0xf3, 116, 97, 116, 117, 115, 10 }, 0, 7); break;
            case "oversize": Send(request, new string('a', 65) + "\n"); break;
            case "fragment": Send(request, "status"); Thread.Sleep(30000); return 52;
            case "stall": Send(request, "status\n"); Thread.Sleep(30000); return 53;
            case "leave": Send(request, "status\n"); Thread.Sleep(375); return 17;
            default: return 54;
        }
        string reply = Console.ReadLine();
        string expected = scenario == "isolated" || scenario == "two"
            ? "{\"status\":\"ok\",\"bodyBase64\":\"Zml4dHVyZQ==\"}" : "{\"status\":\"denied\"}";
        return reply == expected && Console.ReadLine() == null ? 17 : 55;
    }

    private static void Send(Stream pipe, string message)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(message);
        pipe.Write(bytes, 0, bytes.Length);
        pipe.Flush();
    }

    private static bool HasDirectionalHandles()
    {
        byte[] buffer = { 0 };
        uint count;
        bool write = WriteFile(GetStdHandle(-10), buffer, 1, out count, IntPtr.Zero);
        if (write || Marshal.GetLastWin32Error() != 5) return false;
        bool read = ReadFile(GetStdHandle(-11), buffer, 1, out count, IntPtr.Zero);
        return !read && Marshal.GetLastWin32Error() == 5;
    }

    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int standard);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(IntPtr handle, byte[] data, uint length, out uint size, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(IntPtr handle, byte[] data, uint length, out uint size, IntPtr overlapped);

    private static int Connect(IPAddress address, int port)
    {
        try
        {
            using (var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                socket.ReceiveTimeout = 2000;
                IAsyncResult pending = socket.BeginConnect(address, port, null, null);
                using (WaitHandle ready = pending.AsyncWaitHandle)
                    if (!ready.WaitOne(1200)) return 46; // Connect stayed pending; the peer never accepted.
                socket.EndConnect(pending);
                byte[] marker = new byte[1];
                return socket.Receive(marker) == 1 && marker[0] == 71 ? 0 : 24;
            }
        }
        catch (SocketException error) { return error.SocketErrorCode == SocketError.AccessDenied ? 42 : 25; }
    }
}
