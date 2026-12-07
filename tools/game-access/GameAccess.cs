// Gives the game's own user full access to the game process, so a program started beside it can
// read it and load into it.
//
// The game restricts its process to every access right but PROCESS_VM_WRITE. On Windows a program
// run elevated is unaffected; under wine the restriction hides the game from .NET's process list
// (which opens each process with full access and skips any it cannot) and stops a loader writing into
// it. This restores the default for the process owner and nobody else.
//
// Usage: apogee-game-access.exe
// It finds the game by its image name among this wine session's processes: the pid the launcher
// knows is the Linux one, which is not the process id wine gives the game.
// Exit:  0 access granted and held for every game process, 2 bad arguments, 3 no game process in
//        this session, 4 access could not be granted or did not hold.
//
// Built with wine-mono's C# compiler by scripts/build-game-access.sh, deterministically, so the
// pinned binary can be rebuilt byte for byte from this file.

using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

static class GameAccess
{
    const uint ProcessAllAccess = 0x1FFFFF;
    const uint QueryLimited = 0x1000;
    const uint ReadControlWriteDac = 0x60000;
    const int SeKernelObject = 6;
    const uint OwnerInformation = 1;
    const uint DaclInformation = 4;
    const string GameImage = "ffxiv_dx11.exe";

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("psapi.dll", SetLastError = true)]
    static extern bool EnumProcesses([Out] int[] ids, int size, out int needed);

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

    [DllImport("advapi32.dll")]
    static extern uint GetSecurityInfo(IntPtr handle, int type, uint info, out IntPtr owner, out IntPtr group,
        out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);

    [DllImport("advapi32.dll")]
    static extern uint SetSecurityInfo(IntPtr handle, int type, uint info, IntPtr owner, IntPtr group,
        IntPtr dacl, IntPtr sacl);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr text);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, uint revision,
        out IntPtr descriptor, out uint size);

    [DllImport("advapi32.dll")]
    static extern bool GetSecurityDescriptorDacl(IntPtr descriptor, out bool present, out IntPtr dacl,
        out bool defaulted);

    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr memory);

    static int Main(string[] args)
    {
        if (args.Length != 0)
        {
            Console.Error.WriteLine("usage: apogee-game-access.exe");
            return 2;
        }
        var ids = new int[4096];
        int needed;
        if (!EnumProcesses(ids, ids.Length * sizeof(int), out needed))
        {
            Console.Error.WriteLine("could not list this session's processes");
            return 4;
        }
        int games = 0;
        for (int i = 0; i < needed / sizeof(int); i++)
        {
            if (!IsGame(ids[i]))
            {
                continue;
            }
            games++;
            int result = Hold(ids[i]);
            if (result != 0)
            {
                return result;
            }
        }
        if (games == 0)
        {
            Console.Error.WriteLine("no " + GameImage + " is running in this session");
            return 3;
        }
        return 0;
    }

    static int Hold(int pid)
    {
        // The game applies its restriction early in its own startup. Applying ours, then watching for
        // a few seconds, means a start that raced that moment is corrected rather than undone.
        int held = 0;
        for (int attempt = 0; attempt < 20 && held < 3; attempt++)
        {
            if (HasFullAccess(pid))
            {
                held++;
            }
            else
            {
                held = 0;
                if (!Grant(pid))
                {
                    Console.Error.WriteLine("could not change the access of process " + pid);
                    return 4;
                }
            }
            Thread.Sleep(1000);
        }
        if (held < 3)
        {
            Console.Error.WriteLine("access to process " + pid + " did not hold");
            return 4;
        }
        Console.WriteLine("granted " + pid);
        return 0;
    }

    static bool IsGame(int pid)
    {
        IntPtr process = OpenProcess(QueryLimited, false, pid);
        if (process == IntPtr.Zero)
        {
            return false;
        }
        try
        {
            var name = new StringBuilder(1024);
            int size = name.Capacity;
            if (!QueryFullProcessImageName(process, 0, name, ref size))
            {
                return false;
            }
            string path = name.ToString();
            int slash = path.LastIndexOfAny(new[] { '\\', '/' });
            return string.Equals(path.Substring(slash + 1), GameImage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CloseHandle(process);
        }
    }

    static bool HasFullAccess(int pid)
    {
        IntPtr process = OpenProcess(ProcessAllAccess, false, pid);
        if (process == IntPtr.Zero)
        {
            return false;
        }
        CloseHandle(process);
        return true;
    }

    static bool Grant(int pid)
    {
        IntPtr process = OpenProcess(ReadControlWriteDac, false, pid);
        if (process == IntPtr.Zero)
        {
            return false;
        }
        IntPtr current = IntPtr.Zero, ownerText = IntPtr.Zero, replacement = IntPtr.Zero;
        try
        {
            IntPtr owner, group, dacl, sacl;
            if (GetSecurityInfo(process, SeKernelObject, OwnerInformation, out owner, out group, out dacl,
                    out sacl, out current) != 0 || !ConvertSidToStringSid(owner, out ownerText))
            {
                return false;
            }
            string text = "D:(A;;0x1fffff;;;" + Marshal.PtrToStringUni(ownerText) + ")";
            uint size;
            bool present, defaulted;
            IntPtr granted;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(text, 1, out replacement, out size)
                || !GetSecurityDescriptorDacl(replacement, out present, out granted, out defaulted))
            {
                return false;
            }
            return SetSecurityInfo(process, SeKernelObject, DaclInformation, IntPtr.Zero, IntPtr.Zero, granted,
                IntPtr.Zero) == 0;
        }
        finally
        {
            if (current != IntPtr.Zero) LocalFree(current);
            if (ownerText != IntPtr.Zero) LocalFree(ownerText);
            if (replacement != IntPtr.Zero) LocalFree(replacement);
            CloseHandle(process);
        }
    }
}
