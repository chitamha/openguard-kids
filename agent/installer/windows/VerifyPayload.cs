using System;
using System.IO;
using System.Reflection;
using System.Linq;
using System.Security.Cryptography;

class VerifyPayload {
    static void Main(string[] args) {
        var source = Path.GetFullPath(args[1]);
        var temp = Path.Combine(Path.GetFullPath(args[2]),"Máy thử "+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try { Verify(args[0], source, temp); }
        finally { Directory.Delete(temp, true); }
    }

    // Exercise the shipped extraction and IPC code without installing a service,
    // pairing a device, changing DNS or using real credentials.
    static void Verify(string installer, string source, string temp) {
        var assembly = Assembly.LoadFile(Path.GetFullPath(installer));
        var package = assembly.GetType("Package",true);
        var flags = BindingFlags.Static | BindingFlags.NonPublic;
        var clear = package.GetMethod("ClearUninstaller", flags);
        var old = Path.Combine(temp, "Old");
        foreach (var name in new[]{"Uninstall.exe", "Uninstall-"+Guid.NewGuid().ToString("N")+".exe"}) {
            Directory.CreateDirectory(old);
            var file = Path.Combine(old, name);
            File.WriteAllText(file, "old");
            var pending = new[]{@"*1\??\"+file, "", @"*1\??\"+old, ""};
            var extra = Path.Combine(old, "keep.txt");
            File.WriteAllText(extra, "keep");
            foreach (var queue in new[]{pending, new string[0]}) {
                try {
                    clear.Invoke(null, new object[]{old, queue});
                    throw new Exception("Unsafe cleanup");
                } catch (TargetInvocationException e) {
                    if (!(e.InnerException is IOException) || !File.Exists(file)) throw;
                }
                File.Delete(extra);
            }
            clear.Invoke(null, new object[]{old, pending});
            if (Directory.Exists(old)) throw new Exception("Reinstall blocked");
        }
        Console.WriteLine("Reinstall checks passed");
        package.GetMethod("Extract",flags).Invoke(null,new object[]{temp});
        int count = 0;
        foreach(var item in Directory.GetFiles(source,"*",SearchOption.AllDirectories)){
            var target = temp + item.Substring(source.Length);
            using(var sha=SHA256.Create())
            using(var src=File.OpenRead(item))
            using(var dst=File.OpenRead(target)){
                if(!sha.ComputeHash(src).SequenceEqual(sha.ComputeHash(dst))) throw new Exception("Mismatch: "+item);
            }
            count++;
        }
        Console.WriteLine("Exact files: "+count);
        var agent = Path.Combine(temp,"OpenGuardAgent.exe");
        var helper = package.GetMethod("Helper",flags);
        foreach(var mode in new[]{"--self-test","--pair-stdin","--authorize-removal"}){
            var fields=mode=="--pair-stdin"?new[]{"https://openguard-kids.duckdns.org","123"}:mode=="--authorize-removal"?new[]{"","",""}:new string[0];
            int code=(int)helper.Invoke(null,new object[]{agent,mode,fields});
            Console.WriteLine(mode+" "+code);
            if(code!=(mode=="--pair-stdin"?10:mode=="--authorize-removal"?16:0))throw new Exception("Unexpected exit code");
        }
    }
}
