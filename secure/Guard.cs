using System.Text.Json.Nodes;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

static class Guard {
    public static string Tailscale=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"Tailscale\tailscale.exe");
    static async Task<JsonObject> Get(string args,CancellationToken ct){
        using var proc=Process.Start(new ProcessStartInfo(Tailscale,args) {UseShellExecute=false,RedirectStandardOutput=true,CreateNoWindow=true})!;
        var output=await proc.StandardOutput.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        if(proc.ExitCode!=0)throw new IOException("Cannot verify Tailscale status.");
        return JsonNode.Parse(output)!.AsObject();
    }
    public static async Task Check(bool publish,string mode,CancellationToken ct){
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);limit.CancelAfter(10000);
        var cfg=JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory,"service.json")))!;
        if(mode!="probe" && (cfg["redirect"]==null || !Wire.Allowed(mode,cfg["maxMode"]?.ToString()??"probe")))
            throw new UnauthorizedAccessException("Mode not enabled by administrator");
        if((await Get("serve status --json",limit.Token)).Count!=0) throw new IOException("Existing Serve or Funnel routes");
        if(!publish)return;
        if(mode!="probe")throw new UnauthorizedAccessException("Only probe may be published.");
        var status=await Get("status --json",limit.Token);
        var self=status["Self"]!;
        if(status["BackendState"]?.ToString()!="Running"||self["DNSName"]!.ToString().TrimEnd('.')!=cfg["host"]!.ToString()
            ||self["CapMap"]?.AsObject().ContainsKey("funnel")!=true)throw new IOException("Verify device-specific Funnel permission and DNS first.");
        Console.WriteLine("公開対象 "+cfg["host"]+" / "+mode+" / 最長60分。公開する場合のみ OPEN と入力してください。");
        if(Console.ReadLine()!="OPEN")throw new OperationCanceledException();
        if((await Get("serve status --json",ct)).Count!=0)throw new IOException("Routes changed");
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool PeekNamedPipe(SafePipeHandle pipe,IntPtr a,uint b,IntPtr c,IntPtr d,IntPtr e);
    public static async Task Watch(NamedPipeClientStream pipe,CancellationTokenSource limit,Process? funnel){
        try {
            while(!limit.IsCancellationRequested && PeekNamedPipe(pipe.SafePipeHandle,0,0,0,0,0))
                await Task.Delay(150,limit.Token);
        } catch(OperationCanceledException){} catch(ObjectDisposedException){}
        finally {
            try { if(funnel!=null&&!funnel.HasExited)funnel.Kill(true); }
            finally { await limit.CancelAsync(); }
        }
    }
}