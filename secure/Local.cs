using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Runtime.InteropServices;

static class Local {
    static readonly JsonSerializerOptions Display=new(){
        Encoder=System.Text.Encodings.Web.JavaScriptEncoder.Create(System.Text.Unicode.UnicodeRanges.BasicLatin,
            System.Text.Unicode.UnicodeRanges.Hiragana,System.Text.Unicode.UnicodeRanges.Katakana,
            System.Text.Unicode.UnicodeRanges.CjkUnifiedIdeographs,System.Text.Unicode.UnicodeRanges.CjkSymbolsandPunctuation)
    };
    public static async Task Verify(){
        using var limit=new CancellationTokenSource(20000);
        var ct=limit.Token;
        await Guard.Check(false,"probe",ct);
        using var p=new NamedPipeClientStream(".",Wire.Name,PipeAccessRights.Read|PipeAccessRights.WriteData|PipeAccessRights.Synchronize,
            PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None);
        await p.ConnectAsync(10000,ct);
        if(!Wire.ServiceSid().Equals(p.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))throw new UnauthorizedAccessException();
        await Wire.Send(p,new JsonObject {["op"]="hello",["mode"]="probe"},ct);
        if((await Wire.Read(p,ct))["op"]?.ToString()!="ready")throw new IOException();
        using var h=new HttpClient(new HttpClientHandler{UseProxy=false}){BaseAddress=new Uri("http://127.0.0.1:8020")};
        if((int)(await h.GetAsync("/mcp",ct)).StatusCode!=403)throw new IOException("host check");
        h.DefaultRequestHeaders.Host=JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory,"service.json")))!["host"]!.ToString();
        if((int)(await h.GetAsync("/mcp",ct)).StatusCode!=401)throw new IOException("bearer check");
        if(!(await h.GetAsync("/.well-known/oauth-authorization-server",ct)).IsSuccessStatusCode)throw new IOException("discovery");
        Console.WriteLine("PASS service SID, IPC, Host, unauthenticated MCP, metadata");
    }
    // The GUI is itself a member. Keeping the job handle for its process lifetime also
    // puts every foreground Funnel in the job from the moment Windows creates it.
    static readonly Lazy<ProcessGroup> FunnelJob = new(() => new ProcessGroup());

    public static async Task Run(BridgeWindow window, string mode, bool publish, CancellationTokenSource limit) {
        var ct = limit.Token;
        using var pipe = new NamedPipeClientStream(".", Wire.Name,
            PipeAccessRights.Read | PipeAccessRights.WriteData | PipeAccessRights.Synchronize,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
        using var closePipe = ct.Register(pipe.Dispose);
        using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(ct)) {
            handshake.CancelAfter(TimeSpan.FromSeconds(15));
            await pipe.ConnectAsync(15000, handshake.Token);
            if (!Wire.ServiceSid().Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))
                throw new UnauthorizedAccessException("パイプの所有者がサービスと一致しません。");
            await Wire.Send(pipe, new JsonObject { ["op"] = "hello", ["mode"] = mode }, handshake.Token);
            if ((await Wire.Read(pipe, handshake.Token))["op"]?.ToString() != "ready")
                throw new IOException("サービスから接続確認が届きませんでした。");
        }

        using var funnel = publish ? new Process { StartInfo = new ProcessStartInfo(Guard.Tailscale,
            "funnel --https=443 http://127.0.0.1:8020") {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        } } : null;
        if (funnel != null) {
            if (mode != "probe") throw new UnauthorizedAccessException("公開できるのは probe だけです。");
            _ = FunnelJob.Value;
            var routes = await Guard.Routes(ct);
            if (!routes.Passed) throw new IOException(routes.Reason);
            ct.ThrowIfCancellationRequested();
            funnel.OutputDataReceived += (_, e) => { if (e.Data != null) window.PostLog(e.Data); };
            funnel.ErrorDataReceived += (_, e) => { if (e.Data != null) window.PostLog(e.Data); };
            if (!funnel.Start()) throw new IOException("Funnel を起動できません。");
        }
        var observer = Guard.Watch(pipe, limit, funnel);
        try {
            funnel?.BeginOutputReadLine();
            funnel?.BeginErrorReadLine();
            await window.InvokeAsync(window.Connected, ct);
            while (!ct.IsCancellationRequested) {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                idle.CancelAfter(TimeSpan.FromSeconds(15));
                var request = await Wire.Read(pipe, idle.Token);
                var reply = new JsonObject();
                switch (request["op"]?.GetValue<string>()) {
                    case "ping":
                        var status = request["status"]?.GetValue<string>();
                        var confirmation = request["confirmation"]?.GetValue<string>();
                        var control = await window.InvokeAsync(() => window.Ping(
                            string.IsNullOrEmpty(status) ? null : JsonSerializer.Serialize(status, Display), confirmation), ct);
                        if (control != null) reply["control"] = control;
                        break;
                    case "approve":
                        if (mode != "probe" && request["id"] is JsonValue id &&
                            request["action"]?.GetValue<string>() is string action && request["data"] is JsonObject data &&
                            Desktop.Validate(mode, action, data) != null &&
                            await window.InvokeAsync<bool>(token => window.Approve(id.ToJsonString(Display), action,
                                data.ToJsonString(Display), data["file"]?.GetValue<string>() ?? action, token), ct))
                            reply["approved"] = id.DeepClone();
                        break;
                    default: throw new InvalidDataException("サービスから不明な要求を受け取りました。");
                }
                ct.ThrowIfCancellationRequested();
                await Wire.Send(pipe, reply, ct);
            }
        } finally {
            await limit.CancelAsync();
            await observer;
        }
    }
}

sealed class ProcessGroup:IDisposable {
    [DllImport("kernel32.dll")]static extern IntPtr CreateJobObjectW(IntPtr a,IntPtr b);
    [DllImport("kernel32.dll")]static extern bool SetInformationJobObject(IntPtr h,int type,byte[] data,int len);
    [DllImport("kernel32.dll")]static extern bool AssignProcessToJobObject(IntPtr h,IntPtr p);
    [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
    readonly IntPtr handle=CreateJobObjectW(0,0);
    public ProcessGroup(Process? member = null){
        using var current = member == null ? Process.GetCurrentProcess() : null;
        if(!Environment.Is64BitProcess)throw new PlatformNotSupportedException();
        var info=new byte[144];BitConverter.GetBytes(0x2000).CopyTo(info,16);
        if(handle==0||!SetInformationJobObject(handle,9,info,info.Length)||!AssignProcessToJobObject(handle,(member ?? current!).Handle)) {
            if (handle != 0) CloseHandle(handle);
            throw new InvalidOperationException("Funnel を終了ジョブで保護できません。");
        }
    }
    public void Dispose()=>CloseHandle(handle);
}
