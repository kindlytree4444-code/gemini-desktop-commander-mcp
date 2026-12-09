using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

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
    public static async Task Run(string mode,bool publish){
        using var job=new ProcessGroup();
        using var limit=new CancellationTokenSource(TimeSpan.FromMinutes(60));
        var ct=limit.Token;
        await Guard.Check(publish,mode,ct);
        using var p=new NamedPipeClientStream(".",Wire.Name,PipeAccessRights.Read|PipeAccessRights.WriteData|PipeAccessRights.Synchronize,
            PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None);
        await p.ConnectAsync(15000,ct);
        if(!Wire.ServiceSid().Equals(p.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))throw new UnauthorizedAccessException();
        await Wire.Send(p,new JsonObject {["op"]="hello",["mode"]=mode},ct);
        if((await Wire.Read(p,ct))["op"]?.ToString()!="ready") throw new IOException();
        Console.WriteLine($"接続待機中（{mode}）。終了は Ctrl+C。承認番号は自分が開いた画面で確認してください。");
        Console.WriteLine("GDC_READY");
        using var funnel=publish?Process.Start(new ProcessStartInfo(Guard.Tailscale){
            UseShellExecute=false,Arguments="funnel --https=443 http://127.0.0.1:8020"
        }):null;
        if(funnel!=null) {
            funnel.EnableRaisingEvents=true;
            funnel.Exited+=(_,_)=>limit.Cancel();
            if(funnel.HasExited)return;
        }
        Console.WriteLine("R で登録受付を開始、X で終了。自分のブラウザの8桁を入力してEnter。");
        string digits="";
        var observer=Guard.Watch(p,limit,funnel);
        try { while(!ct.IsCancellationRequested){
            using var idle=CancellationTokenSource.CreateLinkedTokenSource(ct);
            idle.CancelAfter(TimeSpan.FromSeconds(15));
            var q=await Wire.Read(p,idle.Token);
            var result=new JsonObject();
            switch(q["op"]?.GetValue<string>()){
                case "ping":
                    if(q["status"]?.GetValue<string>() is {Length:>0} s) Console.WriteLine(JsonSerializer.Serialize(s,Display));
                    if(q["confirmation"]?.GetValue<string>() is {Length:>0} message)Console.WriteLine(message);
                    while(Console.KeyAvailable){
                        var key=Console.ReadKey(true);
                        if(key.Key is ConsoleKey.R or ConsoleKey.X){
                            digits="";result["control"]=key.Key.ToString();break;
                        }
                        if(key.Key==ConsoleKey.Enter){
                            if(digits.Length==8)result["control"]=digits;
                            digits="";Console.WriteLine();break;
                        }
                        if(key.Key==ConsoleKey.Escape){digits="";Console.WriteLine();break;}
                        if(char.IsAsciiDigit(key.KeyChar)&&digits.Length<8){digits+=key.KeyChar;Console.Write('*');}
                    }
                    break;
                case "approve":
                    if(mode=="probe")break;
                    var candidate=q["data"]!.AsObject();
                    var action=q["action"]!.GetValue<string>();
                    if(Desktop.Validate(mode,action,candidate)==null)break;
                    var nonce=RandomNumberGenerator.GetInt32(100000,1000000).ToString();
                    Console.WriteLine("要求 "+JsonSerializer.Serialize(q["id"])+" / "+action+" "+candidate.ToJsonString(Display));
                    Console.WriteLine("許可は "+nonce+" を入力。拒否は Enter。");
                    digits="";
                    if(await Answer(ct)==nonce)result["approved"]=q["id"]!.DeepClone();
                    break;
                default: throw new IOException();
            }
            await Wire.Send(p,result,ct);
        }} finally { await limit.CancelAsync(); await observer; }
    }
    static async Task<string> Answer(CancellationToken ct){
        while(Console.KeyAvailable)Console.ReadKey(true);
        long end=Environment.TickCount64+30000;
        string answer="";
        while(Environment.TickCount64<end){
            await Task.Delay(60,ct);
            if(!Console.KeyAvailable)continue;
            var key=Console.ReadKey(true);
            if(key.Key==ConsoleKey.Enter){Console.WriteLine();return answer;}
            if(char.IsAsciiDigit(key.KeyChar)&&answer.Length<8){answer+=key.KeyChar;Console.Write('*');}
            if(key.Key==ConsoleKey.Escape)return "";
        }
        return "";
    }

}

sealed class ProcessGroup:IDisposable {
    [DllImport("kernel32.dll")]static extern IntPtr CreateJobObjectW(IntPtr a,IntPtr b);
    [DllImport("kernel32.dll")]static extern bool SetInformationJobObject(IntPtr h,int type,byte[] data,int len);
    [DllImport("kernel32.dll")]static extern bool AssignProcessToJobObject(IntPtr h,IntPtr p);
    [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
    readonly IntPtr handle=CreateJobObjectW(0,0);
    public ProcessGroup(){
        if(!Environment.Is64BitProcess)throw new PlatformNotSupportedException();
        var info=new byte[144];BitConverter.GetBytes(0x2000).CopyTo(info,16);
        if(handle==0||!SetInformationJobObject(handle,9,info,info.Length)||!AssignProcessToJobObject(handle,Process.GetCurrentProcess().Handle))
            throw new InvalidOperationException("Job isolation unavailable");
    }
    public void Dispose()=>CloseHandle(handle);
}