using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

static class Local {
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
        var observer=Guard.Watch(p,limit,funnel);
        try { while(!ct.IsCancellationRequested){
            using var idle=CancellationTokenSource.CreateLinkedTokenSource(ct);
            idle.CancelAfter(TimeSpan.FromSeconds(15));
            var q=await Wire.Read(p,idle.Token);
            var result=new JsonObject();
            switch(q["op"]?.GetValue<string>()){
                case "ping":
                    if(q["status"]?.GetValue<string>() is {Length:>0} s) Console.WriteLine(JsonSerializer.Serialize(s));
                    break;
                case "pair":
                    var uri=q["redirect"]!.GetValue<string>();
                    if(!Auth.RedirectOk(uri))break;
                    Console.WriteLine("接続要求 "+JsonSerializer.Serialize(uri)+" / "+JsonSerializer.Serialize(q["client"]));
                    Console.WriteLine("自分で開始した場合のみブラウザに表示された8桁を入力（拒否はEnter）");
                    result["pin"]=await Answer(ct); break;
                case "rpc": result=await Rpc(mode,q["request"]!.AsObject(),ct);break;
                default: throw new IOException();
            }
            await Wire.Send(p,result,ct);
        }} finally { await limit.CancelAsync(); await observer; }
    }
    static async Task<string> Answer(CancellationToken ct){
        while(Console.KeyAvailable)Console.ReadKey(true);
        long end=Environment.TickCount64+45000;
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
    static JsonObject Tool(string name,string description,params string[] names){
        var props=new JsonObject();var required=new JsonArray();
        foreach(var n in names){props[n]=new JsonObject{["type"]="string"};required.Add(n);}
        return new JsonObject {["name"]=name,["description"]=description,["inputSchema"]=new JsonObject{
            ["type"]="object",["properties"]=props,["required"]=required,["additionalProperties"]=false}};
    }
    public static async Task<JsonObject> Rpc(string mode,JsonObject m,CancellationToken ct){
        JsonObject reply=new(){["jsonrpc"]="2.0",["id"]=m["id"]?.DeepClone()};
        JsonObject Deny(){reply["error"]=new JsonObject{["code"]=-32602,["message"]="Rejected locally"};return reply;}
        var tools=new JsonArray(Tool("connection_check","Returns a fixed test string."));
        if(mode is "read" or "write" or "terminal")tools.Add(Tool("read_file","Read a text file in the dedicated folder with local approval.","file"));
        if(mode is "write" or "terminal")tools.Add(Tool("write_file","Create a new text file in the dedicated folder with local approval.","file","content"));
        if(mode=="terminal")tools.Add(Tool("start_process","Run an explicitly approved PowerShell command.","command"));
        try {
            switch(m["method"]?.GetValue<string>()){
                case "initialize":
                    string v=m["params"]?["protocolVersion"]?.ToString()??"";
                    reply["result"]=new JsonObject {["protocolVersion"]=v is "2025-11-25" or "2025-06-18" or "2025-03-26"?v:"2025-06-18",
                        ["capabilities"]=new JsonObject{["tools"]=new JsonObject()},["serverInfo"]=new JsonObject{["name"]="GdcSecure",["version"]="1.0.0"}};
                    break;
                case "ping":reply["result"]=new JsonObject();break;
                case "tools/list":reply["result"]=new JsonObject{["tools"]=tools};break;
                case "tools/call":
                    var par=m["params"]!.AsObject();var name=par["name"]!.GetValue<string>();
                    if(!tools.Any(t=>t!["name"]!.GetValue<string>()==name))return Deny();
                    var args=par["arguments"]?.AsObject()??new JsonObject();
                    if(name=="connection_check"){
                        reply["result"]=new JsonObject{["content"]=new JsonArray(new JsonObject{["type"]="text",["text"]="GDC_PROBE_OK"})};break;
                    }
                    var data=Validate(name,args);
                    if(data==null)return Deny();
                    string n=RandomNumberGenerator.GetInt32(100000,1000000).ToString();
                    Console.WriteLine("実行候補 "+name+" "+data.ToJsonString());
                    Console.WriteLine("実行を許可する場合のみ "+n+" を入力。拒否はEnter。");
                    if(await Answer(ct)!=n)return Deny();
                    ct.ThrowIfCancellationRequested();
                    if(!JsonNode.DeepEquals(Validate(name,args),data))return Deny();
                    reply["result"]=await Desktop.Call(name,data,ct);break;
                default:return Deny();
            }
            return reply;
        } catch(Exception e) when(e is not OperationCanceledException){return Deny();}
    }
    internal static string Root=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"GdcSecure","work");
    internal static JsonObject? Validate(string name,JsonObject args){
        if(name=="start_process"){
            string command=args["command"]!.GetValue<string>();
            if(args.Count!=1||command.Length is <1 or >1024||command.Any(c=>c<' '||c>'~'))return null;
            return new(){["command"]=command,["shell"]="powershell.exe",["timeout_ms"]=8000};
        }
        string file=args["file"]!.GetValue<string>();
        if(!Regex.IsMatch(file,@"\A[a-zA-Z0-9_-]{1,64}\.(txt|md)\z")||Regex.IsMatch(file,@"^(CON|PRN|AUX|NUL|COM\d|LPT\d)\.",RegexOptions.IgnoreCase))return null;
        var path=Path.Combine(Root,file);
        if(!Directory.Exists(Root)||new DirectoryInfo(Root).Attributes.HasFlag(FileAttributes.ReparsePoint))return null;
        if(name=="read_file"&&args.Count==1&&File.Exists(path)&&new FileInfo(path).Length<=32768&&!File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            return new(){["path"]=path,["isUrl"]=false};
        if(name=="write_file"&&args.Count==2&&!Path.Exists(path)&&args["content"]?.GetValue<string>() is string text&&text.Length<=4096)
            return new(){["path"]=path,["content"]=text};
        return null;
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