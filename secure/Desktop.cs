using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

static class Desktop {
    static JsonObject Tool(string name,string description,params string[] names){
        var props=new JsonObject();var required=new JsonArray();
        foreach(var n in names){props[n]=new JsonObject{["type"]="string"};required.Add(n);}
        return new JsonObject {["name"]=name,["description"]=description,["inputSchema"]=new JsonObject{
            ["type"]="object",["properties"]=props,["required"]=required,["additionalProperties"]=false}};
    }
    public static async Task<JsonObject> Rpc(string mode,JsonObject m,CancellationToken ct,Func<JsonObject,CancellationToken,Task<JsonObject>>? approve=null){
        JsonObject reply=new(){["jsonrpc"]="2.0",["id"]=m["id"]?.DeepClone()};
        JsonObject Deny(){reply["error"]=new JsonObject{["code"]=-32602,["message"]="Rejected locally"};return reply;}
        var tools=new JsonArray(Tool("connection_check","Returns a fixed test string."));
        if(mode is "read" or "write")tools.Add(Tool("read_file","Read a text file in the dedicated folder with local approval.","file"));
        if(mode is "write")tools.Add(Tool("write_file","Create a new text file in the dedicated folder with local approval.","file","content"));
        if(mode is "read" or "write")tools.Add(Tool("server_time","Get UTC time with local approval."));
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
                    var data=Validate(mode,name,args);
                    if(data==null || approve==null)return Deny();
                    string ticket=Guid.NewGuid().ToString("N");
                    var answer=await approve(new JsonObject{["op"]="approve",["action"]=name,["id"]=ticket,["data"]=data.DeepClone()},ct);
                    if(answer["approved"]?.GetValue<string>()!=ticket)return Deny();
                    ct.ThrowIfCancellationRequested();
                    string value=Execute(Path.Combine(AppContext.BaseDirectory,"work"),mode,name,data,ct);
                    reply["result"]=new JsonObject{["content"]=new JsonArray(new JsonObject{["type"]="text",["text"]=value})};
                    break;
                default:return Deny();
            }
            return reply;
        } catch(Exception e) when(e is not OperationCanceledException){return Deny();}
    }
    internal static JsonObject? Validate(string mode,string name,JsonObject args){
        if(mode is not ("read" or "write"))return null;
        if(name=="server_time" && args.Count==0)return args;
        if(args["file"] is not JsonValue v||!v.TryGetValue<string>(out var file)||
            !Regex.IsMatch(file,@"\A[a-zA-Z0-9_-]{1,64}\.(txt|md)\z")||
            Regex.IsMatch(file,@"^(CON|PRN|AUX|NUL|COM\d|LPT\d)\.",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))return null;
        if(name=="read_file" && args.Count==1)return args;
        if(mode=="write"&&name=="write_file"&&args.Count==2&&args["content"] is JsonValue c&&
            c.TryGetValue<string>(out var text)&&text.Length<=4096)return args;
        return null;
    }

    // The administrator owns the parent and work directory; clients may add files only.
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [StructLayout(LayoutKind.Sequential)]
    struct Info {
        public uint Attributes,CreatedLow,CreatedHigh,AccessLow,AccessHigh,WriteLow,WriteHigh,Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
    static readonly UTF8Encoding Utf8=new(false,true);
    internal static string Execute(string root,string mode,string name,JsonObject args,CancellationToken ct){
        if(Validate(mode,name,args)==null)throw new UnauthorizedAccessException();
        ct.ThrowIfCancellationRequested();
        if(name=="server_time")return DateTimeOffset.UtcNow.ToString("O");
        const uint OpenReparsePoint=0x00200000,BackupSemantics=0x02000000,OpenExisting=3,CreateNew=1;
        using var parent=CreateFileW(root,0x80,3,0,OpenExisting,BackupSemantics|OpenReparsePoint,0);
        if(parent.IsInvalid||!GetFileInformationByHandle(parent,out var dir)||
            (dir.Attributes&0x410)!=0x10)throw new IOException();
        var path=Path.Combine(root,args["file"]!.GetValue<string>());
        bool write=name=="write_file";
        var bytes=write?Utf8.GetBytes(args["content"]!.GetValue<string>()):null;
        ct.ThrowIfCancellationRequested();
        using var h=CreateFileW(path,write?0x40000080u:0x80000000u,0,0,write?CreateNew:OpenExisting,OpenReparsePoint,0);
        if(h.IsInvalid||!GetFileInformationByHandle(h,out var file)||file.Links!=1||
            (file.Attributes&0x410)!=0||file.SizeHigh!=0||file.SizeLow>32768)throw new IOException();
        using var stream=new FileStream(h,write?FileAccess.Write:FileAccess.Read);
        if(write){
            stream.Write(bytes!);
            return "Created";
        }
        byte[] content=new byte[file.SizeLow];
        stream.ReadExactly(content);
        ct.ThrowIfCancellationRequested();
        return Utf8.GetString(content);
    }
}
