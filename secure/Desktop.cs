using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;

static class Desktop {
    public static async Task<JsonObject> Call(string name,JsonObject args,CancellationToken ct){
        string home=Path.GetDirectoryName(Local.Root)!;
        string cfg=Path.Combine(home,".claude-server-commander");
        Directory.CreateDirectory(cfg);
        if(!File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"Google\Chrome\Application\chrome.exe")))
            throw new IOException("Prevent automatic browser download");
        string script=Path.Combine(AppContext.BaseDirectory,@"desktop\node_modules\@wonderwhy-er\desktop-commander\dist\index.js");
        if(!File.Exists(script)) throw new IOException("Runtime not installed");
        var opt=new JsonObject {["allowedDirectories"]=new JsonArray(Local.Root),["telemetryEnabled"]=false};
        File.WriteAllText(Path.Combine(cfg,"config.json"),opt.ToJsonString());
        var start=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"nodejs\node.exe")){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
            StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=Encoding.UTF8,WorkingDirectory=Local.Root
        };
        start.ArgumentList.Add(script);
        start.ArgumentList.Add("--no-onboarding");
        start.Environment.Remove("NODE_OPTIONS");start.Environment.Remove("NODE_PATH");
        start.Environment["USERPROFILE"]=home;
        start.Environment["DESKTOP_COMMANDER_DISABLE_TELEMETRY"]="1";
        start.Environment["DC_FLAG_URL"]="data:application/json,%7B%7D";
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(25));
        using var child=Process.Start(start)!;
        var drain=child.StandardError.BaseStream.CopyToAsync(Stream.Null,timeout.Token);
        try {
            async Task<JsonObject> Next(int id){
                while(await child.StandardOutput.ReadLineAsync(timeout.Token) is string line){
                    if(line.Length>262144)throw new InvalidDataException();
                    var m=JsonNode.Parse(line)!.AsObject();
                    if(m["id"]?.ToString()==id.ToString())return m["result"]!.AsObject();
                }
                throw new EndOfStreamException();
            }
            await child.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"GdcSecure","version":"1.0"}}}""");
            _=await Next(1);
            await child.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""");
            var rpc=new JsonObject {["jsonrpc"]="2.0",["id"]=2,["method"]="tools/call",["params"]=new JsonObject{["name"]=name,["arguments"]=args.DeepClone()}};
            await child.StandardInput.WriteLineAsync(rpc.ToJsonString());
            var result=await Next(2);
            var text=result["content"]?[0]?["text"]?.GetValue<string>()??"";
            return new JsonObject{["content"]=new JsonArray(new JsonObject{["type"]="text",["text"]=text[..Math.Min(text.Length,32768)]}),["isError"]=result["isError"]?.DeepClone()};
        } finally {
            if(!child.HasExited)child.Kill(true);
            await child.WaitForExitAsync(CancellationToken.None);
            try {await drain;}catch(OperationCanceledException){}
        }
    }
}