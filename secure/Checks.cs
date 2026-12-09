using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;

static class Checks {
    sealed class TestClock:TimeProvider {
        public int Seconds;
        public override DateTimeOffset GetUtcNow()=>DateTimeOffset.FromUnixTimeSeconds(1800000000+Seconds);
    }
    [System.Runtime.InteropServices.DllImport("kernel32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern bool CreateHardLinkW(string path,string other,IntPtr reserved);
    static async Task FileChecks(Action<bool,string> check){
        var dir=Directory.CreateTempSubdirectory("GdcTests-");
        var file=new JsonObject{["file"]="sample.txt"};
        var data=new JsonObject{["file"]="sample.txt",["content"]="確認"};
        string Run(string mode,string name,JsonObject a)=>Desktop.Execute(dir.FullName,mode,name,a,CancellationToken.None);
        bool Rejected(Action act){try{act();return false;}catch(Exception e) when(e is IOException or UnauthorizedAccessException or OperationCanceledException or DecoderFallbackException){return true;}}
        try{
            check(Desktop.Validate("read","read_file",file)!=null,"valid read");
            foreach(string path in new[]{"../outside.txt","CON.txt","a.txt:stream","foo.txt ","FOO~1.txt","x.ps1","a\\b.txt"})
                check(Desktop.Validate("read","read_file",new(){["file"]=path})==null,"invalid path "+path);
            check(Desktop.Validate("read","read_file",new(){["file"]="sample.txt",["isUrl"]=true})==null,"extra parameter denied");
            check(Rejected(()=>Run("read","write_file",data))&&Rejected(()=>Run("probe","read_file",file)),"mode bounds");
            check(Rejected(()=>Run("write","start_process",new(){["command"]="whoami"})),"no shell");
            check(DateTimeOffset.TryParse(Run("read","server_time",new()),out _),"fixed operation");
            check(Run("write","write_file",data)=="Created" && Run("read","read_file",file)=="確認","exclusive file round trip");
            check(Rejected(()=>Run("write","write_file",data)),"no overwrite");
            string path1=Path.Combine(dir.FullName,"sample.txt"),alias=Path.Combine(dir.FullName,"other.txt");
            check(CreateHardLinkW(alias,path1,0)&&Rejected(()=>Run("read","read_file",file)),"hardlink denied");
            File.Delete(alias);
            File.WriteAllBytes(path1,new byte[32769]);
            check(Rejected(()=>Run("read","read_file",file)),"oversize denied");
            File.WriteAllBytes(path1,[255]);
            check(Rejected(()=>Run("read","read_file",file)),"malformed UTF8 denied");
            var rpc=new JsonObject{["id"]=1,["method"]="tools/call",["params"]=new JsonObject{["name"]="server_time"}};
            var denied=await Desktop.Rpc("read",rpc,CancellationToken.None,(_,_)=>Task.FromResult(new JsonObject{["approved"]="other"}));
            check(denied["error"]!=null,"stale approval denied");
            using var cancel=new CancellationTokenSource();
            try{
                await Desktop.Rpc("read",rpc,cancel.Token,(q,t)=>{cancel.Cancel();return Task.FromResult(new JsonObject{["approved"]=q["id"]!.DeepClone()});});
                throw new Exception("cancel ignored");
            }catch(OperationCanceledException){check(true,"cancelled before execution");}
        }finally{dir.Delete(true);}
    }
    static async Task GuardChecks(Action<bool,string> check){
        var b=WebApplication.CreateBuilder();
        b.Logging.ClearProviders();b.WebHost.UseUrls("http://127.0.0.1:0");
        WebGuard.Configure(b.Services);
        await using var app=b.Build();
        bool live=false;
        WebGuard.Use(app,"test.example",()=>live,_=>{});
        app.MapPost("/oauth/register",()=>Results.Ok());
        await app.StartAsync();
        using var client=new HttpClient(new HttpClientHandler{UseProxy=false}){BaseAddress=new Uri(app.Urls.Single())};
        Task<HttpResponseMessage> Post()=>client.PostAsync("/oauth/register",null);
        client.DefaultRequestHeaders.Host="test.example";
        check((await Post()).StatusCode==HttpStatusCode.Forbidden,"offline request denied");
        live=true;
        client.DefaultRequestHeaders.Host="wrong.example";
        check((await Post()).StatusCode==HttpStatusCode.Forbidden,"wrong Host denied");
        client.DefaultRequestHeaders.Host="test.example";
        client.DefaultRequestHeaders.Add("Origin","https://wrong.example");
        check((await Post()).StatusCode==HttpStatusCode.Forbidden,"wrong Origin denied");
        client.DefaultRequestHeaders.Remove("Origin");
        client.DefaultRequestHeaders.Add("Origin","https://test.example");
        for(int i=0;i<7;i++)(await Post()).EnsureSuccessStatusCode();
        check((await Post()).StatusCode==HttpStatusCode.TooManyRequests,"registration rate limit");
        await app.StopAsync();
    }
    public static async Task Run(){
        int n=0;
        void Check(bool ok,string label){if(!ok)throw new Exception("FAIL "+label);Console.WriteLine($"PASS {++n} {label}");}
        var b=WebApplication.CreateBuilder();
        b.Logging.ClearProviders(); b.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app=b.Build();
        var clock=new TestClock();

        const string issuer="https://test.example", dest="https://oauth-redirect.googleusercontent.com/r/example";
        var auth=new Auth(issuer,(_,_)=>throw new Exception("unexpected approval"),clock);
        auth.Map(app);
        await app.StartAsync();
        using var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false}){BaseAddress=new Uri(app.Urls.Single())};
        Task<HttpResponseMessage> Reg(string u)=>http.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{u},token_endpoint_auth_method="none"});
        Check((await Reg(dest)).StatusCode==HttpStatusCode.Forbidden,"registration closed by default");
        auth.Control("R");clock.Seconds+=120;
        Check((await Reg(dest)).StatusCode==HttpStatusCode.Forbidden,"registration timeout");
        auth.Control("R");auth.Control("X");
        Check((await Reg(dest)).StatusCode==HttpStatusCode.Forbidden,"manual close");
        auth.Control("R");
        for(int i=0;i<16;i++)(await Reg(dest)).EnsureSuccessStatusCode();
        Check((await Reg(dest)).StatusCode==HttpStatusCode.Forbidden,"client cap");
        auth.Control("R");
        Check(!Auth.RedirectOk("https://gemini.google.com.evil.test/")&&!Auth.RedirectOk("https://a@gemini.google.com/")&&!Auth.RedirectOk("http://gemini.google.com/"),"redirect boundaries");
        Check((await Reg("https://evil.test/")).StatusCode==HttpStatusCode.BadRequest,"other host");
        Check(!(await http.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{dest,"https://evil.test/"}})).IsSuccessStatusCode,"mixed redirects denied");
        Check((await http.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{dest,dest+"2"}})).IsSuccessStatusCode,"multiple trusted redirects");
        var many=new[]{"-sandbox","-test",""}.SelectMany(x=>new[]{dest,dest+"2"}.Select(u=>u.Replace("redirect.google","redirect"+x+".google"))).ToArray();
        var raw=new StringContent(new JsonObject{["redirect_uris"]=System.Text.Json.JsonSerializer.SerializeToNode(many)}.ToJsonString());
        var reg6=await http.PostAsync("/oauth/register",raw);
        Check(reg6.StatusCode==HttpStatusCode.Created,"six Gemini callback registrations");
        string testId=(await reg6.Content.ReadFromJsonAsync<JsonObject>())!["client_id"]!.ToString();
        Check(!Auth.RedirectOk(many[0])&&!Auth.RedirectOk(many[2])&&Auth.RedirectOk(many[4]),"test hosts are registration only");
        Check(!(await http.PostAsJsonAsync("/oauth/register",new{redirect_uris=Enumerable.Repeat(dest,7)})).IsSuccessStatusCode,"oversized registration rejected");
        var client=(await (await Reg(dest)).Content.ReadFromJsonAsync<JsonObject>())!["client_id"]!.ToString();
        var verifier=WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var challenge=WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var url="/oauth/authorize?client_id="+client+"&response_type=code&redirect_uri="+Uri.EscapeDataString(dest)+"&state=x&resource="+Uri.EscapeDataString(issuer+"/mcp")+"&code_challenge="+challenge+"&code_challenge_method=S256";
        Check(!(await http.GetAsync(url.Replace(client,testId).Replace(Uri.EscapeDataString(dest),Uri.EscapeDataString(many[0])))).IsSuccessStatusCode,"reject sandbox authorization");
        Check(!(await http.GetAsync(url.Replace("S256","plain"))).IsSuccessStatusCode,"PKCE downgrade");
        Check(!(await http.GetAsync(url.Replace("example%2Fmcp","example%2Fother"))).IsSuccessStatusCode,"wrong resource");
        async Task<HttpResponseMessage> Pair(bool right){
            var html=await http.GetStringAsync(url);
            var pin=right?Regex.Match(html,@"<strong>(\d+)</strong>").Groups[1].Value:"invalid";
            auth.Control(pin);
            var ticket=Regex.Match(html,"name=\"ticket\" value=\"([^\"]+)\"").Groups[1].Value;
            return await http.PostAsync("/oauth/authorize",new FormUrlEncodedContent(new Dictionary<string,string>{{"ticket",ticket}}));
        }
        Check((await Pair(false)).StatusCode==HttpStatusCode.Forbidden,"wrong local PIN");
        Check(!(await http.GetAsync(url.Replace("&state=x",""))).IsSuccessStatusCode,"state required");
        var paired=await Pair(true);
        Check(paired.StatusCode==HttpStatusCode.Found,"local approval");
        Check((await Reg(dest)).StatusCode==HttpStatusCode.Forbidden,"registration closed");
        string code=QueryHelpers.ParseQuery(paired.Headers.Location!.Query)["code"].ToString();
        Task<HttpResponseMessage> Token(string v,string? rt=null)=>http.PostAsync("/oauth/token",new FormUrlEncodedContent(new Dictionary<string,string>{
            ["client_id"]=client,["grant_type"]=rt==null?"authorization_code":"refresh_token",["redirect_uri"]=dest,
            ["code_verifier"]=v,["code"]=code,["refresh_token"]=rt??""}));
        Check(!(await Token(verifier+"x")).IsSuccessStatusCode,"PKCE mismatch");
        var tok=(await (await Token(verifier)).Content.ReadFromJsonAsync<JsonObject>())!;
        Check(tok["access_token"]!=null&&!(await Token(verifier)).IsSuccessStatusCode,"one-time code");
        async Task<HttpResponseMessage> Call(string token,string name){
            using var r=new HttpRequestMessage(HttpMethod.Post,"/mcp");
            r.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
            r.Content=JsonContent.Create(new {jsonrpc="2.0",id=2,method="tools/call",@params=new{name}});
            return await http.SendAsync(r);
        }
        string at=tok["access_token"]!.ToString(),rt=tok["refresh_token"]!.ToString();
        Check((await Call("old-master","connection_check")).StatusCode==HttpStatusCode.Unauthorized,"unknown bearer");
        Check((await (await Call(at,"connection_check")).Content.ReadAsStringAsync()).Contains("GDC_PROBE_OK"),"probe via HTTP");
        foreach(string tool in new[]{"read_file","write_file","start_process","set_config_value","interact_with_process"})
            Check((await (await Call(at,tool)).Content.ReadAsStringAsync()).Contains("Rejected locally"),"probe rejects "+tool);
        clock.Seconds+=901;
        Check((await Call(at,"connection_check")).StatusCode==HttpStatusCode.Unauthorized,"access expiry");
        var next=(await (await Token("",rt)).Content.ReadFromJsonAsync<JsonObject>())!;
        Check((await Call(next["access_token"]!.ToString(),"connection_check")).IsSuccessStatusCode,"first refresh works");
        clock.Seconds+=901;
        next=(await (await Token("",next["refresh_token"]!.ToString())).Content.ReadFromJsonAsync<JsonObject>())!;
        Check((await Call(next["access_token"]!.ToString(),"connection_check")).IsSuccessStatusCode,"second refresh works");
        var both=await Task.WhenAll(Token("",next["refresh_token"]!.ToString()),Token("",next["refresh_token"]!.ToString()));
        Check(both.Count(r=>r.IsSuccessStatusCode)==1,"atomic refresh");
        var last=(await both.First(r=>r.IsSuccessStatusCode).Content.ReadFromJsonAsync<JsonObject>())!;
        Check((await Call(last["access_token"]!.ToString(),"connection_check")).StatusCode==HttpStatusCode.Unauthorized,"replay revokes family");
        await FileChecks(Check);
        Check(!Wire.Allowed("write","read")&&!Wire.Allowed("read","probe")&&!Wire.Allowed("terminal","write")&&Wire.Allowed("read","write"),"server mode ceiling");
        await GuardChecks(Check);
        auth.Control("R");
        Check((await Pair(true)).StatusCode==HttpStatusCode.Found,"same client can reauthorize after replay");
        await app.StopAsync();
        var user=System.Security.Principal.WindowsIdentity.GetCurrent().User!;
        var pipeName="GdcCheck."+Guid.NewGuid().ToString("N");
        var wire=new Wire(user,pipeName);
        using var timer=new CancellationTokenSource(8000);
        var ct=timer.Token;
        var server=wire.Accept(user,ct);
        using var pipe=new System.IO.Pipes.NamedPipeClientStream(".",pipeName,System.IO.Pipes.PipeAccessRights.Read|System.IO.Pipes.PipeAccessRights.WriteData|System.IO.Pipes.PipeAccessRights.Synchronize,
            System.IO.Pipes.PipeOptions.Asynchronous,System.Security.Principal.TokenImpersonationLevel.Identification,HandleInheritability.None);
        await pipe.ConnectAsync(3000,ct);
        await Wire.Send(pipe,new JsonObject{["op"]="hello",["mode"]="probe"},ct);
        await server;
        Check((await Wire.Read(pipe,ct))["op"]!.ToString()=="ready"&&wire.Live,"named pipe handshake");
        var beat=wire.Ping(ct);
        Check((await Wire.Read(pipe,ct))["op"]!.ToString()=="ping","heartbeat");
        await Wire.Send(pipe,new JsonObject(),ct); await beat;
        using var dead=new CancellationTokenSource();
        var observer=Guard.Watch(pipe,dead,null);
        using var aborted=new CancellationTokenSource();
        var waiting=wire.Call(new JsonObject{["op"]="approve"},aborted.Token);
        await Wire.Read(pipe,ct);
        aborted.Cancel();
        try{await waiting;throw new Exception("IPC still active");}
        catch(OperationCanceledException){Check(!wire.Live,"HTTP cancellation closes approval channel");}
        wire.Close();Check(!wire.Live,"pipe closed");
        await observer.WaitAsync(TimeSpan.FromSeconds(3));
        Check(dead.IsCancellationRequested,"disconnect cancels pending approval");
        var untrusted=new Wire(user,pipeName+"x");
        var deny=untrusted.Accept(user,ct);
        using var fake=new System.IO.Pipes.NamedPipeClientStream(".",pipeName+"x",System.IO.Pipes.PipeDirection.InOut,System.IO.Pipes.PipeOptions.Asynchronous);
        await fake.ConnectAsync(2000,ct);
        await Wire.Send(fake,new JsonObject{["op"]="hello",["mode"]="terminal"},ct);
        try {await deny;throw new Exception("runtime enabled");}catch(IOException){Check(true,"probe cannot enable terminal");}finally{untrusted.Close();}
        var other=WebApplication.CreateBuilder();
        other.Logging.ClearProviders();other.WebHost.UseUrls("http://127.0.0.1:0");
        await using var pinned=other.Build();
        var pinnedAuth=new Auth(issuer,(_,_)=>throw new Exception(),clock,()=>"read",dest);
        pinnedAuth.Control("R");pinnedAuth.Map(pinned);
        await pinned.StartAsync();
        using var check=new HttpClient(new HttpClientHandler{UseProxy=false}){BaseAddress=new Uri(pinned.Urls.Single())};
        Check((await check.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{dest}})).IsSuccessStatusCode,"exact callback accepted");
        var mismatch=await check.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{dest+"2"}});
        Check(!mismatch.IsSuccessStatusCode,"other Google project denied by pin");
        await pinned.StopAsync();
        await WindowChecks(Check, issuer, dest);
    }

    static async Task WindowChecks(Action<bool,string> Check, string issuer, string dest) {
        Check(RegistrationState.Normalize(" \t\r\n01234567\r\n ") == "01234567", "window trims ASCII whitespace and keeps leading zero");
        foreach (var bad in new[] { "１２３４５６７８", "1234567", "123456789", "1234a678", "1234 678", "1234\n5678", "\u00a012345678" })
            Check(RegistrationState.Normalize(bad) == null, "window rejects invalid PIN " + System.Text.Json.JsonSerializer.Serialize(bad));

        var clock = new TestClock();
        var auth = new Auth(issuer, (_, _) => throw new Exception("unexpected approval"), clock);
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = builder.Build();
        auth.Map(app);
        await app.StartAsync();
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false }) {
            BaseAddress = new Uri(app.Urls.Single())
        };
        var state = new RegistrationState();
        Check(state.CanOpen(0) && state.Queue("R", 0) && !state.CanOpen(0) && state.Take(0) == "R" &&
            state.Take(0) == null && state.Waiting, "open is sent once and waits for confirmation");
        string opened = auth.Control("R");
        Check(RegistrationState.Classify(opened) == ControlReply.Opened, "classify real open reply");
        state.Confirm(opened, 500);
        Check(!state.Waiting && state.IsOpen(120_499) && !state.CanOpen(120_499) &&
            !state.IsOpen(120_500) && state.CanOpen(120_500), "open expires 120 seconds after reply");
        var expiring = new RegistrationState();
        expiring.Confirm(opened, 500);
        Check(expiring.Queue("01234567", 120_499) && expiring.Take(120_500) == null && expiring.CanOpen(120_500),
            "PIN expiring before next ping is never sent");

        var reg = await http.PostAsJsonAsync("/oauth/register", new { redirect_uris = new[] { dest } });
        string client = (await reg.Content.ReadFromJsonAsync<JsonObject>())!["client_id"]!.GetValue<string>();
        string url = QueryHelpers.AddQueryString("/oauth/authorize", new Dictionary<string,string?> {
            ["client_id"] = client, ["response_type"] = "code", ["redirect_uri"] = dest, ["state"] = "x",
            ["resource"] = issuer + "/mcp", ["code_challenge"] = new string('a', 43), ["code_challenge_method"] = "S256"
        });
        string html = await http.GetStringAsync(url);
        string pin = Regex.Match(html, @"<strong>([0-9]{8})</strong>").Groups[1].Value;
        string ticket = Regex.Match(html, "name=\"ticket\" value=\"([^\"]+)\"").Groups[1].Value;
        string matched = auth.Control(pin);
        Check(RegistrationState.Classify(matched) == ControlReply.Matched, "classify real browser PIN match");
        state.Confirm(matched, 2000);
        Check(!state.IsOpen(2000) && !state.CanOpen(101_999) && state.CanOpen(102_000),
            "match prevents reopening for 100 seconds after reply");
        var finish = await http.PostAsync("/oauth/authorize", new FormUrlEncodedContent(new Dictionary<string,string> { ["ticket"] = ticket }));
        Check(finish.StatusCode == HttpStatusCode.Found, "window test completes browser authorization");
        string reopened = auth.Control("R");
        Check(RegistrationState.Classify(reopened) == ControlReply.Reopened, "classify real reauthorization reply");
        state.Confirm(reopened, 103_000);
        string failed = auth.Control("00000000");
        Check(RegistrationState.Classify(failed) == ControlReply.Failed, "classify real mismatch reply");
        state.Confirm(failed, 104_000);
        state.Confirm(auth.Control("00000000"), 105_000);
        Check(!state.CanOpen(105_000) && state.IsOpen(105_000), "two mismatches keep the window open");
        state.Confirm(auth.Control("00000000"), 106_000);
        Check(state.CanOpen(106_000) && !state.IsOpen(106_000), "third mismatch closes the window");
        state.Confirm(auth.Control("R"), 107_000);
        state.Confirm(auth.Control("00000000"), 108_000);
        Check(!state.CanOpen(108_000), "new registration resets mismatch count");
        string closed = auth.Control("X");
        Check(RegistrationState.Classify(closed) == ControlReply.Closed, "classify real close reply");
        state.Confirm(closed, 109_000);
        Check(state.CanOpen(109_000) && !state.Queue("12345678", 109_000), "close enables reopening and disables matching");
        await app.StopAsync();

        var samples = Enumerable.Range(0, 100).Select(_ => new ApprovalChoices()).ToArray();
        Check(samples.All(c => c.Numbers.Count == 3 && c.Numbers.Distinct().Count() == 3 &&
            c.Numbers.All(n => n is >= 10 and <= 99) && c.Numbers.Count(n => n == c.Correct) == 1),
            "three distinct two-digit choices include the answer exactly once");
        var choice = samples[0];
        Check(!choice.Accepts(choice.Correct, 999) && choice.Accepts(choice.Correct, 1000), "approval unlocks after one second");
        Check(!choice.Accepts(null, 2000) && choice.Numbers.Where(n => n != choice.Correct).All(n => !choice.Accepts(n, 2000)),
            "deny and wrong choices reject");
        Check(choice.Accepts(choice.Correct, 29_999) && !choice.Accepts(choice.Correct, 30_000), "approval expires at 30 seconds");
        Check(Shutdown.IsStopTarget(2, 1, 3, 1) && !Shutdown.IsStopTarget(2, 1, 2, 1) &&
            !Shutdown.IsStopTarget(2, 1, 3, 2) && !Shutdown.IsStopTarget(2, 0, 3, 0), "stop selects only other interactive session peers");
        var childInfo = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sort.exe")) {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true
        };
        using var child = System.Diagnostics.Process.Start(childInfo)!;
        try {
            using var outer = new ProcessGroup(child);
            using (var inner = new ProcessGroup(child)) { Check(!child.HasExited, "child is alive in nested session job"); }
            await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Check(child.HasExited, "closing session job terminates the child");
        } finally { if (!child.HasExited) child.Kill(); }
    }
}