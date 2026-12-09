using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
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
        await PersistenceChecks(Check, issuer, dest);
    }

    static async Task PersistenceChecks(Action<bool,string> check,string issuer,string dest){
        var dir=Directory.CreateTempSubdirectory("GdcGrant-");
        string stateDir=Path.Combine(dir.FullName,"state"),path=Path.Combine(stateDir,"grant.json");
        var clock=new TestClock();
        var notes=new List<string>();
        Auth Make(string origin,string? pin,string mode)=>new(origin,(_,_)=>throw new Exception("unexpected approval"),clock,()=>mode,pin,notes.Add,path);
        async Task Session(string mode,Func<Auth,HttpClient,Task> run,bool pinCallback=true){
            notes.Clear();
            var auth=Make(issuer,pinCallback?dest:null,mode);
            var b=WebApplication.CreateBuilder();
            b.Logging.ClearProviders();b.WebHost.UseUrls("http://127.0.0.1:0");
            await using var app=b.Build();
            auth.Map(app);
            await app.StartAsync();
            using var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false}){BaseAddress=new Uri(app.Urls.Single())};
            await run(auth,http);
            await app.StopAsync();
        }
        string client="",secret="",code="",pin="";
        string verifier=WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        string Digest(string s)=>WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
        Task<HttpResponseMessage> Register(HttpClient http,string method="client_secret_post")=>http.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{dest},token_endpoint_auth_method=method});
        async Task Pair(Auth auth,HttpClient http){
            string url=QueryHelpers.AddQueryString("/oauth/authorize",new Dictionary<string,string?>{
                ["client_id"]=client,["response_type"]="code",["redirect_uri"]=dest,["state"]="x",["resource"]=issuer+"/mcp",
                ["code_challenge"]=Digest(verifier),["code_challenge_method"]="S256"
            });
            string html=await http.GetStringAsync(url);
            pin=Regex.Match(html,@"<strong>([0-9]{8})</strong>").Groups[1].Value;
            string ticket=Regex.Match(html,"name=\"ticket\" value=\"([^\"]+)\"").Groups[1].Value;
            auth.Control(pin);
            using var finish=await http.PostAsync("/oauth/authorize",new FormUrlEncodedContent(new Dictionary<string,string>{["ticket"]=ticket}));
            if(finish.StatusCode!=HttpStatusCode.Found)throw new Exception("authorization did not redirect");
            code=QueryHelpers.ParseQuery(finish.Headers.Location!.Query)["code"].ToString();
        }
        Task<HttpResponseMessage> Token(HttpClient http,string? rt=null,string? scope=null){
            var f=new Dictionary<string,string>{["client_id"]=client,["client_secret"]=secret};
            if(rt==null){
                f["grant_type"]="authorization_code";f["code"]=code;f["code_verifier"]=verifier;f["redirect_uri"]=dest;
            }else{f["grant_type"]="refresh_token";f["refresh_token"]=rt;}
            if(scope!=null)f["scope"]=scope;
            return http.PostAsync("/oauth/token",new FormUrlEncodedContent(f));
        }
        async Task<JsonObject> Json(Task<HttpResponseMessage> request){
            using var response=await request;
            return (await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<JsonObject>())!;
        }
        async Task<bool> ErrorIs(Task<HttpResponseMessage> request,HttpStatusCode status,string error){
            using var response=await request;
            return response.StatusCode==status && (await response.Content.ReadFromJsonAsync<JsonObject>())?["error"]?.ToString()==error;
        }
        async Task<HttpResponseMessage> Mcp(HttpClient http,string at){
            using var r=new HttpRequestMessage(HttpMethod.Post,"/mcp");
            r.Headers.Authorization=new AuthenticationHeaderValue("Bearer",at);
            r.Content=JsonContent.Create(new{jsonrpc="2.0",id=1,method="tools/call",@params=new{name="connection_check"}});
            return await http.SendAsync(r);
        }
        void Reject(string json,string origin,string? pinned,string label){
            File.WriteAllText(path,json);
            notes.Clear();
            var auth=Make(origin,pinned,"probe");
            check(!File.Exists(path)&&notes.Count==1&&RegistrationState.Classify(auth.Control("R"))==ControlReply.Opened,label);
        }
        const int lifetime=2_592_000;
        const HttpStatusCode bad=HttpStatusCode.BadRequest;
        long expiry=clock.GetUtcNow().ToUnixTimeSeconds()+lifetime;
        string original="",firstAccess="",firstRefresh="",latest="";
        try{
            await Session("read",async(auth,http)=>{
                auth.Control("R");
                var reg=await Json(Register(http));
                client=reg["client_id"]!.ToString();secret=reg["client_secret"]!.ToString();
                await Pair(auth,http);
                check((await Token(http)).StatusCode==HttpStatusCode.ServiceUnavailable,"unwritable state returns 503 on code exchange");
                Directory.CreateDirectory(stateDir);
                var t=await Json(Token(http));
                firstAccess=t["access_token"]!.ToString();firstRefresh=t["refresh_token"]!.ToString();
                original=File.ReadAllText(path);
                var s=JsonNode.Parse(original)!;
                check(s["clientId"]!.ToString()==client&&s["clientDigest"]!.ToString()==Digest(secret)&&s["refresh"]!.ToString()==Digest(firstRefresh)&&
                    s["refreshExp"]!.GetValue<long>()==expiry&&s["scope"]!.ToString()=="mcp:read","retry of same code persists client and 30-day grant");
                check(!new[]{secret,firstAccess,firstRefresh,code,verifier}.Any(original.Contains)&&!original.Contains("\""+pin+"\""),
                    "grant file contains no plaintext secret, access token, refresh token, code or PIN");
            });
            Reject(original,issuer+"/other",dest,"different origin discards saved client");
            Reject(original,issuer,dest+"2","different pin discards saved client");
            Reject(original,issuer,null,"removing pin discards saved client");
            Reject("{",issuer,dest,"malformed grant JSON is reported and deleted");
            var altered=JsonNode.Parse(original)!;
            altered["refreshExp"]=expiry+1;
            Reject(altered.ToJsonString(),issuer,dest,"out-of-range grant expiry is rejected");
            altered["refreshExp"]=expiry;altered["rotations"]=2001;
            Reject(altered.ToJsonString(),issuer,dest,"out-of-range rotation count is rejected");
            altered["rotations"]=0;altered["pinned"]=null;altered["redirects"]=new JsonArray(dest.Replace("redirect.google","redirect-sandbox.google"));
            Reject(altered.ToJsonString(),issuer,null,"sandbox-only redirect list cannot restore a grant");

            File.WriteAllText(path,original);
            using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Delete)){
                notes.Clear();
                check(RegistrationState.Classify(Make(issuer,dest,"read").Control("R"))==ControlReply.Opened&&notes.Count==1,"unreadable grant is reported and not restored");
            }
            check(File.ReadAllText(path)==original,"temporary read failure preserves grant file");
            clock.Seconds+=86_400;
            await Session("probe",async(_,http)=>{
                check(notes.Single()==FormattableString.Invariant($"保存済みの連携を読み込みました(期限 {DateTimeOffset.FromUnixTimeSeconds(expiry):yyyy-MM-dd})。"),
                    "restored grant reports its fixed expiry");
                check((await Mcp(http,firstAccess)).StatusCode==HttpStatusCode.Unauthorized,"restart discards access token");
                var t=await Json(Token(http,firstRefresh));
                string at=t["access_token"]!.ToString(),rt=t["refresh_token"]!.ToString();
                check((await Json(Mcp(http,at))).ToJsonString().Contains("GDC_PROBE_OK"),"restart restores client and refresh for MCP");
                string before=File.ReadAllText(path);
                check(JsonNode.Parse(before)!["spent"]![0]!.ToString()==Digest(firstRefresh)&&!before.Contains(firstRefresh)&&!before.Contains(rt),
                    "current and spent refresh values are stored only as hashes");
                using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None)){
                    check((await Token(http,rt)).StatusCode==HttpStatusCode.ServiceUnavailable,"locked state returns 503 on rotation");
                }
                check(before==File.ReadAllText(path)&&Directory.GetFiles(stateDir).Length==1&&(await Mcp(http,at)).IsSuccessStatusCode,
                    "failed rotation preserves file and access and removes temporary file");
                latest=(await Json(Token(http,rt)))["refresh_token"]!.ToString();
                check(latest!=rt&&JsonNode.Parse(File.ReadAllText(path))!["refreshExp"]!.GetValue<long>()==expiry,
                    "same refresh retries successfully without extending expiry");
            });
            await Session("write",async(auth,http)=>{
                string before=File.ReadAllText(path);
                check(await ErrorIs(Token(http,latest,"mcp:read"),bad,"invalid_grant")&&File.ReadAllText(path)==before&&
                    RegistrationState.Classify(auth.Control("R"))==ControlReply.Reopened,"read grant cannot refresh into write and keeps its client and grant");
            });
            string beforeReplay="";
            await Session("read",async(_,http)=>{
                var t=await Json(Token(http,latest));
                latest=t["refresh_token"]!.ToString();
                beforeReplay=File.ReadAllText(path);
                using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None)){
                    check((await Token(http,firstRefresh)).StatusCode==HttpStatusCode.ServiceUnavailable,"replay reports 503 if revocation cannot be saved");
                    check((await Mcp(http,t["access_token"]!.ToString())).StatusCode==HttpStatusCode.Unauthorized&&
                        (await Token(http,latest)).StatusCode==HttpStatusCode.ServiceUnavailable,"replay revokes in memory while storage remains unavailable");
                }
                check(await ErrorIs(Token(http,latest),bad,"invalid_grant")&&JsonNode.Parse(File.ReadAllText(path))!["refresh"]==null,
                    "retry persists pending revocation when storage recovers");
            });
            File.WriteAllText(path,beforeReplay);
            await Session("read",async(auth,http)=>{
                var folder=new DirectoryInfo(stateDir);
                using var identity=WindowsIdentity.GetCurrent();
                var denyCreate=new FileSystemAccessRule(identity.User!,FileSystemRights.CreateFiles,AccessControlType.Deny);
                var acl=folder.GetAccessControl(AccessControlSections.Access);
                acl.AddAccessRule(denyCreate);
                folder.SetAccessControl(acl);
                try{
                    check(await ErrorIs(Token(http,firstRefresh),bad,"invalid_grant")&&!File.Exists(path)&&
                        RegistrationState.Classify(auth.Control("R"))==ControlReply.Opened,"failed replay save deletes old grant and forgets bound client");
                }finally{
                    acl.RemoveAccessRuleSpecific(denyCreate);
                    folder.SetAccessControl(acl);
                }
            });
            await Session("read",async(auth,http)=>{
                check(await ErrorIs(Token(http,latest),HttpStatusCode.Unauthorized,"invalid_client")&&
                    RegistrationState.Classify(auth.Control("R"))==ControlReply.Opened&&(await Register(http)).StatusCode==HttpStatusCode.Created,
                    "immediate restart after failed replay save rejects latest refresh and allows new registration");
            });
            File.WriteAllText(path,beforeReplay);
            await Session("read",async(_,http)=>{
                check(await ErrorIs(Token(http,firstRefresh),bad,"invalid_grant")&&await ErrorIs(Token(http,latest),bad,"invalid_grant"),
                    "persisted spent token revokes latest refresh after restart");
                var revoked=JsonNode.Parse(File.ReadAllText(path))!;
                check(revoked["refresh"]==null&&revoked["spent"]!.AsArray().Count==0&&revoked["clientId"]!.ToString()==client,
                    "revocation persists only the binding and grant metadata");
            });
            await Session("write",async(auth,http)=>{
                check(RegistrationState.Classify(auth.Control("R"))==ControlReply.Reopened&&
                    await ErrorIs(Register(http),HttpStatusCode.Forbidden,"registration_closed"),"revoked binding survives restart and blocks registration");
                await Pair(auth,http);
                var t=await Json(Token(http));
                latest=t["refresh_token"]!.ToString();
                check(t["scope"]!.ToString()=="mcp:write","same bound client reauthorizes for write with its PIN");
            });
            clock.Seconds+=lifetime-1;
            string spentBeforeExpiry="";
            await Session("read",async(auth,http)=>{
                var t=await Json(Token(http,latest,"mcp:write"));
                latest=t["refresh_token"]!.ToString();
                check(t["scope"]!.ToString()=="mcp:read"&&JsonNode.Parse(File.ReadAllText(path))!["scope"]!.ToString()=="mcp:write",
                    "write grant refreshes for read and retains granted scope");
                clock.Seconds++;
                auth.Control("R");
                await Pair(auth,http);
                string before=File.ReadAllText(path);
                check(await ErrorIs(Token(http,verifier),bad,"invalid_grant")&&File.ReadAllText(path)==before,
                    "unknown refresh after expiry leaves saved grant unchanged");
                using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None)){
                    check((await Token(http,latest)).StatusCode==HttpStatusCode.ServiceUnavailable&&(await Mcp(http,t["access_token"]!.ToString())).IsSuccessStatusCode,
                        "failed expiry save returns 503 and preserves in-memory access");
                }
                var expired=JsonNode.Parse(before)!;
                expired["refresh"]=null;
                check(await ErrorIs(Token(http,latest),bad,"invalid_grant")&&JsonNode.DeepEquals(expired,JsonNode.Parse(File.ReadAllText(path))),
                    "matching expired refresh clears only its saved hash");
                check((await Json(Mcp(http,t["access_token"]!.ToString()))).ToJsonString().Contains("GDC_PROBE_OK"),
                    "access issued just before refresh expiry still works on MCP");
                check(RegistrationState.Classify(Make(issuer,dest,"read").Control("R"))==ControlReply.Reopened,
                    "expired binding with rotation history survives restart");
                var renewed=await Json(Token(http));
                check((await Mcp(http,renewed["access_token"]!.ToString())).IsSuccessStatusCode,"PIN-approved code exchanges after refresh expiry");
                spentBeforeExpiry=renewed["refresh_token"]!.ToString();
                latest=(await Json(Token(http,spentBeforeExpiry)))["refresh_token"]!.ToString();
            });
            clock.Seconds+=lifetime;
            await Session("write",async(auth,http)=>{
                check(await ErrorIs(Token(http,latest),bad,"invalid_grant")&&JsonNode.Parse(File.ReadAllText(path))!["refresh"]==null,
                    "refresh expires exactly 30 days after authorization across restart");
                check(RegistrationState.Classify(auth.Control("R"))==ControlReply.Reopened,"expired grant keeps bound client");
                await Pair(auth,http);
                check(await ErrorIs(Token(http,spentBeforeExpiry),bad,"invalid_grant")&&await ErrorIs(Token(http),bad,"invalid_grant"),
                    "spent refresh still revokes a PIN-approved code after expiry");
                auth.Control("R");
                await Pair(auth,http);
                var t=await Json(Token(http));
                string at=t["access_token"]!.ToString(),rt=t["refresh_token"]!.ToString();
                check((await Mcp(http,at)).IsSuccessStatusCode&&RegistrationState.Classify(auth.Control("U"))==ControlReply.Unlinked&&!File.Exists(path),
                    "unlink deletes the binding file");
                check((await Mcp(http,at)).StatusCode==HttpStatusCode.Unauthorized&&await ErrorIs(Token(http,rt),HttpStatusCode.Unauthorized,"invalid_client"),
                    "unlink immediately rejects the old bearer and client");
                check(await ErrorIs(Register(http),HttpStatusCode.Forbidden,"registration_closed")&&RegistrationState.Classify(auth.Control("R"))==ControlReply.Opened&&
                    (await Register(http)).StatusCode==HttpStatusCode.Created,"unlink closes intake and allows new registration on request");
            });
            await Session("probe",async(auth,http)=>{
                auth.Control("R");
                var reg=await Json(Register(http,"none"));
                client=reg["client_id"]!.ToString();secret="";
                await Pair(auth,http);
                latest=(await Json(Token(http)))["refresh_token"]!.ToString();
            },pinCallback:false);
            var nearLimit=JsonNode.Parse(File.ReadAllText(path))!;
            nearLimit["rotations"]=1999;
            nearLimit["spent"]=System.Text.Json.JsonSerializer.SerializeToNode(Enumerable.Range(0,1999).Select(i=>Digest("spent "+i)));
            File.WriteAllText(path,nearLimit.ToJsonString());
            await Session("probe",async(auth,http)=>{
                var t=await Json(Token(http,latest));
                latest=t["refresh_token"]!.ToString();
                check(await ErrorIs(Token(http,latest),bad,"invalid_grant")&&JsonNode.Parse(File.ReadAllText(path))!["spent"]!.AsArray().Count==2000,
                    "unpinned public client restores and stops after its 2000th rotation");
                using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None)){
                    check(RegistrationState.Classify(auth.Control("U"))==ControlReply.UnlinkFileFailed,"unlink reports a locked file");
                }
                check((await Mcp(http,t["access_token"]!.ToString())).StatusCode==HttpStatusCode.Unauthorized&&File.Exists(path)&&
                    RegistrationState.Classify(auth.Control("U"))==ControlReply.Unlinked&&!File.Exists(path),"unlink revokes locally on failure and retries deletion");
            },pinCallback:false);
        }finally{dir.Delete(true);}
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
        state.Confirm(matched, 110_000);
        Check(state.Queue("U", 110_000) && !state.Queue("U", 110_000) && state.Take(110_000) == "U" && state.Waiting,
            "unlink can be queued while matched and waits for one confirmation");
        string unlinked = auth.Control("U");
        Check(RegistrationState.Classify(unlinked) == ControlReply.Unlinked, "classify real unlink reply without a saved file");
        state.Confirm(unlinked, 110_500);
        Check(state.CanOpen(110_500) && state.Queue("U", 110_500), "unlink clears matched state and can be queued while closed");
        state.Take(110_500);
        state.Confirm(unlinked, 110_600);
        state.Confirm(opened, 111_000);
        string unlinkFailed = "連携を解除しましたが、保存ファイルを削除できません。保守担当に知らせてください。";
        Check(state.Queue("U", 111_000) && state.Take(111_000) == "U" && RegistrationState.Classify(unlinkFailed) == ControlReply.UnlinkFileFailed,
            "unlink can be queued while open and classifies deletion failure");
        state.Confirm(unlinkFailed, 111_500);
        Check(state.CanOpen(111_500), "unlink with deletion failure clears waiting and registration state");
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