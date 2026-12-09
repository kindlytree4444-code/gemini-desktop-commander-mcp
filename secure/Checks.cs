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
    public static async Task Run(){
        int n=0;
        void Check(bool ok,string label){if(!ok)throw new Exception("FAIL "+label);Console.WriteLine($"PASS {++n} {label}");}
        var b=WebApplication.CreateBuilder();
        b.Logging.ClearProviders(); b.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app=b.Build();
        var clock=new TestClock();
        string pin="";
        const string issuer="https://test.example", dest="https://oauth-redirect.googleusercontent.com/r/example";
        var auth=new Auth(issuer,(q,t)=>q["op"]!.ToString()=="pair"?Task.FromResult(new JsonObject{["pin"]=pin}):Local.Rpc("probe",q["request"]!.AsObject(),t),clock);
        auth.Map(app);
        await app.StartAsync();
        using var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false}){BaseAddress=new Uri(app.Urls.Single())};
        Task<HttpResponseMessage> Reg(string u)=>http.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{u},token_endpoint_auth_method="none"});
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
            pin=right?Regex.Match(html,@"<strong>(\d+)</strong>").Groups[1].Value:"invalid";
            var ticket=Regex.Match(html,"name=\"ticket\" value=\"([^\"]+)\"").Groups[1].Value;
            return await http.PostAsync("/oauth/authorize",new FormUrlEncodedContent(new Dictionary<string,string>{{"ticket",ticket}}));
        }
        Check((await Pair(false)).StatusCode==HttpStatusCode.Forbidden,"wrong local PIN");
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
        var both=await Task.WhenAll(Token("",next["refresh_token"]!.ToString()),Token("",next["refresh_token"]!.ToString()));
        Check(both.Count(r=>r.IsSuccessStatusCode)==1,"atomic refresh");
        var last=(await both.First(r=>r.IsSuccessStatusCode).Content.ReadFromJsonAsync<JsonObject>())!;
        Check((await Call(last["access_token"]!.ToString(),"connection_check")).StatusCode==HttpStatusCode.Unauthorized,"replay revokes family");
        Check(Local.Validate("read_file",new(){["file"]="../outside.txt"})==null && Local.Validate("read_file",new(){["file"]="test.txt",["isUrl"]=true})==null,"path and URL rejection");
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
        new Auth(issuer,(_,_)=>throw new Exception(),clock,()=>"read",dest).Map(pinned);
        await pinned.StartAsync();
        using var check=new HttpClient(new HttpClientHandler{UseProxy=false}){BaseAddress=new Uri(pinned.Urls.Single())};
        var mismatch=await check.PostAsJsonAsync("/oauth/register",new{redirect_uris=new[]{dest+"2"}});
        Check(!mismatch.IsSuccessStatusCode,"other Google project denied by pin");
        await pinned.StopAsync();
    }
}