using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;

sealed class Auth {
    const int RefreshLifetime=2_592_000, MaxRotations=2000;
    readonly string origin;
    readonly Func<JsonObject,CancellationToken,Task<JsonObject>> call;
    readonly TimeProvider clock;
    readonly Func<string>? mode;
    readonly string? pinned,statePath;
    readonly Action<string>? report;

    public Auth(string origin,Func<JsonObject,CancellationToken,Task<JsonObject>> call,TimeProvider clock,Func<string>? mode=null,string? pinned=null,Action<string>? report=null,string? statePath=null){
        this.origin=origin;this.call=call;this.clock=clock;this.mode=mode;
        this.pinned=pinned;this.report=report;this.statePath=statePath;
        if(statePath!=null)Load(statePath);
    }
    string Scope=>mode?.Invoke() switch {"write"=>"mcp:write",_=>"mcp:read"};
    string Resource=>origin+"/mcp";
    static string New()=>WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    static string Hash(string s)=>WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
    long Now=>clock.GetUtcNow().ToUnixTimeSeconds();
    long registerUntil;
    string? approved;
    int failures;
    // Only a message from the SID-checked interactive pipe can open registration or select a ticket.
    public string Control(string input){
        lock(gate){
            if(input=="R"){
                pending.Clear();approved=null;failures=0;
                if(bound==null)clients.Clear();
                registerUntil=Now+120;
                return bound==null?"登録受付を120秒間開きました。":"同じ接続先の再認可を120秒間開きました。";
            }
            if(input=="X"){
                registerUntil=0;approved=null;pending.Clear();
                return "登録受付を閉じました。";
            }
            if(input=="U"){
                ForgetClient();
                return statePath==null||TryDelete(statePath) ? "保存済みの連携を解除しました。" : "連携を解除しましたが、保存ファイルを削除できません。保守担当に知らせてください。";
            }
            if(Now<registerUntil && input.Length==8 && input.All(char.IsAsciiDigit)){
                var hits=pending.Where(p=>p.Value.Exp>Now&&p.Value.Pin==input).Take(2).ToArray();
                if(hits.Length==1){
                    approved=hits[0].Key;registerUntil=0;
                    return "照合成功。自分のブラウザで接続を完了してください。";
                }
            }
            if(++failures>=3){registerUntil=0;pending.Clear();approved=null;}
            return "照合できません。必要なら R で再開してください。";
        }
    }
    readonly object gate=new();
    record Client(string[] Redirects,string Digest);
    record Flow(string ClientId,string Redirect,string Challenge,string State,string Pin,long Exp);
    record SavedGrant(int V,string Origin,string? Pinned,string ClientId,string ClientDigest,string[] Redirects,
        string Scope,string? Refresh,long RefreshExp,int Rotations,string[] Spent);
    static readonly JsonSerializerOptions StateJson=new(){
        PropertyNamingPolicy=JsonNamingPolicy.CamelCase,RespectRequiredConstructorParameters=true,RespectNullableAnnotations=true
    };
    readonly Dictionary<string,Client> clients=[];
    readonly Dictionary<string,Flow> pending=[];
    SavedGrant? saved;
    bool revocationPending;
    string? bound,access,code;
    long accessExp,codeExp;
    Flow? grant;

    void ForgetClient(){
        bound=access=code=approved=null;grant=null;saved=null;
        clients.Clear();pending.Clear();registerUntil=0;failures=0;revocationPending=false;
    }
    // New() and Hash() encode 32 bytes without padding; the last character has two zero pad bits.
    static bool TokenFormat(string? s)=>s is {Length:43} && Regex.IsMatch(s,@"\A[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\z");
    string? InvalidState(SavedGrant s){
        if(s.V!=1)return "保存形式のバージョンが違います。";
        if(s.Origin!=origin||s.Pinned!=pinned)return "接続先の設定が一致しません。";
        if(!TokenFormat(s.ClientId)||s.ClientDigest!=""&&!TokenFormat(s.ClientDigest))return "クライアントの検証値が不正です。";
        if(s.Redirects.Length is <1 or >6 || s.Redirects.Any(u=>u==null||!RedirectOk(u,true)) || !s.Redirects.Any(u=>RedirectOk(u)) ||
            pinned!=null&&!s.Redirects.Contains(pinned))return "登録先が不正です。";
        // An expired grant still identifies the client that may reauthorize.
        if(s.Scope is not ("mcp:read" or "mcp:write") || s.RefreshExp<=0 || s.RefreshExp>Now+RefreshLifetime ||
            s.Rotations is <0 or >MaxRotations || s.Spent.Length!=s.Rotations ||
            s.Refresh!=null&&!TokenFormat(s.Refresh) ||
            s.Spent.Any(h=>!TokenFormat(h)||h==s.Refresh) || s.Spent.Distinct().Count()!=s.Rotations)return "更新情報が不正です。";
        return null;
    }
    void Load(string path){
        string? reason;
        try{
            SavedGrant? s;
            using(var stream=File.OpenRead(path))s=JsonSerializer.Deserialize<SavedGrant>(stream,StateJson);
            reason=s==null ? "保存形式が不正です。" : InvalidState(s);
            if(s!=null&&reason==null){
                bound=s.ClientId;clients[bound]=new(s.Redirects,s.ClientDigest);saved=s;
                report?.Invoke(FormattableString.Invariant($"保存済みの連携を読み込みました(期限 {DateTimeOffset.FromUnixTimeSeconds(s.RefreshExp):yyyy-MM-dd})。"));
                return;
            }
        }catch(FileNotFoundException){return;}
        catch(DirectoryNotFoundException){return;}
        catch(JsonException){reason="保存形式が不正です。";}
        catch(Exception e) when(StorageError(e)){
            report?.Invoke("保存済みの連携を読み込めません。保存ファイルを読み取れません。");
            return;
        }
        bool deleted=TryDelete(path);
        report?.Invoke("保存済みの連携を読み込めません。"+reason+(deleted?"":"保存ファイルを削除できません。"));
    }
    static bool StorageError(Exception e)=>e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException;
    static bool TryDelete(string path){
        try{File.Delete(path);return true;}
        catch(DirectoryNotFoundException){return true;}
        catch(Exception e) when(StorageError(e)){return false;}
    }
    bool TrySave(SavedGrant next){
        if(statePath==null)return true;
        string tmp=statePath+"."+Path.GetRandomFileName()+".tmp";
        bool created=false;
        try{
            using(var stream=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                created=true;
                JsonSerializer.Serialize(stream,next,StateJson);
                stream.Flush(true);
            }
            File.Move(tmp,statePath,overwrite:true);
            created=false;
            return true;
        }catch(Exception e) when(StorageError(e)||e is JsonException){
            return false;
        }finally{
            if(created)TryDelete(tmp);
        }
    }
    IResult PersistReplayRevocation(SavedGrant revoked){
        bool written=TrySave(revoked);
        if(!written&&statePath!=null&&TryDelete(statePath)){
            ForgetClient();
            return Error("invalid_grant");
        }
        saved=revoked;revocationPending=!written;
        return written ? Error("invalid_grant") : Results.StatusCode(503);
    }
    static IResult Error(string error="invalid_request",int status=400)=>Results.Json(new{error},statusCode:status);
    static string One(StringValues v)=>v.Count==1?v[0]??"":"";
    internal static bool RedirectOk(string u,bool registration=false)=>u.Length<=2048 && !u.Any(c=>c<33||c>126||c is '\\' or '#')
        && Uri.TryCreate(u,UriKind.Absolute,out var x) && x.Scheme=="https" && x.UserInfo=="" && x.IsDefaultPort
        && (x.Host is "oauth-redirect.googleusercontent.com" or "gemini.google.com" || registration && x.Host is ("oauth-redirect-sandbox.googleusercontent.com" or "oauth-redirect-test.googleusercontent.com"))
        && !QueryHelpers.ParseQuery(x.Query).Keys.Any(k=>k is "code" or "state" or "error");
    public void Map(WebApplication a){
        object Meta()=>new {resource=Resource,authorization_servers=new[]{origin},scopes_supported=new[]{Scope},bearer_methods_supported=new[]{"header"}};
        foreach(var p in new[]{"/.well-known/oauth-protected-resource","/.well-known/oauth-protected-resource/mcp"}) a.MapGet(p,Meta);
        a.MapGet("/.well-known/oauth-authorization-server",()=>new {
            issuer=origin,authorization_endpoint=origin+"/oauth/authorize",registration_endpoint=origin+"/oauth/register",
            token_endpoint=origin+"/oauth/token",response_types_supported=new[]{"code"},grant_types_supported=new[]{"authorization_code","refresh_token"},
            code_challenge_methods_supported=new[]{"S256"},token_endpoint_auth_methods_supported=new[]{"client_secret_post","client_secret_basic","none"},scopes_supported=new[]{Scope}
        });
        a.MapPost("/oauth/register",Register);
        a.MapGet("/oauth/authorize",Begin);
        a.MapPost("/oauth/authorize",Finish);
        a.MapPost("/oauth/token",Token);
        a.MapMethods("/mcp",["POST","GET","DELETE"],(Delegate)Mcp);
    }
    async Task<IResult> Register(HttpRequest req){
        report?.Invoke($"registration JSON content type: {req.HasJsonContentType()}");
        var v=(await JsonNode.ParseAsync(req.Body,cancellationToken:req.HttpContext.RequestAborted))?.AsObject();
        if(v?["redirect_uris"] is not JsonArray r){report?.Invoke("missing redirect array");return Error("invalid_redirect_uri");}
        report?.Invoke($"redirect count: {r.Count}");
        if(r.Count is <1 or >6)return Error("invalid_redirect_uri");
        var uris=r.Select(e=>e?.GetValue<string>()??"").ToArray();
        string Kind(string u)=>Uri.TryCreate(u,UriKind.Absolute,out var x)&&x.Host is "oauth-redirect.googleusercontent.com" or "gemini.google.com" or "oauth-redirect-sandbox.googleusercontent.com" or "oauth-redirect-test.googleusercontent.com" ? x.Host : "other";
        report?.Invoke("registration: "+string.Join(", ",uris.Select(Kind)));
        if(uris.Any(u=>!RedirectOk(u,true)) || !uris.Any(u=>RedirectOk(u)) || pinned!=null&&!uris.Contains(pinned) || mode?.Invoke() is "read" or "write" && pinned==null)return Error("invalid_redirect_uri");
        string method=v["token_endpoint_auth_method"]?.GetValue<string>()??"client_secret_post";
        if(method is not ("none" or "client_secret_post" or "client_secret_basic")){report?.Invoke("unsupported token auth");return Error();}
        lock(gate){
            if(bound!=null || Now>=registerUntil || clients.Count>=16)return Error("registration_closed",403);
            string id=New(); string? secret=method=="none"?null:New();
            clients[id]=new(uris,secret==null?"":Hash(secret));
            var result=new JsonObject { ["client_id"]=id,["redirect_uris"]=r.DeepClone(),["token_endpoint_auth_method"]=method,
                ["grant_types"]=new JsonArray("authorization_code","refresh_token"),["response_types"]=new JsonArray("code"),["scope"]=Scope };
            if(secret!=null)result["client_secret"]=secret;
            return Results.Json(result,statusCode:201);
        }
    }
    IResult Begin(HttpRequest req){
        var q=req.Query;
        if(q.Any(k=>k.Value.Count!=1))return Error();
        string id=One(q["client_id"]),uri=One(q["redirect_uri"]),challenge=One(q["code_challenge"]),state=One(q["state"]);
        report?.Invoke($"authorize: resource={(q["resource"]==Resource?"matched":q.ContainsKey("resource")?"different":"absent")}, S256={q["code_challenge_method"]=="S256"}, scopeOK={!q.ContainsKey("scope")||q["scope"]==Scope}");
        if(q["response_type"]!="code"||q["resource"]!=Resource||q["code_challenge_method"]!="S256"||
            !Regex.IsMatch(challenge,@"\A[A-Za-z0-9_-]{43}\z")||q.ContainsKey("scope")&&q["scope"]!=Scope||string.IsNullOrEmpty(state)||state.Length>4096)return Error();
        lock(gate){
            if(Now>=registerUntil)return Error("registration_closed",403);
            if(!clients.TryGetValue(id,out var c)||!RedirectOk(uri)||!c.Redirects.Contains(uri)||pinned!=null&&uri!=pinned||bound!=null&&bound!=id)return Error("invalid_client");
            foreach(var k in pending.Where(p=>p.Value.Exp<=Now).Select(p=>p.Key).ToArray())pending.Remove(k);
            if(pending.Count>=12)return Error("busy",429);
            string ticket=New(),pin=RandomNumberGenerator.GetInt32(10000000,100000000).ToString();
            pending[ticket]=new(id,uri,challenge,state,pin,Now+100);
            return Results.Content($"""
            <!doctype html><html lang="ja"><meta charset="utf-8"><title>Gemini 接続確認</title>
            <h1>PC で接続を確認（{Scope}）</h1><p>自分で開始した場合のみ続行してください。照合番号を他人と共有しないでください。</p>
            <p>接続先 {System.Net.WebUtility.HtmlEncode(uri)}</p><p>照合番号 <strong>{pin}</strong></p>
            <form method="post" action="/oauth/authorize"><input type="hidden" name="ticket" value="{ticket}">
            <p>PC の「Gemini 接続」の窓で、この8桁を「自分のブラウザの8桁」欄に貼り付けて「照合」を押し、「照合成功」が出てから接続してください。</p><button>接続を完了する</button></form></html>
            ""","text/html; charset=utf-8");
        }
    }
    async Task<IResult> Finish(HttpRequest req){
        if(!req.HasFormContentType)return Error();
        string ticket=One((await req.ReadFormAsync())["ticket"]);
        lock(gate){
            if(req.HttpContext.RequestAborted.IsCancellationRequested||approved!=ticket||
                !pending.Remove(ticket,out var f)||f.Exp<=Now||bound!=null&&bound!=f.ClientId)return Error("access_denied",403);
            approved=null;
            bound=f.ClientId; pending.Clear(); grant=f; codeExp=Now+90;
            string value=New(); code=Hash(value);
            var url=QueryHelpers.AddQueryString(f.Redirect,"code",value);
            if(f.State!="")url=QueryHelpers.AddQueryString(url,"state",f.State);
            return Results.Redirect(url);
        }
    }
    async Task<IResult> Token(HttpRequest req){
        if(!req.HasFormContentType)return Error();
        var f=await req.ReadFormAsync();
        if(f.Any(k=>k.Value.Count!=1))return Error();
        string id=One(f["client_id"]),secret=One(f["client_secret"]);
        if(req.Headers.ContainsKey("Authorization")){
            var h=One(req.Headers.Authorization);
            if(!h.StartsWith("Basic ",StringComparison.OrdinalIgnoreCase)||secret!="")return Error();
            var parts=Encoding.UTF8.GetString(Convert.FromBase64String(h[6..])).Split(':',2);
            if(parts.Length!=2||id!=""&&id!=parts[0])return Error();
            id=parts[0];secret=parts[1];
        }
        lock(gate){
            if(id!=bound||!clients.TryGetValue(id,out var c)||c.Digest!=(secret==""?"":Hash(secret)))return Error("invalid_client",401);
            if(f.ContainsKey("resource")&&f["resource"]!=Resource)return Error("invalid_target");
            string scope=Scope,rt=New();
            SavedGrant next;
            if(f["grant_type"]=="authorization_code"){
                if(f.ContainsKey("scope")&&f["scope"]!=scope)return Error("invalid_target");
                var verifier=One(f["code_verifier"]);
                if(grant==null||Now>=codeExp||code!=Hash(One(f["code"]))||f["redirect_uri"]!=grant.Redirect||
                    !Regex.IsMatch(verifier,@"\A[A-Za-z0-9._~-]{43,128}\z")||Hash(verifier)!=grant.Challenge)return Error("invalid_grant");
                next=new(1,origin,pinned,id,c.Digest,c.Redirects,scope,Hash(rt),Now+RefreshLifetime,0,[]);
            } else if(f["grant_type"]=="refresh_token"){
                if(saved==null)return Error("invalid_grant");
                if(revocationPending)return PersistReplayRevocation(saved);
                string old=Hash(One(f["refresh_token"]));
                if(saved.Spent.Contains(old)){
                    var result=PersistReplayRevocation(saved with {Refresh=null,Rotations=0,Spent=[]});
                    access=code=null;grant=null;
                    return result;
                }
                if(old!=saved.Refresh)return Error("invalid_grant");
                if(Now>=saved.RefreshExp){
                    var expired=saved with {Refresh=null};
                    if(!TrySave(expired))return Results.StatusCode(503);
                    saved=expired;
                    return Error("invalid_grant");
                }
                if(saved.Rotations>=MaxRotations||scope=="mcp:write"&&saved.Scope!="mcp:write")return Error("invalid_grant");
                if(f.ContainsKey("scope")&&f["scope"]!=scope&&f["scope"]!=saved.Scope)return Error("invalid_target");
                next=saved with {Refresh=Hash(rt),Rotations=saved.Rotations+1,Spent=[..saved.Spent,old]};
            } else return Error("unsupported_grant_type");
            string at=New(),accessHash=Hash(at);
            if(!TrySave(next))return Results.StatusCode(503);
            saved=next;access=accessHash;accessExp=Now+900;revocationPending=false;
            if(next.Rotations==0){code=null;grant=null;}
            else report?.Invoke($"refresh accepted #{next.Rotations}");
            return Results.Json(new {access_token=at,refresh_token=rt,token_type="Bearer",expires_in=900,scope});
        }
    }
    async Task<IResult> Mcp(HttpContext ctx){
        string h=One(ctx.Request.Headers.Authorization);
        lock(gate)if(!h.StartsWith("Bearer ",StringComparison.OrdinalIgnoreCase)||Hash(h[7..])!=access||Now>=accessExp){
            ctx.Response.Headers.WWWAuthenticate=$"Bearer resource_metadata=\"{origin}/.well-known/oauth-protected-resource\"";
            return Error("invalid_token",401);
        }
        if(!HttpMethods.IsPost(ctx.Request.Method))return Results.StatusCode(405);
        var m=await ctx.Request.ReadFromJsonAsync<JsonObject>();
        if(m==null||m["jsonrpc"]?.ToString()!="2.0")return Error();
        if(m["id"]==null)return Results.StatusCode(202);
        var result=await Desktop.Rpc(mode?.Invoke()??"probe",m,ctx.RequestAborted,async(q,ct)=>{
            var answer=await call(q,ct);
            lock(gate)if(Hash(h[7..])!=access||Now>=accessExp)return new JsonObject();
            return answer;
        });
        return Results.Json(result);
    }
}