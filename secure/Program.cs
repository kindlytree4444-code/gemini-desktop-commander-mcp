using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Hosting.WindowsServices;

if (args is ["verify-local"]) { await Local.Verify();return; }
if (args is ["test"]) { await Checks.Run(); return; }
if (args is ["gui"]) { BridgeWindow.Run(false); return; }
if (args is ["stop"]) { BridgeWindow.Run(true); return; }
if (!WindowsServiceHelpers.IsWindowsService() || args.Length != 0)
    throw new InvalidOperationException("導入済みサービスまたはデスクトップの「Gemini 接続」から起動してください。");
var config = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "service.json")))!;
var host = config["host"]!.GetValue<string>();
if (!System.Text.RegularExpressions.Regex.IsMatch(host, @"\A[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\z")) throw new InvalidDataException();
var owner = new SecurityIdentifier(config["user"]!.GetValue<string>());
var serviceSid=Wire.ServiceSid();
if (!WindowsIdentity.GetCurrent().User!.Equals(serviceSid) || Elevated()) throw new UnauthorizedAccessException();
var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions() { ContentRootPath = AppContext.BaseDirectory, ApplicationName = typeof(Wire).Assembly.GetName().Name });
builder.Logging.ClearProviders();
builder.Configuration.Sources.Clear();
builder.WebHost.ConfigureKestrel(o => {
    o.AddServerHeader=false;
    o.Limits.MaxConcurrentConnections=24;
    o.Limits.MaxRequestBodySize=65536;
    o.Limits.MaxRequestHeadersTotalSize=16384;
    o.Limits.RequestHeadersTimeout=TimeSpan.FromSeconds(8);
    o.Limits.KeepAliveTimeout=TimeSpan.FromSeconds(20);
    o.Listen(IPAddress.Loopback,8020);
});
builder.Services.AddWindowsService(o=>o.ServiceName=Wire.Service);
builder.Services.AddRouting();
WebGuard.Configure(builder.Services);
var app=builder.Build();
var link=new Wire(serviceSid,Wire.Name);
var statePath=GrantPath(serviceSid);
if(statePath==null)link.Note("保存先が使えないため、連携は停止で消えます。");
var auth=new Auth("https://"+host,link.Call,TimeProvider.System,()=>link.Mode,config["redirect"]?.ToString(),link.Note,statePath);
WebGuard.Use(app,host,()=>link.Live,link.Note);
auth.Map(app);
var stop=app.Lifetime.ApplicationStopping;
using var shutdown=stop.Register(link.Close);
await app.StartAsync();
try {
    using var start=CancellationTokenSource.CreateLinkedTokenSource(stop);
    start.CancelAfter(TimeSpan.FromMinutes(2));
    await link.Accept(owner,start.Token,config["redirect"] is JsonValue redirect && Auth.RedirectOk(redirect.ToString()) ? config["maxMode"]?.ToString()??"probe" : "probe");
    using var window=CancellationTokenSource.CreateLinkedTokenSource(stop);
    window.CancelAfter(TimeSpan.FromHours(1));
    while(link.Live && !window.IsCancellationRequested) {
        await Task.Delay(1500,window.Token);
        await link.Ping(window.Token,auth.Control);
    }
} catch(OperationCanceledException) {} catch(IOException) {}
finally { link.Close(); await app.StopAsync(TimeSpan.FromSeconds(4)); }
await app.DisposeAsync();
static bool Elevated()=>new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
static string? GrantPath(SecurityIdentifier serviceSid){
    string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GdcSecure");
    string state=Path.Combine(root,"state"),path=Path.Combine(state,"grant.json");
    const AccessControlSections sections=AccessControlSections.Owner|AccessControlSections.Access;
    static bool AdminOrSystem(SecurityIdentifier sid)=>sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)||sid.IsWellKnown(WellKnownSidType.LocalSystemSid);
    bool Trusted(FileSystemSecurity acl,bool directory){
        var sd=new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0);
        if(sd.Owner is not SecurityIdentifier fileOwner||!AdminOrSystem(fileOwner)&&(directory||!serviceSid.Equals(fileOwner)))return false;
        return (!directory||acl.AreAccessRulesProtected) && sd.DiscretionaryAcl is {Count:>0} dacl &&
            dacl.Cast<GenericAce>().All(a=>a is CommonAce ace && (AdminOrSystem(ace.SecurityIdentifier)||serviceSid.Equals(ace.SecurityIdentifier)));
    }
    try{
        // Set-Mode removes this flag only after discarding grants from unprotected directories.
        try{File.GetAttributes(Path.Combine(AppContext.BaseDirectory,"discard-link.pending"));return null;}
        catch(FileNotFoundException){}
        foreach(string name in new[]{root,state}){
            var dir=new DirectoryInfo(name);
            if(!dir.Exists||dir.Attributes.HasFlag(FileAttributes.ReparsePoint)||!Trusted(dir.GetAccessControl(sections),true))return null;
        }
        try{
            if((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||
                !Trusted(new FileInfo(path).GetAccessControl(sections),false))return null;
        }catch(FileNotFoundException){}
        return path;
    }catch(Exception e) when(e is IOException or UnauthorizedAccessException){return null;}
}

static class WebGuard {
    public static void Configure(IServiceCollection services){
        services.AddRateLimiter(o=>{
            o.RejectionStatusCode=429;
            o.GlobalLimiter=PartitionedRateLimiter.Create<HttpContext,string>(ctx=>{
                bool reg=ctx.Request.Path.StartsWithSegments("/oauth/register");
                return RateLimitPartition.GetFixedWindowLimiter(reg?"registration":"other", _=>new FixedWindowRateLimiterOptions {
                    PermitLimit=reg?10:180,Window=TimeSpan.FromMinutes(1),QueueLimit=0
                });
            });
        });
    }
    public static void Use(WebApplication app,string host,Func<bool> live,Action<string> note){
        app.UseRateLimiter();
        app.Use(async (ctx,next)=>{
            var h=ctx.Response.Headers;
            h.CacheControl="no-store"; h["X-Content-Type-Options"]="nosniff";// Chrome sends Origin: null on form POST under no-referrer. Never send the OAuth query.
            h["Referrer-Policy"]=HttpMethods.IsGet(ctx.Request.Method) && ctx.Request.Path=="/oauth/authorize" ? "strict-origin" : "no-referrer";
            h.ContentSecurityPolicy="default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
            if(!live() || ctx.Request.Host.Value!=host || ctx.Request.Headers.ContainsKey("Origin") && ctx.Request.Headers.Origin!="https://"+host) {
                ctx.Response.StatusCode=403;return;
            }
            try { await next(ctx); }
            catch(Exception) { if(!ctx.Response.HasStarted) ctx.Response.StatusCode=400; else ctx.Abort(); }
            finally { if(ctx.GetEndpoint() is RouteEndpoint ep) note($"{ep.RoutePattern.RawText} {ctx.Response.StatusCode}"); }
        });
    }
}

sealed class Wire(SecurityIdentifier serviceId,string pipeName) {
    public string Mode{get;private set;}="probe";
    public const string Service="GdcSecureProxy";
    public const string Name="GdcSecure.v1";
    public static SecurityIdentifier ServiceSid()=>(SecurityIdentifier)new NTAccount(@"NT SERVICE\"+Service).Translate(typeof(SecurityIdentifier));
    readonly SemaphoreSlim serial=new(1,1);
    readonly Queue<string> notes=new();
    string? confirmation;
    public void Note(string s){lock(notes){if(notes.Count<16)notes.Enqueue(s);}}
    string TakeNotes(){lock(notes){var s=string.Join(" | ",notes); notes.Clear();return s;}}
    NamedPipeServerStream? pipe;
    long deadline;
    public bool Live=>pipe?.IsConnected==true && Environment.TickCount64<Interlocked.Read(ref deadline);
    public void Close() { Interlocked.Exchange(ref deadline,0); pipe?.Dispose(); }
    internal static bool Allowed(string mode,string maxMode)=>mode=="probe" ||
        mode=="read" && maxMode is "read" or "write" || mode=="write" && maxMode=="write";
    public async Task Accept(SecurityIdentifier user,CancellationToken ct,string maxMode="probe") {
        var acl=new PipeSecurity();
        acl.SetAccessRuleProtection(true,false);
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
        acl.AddAccessRule(new(serviceId,PipeAccessRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new(user,PipeAccessRights.Read | PipeAccessRights.WriteData | PipeAccessRights.Synchronize,AccessControlType.Allow));
        pipe=NamedPipeServerStreamAcl.Create(pipeName,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.FirstPipeInstance,4096,4096,acl);
        await pipe.WaitForConnectionAsync(ct);
        var hello=await Read(pipe,ct);
        if(hello["op"]?.ToString()!="hello" || !new NTAccount(pipe.GetImpersonationUserName()).Translate(typeof(SecurityIdentifier)).Equals(user)) throw new IOException();
        Mode=hello["mode"]?.GetValue<string>()??"probe";
        if(!Allowed(Mode,maxMode))throw new IOException();
        Interlocked.Exchange(ref deadline,Environment.TickCount64+3600000);
        await Send(pipe,new JsonObject{["op"]="ready"},ct);
    }
    public async Task Ping(CancellationToken ct,Func<string,string>? control=null) {
        if(!serial.Wait(0))return;
        try {
            using var t=CancellationTokenSource.CreateLinkedTokenSource(ct);t.CancelAfter(5000);
            await Send(pipe!,new JsonObject {["op"]="ping",["status"]=TakeNotes(),["confirmation"]=confirmation},t.Token);
            var reply=await Read(pipe!,t.Token);
            confirmation=control!=null && reply["control"]?.GetValue<string>() is {Length:>0} input ? control(input) : null;
        } finally { serial.Release(); }
    }
    public async Task<JsonObject> Call(JsonObject q,CancellationToken ct) {
        if(!Live || !await serial.WaitAsync(2000,ct)) throw new IOException();
        try {
            using var t=CancellationTokenSource.CreateLinkedTokenSource(ct);
            t.CancelAfter(TimeSpan.FromSeconds(55));
            await Send(pipe!,q,t.Token);
            var r=await Read(pipe!,t.Token);
            if(!Live) throw new IOException();
            return r;
        } catch { Close();throw; } finally {serial.Release();}
    }
    public static async Task Send(Stream p,JsonObject o,CancellationToken ct) {
        byte[] b=JsonSerializer.SerializeToUtf8Bytes(o);
        if(b.Length>262144)throw new IOException();
        await p.WriteAsync(BitConverter.GetBytes(b.Length),ct);await p.WriteAsync(b,ct);
    }
    public static async Task<JsonObject> Read(Stream p,CancellationToken ct){
        var prefix=new byte[4];await p.ReadExactlyAsync(prefix,ct);
        int n=BitConverter.ToInt32(prefix);
        if(n is <2 or >262144)throw new IOException();
        byte[] b=new byte[n];await p.ReadExactlyAsync(b,ct);
        return JsonNode.Parse(b)!.AsObject();
    }
}