using System.Text.Json.Nodes;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

sealed record Inspection(bool Passed, string Reason) {
    public override string ToString() => (Passed ? "✓ " : "✗ ") + Reason;
    public static Inspection Check(string item, Func<bool> condition, string pass, string fail) {
        try {
            bool ok = condition();
            return new(ok, item + "　" + (ok ? pass : fail));
        } catch (Exception ex) {
            return new(false, item + "　確認できません。" + ex.Message);
        }
    }
}

static class Guard {
    public static string Tailscale=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"Tailscale\tailscale.exe");
    internal sealed record Settings(string Host, SecurityIdentifier User, string? Redirect, string MaxMode) {
        public bool Allows(bool publish, string mode) => mode == "probe" ||
            !publish && Redirect != null && Auth.RedirectOk(Redirect) && Wire.Allowed(mode, MaxMode);
    }

    public static Settings ReadSettings() {
        var cfg = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "service.json")))!.AsObject();
        string host = cfg["host"]!.GetValue<string>();
        if (!Regex.IsMatch(host, @"\A[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\z"))
            throw new InvalidDataException("設定のホスト名が正しくありません。");
        return new(host, new SecurityIdentifier(cfg["user"]!.GetValue<string>()),
            cfg["redirect"]?.GetValue<string>(), cfg["maxMode"]?.GetValue<string>() ?? "probe");
    }

    static async Task<JsonObject> Get(string args,CancellationToken ct){
        ct.ThrowIfCancellationRequested();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(10));
        using var proc=Process.Start(new ProcessStartInfo(Tailscale,args) {UseShellExecute=false,RedirectStandardOutput=true,CreateNoWindow=true})!;
        try {
            var output=await proc.StandardOutput.ReadToEndAsync(limit.Token);
            await proc.WaitForExitAsync(limit.Token);
            if(proc.ExitCode!=0)throw new IOException($"Tailscale の状態を確認できません（終了コード {proc.ExitCode}）。");
            return JsonNode.Parse(output)!.AsObject();
        } finally {
            if (!proc.HasExited) proc.Kill();
        }
    }

    public static async Task<Inspection> Routes(CancellationToken ct) {
        try {
            bool empty = (await Get("serve status --json", ct)).Count == 0;
            return new(empty, empty ? "Serve・Funnel の経路はありません。" : "既存の Serve・Funnel 経路があります。");
        } catch (Exception ex) when (!ct.IsCancellationRequested) {
            return new(false, "Serve・Funnel の経路を確認できません。" + ex.Message);
        }
    }

    static async Task<List<Inspection>> Network(Settings? cfg, bool publish, string mode, CancellationToken ct) {
        var checks = new List<Inspection> { await Routes(ct) };
        if (mode != "probe")
            checks.Add(Inspection.Check("モード", () => cfg?.Allows(publish, mode) == true,
                mode + " は管理者設定で許可されています。", mode + " はこの接続で許可されていません。"));
        if (!publish) return checks;
        JsonObject? status = null;
        string error = "";
        try { status = await Get("status --json", ct); }
        catch (Exception ex) when (!ct.IsCancellationRequested) { error = " 状態を取得できません。" + ex.Message; }
        checks.Add(Inspection.Check("Tailscale", () => status?["BackendState"]?.ToString() == "Running",
            "稼働中です。", "Running を確認できません。" + error));
        checks.Add(Inspection.Check("DNS 名", () => cfg != null && status?["Self"]?["DNSName"]?.ToString().TrimEnd('.') == cfg.Host,
            "設定のホスト名と一致します。", "設定のホスト名との一致を確認できません。" + error));
        checks.Add(Inspection.Check("Funnel", () => status?["Self"]?["CapMap"]?.AsObject().ContainsKey("funnel") == true,
            "この端末に公開許可があります。", "この端末の公開許可を確認できません。" + error));
        return checks;
    }

    public static async Task<List<Inspection>> Preflight(Settings? cfg, bool publish, string mode, CancellationToken ct) {
        using var identity = WindowsIdentity.GetCurrent();
        var checks = new List<Inspection> {
            Inspection.Check("本人確認", () => cfg != null && identity.User is { } user && cfg.User.Equals(user),
                "設定の本人アカウントです。", "設定の本人アカウントと一致しません。"),
            Inspection.Check("実行権限", () => !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),
                "通常の権限です。", "管理者として起動されています。"),
            Shutdown.ServiceCheck(), Shutdown.PortCheck()
        };
        checks.AddRange(await Network(cfg, publish, mode, ct));
        return checks;
    }

    public static async Task Check(bool publish,string mode,CancellationToken ct){
        foreach (var check in await Network(ReadSettings(), publish, mode, ct))
            if (!check.Passed) throw new IOException(check.Reason);
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool PeekNamedPipe(SafePipeHandle pipe,IntPtr a,uint b,IntPtr c,IntPtr d,IntPtr e);
    public static async Task Watch(NamedPipeClientStream pipe,CancellationTokenSource limit,Process? funnel){
        try {
            // The inherited GUI job covers even a crash at launch; this nested job can
            // be closed by the watchdog while the GUI process stays alive.
            using var sessionJob = funnel == null ? null : new ProcessGroup(funnel);
            while(!limit.IsCancellationRequested && funnel?.HasExited != true && PeekNamedPipe(pipe.SafePipeHandle,0,0,0,0,0))
                await Task.Delay(150,limit.Token);
        } catch(OperationCanceledException){} catch(ObjectDisposedException){}
        finally {
            var cancel = limit.CancelAsync();
            try {
                if (funnel != null) {
                    if (!funnel.HasExited) {
                        try { funnel.Kill(true); }
                        catch (Exception) { if (!funnel.HasExited) funnel.Kill(); }
                    }
                    await funnel.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                }
            } finally { await cancel; }
        }
    }
}
