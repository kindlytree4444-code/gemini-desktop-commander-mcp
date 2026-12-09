using System.Diagnostics;
using System.Net.NetworkInformation;
using System.ServiceProcess;

static class Shutdown {
    static bool IsStopped() {
        using var service = new ServiceController(Wire.Service);
        return service.Status == ServiceControllerStatus.Stopped;
    }

    public static Inspection ServiceCheck() => Inspection.Check("サービス", IsStopped,
        "停止しています。", "停止していません。");
    public static Inspection PortCheck() => Inspection.Check("ポート 8020",
        () => IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().All(ep => ep.Port != 8020),
        "待受はありません。", "待受があります。");

    public static async Task Command(string verb) {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe")) {
            UseShellExecute = false, CreateNoWindow = true, ArgumentList = { verb, Wire.Service }
        };
        using var command = Process.Start(info) ?? throw new IOException("サービスの制御を開始できません。");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try { await command.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException) {
            if (!command.HasExited) command.Kill();
            throw new System.TimeoutException("サービスの制御が時間内に応答しませんでした。");
        }
        if (command.ExitCode != 0)
            throw new IOException($"サービスの {verb} に失敗しました（終了コード {command.ExitCode}）。");
    }

    public static bool IsStopTarget(int ownId, int ownSession, int id, int session) =>
        session != 0 && session == ownSession && id != ownId;

    public static async Task<string> Shortcut() {
        using var self = Process.GetCurrentProcess();
        int session = self.SessionId;
        Process[] peers;
        try { peers = Process.GetProcessesByName("SecureBridge"); }
        catch (System.ComponentModel.Win32Exception) { peers = []; }
        catch (InvalidOperationException) { peers = []; }
        foreach (var process in peers) {
            using (process) {
                try {
                    if (IsStopTarget(self.Id, session, process.Id, process.SessionId)) {
                        process.Kill();
                        process.WaitForExit(2000);
                    }
                }
                catch (Exception) { /* 同時終了やアクセス拒否でも停止確認を続ける。 */ }
            }
        }
        return await StopAndCheck(true);
    }

    public static async Task<string> StopAndCheck(bool waitForRoutes) {
        var lines = new List<string>();
        try {
            using var service = new ServiceController(Wire.Service);
            if (service.Status != ServiceControllerStatus.Stopped) {
                try { await Command("stop"); }
                catch (Exception ex) { if (!IsStopped()) lines.Add("停止要求を確認できません。" + ex.Message); }
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
            }
        } catch (Exception ex) { lines.Add("サービスの停止を確認できません。" + ex.Message); }

        if (waitForRoutes) {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try {
                while (!(await Guard.Routes(timeout.Token)).Passed)
                    await Task.Delay(250, timeout.Token);
            } catch (OperationCanceledException) when (timeout.IsCancellationRequested) { }
        }
        await Task.Delay(TimeSpan.FromSeconds(2));
        lines.Add(ServiceCheck().ToString());
        lines.Add(PortCheck().ToString());
        lines.Add((await Guard.Routes(CancellationToken.None)).ToString());
        return string.Join(Environment.NewLine, lines);
    }
}
