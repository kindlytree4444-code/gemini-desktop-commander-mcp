using System.Runtime.InteropServices;
using System.Windows.Forms;

sealed class BridgeWindow : Form {
    const string Title = "Gemini 接続";
    const string TaskText = "connection_check を1回だけ実行して、返ってきた文字列をそのまま表示してください。";

    public static void Run(bool stopOnly) {
        var thread = new Thread(() => {
            try {
                Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += (_, e) => MessageBox.Show("操作を完了できません。" + e.Exception.Message, Title);
                if (stopOnly) {
                    string result;
                    using (var stopMutex = new Mutex(false, @"Local\GdcSecure.Stop", out bool firstStop)) {
                        if (!firstStop) return;
                        result = Task.Run(Shutdown.Shortcut).GetAwaiter().GetResult();
                    }
                    MessageBox.Show(result, Title + "を停止");
                    return;
                }
                using var mutex = new Mutex(false, @"Local\GdcSecure.Gui", out bool first);
                if (!first) { MessageBox.Show("すでに開いています", Title); return; }
                using var window = new BridgeWindow();
                Application.Run(window);
            } catch (Exception ex) { MessageBox.Show("処理を完了できません。" + ex.Message, Title); }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
    }

    readonly RadioButton publish = new() { Text = "公開試験（probe・Funnel・最長60分）", AutoSize = true, Checked = true };
    readonly RadioButton local = new() { Text = "ローカル専用（Funnel なし）", AutoSize = true };
    readonly ComboBox modes = new() { Width = 90, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly Button recheck = ButtonFor("再確認"), start = ButtonFor("公開する"), stop = ButtonFor("停止");
    readonly Label checks = Caption("事前検査中です。");
    readonly Label urlLabel = Caption("接続先 URL");
    readonly TextBox url = Output(), task = Output(), log = Output(true);
    readonly Button copyUrl = ButtonFor("URL をコピー"), copyTask = ButtonFor("依頼文をコピー");
    readonly Button open = ButtonFor("登録受付を開始"), shut = ButtonFor("登録受付を閉じる"), unlink = ButtonFor("連携を解除"), match = ButtonFor("照合");
    readonly TextBox pin = new() { Multiline = true, MaxLength = 0, Width = 130, Height = 28, AccessibleName = "ブラウザの8桁" };
    readonly Label registrationStatus = Caption("");
    readonly Panel scroll = new() { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(12) };
    readonly TableLayoutPanel approvalPanel = Column();
    readonly Label challenge = Caption("");
    readonly TextBox arguments = Output(true);
    readonly Button[] choices = { ButtonFor(""), ButtonFor(""), ButtonFor("") };
    readonly Button deny = ButtonFor("拒否");
    readonly System.Windows.Forms.Timer pulse = new() { Interval = 1000 };
    long heartbeat = Environment.TickCount64, shownAt;
    TaskCompletionSource<int?>? answer;
    Guard.Settings? settings;
    RegistrationState registration = new();
    CancellationTokenSource? session;
    Task work = Task.CompletedTask;
    Task? stopping;
    bool busy, inspected, connected, closing, mayClose;
    string stopReport = "";

    static Button ButtonFor(string text) => new() { Text = text, AutoSize = true, UseMnemonic = false };
    static Label Caption(string text) => new() { Text = text, AutoSize = true, Anchor = AnchorStyles.Left, UseMnemonic = false };
    static TextBox Output(bool multiline = false) => new() { ReadOnly = true, Multiline = multiline, Dock = DockStyle.Fill,
        ScrollBars = multiline ? ScrollBars.Vertical : ScrollBars.None, Height = multiline ? 90 : 28 };
    static TableLayoutPanel Column() => new() { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 1,
        AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnStyles = { new ColumnStyle(SizeType.Percent, 100) } };
    static FlowLayoutPanel Row(params Control[] controls) {
        var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = Padding.Empty };
        row.Controls.AddRange(controls);
        return row;
    }

    BridgeWindow() {
        Text = Title;
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(800, 710);
        MinimumSize = new Size(540, 430);
        var page = Column();
        Controls.Add(scroll);
        scroll.Controls.Add(page);
        modes.Items.Add("probe");
        modes.SelectedIndex = 0;
        modes.AccessibleName = "ローカル専用のモード";
        page.Controls.Add(Row(publish, local, modes));
        page.Controls.Add(checks);
        page.Controls.Add(Row(recheck, start, stop));
        page.Controls.Add(urlLabel);
        page.Controls.Add(url);
        page.Controls.Add(Row(copyUrl));
        page.Controls.Add(Caption("Gemini の Task に貼る依頼文"));
        page.Controls.Add(task);
        page.Controls.Add(Row(copyTask));
        page.Controls.Add(Row(open, shut, unlink, registrationStatus));
        page.Controls.Add(Row(Caption("自分のブラウザの8桁"), pin, match));
        page.Controls.Add(approvalPanel);
        approvalPanel.Controls.Add(challenge);
        approvalPanel.Controls.Add(arguments);
        foreach (var button in choices) {
            button.Dock = DockStyle.Fill;
            approvalPanel.Controls.Add(button);
            button.Click += (_, _) => Choose((int)button.Tag!);
        }
        approvalPanel.Controls.Add(deny);
        approvalPanel.Visible = false;
        page.Controls.Add(Caption("接続ログ"));
        page.Controls.Add(log);

        Shown += async (_, _) => { pulse.Start(); await Work(Preview); };
        local.CheckedChanged += async (_, _) => { if (local.Checked) await Work(Preview); };
        publish.CheckedChanged += async (_, _) => { if (publish.Checked) await Work(Preview); };
        modes.SelectedIndexChanged += async (_, _) => await Work(Preview);
        recheck.Click += async (_, _) => await Work(Preview);
        start.Click += async (_, _) => await StartSelected();
        stop.Click += async (_, _) => await Stop();
        open.Click += (_, _) => Queue("R");
        shut.Click += (_, _) => Queue("X");
        unlink.Click += (_, _) => {
            if (MessageBox.Show(this, "保存済みの連携を解除します。Gemini 側でも再登録が必要になります。続けますか？", Title,
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes) Queue("U");
        };
        match.Click += (_, _) => {
            if (RegistrationState.Normalize(pin.Text) is string digits) Queue(digits);
            else { MessageBox.Show(this, "自分のブラウザに表示された半角数字8桁を貼り付けてください。", Title); }
        };
        deny.Click += (_, _) => Choose(null);
        copyUrl.Click += (_, _) => Copy(url);
        copyTask.Click += (_, _) => Copy(task);
        pulse.Tick += (_, _) => { Interlocked.Exchange(ref heartbeat, Environment.TickCount64); Buttons(); };
        FormClosing += ClosingWindow;
        Buttons();
    }

    protected override void Dispose(bool disposing) {
        if (disposing) pulse.Dispose();
        base.Dispose(disposing);
    }

    void Copy(TextBox box) {
        try { Clipboard.SetText(box.Text); }
        catch (Exception ex) { Log("コピーできません。" + ex.Message); }
    }

    void Buttons() {
        long now = Environment.TickCount64;
        bool idle = !busy && stopping == null && !closing;
        publish.Enabled = local.Enabled = recheck.Enabled = idle;
        modes.Enabled = idle && local.Checked;
        start.Enabled = idle && inspected;
        start.Text = publish.Checked ? "公開する" : "開始する";
        stop.Enabled = !closing && stopping == null;
        bool live = connected && session?.IsCancellationRequested == false && stopping == null && !closing;
        copyUrl.Enabled = copyTask.Enabled = live;
        bool controls = live && answer == null && !registration.Waiting;
        open.Enabled = controls && registration.CanOpen(now);
        shut.Enabled = controls && (registration.IsOpen(now) || registration.IsMatched(now));
        unlink.Enabled = controls;
        pin.Enabled = match.Enabled = controls && registration.IsOpen(now);
        registrationStatus.Text = !connected ? "" : registration.Waiting ? "送信待ち" :
            registration.IsOpen(now) ? "受付中" : registration.IsMatched(now) ? "照合成功・ブラウザで接続を完了してください。" : "受付は閉じています。";
        bool selectable = live && answer != null && now - shownAt is >= 1000 and < 30_000;
        foreach (var button in choices) button.Enabled = selectable;
        deny.Enabled = selectable;
    }

    void Log(string message) {
        if (log.TextLength > 32_768) log.Clear();
        log.AppendText(message + Environment.NewLine);
    }
    public void PostLog(string line) {
        try { BeginInvoke(() => Log(line)); }
        catch (InvalidOperationException) when (Disposing || IsDisposed || !IsHandleCreated) { }
    }

    async Task Work(Func<Task> run) {
        if (busy || stopping != null || closing) return;
        busy = true;
        Buttons();
        try { work = run(); await work; }
        catch (Exception ex) { Log("操作を完了できません。" + ex.Message); }
        finally { busy = false; Buttons(); }
    }

    string Mode => publish.Checked ? "probe" : modes.SelectedItem as string ?? "probe";
    Task Preview() => Inspect(publish.Checked, Mode, null, CancellationToken.None);

    async Task<bool> Inspect(bool isPublic, string requested, string? confirmedHost, CancellationToken ct) {
        inspected = false;
        checks.Text = "事前検査中です。";
        settings = null;
        string? configError = null;
        try { settings = Guard.ReadSettings(); }
        catch (Exception ex) { configError = "設定ファイルを読めません。" + ex.Message; }
        modes.Items.Clear();
        modes.Items.Add("probe");
        foreach (string mode in new[] { "read", "write" })
            if (settings?.Allows(isPublic, mode) == true) modes.Items.Add(mode);
        modes.SelectedItem = modes.Items.Contains(requested) ? requested : "probe";
        string checkedMode = confirmedHost == null ? Mode : requested;
        var results = await Task.Run(() => Guard.Preflight(settings, isPublic, checkedMode, ct), ct);
        if (configError != null) results.Insert(0, new(false, configError));
        if (confirmedHost != null && confirmedHost != settings?.Host)
            results.Add(new(false, "確認した接続先から設定が変わりました。再確認してください。"));
        checks.Text = string.Join(Environment.NewLine, results);
        inspected = results.All(r => r.Passed);
        return inspected;
    }

    async Task StartSelected() {
        if (busy || !inspected || settings == null) return;
        bool isPublic = publish.Checked;
        string mode = Mode, host = settings.Host;
        string description = isPublic ? "公開対象" : "ローカル専用（Funnel なし）の接続先";
        if (!Confirm(this, $"{description}　https://{host}/mcp\r\nモード　{mode}\r\n利用時間　最長60分", start.Text)) return;
        await Work(() => RunSession(isPublic, mode, host));
    }

    async Task RunSession(bool isPublic, string mode, string host) {
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(60));
        session = limit;
        await using var watchdog = new System.Threading.Timer(_ => {
            if (Environment.TickCount64 - Interlocked.Read(ref heartbeat) >= 10_000) limit.Cancel();
        }, null, 1000, 1000);
        bool started = false;
        try {
            if (!await Inspect(isPublic, mode, host, limit.Token)) return;
            var routes = await Task.Run(() => Guard.Routes(limit.Token), limit.Token);
            if (!routes.Passed) throw new IOException(routes.Reason);
            limit.Token.ThrowIfCancellationRequested();
            try { await Shutdown.Command("start"); started = true; }
            catch (System.TimeoutException) { started = true; throw; } // 起動結果が不明なら停止を確認する。
            await Task.Run(() => Local.Run(this, mode, isPublic, limit), limit.Token);
            Log("接続が終了しました。");
        } catch (OperationCanceledException) {
            Log("停止、切断、または時間切れのため接続を終了しました。");
        } catch (Exception ex) {
            Log("接続を続けられません。" + ex.Message);
        } finally {
            connected = inspected = false;
            answer?.TrySetResult(null);
            url.Clear(); task.Clear(); pin.Clear();
            Buttons();
            try { if (started || limit.IsCancellationRequested) await ShowStopped(); }
            finally { session = null; }
        }
    }

    public void Connected() {
        connected = true;
        registration = new();
        urlLabel.Text = publish.Checked ? "公開 URL" : "接続先 URL（ローカル専用・外部には公開していません）";
        url.Text = "https://" + settings!.Host + "/mcp";
        task.Text = TaskText;
        Log(publish.Checked ? "公開試験を開始しました。" : "ローカル専用で開始しました。");
        Buttons();
    }

    void Queue(string control) {
        if (connected && answer == null && registration.Queue(control, Environment.TickCount64)) Buttons();
    }

    public string? Ping(string? status, string? confirmation) {
        if (status != null) Log(status);
        if (!string.IsNullOrEmpty(confirmation)) {
            registration.Confirm(confirmation, Environment.TickCount64);
            Log(confirmation.Replace("R で再開", "「登録受付を開始」で再開", StringComparison.Ordinal));
        }
        bool waiting = registration.Waiting;
        var control = registration.Take(Environment.TickCount64);
        if (waiting && !registration.Waiting) {
            pin.Clear();
            Log("受付時間を過ぎたため、照合番号は送信しませんでした。");
        }
        if (control != null) pin.Clear();
        Buttons();
        return control;
    }

    public async ValueTask<bool> Approve(string id, string action, string data, string target, CancellationToken ct) {
        ct.ThrowIfCancellationRequested();
        var options = new ApprovalChoices();
        var response = new TaskCompletionSource<int?>(TaskCreationOptions.RunContinuationsAsynchronously);
        answer = response;
        try {
            challenge.Text = $"操作を許可する場合は {options.Correct} を選んでください（30秒以内）。";
            arguments.Text = $"要求 ID　{id}\r\n操作　{action}\r\n引数　{data}";
            for (int i = 0; i < choices.Length; i++) {
                choices[i].Tag = options.Numbers[i];
                choices[i].Text = $"{options.Numbers[i]}　{target}";
            }
            approvalPanel.Visible = true;
            scroll.ScrollControlIntoView(approvalPanel);
            shownAt = Environment.TickCount64;
            Buttons();
            if (GetForegroundWindow() != Handle) {
                var flash = new FlashInfo { Size = (uint)Marshal.SizeOf<FlashInfo>(), Window = Handle, Flags = 2, Count = 3 };
                FlashWindowEx(ref flash);
            }
            int? selected = await response.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
            bool approved = options.Accepts(selected, Environment.TickCount64 - shownAt);
            Log(approved ? "この要求を許可しました。" : "この要求を拒否しました。");
            return approved;
        } catch (System.TimeoutException) { Log("30秒を過ぎたため拒否しました。"); return false; }
        finally {
            answer = null;
            approvalPanel.Visible = false;
            arguments.Clear();
            Buttons();
        }
    }

    void Choose(int? number) {
        if (Environment.TickCount64 - shownAt >= 1000) answer?.TrySetResult(number);
    }

    async Task ShowStopped() {
        inspected = false;
        checks.Text = "停止後の状態を確認しています。";
        stopReport = await Task.Run(() => Shutdown.StopAndCheck(true));
        checks.Text = stopReport;
        Log(stopReport);
    }

    async Task StopCore() {
        try {
            if (session != null) { session.Cancel(); await work; }
            else {
                try { await work; } catch (Exception ex) { Log("事前検査を完了できません。" + ex.Message); }
                await ShowStopped();
            }
        } catch (Exception ex) {
            stopReport = "停止を確認できません。" + ex.Message;
            checks.Text = stopReport;
            Log(stopReport);
        }
    }
    async Task Stop() {
        if (stopping != null) { await stopping; return; }
        stopping = StopCore();
        Buttons();
        try { await stopping; }
        finally { stopping = null; Buttons(); }
    }

    async void ClosingWindow(object? sender, FormClosingEventArgs e) {
        if (mayClose) return;
        if (e.CloseReason is CloseReason.WindowsShutDown or CloseReason.TaskManagerClosing) {
            // Windows の終了を妨げないよう、確認を表示せずに停止を要求する。
            try { session?.Cancel(); }
            catch (ObjectDisposedException) { }
            try {
                if (!Shutdown.ServiceCheck().Passed)
                    Task.Run(() => Shutdown.Command("stop")).Wait(TimeSpan.FromSeconds(3));
            } catch (Exception) { }
            return;
        }
        e.Cancel = true;
        if (closing) return;
        closing = true;
        try {
            if (!Confirm(this, "接続を停止し、状態を確認してから窓を閉じます。", "停止して閉じる")) return;
            await Stop();
            MessageBox.Show(this, stopReport, "停止確認");
            mayClose = true;
            BeginInvoke(Close);
        } finally { closing = false; Buttons(); }
    }

    static bool Confirm(Form owner, string message, string affirmative) {
        using var dialog = new Form { Text = Title + "の確認", StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false,
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(16) };
        var cancel = ButtonFor("やめる");
        var yes = ButtonFor(affirmative);
        cancel.DialogResult = DialogResult.Cancel;
        yes.Enabled = false;
        var body = Column();
        body.Dock = DockStyle.Fill;
        body.Controls.Add(Caption(message));
        body.Controls.Add(Row(cancel, yes));
        dialog.Controls.Add(body);
        dialog.AcceptButton = dialog.CancelButton = cancel;
        using var delay = new System.Windows.Forms.Timer { Interval = 1000 };
        long shown = 0;
        dialog.Shown += (_, _) => { shown = Environment.TickCount64; cancel.Focus(); delay.Start(); };
        delay.Tick += (_, _) => { if (Environment.TickCount64 - shown >= 1000) { yes.Enabled = true; delay.Stop(); } };
        yes.Click += (_, _) => { if (Environment.TickCount64 - shown >= 1000) dialog.DialogResult = DialogResult.OK; };
        return dialog.ShowDialog(owner) == DialogResult.OK;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FlashInfo { public uint Size; public IntPtr Window; public uint Flags, Count, Timeout; }
    [DllImport("user32.dll")] static extern bool FlashWindowEx(ref FlashInfo info);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
}
