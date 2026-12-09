# Gemini 接続の Windows 試験版

この版の導入対象は **probe（固定応答のみ）**。本人はデスクトップの「Gemini 接続」と「Gemini 接続を停止」を使う。上位の windows/、proxy/、FOR_AI.md は上流版の手順で、併用しない。

## 本人の操作

1. **「Gemini 接続」を開く。** 通常は「公開試験」を選ぶ。事前検査に ✗ があれば理由を確認し、解消後に「再確認」を押す。「公開する」を押し、公開される URL、probe、最長60分を確認する。外部に公開しない試験では「ローカル専用」を選び、「開始する」を押す。
2. **初回は「登録受付を開始」を押す。** 「送信待ち」が「受付中」に変わってから、窓の「URL をコピー」を使い、Gemini のカスタムアプリにその URL を登録する。受付は120秒で閉じる。途中で取り消すには「登録受付を閉じる」を押す。2回目からは「再接続」を参照する。
3. **自分で開いたブラウザの8桁を窓に貼り付け、「照合」を押す。** 番号の有効時間はブラウザに表示されてから100秒。「照合成功」が出たら、そのブラウザで「接続を完了する」を押す。照合に3回失敗すると受付が閉じる。
4. **Gemini の新しい画面で Task を選ぶ。** 候補から `@GdcSecure` を指定し、窓の「依頼文をコピー」で「connection_check を1回だけ実行して、返ってきた文字列をそのまま表示してください。」を貼り付ける。Gemini 側の承認は「今回のみ許可」。応答は `GDC_PROBE_OK`。Chat では利用不可の回答や処理待ちが発生した。
5. **終わったら「停止」を押す。** 窓が応答しない場合はデスクトップの「Gemini 接続を停止」を開く。サービス停止、8020の待受なし、Serve・Funnel の経路なしの3項目がすべて ✓ になることを確認する。✗ が残ったら再開せず、保守担当に知らせる。窓を閉じるときも、確認後に停止結果が出る。

差し替えは保守担当が開始する。本人の操作は、担当者と確認した UAC の「はい」を押すだけ。

## 境界

- 手動起動の仮想サービスアカウント `NT SERVICE\GdcSecureProxy` がループバック8020で Kestrel を起動する。本人の窓は所有者を検証した名前付きパイプで登録操作と承認を担当する。未認証の8010と supergateway は使用しない。
- 公開できるのは probe だけ。既存の Serve・Funnel 経路がある場合は開始しない。パイプ切断、Funnel の終了、UI の心拍停止、最長60分でセッションを終了する。窓のプロセスが終了するとジョブ内の Funnel も終了する。
- 登録は既定で閉じる。受付枠は共有のため公開中の妨害は残る。Google の許可ホスト、登録 URI の一致、PKCE S256、対象 resource、ブラウザと PC の単回照合番号を確認する。他人から受け取った番号や認可 URL は使わない。実機で確認した正確なコールバック URI を固定するまで実操作を有効化しない。
- アクセストークンは15分で、サービス停止時にも失効する。結び付いた1クライアントの登録情報・付与スコープ・更新期限と回数を `%ProgramData%\GdcSecure\state` に保存する。クライアントの秘密と更新トークンはハッシュだけを保存する。更新は認可から30日間、最大2000回。使用済みトークンの再利用で発行済みの系列が失効する。「連携を解除」で登録と更新情報を削除できる。
- 本人のアカウントが侵害済みなら、本人ファイルや承認画面は信頼できない。実行ファイルは管理者書き込み領域に置き、窓は通常権限で使う。管理者への昇格や別の公開経路を作る権限までは防げない。

## 再接続

- 通常は「公開する」を押すだけで、Gemini が更新トークンを使って再接続する。窓に「保存先が使えないため、連携は停止で消えます。」と出た場合は保守担当に知らせる。
- 30日の期限切れ、更新回数の上限、使用済みトークンの再利用を検知したときは、「登録受付を開始」を押す。Gemini の同じコネクタで認可を開始し、自分のブラウザに出た8桁を照合する。read で認可した接続を write に切り替える場合も同じ手順を使う。
- Gemini でコネクタを作り直すときは、先に接続中の窓で「連携を解除」を押して確認する。保存ファイルを削除できないと表示された場合は、保守担当がサービス停止中に `Set-Mode.ps1 -Mode probe -ClearRedirect` で保存済みの連携を削除する。Gemini 側の対象コネクタを削除してから、初回と同じ手順で登録する。

## 保守用（本人は実行しない）

以下のコマンドはすべて保守担当用。Windows x64、.NET 10 SDK、Windows PowerShell 5.1 以降、Tailscale を使用し、`secure/` で実行する。この版は Node、npm、Desktop Commander 本体を使わない。

### ビルドと検証

~~~powershell
dotnet restore --locked-mode -r win-x64 -p:PublishSingleFile=true -p:SelfContained=true
dotnet build --no-restore -r win-x64 -c Release -o bin\codex
$p = Start-Process bin\codex\SecureBridge.exe -ArgumentList test -Wait -NoNewWindow -PassThru -RedirectStandardOutput bin\codex-test.txt -RedirectStandardError bin\codex-test.err
Get-Content bin\codex-test.txt
if ($p.ExitCode -ne 0) { Get-Content bin\codex-test.err; throw "test 失敗 ($($p.ExitCode))" }
dotnet publish --no-restore -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -c Release -o bin\package
~~~

テスト結果の PASS と終了コードを確認する。配布用 exe の SHA256 を記録し、導入時に同じ exe を `publish\SecureBridge.exe` に用意する。実機の SID、DNS 名、コールバック URI はコミットしない。

### 初回導入と差し替え

1. 既存のサービス名・8020・Tailscale Serve/Funnel との競合を確認する。初回は管理者が `Install-Probe.ps1` に `-UserSid`、`-PublicHost`、`-BinaryHash` を指定する。既存の導入には次の差し替え手順を使う。
2. サービス停止中に、保守担当が本人の通常権限のセッションで下記を実行する。初回も、この手順でデスクトップに2つのショートカットができる。UAC を承認する前に、更新スクリプトと同じ場所の `Set-Mode.ps1` が保守担当の確認済みのものか確かめる。

~~~powershell
.\Update.ps1 -BinaryHash <検証済みexeのSHA256>
~~~

更新は exe の退避、差し替え、導入先のハッシュ照合、probe への設定を行う。導入フォルダの `update-<日時>.log` と `SecureBridge.exe.<日時>.bak` で結果と退避先を確認できる。

3. 初回の `verify-local` は公開経路が空の状態で、保守担当が本人の通常権限で実行する。PASS と終了コードを読み、終了時は停止を確認する。

~~~powershell
sc.exe start GdcSecureProxy
if ($LASTEXITCODE -ne 0) { throw 'サービスを開始できません' }
try {
    $p = Start-Process "$env:ProgramFiles\GdcSecure\SecureBridge.exe" -ArgumentList verify-local -Wait -NoNewWindow -PassThru -RedirectStandardOutput bin\verify-local.txt -RedirectStandardError bin\verify-local.err
    Get-Content bin\verify-local.txt
    if ($p.ExitCode -ne 0) { Get-Content bin\verify-local.err; throw "verify-local 失敗 ($($p.ExitCode))" }
} finally { .\Stop.ps1 }
~~~

### 公開試験の条件

Tailscale 管理者が、この端末の Tailscale IPv4 だけを対象に nodeAttrs の funnel 属性を許可する。全端末向けの既定許可は使わない。HTTPS 証明書による DNS 名の公開範囲を確認する。[対象指定](https://tailscale.com/docs/reference/targets-and-selectors)・[Funnel](https://tailscale.com/docs/features/tailscale-funnel)

本人の操作手順で固定応答が返り、ほかのツールがないこと、更新2回と再接続を確認する。停止後は外部端末からも到達不能であることを確認する。経路が残った場合は専用経路だけを停止し、全体 reset を使わない。

### 実操作への移行条件

1. 外部試験が済むまで probe のまま運用する。サービスを停止し、実機で照合した Google の本番コールバックを管理者が `Set-Mode.ps1 -Mode read` の `-Redirect` に渡す。専用の `work` に試験用テキストを新規配置し、窓の「ローカル専用」で read を選ぶ。確認後のみ同じコールバックで上限を write に変更できる。停止後、`Set-Mode.ps1 -Mode probe` で設定を戻せる。作業ファイルは残る。上限を probe に戻しても、照合済みの本番コールバックは残る。固定を解除するときは、サービス停止中に Claude が管理者権限で `Set-Mode.ps1 -Mode probe -ClearRedirect` を実行する。解除すると現在の `service.json` の固定値と保存済みの連携が消える。導入フォルダに残る古い `.bak` には固定した値が残りうる。設定内のコールバックが不正なときは、probe への切り替え(更新を含む)は止まるので、`-ClearRedirect` で破棄する。
2. read は `read_file` と `server_time`（UTC 時刻）、write はさらに `write_file`（新規作成のみ）を許す。固定応答以外は、本人が窓で要求 ID、操作名、ファイル名、書き込み内容を確認する。許可する場合は、表示された2桁と対象名が合うボタンを3択から押す。別の番号、「拒否」、30秒の時間切れは拒否になる。表示直後の1秒は選択できない。任意のコマンドや子プロセスを起動するツールはない。
3. 作業フォルダは管理者が所有し、一般ユーザーには読み取りだけを許す。Set-Mode.ps1 は work に所有者の暗黙権限を読み取りに絞る ACE を付け、実行時に work 直下の既存ファイルの所有者を Administrators に戻して継承 ACL に揃える。英数字・ハイフン・下線の単一名と、小文字の .txt / .md だけを許す。UTF-8 の読み取りは32 KiB、作成は4096 UTF-16 コード単位まで。リンクと共有中のファイルは拒否する。内容は外部に送られるため秘密を置かず、持ち込むファイルの ACL も確認する。
4. HTTP 切断時は承認待ちを破棄し、接続を閉じる。作成開始直後の切断ではファイルが残ることがあるため、再試行前に確認する。異常終了・スリープ復帰後は停止と経路を再確認する。60分制限はほかのプロセスには適用されない。Funnel 権限の解除は Tailscale 管理者が行う。

### 切り戻し

差し替え中に電源断や強制終了が起きたら、サービスを停止したまま導入先の SHA256 を照合する。版を戻すときや照合に失敗したときは、保守担当が検証済みの退避 exe とその SHA256 を使って同じ差し替え手順を行う。

導入を解除する場合は、停止前に窓で「連携を解除」を押し、「保存済みの連携を解除しました。」を確認する。`Stop.ps1` の確認後、管理者がサービス名、登録パス、仮想アカウントを照合する。今回新設した GdcSecureProxy だけを `sc.exe delete GdcSecureProxy` で登録解除し、Program Files の GdcSecure 配下の専用 exe と service.json を退避する。Gemini 側の試験登録と、この試験で追加した Tailscale 属性のみを解除し、既存の Tailscale 設定と上流版を維持する。
