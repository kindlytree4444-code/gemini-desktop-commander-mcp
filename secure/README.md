# Gemini 接続のWindows試験版

このブランチでの導入対象は **probe（固定応答のみ）**。上位の windows/、proxy/、FOR_AI.md は上流の手順を保存したもので、この版とは別系統。併用しない。

## 境界

- 手動起動の仮想サービスアカウント NT SERVICE\GdcSecureProxy がループバック8020でKestrelを起動。対話ユーザーのブリッジだけが名前付きパイプを介して応答する。未認証の8010とsupergatewayは使用しない。
- クライアント登録は開始後5分以内。Googleの許可ホスト、登録URIの一致、PKCE S256、対象resource、ブラウザとPCの単回照合番号を確認。認可画面を他人から受け取った場合は承認しない。実機で確認したGeminiの正確なコールバックURIを固定するまで実操作を有効化しない。
- アクセス15分。更新ごとに交換し、使用済みトークンの再利用で発行済み系列を失効。登録・認可・トークン検証値はプロセスのメモリにのみ保持し、サービス停止時に全失効する。次回は再登録が必要になる場合がある。管理用マスターキー、永続Cookie、平文の秘密ファイルを持たない。
- 本人IDが侵害済みなら本人ファイルや承認画面を信頼できない。実行ファイルを管理者書き込み領域に置き、通常権限の利用に限定する。管理者への昇格や別の公開経路を作る権限まで防ぐ保証はない。

## ローカルビルドと検証

Windows x64、.NET 10 SDK、Windows PowerShell 5.1以降、Tailscaleを使用。以下は secure/ で実行。試験版ではnpmを実行する必要はない。

~~~powershell
dotnet restore --locked-mode -r win-x64 -p:PublishSingleFile=true -p:SelfContained=true
dotnet publish --no-restore -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -c Release -o publish
.\publish\SecureBridge.exe test
~~~

インストール前に既存のサービス名・8020・Tailscale Serve/Funnelとの競合を確認。利用者のSID、TailscaleのDNS名、検証したexeのSHA256を取得し、管理者が Install-Probe.ps1 に -UserSid、-PublicHost、-BinaryHash を指定する。実機値はコミットしない。既存の設定を上書きしない。

初回は非昇格の本人アカウントで、公開経路が空の状態から実施。

~~~powershell
sc.exe start GdcSecureProxy
& "$env:ProgramFiles\GdcSecure\SecureBridge.exe" verify-local
.\Stop.ps1
~~~

## 公開試験の条件

1. Tailscale管理者が、この端末のTailscale IPv4だけを対象に nodeAttrs の funnel 属性を許可する。全端末向けの既定許可は使わない。HTTPS証明書によるDNS名の公開範囲を確認する。[対象指定](https://tailscale.com/docs/reference/targets-and-selectors) と [Funnel](https://tailscale.com/docs/features/tailscale-funnel) を参照。
2. 他のServe/Funnel経路がないことを確認し、本人が非昇格コンソールで .\Start.ps1 を実行。表示されたホストとモードを確認して OPEN を入力する。Funnel はフォアグラウンドで最大60分。外部経路を作らない場合は -LocalOnly を付ける。
3. Geminiカスタムアプリで表示された /mcp を登録。自分で開始した承認ページの照合番号だけをローカルに入力する。connection_check が GDC_PROBE_OK を返すこと、他ツールがないこと、更新2回と再接続を確認する。
4. Ctrl+C または別コンソールから .\Stop.ps1。外部端末からの到達不能、サービス停止、8020解放、専用経路の消失を確認する。残存時は専用経路だけを停止し、全体resetを使わない。

## 実操作への移行条件

Desktop.cs と desktop/ は後段の検証用。試験用インストーラーはNodeの実行ファイルも依存も配置しない。npm ci --ignore-scripts による固定依存の監査、統計送信の実測、ファイル競合対策、書き込み・端末の個別承認と停止の実機検証、認可先の厳密な固定を終えるまで使わない。端末のフォルダ制限を前提にしない。設定の手修正による解放は禁止。

## 切り戻し

Stop.ps1 の確認後、管理者がサービス名、登録パス、仮想アカウントを照合。今回新設した GdcSecureProxy のみ sc.exe delete GdcSecureProxy で登録解除し、Program Files の GdcSecure 配下の専用exeとservice.jsonのみを退避する。Gemini側の試験登録と、この試験で追加したTailscale属性のみを解除する。既存のTailscale設定と上流版には触れない。