# Gemini 接続のWindows試験版

このブランチでの導入対象は **probe（固定応答のみ）**。上位の windows/、proxy/、FOR_AI.md は上流の手順を保存したもので、この版とは別系統。併用しない。

## 境界

- 手動起動の仮想サービスアカウント NT SERVICE\GdcSecureProxy がループバック8020でKestrelを起動。対話ユーザーのブリッジは名前付きパイプで登録操作と承認だけを担当する。未認証の8010とsupergatewayは使用しない。
- 登録は既定で閉じ、PCで R を押した時だけ120秒間受け付ける。X で閉じる。受付枠は共有のため公開中の妨害は残る。Googleの許可ホスト、登録URIの一致、PKCE S256、対象resource、ブラウザとPCの単回照合番号を確認。認可画面を他人から受け取った場合は承認しない。実機で確認したGeminiの正確なコールバックURIを固定するまで実操作を有効化しない。
- アクセス15分。更新ごとに交換し、使用済みトークンの再利用で発行済み系列を失効。登録・認可・トークン検証値はプロセスのメモリにのみ保持し、サービス停止時に全失効する。実機では停止後、Geminiが古いクライアントIDを送信し invalid_client になった。次回は下記の再登録が必要になる。管理用マスターキー、永続Cookie、平文の秘密ファイルを持たない。
- 本人IDが侵害済みなら本人ファイルや承認画面を信頼できない。実行ファイルを管理者書き込み領域に置き、通常権限の利用に限定する。管理者への昇格や別の公開経路を作る権限まで防ぐ保証はない。

## ローカルビルドと検証

Windows x64、.NET 10 SDK、Windows PowerShell 5.1以降、Tailscaleを使用。以下は secure/ で実行。改修版はNode、npm、Desktop Commander本体を使わない。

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
3. PCで R を押し受付開始を確認後、Geminiカスタムアプリに表示された /mcp を登録。自分で開始した承認ページの8桁をPCのコンソールに入力してEnter。照合成功を待ち、ブラウザで接続を完了する。照合は100秒以内。誤入力3回で受付が閉じる。新規画面で **Task** を選び、@GdcSecure を候補から指定して connection_check の1回実行を依頼する。承認は「今回のみ許可」。GDC_PROBE_OK が返ること、他ツールがないこと、更新2回と再接続を確認する。Chat では利用不可の回答や処理待ちが発生した。
4. Ctrl+C または別コンソールから .\Stop.ps1。外部端末からの到達不能、サービス停止、8020解放、専用経路の消失を確認する。残存時は専用経路だけを停止し、全体resetを使わない。

## 再接続

- サービスを止めた後、既存登録で invalid_client が出る場合は、Geminiの連携サービスで対象のURLと名前を照合し、失効した GdcSecure のリンクだけを解除する。同一URLが登録済みと表示される場合はこの試験アプリの「その他のオプション」から削除し、同じURLでカスタムアプリを作り直す。以前の登録を引き継ぐために認証を緩めない。
- 同じ起動中なら R で既存クライアントの再認可を受け付ける。第三者から受け取った番号・認可URLは使わない。更新ログは成功回数だけを示す。

## 実操作への移行条件

1. 外部試験が済むまで probe のまま運用。サービスを停止し、実機で照合したGoogleの本番コールバックを管理者が Set-Mode.ps1 の -Redirect へ渡し -Mode read を指定する。管理者が専用の work に試験用テキストを新規配置し、非昇格で Start.ps1 -Mode read -LocalOnly を使う。外部公開できるのは probe だけ。確認後のみ同じコールバックで上限を write に変更できる。停止後 Set-Mode.ps1 -Mode probe で設定を戻せる。作業ファイルは残る。
2. read は read_file と server_time（UTC時刻）、write はさらに write_file（新規作成のみ）。connection_check 以外は要求ごとにコンソールでIDと引数を確認し、30秒以内に表示された6桁を入力する。身に覚えのない要求はEnterで拒否。任意のコマンドや子プロセスを起動するツールはない。
3. 専用フォルダは管理者が所有し、一般ユーザーには読み取りだけを許す。英数字・ハイフン・下線の単一名と小文字の .txt / .md だけを許す。読み取りはUTF-8で32KiBまで、作成は4096 UTF-16コード単位まで。リンクと共有中のファイルは拒否する。内容は外部に送られるため秘密を置かない。管理者は持ち込むファイルのACLも確認する。
4. HTTP切断時は承認待ちを破棄し接続を閉じる。新規作成を開始した直後の切断ではファイルが残ることがある。再試行前に確認する。異常終了・スリープ復帰後は必ず停止と経路を再確認する。このアプリの60分制限は他プロセスに適用されない。Funnel権限の解除はTailscaleの管理者が行う。

## 切り戻し

Stop.ps1 の確認後、管理者がサービス名、登録パス、仮想アカウントを照合。今回新設した GdcSecureProxy のみ sc.exe delete GdcSecureProxy で登録解除し、Program Files の GdcSecure 配下の専用exeとservice.jsonのみを退避する。Gemini側の試験登録と、この試験で追加したTailscale属性のみを解除する。既存のTailscale設定と上流版には触れない。