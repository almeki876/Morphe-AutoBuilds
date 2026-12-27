# Morphe AutoBuilds 開発・運用ガイド

[English](SETUP.md) | 日本語

この文書は、Morphe AutoBuilds をフォーク・改修・運用する開発者／メンテナ向けです。APKを利用するだけの場合は [README（日本語）](./README.ja.md) を参照してください。

## 全体構成

このリポジトリは次の責務に分かれています。

- `my-patch-config.json` — ビルドするアプリとパッチソース
- `arch-config.json` — 出力アーキテクチャ
- `app-metadata/` — provider非依存のpackage ID・取得ポリシー。ファイルがあるのは非デフォルトのルールが必要なアプリだけで、無い場合はデフォルト（`provider-chain`、除外なし）が適用されます
- `apps/<provider>/` — APK取得元ごとの設定
- `sources/` — パッチCLI／bundleの取得設定
- `src/` — provider、Google Play、version解決、patch/buildなどの共通実装
- `scripts/` — Actionsから呼ぶ運用処理と手動診断
- `.github/workflows/` — 実行タイミングとジョブ依存関係
- `tests/` — 回帰テスト

原則として、複雑な判定やネットワーク処理はYAMLへ直接増やさず `src/` / `scripts/` に実装し、workflowは「いつ・何を呼ぶか」に寄せます。

Python を使う workflow は共通の composite action `.github/actions/setup-python-project` を利用します。Python 3.11 を選択し、必要なジョブだけ `requirements.txt` をインストールします。標準ライブラリだけで動く処理では `install-dependencies: 'false'` を指定し、不要な依存パッケージの導入を避けてください。

## GitHub Actions の使い方

Actions画面では、通常ビルド、全アプリの手動ビルド、CI、保守作業を分けています。

| Workflow | 使う場面 |
| --- | --- |
| `Build and Release APKs` (`build.yml`) | 更新対象など、選択されたアプリをビルド・公開します。 |
| `Build All Apps` (`build-all-apps.yml`) | 全ての有効なアプリとパッチソースをまとめてビルドする専用の手動入口です。 |
| `Repository Validation` (`configuration-check.yml`) | main系ブランチへのpushとPull Requestで、設定とテストを自動検証します。 |
| `Repository Operations` (`operations.yml`) | 定期メンテナンス、または選択した保守作業を実行します。 |
| `Scheduled Run Watch` (`scheduled-run-watch.yml`) | 定期実行の失敗や日次枠の未実行を通知し、回復時にIssueを閉じます。 |
| `Dependabot Auto-merge and Maintenance Reminders` (`dependabot-automerge.yml`) | 条件を満たすDependabot PRの自動マージと週次の保守リマインダーを行います。 |
| `Search Site` (`search-site.yml`) | GitHub Pages検索サイト（`docs/`）を毎日23:30 JST、関係ファイルのpush時、公開ビルド後（build.ymlから起動）に再生成します。検査が通った場合のみコミットします。 |

全アプリをビルドするときは `Build All Apps` を実行してください。保守作業の選択メニューには統合していません。なお、`main` へのコミットのメッセージの件名が独立したマーカー `[BuildAllApps]` で始まる場合に限り、全アプリビルドが自動で起動します。`BuildAllApps` への言及だけでは起動しません。メッセージに `[skip ci]` が含まれている場合は、この自動起動は行われません。ビルドWorkflow自身のコミットにはすでに `[skip ci]` が付いているため、全アプリビルドが起動することはありません。

### `Build and Release APKs`（`build.yml`）の手動入力

手動で `build.yml` を実行するとき（**Actions → Build and Release APKs → Run workflow**）、次の入力で実行内容を制御できます。スケジュール実行や `check-upstream` からの実行では、自動で値が入ります。

| 入力 | 既定値 | 効果 |
| --- | --- | --- |
| `source_tags` | `{}` | パッチソース名から正確なパッチReleaseタグへのJSONオブジェクトです。 |
| `apk_updated_apps` | `[]` | APKが更新されたアプリをJSON配列で指定します。`updated_apps` と同じく、実行範囲をそのアプリに絞ります。 |
| `build_all_sources` | `false` | `true` は `my-patch-config.json` の有効なアプリ・パッチソースをすべてビルドします。`confirm_full_build` が必要です。 |
| `updated_sources` | （空） | 差分ビルドするパッチソースをカンマ区切りで指定します。 |
| `updated_apps` | （空） | base APKが更新されたアプリをカンマ区切りで指定します。指定したアプリだけをビルドします。 |
| `verify_mode` | `full` | `full` は通常のビルドと公開。`download-probe` は `updated_apps` のbase APKが取得できるかだけを確認し、パッチ・VirusTotal検査・公開・状態更新は行いません。 |
| `confirm_full_build` | `false` | `build_all_sources` が `true` のとき `true` が必要です。誤ったフルビルドを防ぎます。 |
| `resume_draft_tag` | （空） | 既存ドラフトを再ダウンロード・再ビルド・再検査なしで公開します（collect、base APKのVirusTotalゲート、create-releaseのみ）。`verify_mode=full` が必要です。 |
| `resume_force` | `false` | 再開リトライの上限・間隔ガードを回避します。繰り返し失敗の原因を直した後にだけ使ってください。 |
| `scheduled_origin` | （空） | このビルドを起動した定期operations実行のrun IDです（手動実行では空）。定期実行の監視がこのビルドを定期分として扱えるようにします。 |

手動で保守作業を行う場合は **Repository Operations → Run workflow** を開き、`task` から選びます。

| Task | 内容 |
| --- | --- |
| `check-upstream` | パッチとAPKの更新を確認し、更新があればビルドを開始します。毎日23:00（日本時間）に自動実行されます。 |
| `provider-health` | APK取得元とビルドツールを検査します。週次（月曜01:17 JST）に自動実行され、手動でも実行できます。 |
| `tool-manifest` | 更新確認なしで固定ツール版の自動追随（`update-tool-manifest`）だけを実行します。 |
| `refresh-download-links` | APK直リンク一覧の英語版・日本語版を再生成します。手動実行のみで、ビルド成功時にも更新されます。 |
| `verify-download-links` | 一覧のダウンロードリンクを検証し、解決できなくなったものを修復します。下記のスケジュールで自動実行され、手動でも実行できます。 |
| `diagnose-google-play` | 指定したpackageと任意のversion codeでGoogle Play取得を診断します。 |
| `verify-japan-egress` | Tailscale接続を確認し、外向きIPが日本であることを検証します。 |
| `rebuild-release-details` | 公開済みReleaseに保存された転送用アセットを使って詳細を再生成します。`release_tag` と `run_id` が必要です。 |
| `register-google-play` | gplaydl用Googleアカウントを登録します。`expected_email` が必要です。 |
| `backup-repository` | キャッシュ用ドラフトとコードをバックアップリポジトリへ複写します。00:37 JST枠で自動実行され、手動でも実行できます。 |
| `housekeeping` | 00:37 JST枠の保守作業全体（`update-tool-manifest`、`verify-download-links`、`backup-repository`）を1回の起動で実行します。外部cronは `slot=external-0037-jst` で枠を請求し、手動実行は `slot=manual` のままで枠を請求しません。 |

全アプリビルドは `Build All Apps` から実行し、保守・診断用の `Repository Operations` とは分けています。スケジュール実行は毎日2枠（日本時間）あります。23:00枠では `check-upstream` と固定ツール版の自動追随（`update-tool-manifest`、選択式タスクではありません）が動き、00:37枠では `verify-download-links`、`backup-repository`（後述のキャッシュ・コードのバックアップ）と固定ツール版の自動追随が動きます。ビルドに含まれないリポジトリのチェック（push/PR時のRepository Validation、Dependabot、週次の保守リマインダー）は、スケジュールがあるものは深夜0時台（日本時間）に行います。それ以外のタスクは手動実行のみで、診断やアカウント登録は必要な場合だけ実行してください。

23:00 JST枠の主起動は外部cron（Cloudflare Worker）で、23:00 JSTに `task=check-upstream`、`slot=external-2300-jst` で `operations.yml` を起動します（GitHub自身のスケジュールは数時間遅れることがあるため）。同じ枠のGitHubスケジュールは予備として残り、slot guard（`check-slot-guard`、`scripts/check_slot_guard.py`）が重い処理を実行する請求者を1つだけに絞ります。外部起動が成功していれば遅延スケジュールはskipし、失敗または未実行なら予備として実行します。手動実行は `slot=manual` のままで、枠を請求しません。

00:37 JST枠も同じ形です。外部cronが00:37 JSTに `task=housekeeping`、`slot=external-0037-jst` で起動し、GitHubスケジュールは予備として残ります。housekeeping slot guard（`housekeeping-slot-guard`、`scripts/housekeeping_slot_guard.py`）が実行履歴から保守ジョブごとに判定し、その枠で既に成功したジョブ（特にバックアップ）は再実行せず、実行中の請求者は完了まで待ち、外部起動が失敗または未実行なら遅延スケジュールが未成功のジョブだけを予備として実行します。

パッチソースは全てGitHubではありません。`sources/<name>.json` の項目に `"gitlab": true`（gindoki19、paresh）または `"codeberg": true`（hoodles）を付けると、そのホストからReleaseを解決します。ソース名は状態やカタログで使う安定したキーで、`user`/`repo` の座標だけがホストを指します。GitLab/Codebergのパッチバンドルは発行元のasset digestが無いため、ツールと同様に `tools-manifest.json` へ固定します。

## ドラフトReleaseによるアセット転送

フルビルドでは実行ごとにタグ専用のドラフトReleaseを作り、転送ハブとして使います。ビルドジョブは完成APKとアプリごとの状態データを `ci-transfer-*` という名前のアセットとしてアップロードし、後段のジョブが収集し、最後に転送用アセットを削除してドラフトを公開します。小さなレッグ間の受け渡しには保持1日のGitHub Actionsアーティファクト（`leg-meta`、`leg-status`、`build-output`、`api-count`）も現行経路の一部として使います。大きなデータはドラフトRelease側に置き、アーティファクトはメタデータとカウンタだけを運びます。失敗・キャンセルされた実行のドラフトは残りますが、24時間以上経過した残置ドラフトは後のフルビルドが自動で削除します（24時間未満のものは残ります）。キャッシュ用ドラフト（`Automated patch bundle cache`、`Automated base APK cache`）は別物で、削除対象にはなりません。download-probe 実行ではドラフトを作りません。

## release-detailsアーカイブの保持

`release-details/` はコミット済みのリリースごとの証拠アーカイブです（2026-12-25時点で51リリース・約45MB、下記の見直し目安64MBに接近）。versionCodeの下限の種付け・修復、release-detailsの再生成、アプリ状態カタログがこれを読みます。保持方針: 全リリースを保持し、古さで削除しないこと。コストは各ジョブのcheckoutサイズで、ほぼ何も要らないジョブはsparse checkoutで緩和しています。アーカイブが約64MBを超えた場合にのみ、下限の種付けと再生成入力を保つ移行（例: 古いリリースをドラフトReleaseのアセットアーカイブへ移す）と合わせて見直し、ディレクトリをそのまま削除しないでください。

## Workflowを変更するときの原則

`build.yml` はパイプラインのオーケストレーターです。ダウンロード、version解決、VirusTotal、state保存などの判断ロジックは可能な限りPython module/script側へ置きます。

workflowを変更するときは次を守ってください。

- 同じ処理を複数workflowへコピーしない
- 長いPython処理をYAMLのhere-documentへ追加しない
- 認証情報を受け取るstepは必要最小限にする
- `continue-on-error` は後続の明示的な結果判定とセットで使う
- fallbackには終了条件とtimeoutを持たせる
- workflow名を変更する場合は `workflow_run.workflows` の参照も更新する
- ファイル名を変更する場合はbadge、`gh workflow run`、テスト、ドキュメントの参照を全検索する

## 必要なSecrets / Variables

Repository Secrets:

| 名前 | 用途 |
| --- | --- |
| `PAT` | 非公開patch sourceの読み取り、Google Play登録時のsecret更新、バックアップリポジトリへのキャッシュとコードの書き込み |
| `VIRUSTOTAL_API_KEY` | 未加工base APKのVirusTotal検査。カンマ区切り・改行区切りで複数キー可。quotaエラー時は次のキーへ切り替わる |
| `VIRUSTOTAL_API_KEY_2` / `VIRUSTOTAL_API_KEY_3` | 任意の予備VirusTotalキー（別secret。本体のsecretは読み戻して追記できないため）。`VIRUSTOTAL_API_KEY` と結合して1つの切り替えringになる。予備だけでも検査は有効 |
| `GPLAYDL_API_KEY` | gplaydl Google Play取得 |
| `GPLAY_EMAIL` | 登録済みGoogle Playアカウント |
| `GPLAY_AAS_TOKEN` | gplaydl Authenticatorで取得したAAS token |
| `TS_OAUTH_CLIENT_ID` | Tailscale Actions接続 |
| `TS_OAUTH_SECRET` | Tailscale Actions接続 |
| `BACKUP_REPO` | キャッシュ・コード複写先のバックアップリポジトリ（`owner/repo`）。宛先名はこのsecretの中だけに置き、コードやドキュメントには書かない |
| `REGISTRATION_URL_WEBHOOK_URL` | Google Playアカウント登録の実行前に必要な非公開の運用者webhook |

Repository Variables:

| 名前 | 用途 |
| --- | --- |
| `TS_EXIT_NODE` | 日本にあるTailscale exit node |
| `GPLAYDL_PREFERRED_PROFILE` | 優先device profile（未指定なら自動） |
| `AURORA_DISPENSER_URL` | gplaydl経路で使うGoogle Play dispenserのURL。未指定ならdispenser経路を使わない |

Secret値はログ・Issue・コミットへ書かないでください。

## Google Play の取得設計

Google Playからexact versionを取得する前に、パッチCLIが返した互換 `versionName` を基準に、provider metadataからAndroid `versionCode` を解決・検証します。

`src/providers.py` の identity resolver は、パッチ互換性を変更せず、同じversionNameに対応するversionCodeだけを補完します。versionCodeを安全に特定できない場合は、近い別バージョンを推測して取得しません。

Google Play取得は `src/aurora_play.py` が担当します。versionCodeがある場合、gplaydlへ `-v <versionCode>` を渡して完全一致版を要求します。

通常の優先順は速度と独立実装の安全網を両立するため、概ね次の通りです。

1. 軽量な gplaydl
2. playfetch
3. apkeep
4. 必要な場合のみfresh device/profileを使うgplaydl

各外部コマンドには個別timeoutとGoogle Play全体の時間予算があり、失敗した経路へ無期限に待機しません。

### Google Play dispenser（`AURORA_DISPENSER_URL`）

`AURORA_DISPENSER_URL` は、gplaydl経路で使うGoogle Play dispenserのURLを保持するリポジトリ変数です。**Settings → Secrets and variables → Actions → Variables** で設定します。設定されている場合、ビルドはgplaydlへ `--dispenser` 付きでURLを渡します。未設定の場合、gplaydlは `--dispenser` なしで動き、dispenser経路を使わずに上記の他のGoogle Play経路へ進みます。

## APKダウンロードのフォールバック

実Actionsジョブでは、可用性を優先して次の順番で救済します。

1. 通常runner IPでGoogle Play
2. Google Playが失敗したらTailscale日本出口へ接続し、JP egressを確認してGoogle Play再試行
3. JP Google Playでも取得できなければ、通常IPで設定済みprovider／mirrorを試行
4. Cloudflare/CDN等で通常runner IPも拒否された場合のみ、最後にTailscale JP経由でprovider chainを1回だけ再試行

最後のprovider再試行ではGoogle Playをskipし、再帰ループやGoogle Playへの無駄な再接続を防ぎます。

HTTP providerは一時 `.part` へstreaming downloadし、Content-Length、APK/ZIP妥当性、package/version identityを確認した後だけ確定ファイルとして採用します。途中切断やHTML誤取得は成功扱いしません。

## 日本限定アプリ

ゆうちょ通帳・ゆうちょ認証のようにGoogle Play上で地域条件があるアプリでは、日本のTailscale exit nodeを重要な取得経路として維持します。

運用するGoogleアカウント側でも、対象アプリを日本のGoogle Play上で取得可能な状態にしてください。Tailscale接続後は `scripts/verify_japan_egress.py` で外向きIPが日本であることを確認してから認証情報を使います。

## VirusTotal

公開前に未加工base APKをSHA-256で確認します。

1. 永続cacheで同一SHAを確認
2. VirusTotal `GET /files/{sha256}` で既存結果を検索
3. VTに存在しないSHAだけupload
4. 新規解析を開始した後、pollをまとめて実行
5. clean判定をcacheへ即保存

Google Play split APKをまとめる `.apks` は決定論的に生成し、同じAPK群ならrunnerやmtimeが違っても同じSHAになるようにしています。

Actions cacheに加え、成功したVT結果はRelease assetにも永続化し、Actions cache消失時にも再利用します。アプリの検査を完了できない場合はそのアプリだけを保留し（アプリ単位でfail-closed）、残りのアプリは公開されます。保留したアプリはissueで知らせます。`type-unsupported` を返したエンジンは判定に数えません（2026-12-15の決定）。判定は完了したエンジンだけで決め、完了数の下限があり、失敗・タイムアウトが完了数を上回れば `unknown` として保留します。検査するのは未加工のbase APKのみで、パッチ後APKはVirusTotal検査しません。

スキャン結果はハッシュだけでなくファイル名ごとにも記録します。同じベースAPKを複数のパッチソースが使う場合でも、ソースごとに結果が残ります。

## Google Play アカウント登録

1. `GPLAYDL_API_KEY` をSecretへ登録
2. `Repository Operations` で `register-google-play` を選択
3. `expected_email` に利用するGoogleアカウントを指定
4. Job Summaryに出る一時Authenticator URLを公式gplaydl Authenticatorへ設定
5. 指定アカウントを追加
6. workflowが `GPLAY_EMAIL` / `GPLAY_AAS_TOKEN` を保存したことを確認

登録終了後、一時URLは利用し続けないでください。

## 初回セットアップ

1. GitHub Actionsを有効化
2. 上記Secrets / Variablesを設定
3. `python3 scripts/validate_repository.py` が成功する状態にする
4. `Repository Validation` workflowを確認
5. `Repository Operations` から `verify-japan-egress` を実行してTailscale JP経路を確認
6. 必要ならGoogle Playアカウントを登録
7. `Build All Apps` を実行して全体動作を確認

## ローカル検証

最低限、PR前に次を実行します。

```bash
pip install --require-hashes -r requirements.txt
python3 scripts/validate_repository.py
python3 scripts/check_docs_consistency.py
python3 scripts/check_test_count.py
python3 -m compileall -q src scripts tests
python3 -m unittest discover tests -t .
python3 scripts/ci_fast_gate.py
```

GitHub Actionsの `Repository Validation` も同じ系統の検証を行います。

## 手動provider診断

`probe_apk_sources.py` はworkflowから常時呼ぶものではなく、provider URL解決やCDN応答を単体で調べるための保守ツールです。

例:

```bash
python3 scripts/probe_apk_sources.py \
  --app nova \
  --version 8.8.6 \
  --code 88600
```

`--download-dir` を付けなければ、取得URLの先頭bytesだけを確認してAPK archiveかどうかを検査します。provider実装を変更したときの切り分けに使用してください。

## 設定変更の原則

- package IDはproviderごとに矛盾させない
- patch CLIが返した互換versionNameを勝手に別versionへ置換しない
- `version_code` を設定ファイルへ固定保存しない
- download失敗を「最新版で代用」して成功扱いしない
- providerのHTMLや壊れたAPKをcacheへ入れない
- Google Play / Tailscale / VT secretをログへ出さない
- workflowへ長い判定ロジックを追加する前にscript/module化を検討する

## 自動更新と状態保存

`Repository Operations` の `check-upstream` が毎日23:00（日本時間）にpatch sourceとAPK更新を確認し、変更対象だけ `build.yml` をdispatchします（2026-12-15の決定。以前の隔日スケジュールは、日付指定cronの月境界の崩れも含めて置き換えられました）。毎日確認してもフルビルドが毎日走るわけではありません。固定ツール版の自動追随は同じ23:00枠でも行われ、00:37枠でもダウンロードリンクの検証・バックアップと一緒に行われます。それ以外の保守タスクは手動実行のみです。

成功したビルド状態は `last-tags.json` に保存します。mainへ別workflowが同時pushしてもnon-fast-forwardで失敗しにくいよう、state保存処理は最新mainへこのrunの変更だけを再適用してpushします。force pushは使用しません。

プロバイダの健全性は `provider-health-state.json` に併せて保存します。各ダウンロードレッグがプロバイダごとの試行結果を記録し、状態保存処理がそれらをサーキットブレーカーの状態へ統合します。連続3回失敗したプロバイダ（`PROVIDER_BREAKER_THRESHOLD` で変更可）はクールダウン中（`PROVIDER_BREAKER_COOLDOWN_SECONDS`、既定1時間）スキップされ、その後1回だけ試行されます。ブレーカーはスキップのみを行い、ダウンロード自体の成否は常に実ファイルで決まります。全プロバイダが遮断状態でも、チェーン全体は試行されます。

### キャッシュドラフトのポリシー

永続キャッシュとして、公開されないドラフトReleaseを3つ使用します。ポリシーは `src/cache_policy.py` に集約されています。

| ドラフトタグ | 内容 | 上限 |
|---|---|---|
| `base-apk-cache-v4-ja-jp-px9a-split` | 原本APK | パッケージごとに最新10版（`BASE_APK_CACHE_KEEP`）。任意の総量上限 `BASE_APK_CACHE_MAX_BYTES` |
| `patch-bundle-cache-v1` | パッチバンドル | ソースごとに最新の完全なバンドル |
| `job-log-archive-v1` | ジョブログの証拠バンドル | 保持45日（レッグ別レポートは60日）、最大800資産 |

全てのキャッシュタグは `<name>-v<N>[-<qualifier>...]` という命名規格に従います。削除処理はパッケージ・ソースごとの最新の完全な版を決して削除せず、staging/update の各スクリプトは実行ごとにキャッシュ総バイト数を記録します。

### バックアップと復元

定期実行では `scripts/backup_cache_drafts.py` も動き、上記のキャッシュドラフト2件（ジョブログは除く）とコード自体を、別アカウントの非公開リポジトリ（宛先は `BACKUP_REPO` シークレットにのみ記載し、公開コードには書きません）へ複製します。

- 各キャッシュドラフトはバックアップ先の同名ドラフトへ複製されます。名前・SHA-256・サイズを先に比べ、変わった資産だけを送り、ホーム側で消えた資産はバックアップ側からも消します。
- 現在の `main` のコミットは、バックアップ先の `almeki-main` ブランチへ push されます。fast-forward のみで、force push はしません。

バックアップが失敗するとissueが起票（または更新）され、次に成功すると閉じられます。静かに死ぬことはありません。ビルド自体は止めません。認証は、ホーム側が workflow のトークン、バックアップ側が `PAT` シークレット（`BACKUP_REPO_TOKEN` として渡されます）です。このPATには、バックアップ先リポジトリだけを対象に、Contents の Read and write と Workflows の Read and write が必要です。Workflows 権限が無いと、`.github/workflows/*` を含むコードミラーが GitHub に拒否されます。

主アカウントを失った場合の復元は、次の順で行います。

1. キャッシュ: 新しいホームリポジトリのチェックアウトから `GH_TOKEN=<新しいホームのトークン> BACKUP_REPO_TOKEN=<バックアップ側のトークン> python3 scripts/backup_cache_drafts.py --repo <新しいホーム> --restore` を実行すると、両キャッシュドラフトがバックアップ側から戻ります。復元は人が実行する作業のため、失敗時は意図的に非ゼロで終了します。
2. コード: バックアップリポジトリを clone し、`almeki-main` をチェックアウトして、`origin` を新しいホームへ向け直し、`main` として push します。

## Release

Releaseは次を満たした場合だけ作成します。

- build対象から少なくとも1 APKが完成
- VirusTotal base APK scanが成功
- package/version identity検証を通過

一部アプリが失敗した場合は、正常に完成したAPKだけが部分Releaseになることがあります。失敗情報は実行ごとのドラフトRelease経由で受け渡され、Issue reporterへ渡されます。そのアプリやパッチソースが後のビルドで成功すると、開いている失敗issueは復旧のコメント付きで自動的に閉じられます。

## メンテナンス作業

### `diagnose-google-play`

Google Playで特定package/versionCodeが取得できない場合の調査用です。通常ビルドの代わりには使いません。

### `verify-japan-egress`

Tailscale接続、exit node選択、日本IP確認だけを独立して確認します。Google Play障害とTailscale障害を切り分けるために使用します。

### `provider-health`

build toolとAPK providerを手動実行時にprobeします（スケジュール実行ではありません）。通常ビルドの一時的な障害とは分けて、provider全体の劣化を検出するためのworkflowです。

## 資格情報の期限台帳

この表に秘密値自体は書きません。機械可読の正本は
`scripts/check_maintenance_ledger.py` で、週次リマインダー
（`.github/workflows/dependabot-automerge.yml`、月曜00:30日本時間）が
30日以内に期限・見直し時期が来る項目をissueで知らせます。
「未記録」の期限は2026-12-15までどこにも記録されていなかったもので、
見直し期限までに実際の期限を台帳スクリプトとここへ記録するか、
資格情報を更新してください。

| 項目 | 期限 | 見直し期限 | 更新・確認先 |
| --- | --- | --- | --- |
| `PAT` | 未記録 | 2027-06-15 | GitHubアカウント設定、Developer settings、Personal access tokens。その後 `PAT` シークレットを更新 |
| `TS_OAUTH_SECRET` | 未記録 | 2027-06-15 | Tailscale管理画面、Settings、OAuth clients。その後 `TS_OAUTH_CLIENT_ID` / `TS_OAUTH_SECRET` を更新 |
| `GPLAY_AAS_TOKEN` | 未記録 | 2027-06-15 | Repository Operations、`register-google-play` タスク |
| `GPLAYDL_API_KEY` | 未記録 | 2027-06-15 | gplaydlのアカウント/APIキー画面。その後シークレットを更新 |
| `VIRUSTOTAL_API_KEY` | 未記録 | 2027-06-15 | VirusTotalアカウント、APIキー。その後シークレットを更新 |
| `keystore/public.jks` 署名証明書 | 3021-04-18 | 3020-04-18 | keystoreの置き換えは移行です。インストール済みAPKがその場で更新できなくなります |

## ランタイム棚卸しとDependabot

Dependabotが上げられないランタイム固定（workflowの入力値）は、
同じ週次リマインダーで少なくとも年1回見直します。

| 固定 | 場所 | 見直し期限 |
| --- | --- | --- |
| Python 3.11 | `.github/actions/setup-python-project/action.yml` | 2027-06-01 |
| ubuntu-24.04 | `.github/workflows/*.yml` の `runs-on` | 2027-12-01 |
| Temurin JDK 21 | `.github/workflows/build.yml` の `java-version` | 2027-12-01 |
| Go 1.26.11 | `.github/workflows/operations.yml` の `go-version`（2箇所とも同じ値に保つ） | 2027-12-01 |

`configuration-check.yml` のactionlint版・SHA-256リテラルは
`tools-manifest.json` と一致しなければならず、
`scripts/check_docs_consistency.py` がこのガイドの数値と合わせて
照合します。Dependabotは毎週深夜0時台（日本時間、月曜00:30/00:45）に
動き、Repository Validationを通過したDependabot PRは自動で
マージされます（2026-12-15の決定）。7日以上開いたままの
Dependabot PRは週次保守リマインダーissueに載ります。

このリポジトリのコードとコメントは英語です。日本語は `.ja.md`
ドキュメントと、利用者向けに生成される文字列だけに残します。

## ファイル整理の判断基準

ファイルを削除するときは、名前だけで「古そう」と判断せず、次を確認します。

1. workflowから参照されていないか
2. Python importがないか
3. testsから参照されていないか
4. README / SETUP / generated docsから参照されていないか
5. 手動診断用途ではないか

参照がなくても、migrationやdiagnosticのために意図的に残している場合は用途をこのSETUPへ記録します。

## 利用者向け情報

APKのダウンロード方法、アーキテクチャ、安全性、問題報告など、利用者が必要な情報は [README.ja.md](./README.ja.md) に限定します。内部実装をREADMEへ増やさず、このSETUPへ追記してください。

## 残留リスクと単一障害点

2026-12-15記録（PDCA batch 8、P-40/P-66）。既知で当面受け入れている露出で、緩和策は未実装です。

### 2経路digest検証は輸送を証明し、発行元は証明しない（P-40）

固定ツールは同じassetを2経路でダウンロードし、digestの一致を要求して検証します。どちらの経路も最終的には発行元がアップロードしたバイト列を配るため、一致が証明するのは輸送中の破損・差し替えが無かったことであり、発行元のアカウントやReleaseパイプラインが侵害されていないことではありません。侵害された上流は、2経路で一致する悪意あるassetを公開でき、固定はそれへ追随します。解決したタグで取得するパッチバンドルも同様です。発行元の真正性（署名、隔離期間、更新ごとの保守者レビュー）は現在検証していません。

第三者パッチバンドルはCLIが読み込む実行可能コードで、認証情報を持つジョブ内で動きます。子プロセスはジョブの認証情報を環境から継承せず、バンドル読み込みはimport時の副作用ではありませんが、バンドルコードはジョブと同じOSユーザーで動き、ワークスペースのファイルを変更できます。完全な分離（認証情報の無い別ジョブ）は未実装です。

### 単一障害点（P-66）

- **運用アカウント。** リポジトリ、Release、キャッシュ、Actionsは全て1つのGitHubアカウントの下にあり、過去に1回停止（2026-12-04、ホスト型計算資源の負荷）して2026-12-09に復旧しました。別アカウントへのコード・キャッシュのバックアップはありますが、復旧は手作業です。アカウントを再び失えば、人が他所へ復旧するまでビルドと公開は止まります。
- **Google Playアカウント。** 1つのアカウント／AAS tokenが大半のアプリのPlay優先取得経路を担います。Googleが制限すれば、それらのアプリは遅い、または古い／取得できない取得元へフォールバックします（新しいアカウントを登録するまで）。登録には現在 `REGISTRATION_URL_WEBHOOK_URL` secret（非公開の運用者webhook）が実行前に必要です。
- **Tailscale出口ノード。** 日本の出口ノードは1つです。到達できない場合は設計上、警告Issue付きで既定経路へ劣化しますが、日本向けアプリ（ゆうちょ2アプリ）にはその間、代替経路がありません。
- **GitHubのみの取得元。** adguardはGitHubからのみ取得します。その上流が公開を止めれば、フォールバック取得元なしにアプリの更新が止まります。
