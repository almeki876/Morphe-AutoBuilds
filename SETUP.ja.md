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

全アプリをビルドするときは `Build All Apps` を実行してください。保守作業の選択メニューには統合していません。なお、`main` へのコミットのメッセージにキーワード `BuildAllApps` が含まれている場合も、全アプリビルドが自動で起動します。

手動で保守作業を行う場合は **Repository Operations → Run workflow** を開き、`task` から選びます。

| Task | 内容 |
| --- | --- |
| `check-upstream` | パッチとAPKの更新を確認し、更新があればビルドを開始します。2日に1回（03:17 UTC）自動実行されます。 |
| `provider-health` | APK取得元とビルドツールを検査します。手動実行のみです。 |
| `refresh-download-links` | APK直リンク一覧の英語版・日本語版を再生成します。手動実行のみで、ビルド成功時にも更新されます。 |
| `diagnose-google-play` | 指定したpackageと任意のversion codeでGoogle Play取得を診断します。 |
| `verify-japan-egress` | Tailscale接続を確認し、外向きIPが日本であることを検証します。 |
| `rebuild-release-details` | 公開済みReleaseに保存された転送用アセットを使って詳細を再生成します。`release_tag` と `run_id` が必要です。 |
| `register-google-play` | gplaydl用Googleアカウントを登録します。`expected_email` が必要です。 |

全アプリビルドは `Build All Apps` から実行し、保守・診断用の `Repository Operations` とは分けています。自動実行されるのは `check-upstream` だけで、診断やアカウント登録は必要な場合だけ実行してください。

## ドラフトReleaseによるアセット転送

ジョブ間のファイル受け渡しに GitHub Actions のアーティファクトは使いません（保存容量の上限に達しているため）。フルビルドでは実行ごとにタグ専用のドラフトReleaseを作り、転送ハブとして使います。ビルドジョブは完成APKとアプリごとの状態データを `ci-transfer-*` という名前のアセットとしてアップロードし、後段のジョブが従来のアーティファクトと同じ配置へ復元します。最後に転送用アセットを削除してドラフトを公開します。失敗・キャンセルされた実行のドラフトは残りますが、24時間以上経過した残置ドラフトは後のフルビルドが自動で削除します（24時間未満のものは残ります）。キャッシュ用ドラフト（`Automated patch bundle cache`、`Automated base APK cache`）は別物で、削除対象にはなりません。download-probe 実行ではドラフトを作りません。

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
| `PAT` | 非公開patch sourceの読み取り、Google Play登録時のsecret更新 |
| `VIRUSTOTAL_API_KEY` | 未加工base APKのVirusTotal検査 |
| `GPLAYDL_API_KEY` | gplaydl Google Play取得 |
| `GPLAY_EMAIL` | 登録済みGoogle Playアカウント |
| `GPLAY_AAS_TOKEN` | gplaydl Authenticatorで取得したAAS token |
| `TS_OAUTH_CLIENT_ID` | Tailscale Actions接続 |
| `TS_OAUTH_SECRET` | Tailscale Actions接続 |

Repository Variables:

| 名前 | 用途 |
| --- | --- |
| `TS_EXIT_NODE` | 日本にあるTailscale exit node |
| `GPLAYDL_PREFERRED_PROFILE` | 優先device profile（未指定なら自動） |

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

Actions cacheに加え、成功したVT結果はRelease assetにも永続化し、Actions cache消失時にも再利用します。VirusTotalを確認できない場合はfail-closedでReleaseを止めます。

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
pip install -r requirements.txt
python3 scripts/validate_repository.py
python3 -m compileall -q src scripts
python3 -m unittest discover tests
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

`Repository Operations` の `check-upstream` が2日に1回、patch sourceとAPK更新を確認し、変更対象だけ `build.yml` をdispatchします。スケジュールは `03:17 UTC`（日本時間12:17）の単一cronで、それ以外の保守タスクは手動実行のみです。

成功したビルド状態は `last-tags.json` に保存します。mainへ別workflowが同時pushしてもnon-fast-forwardで失敗しにくいよう、state保存処理は最新mainへこのrunの変更だけを再適用してpushします。force pushは使用しません。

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

build toolとAPK providerを定期probeします。通常ビルドの一時的な障害とは分けて、provider全体の劣化を検出するためのworkflowです。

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
