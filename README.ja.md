# Morphe AutoBuilds

[English](README.md) | 日本語

[![Build Status](https://img.shields.io/github/actions/workflow/status/almeki876/Morphe-AutoBuilds/build.yml?label=build)](https://github.com/almeki876/Morphe-AutoBuilds/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/almeki876/Morphe-AutoBuilds?label=latest%20release)](https://github.com/almeki876/Morphe-AutoBuilds/releases/latest)

Morphe AutoBuilds は、Android アプリへコミュニティ製パッチを適用した APK を自動作成して公開するリポジトリです。

> [!IMPORTANT]
> このリポジトリと配布 APK は、各アプリの開発元、Google、ReVanced、Morphe、各パッチ作者の公式配布物ではありません。利用は自己責任で行ってください。

## APKをダウンロードする

用途に合わせて次の方法を利用できます。

- **[最新リリース](https://github.com/almeki876/Morphe-AutoBuilds/releases/latest)** — その回に作成された APK をまとめて確認
- **[APK直リンク一覧](./Morphe-AutoBuilds-Direct-Download.ja.md)** ([English](./Morphe-AutoBuilds-Direct-Download.md)) — アプリ・パッチソース・アーキテクチャごとの最新版へ直接アクセス
- **[Obtainium / ObtainX 用リンク一覧](./Morphe-AutoBuilds-Obtainium.md)** ([日本語ガイド](./Morphe-AutoBuilds-Obtainium.ja.md)) — 対応アプリを更新管理アプリへ登録
- **[Obtainium 一括インポート](./obtainium-apps.json)** — 全組み合わせを Obtainium / ObtainX へ一度に登録するファイル。ソース別ファイルは [obtainium/](./obtainium/) にあります
- **[アプリの状態](./Morphe-AutoBuilds-App-Status.ja.md)** ([English](./Morphe-AutoBuilds-App-Status.md)) — アプリ・パッチソースごとの最終ビルドのバージョンと最終成功リリース

直リンク一覧には、古いリリースのものも含め、アプリごとに判明している最新版を載せています。登録済みの全組み合わせは Obtainium 用リンク一覧で確認できます。

## どのAPKを選べばいい？

同じアプリに複数のアーキテクチャがある場合は、端末に合うものを選んでください。

- `arm64-v8a` — 現在の一般的な Android 端末向け
- `armeabi-v7a` — 一部の古い 32bit ARM 端末向け
- `x86_64` / `x86` — 対応するエミュレーターや端末向け
- `universal` — 複数アーキテクチャを含む汎用版

分からない場合は、通常は `arm64-v8a`、用意されていなければ `universal` を選んでください。

## パッチソースについて

同じアプリでも、Morphe、Anddea、rushiranpise など異なるパッチ提供元の APK が存在する場合があります。適用される機能や挙動はパッチソースごとに異なります。

実際に配布中の組み合わせは [APK直リンク一覧](./Morphe-AutoBuilds-Direct-Download.ja.md) を確認してください。

## 安全性について

公開前に、収録する全アプリの**未加工の元 APK（ベースAPK）**を VirusTotal で確認します。ベースAPKの検査を完了できないアプリは、正常なリリースとして公開されません。

最終スキャンが有効な場合（既定では有効）、**パッチ適用後の最終APK**も公開前に VirusTotal で確認し、クリーンな判定が得られなかったアプリは公開されません。最終スキャンは緊急時に無効化できますが、各リリースのノートには最終APKをスキャンしたかどうかを明記します。つまり、リリースに収録されていること自体は、そのパッチ適用後APKがスキャン済みであることを意味せず、ベースAPKの検査を通過したことを意味します。

ただし、VirusTotal の結果や自動検査だけで完全な安全性を保証することはできません。インストール前にリリース内容を確認し、必要に応じて自身でも検査してください。

パッチ適用済み APK は元アプリとは異なる署名になります。そのため、公式版や別の署名でインストール済みの同一パッケージとは、そのまま上書きできない場合があります。

## 更新について

パッチソースや対象アプリの更新は、2日に1回（日本時間12:17ごろ）確認し、必要な組み合わせだけを自動で再ビルドします。

新しいバージョンの通知を受け取るには、上記のリンクから Obtainium / ObtainX へアプリを登録してください。これが推奨の更新方法です。GitHub では **Watch → Custom → Releases** を選ぶか、[リリースフィード](https://github.com/almeki876/Morphe-AutoBuilds/releases.atom) を購読しても通知を受け取れます。

リリースはビルド実行ごとの単位で、全アプリが最新リリースに含まれるとは限りません。特定のアプリについては直リンク一覧の該当項目を確認してください。

一部のアプリだけ失敗した場合でも、正常に完成し安全確認を通過した APK は公開されることがあります。個別の失敗は GitHub Issues / Actions で確認できます。

## 問題を報告する

GitHub の **Issues → New issue** から、問題の種類に合うフォームを選んでください。

ビルド・ダウンロード、インストール・アプリ動作、Actions・Release、その他の問題を分けて報告できます。分かる範囲だけで構いませんが、対象アプリ、パッチソース、発生した内容、利用したリリースがあると確認しやすくなります。

## 開発・運用する方へ

このリポジトリをフォークして運用する方法、Secrets、Google Play、Tailscale、VirusTotal、設定ファイル、GitHub Actions の構成などは **[SETUP.ja.md](./SETUP.ja.md)** にまとめています（[English](./SETUP.md)）。

README は APK 利用者向け、SETUP は開発者・メンテナ向けとして分離しています。

Issue 報告や Pull Request による貢献を歓迎します。環境構築、テスト、変更時の注意点は [コントリビューションガイド](./CONTRIBUTING.ja.md)（[English](./CONTRIBUTING.md)）を参照してください。

## ライセンス

リポジトリ内のコードについては [LICENSE](./LICENSE) を確認してください。元アプリ、パッチ、アイコンなどの権利はそれぞれの権利者に帰属します。
