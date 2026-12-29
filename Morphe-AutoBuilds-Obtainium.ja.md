# Obtainium / ObtainX 用リンクガイド

[English](Morphe-AutoBuilds-Obtainium.md) | 日本語

[Obtainium / ObtainX 用リンク一覧](Morphe-AutoBuilds-Obtainium.md)には、アプリとパッチソースの組み合わせごとに登録ボタンがあります。Android 端末で目的のボタンを開き、Obtainium または ObtainX に登録してください。

全組み合わせを一度に登録する場合は、このリポジトリの [obtainium-apps.json](obtainium-apps.json) を Obtainium または ObtainX でインポートしてください。ソース別ファイルは [obtainium/](obtainium/) にあります。

各ボタンは、そのアプリ・パッチソースに一致する APK だけを追跡します。同じアプリでもパッチソースが異なる場合は別の項目です。登録するソースを選ぶときは、ボタンの見出しを確認してください。

## インポート方法

### Obtainium ― 1つずつ登録する

1. Android 端末に Obtainium をインストールします。
2. 端末で[リンク一覧](Morphe-AutoBuilds-Obtainium.md)を開き、目的のアプリとパッチソースのボタンをタップします。
3. Obtainium が起動し、アプリ情報が入力された状態になります。**追加（Add）**をタップして登録します。
4. Obtainium で登録したアプリを開き、**取得（Get）**をタップすると APK をダウンロードしてインストールできます。以後の更新は、その組み合わせについて Obtainium に自動で表示されます。

### Obtainium ― 全組み合わせを一度に登録する

1. [obtainium-apps.json](obtainium-apps.json) を端末にダウンロードします。
2. Obtainium で **設定 → インポート/エクスポート（Import/Export）** を開きます。
3. インポートを実行し、ダウンロードした `obtainium-apps.json` を選びます。
4. 全組み合わせが一度に登録されます。不要な項目は削除してください。

### ObtainX

ObtainX は Obtainium と同じインポート形式に対応しているため、上記の手順がそのまま使えます。

1. Android 端末に ObtainX をインストールします。
2. 1つずつ登録する場合は、端末でリンク一覧を開き、ボタンをタップして ObtainX で登録を確定します。
3. 全組み合わせを一度に登録する場合は、[obtainium-apps.json](obtainium-apps.json) をダウンロードし、ObtainX の **設定 → インポート/エクスポート（Import/Export）** からインポートします。ソース別ファイルは [obtainium/](obtainium/) にあります。

APK の取得元、バージョン、SHA-256、パッチを当てていない元のAPKに対する検査結果は[最新リリース](https://github.com/almeki876/Morphe-AutoBuilds/releases/latest)で確認できます。

## 「Needs attention」と表示されたら

ObtainX で「Needs attention: A version or file filter no longer matches a release」と表示され、最新が「なし（Filtered）」になる場合は、登録した後にパッチソースが付け替えられ、端末側に保存された APK フィルタが旧ソース名のままになっている可能性が高いです。カタログ側のボタンは自動で直りますが、端末に登録済みのフィルタは自動では書き換わりません。

直し方は2通りあります。

1. 既存の登録を編集し、APK フィルタ（正規表現）を現在のフィルタへ置き換える。旧ソースから現在のフィルタへの対応表は[リンク一覧の移行表](Morphe-AutoBuilds-Obtainium.md#needs-attention-a-version-or-file-filter-no-longer-matches-a-release)と [obtainium-migrations.json](obtainium-migrations.json) にあります（リリース履歴から自動生成され、手書きではありません）。あわせて「古いリリースへのフォールバック（fallback to older releases）」とプレリリース包含が ON であることを確認してください。このリポジトリのリリースは更新分だけを含むため、最新リリースに目的のアプリが入っていないのが普通です。
2. 現在のボタンから再登録し、更新した後に、警告が出ている古い登録を削除する。

移行表で同じアプリに現在のソースが複数行ある場合は、どれか1つを選んでください。各行が単独で完結した置き換え先であり、組み合わせるものではありません。移行表にもボタン一覧にも無いアプリは現在公開されていないため、その登録は削除してください。必須設定（フォールバック、プレリリース包含、疑似バージョン判定など）は現在のボタンに正しい値で入っているため、設定に迷う場合は編集ではなく現在のボタンからの再登録が確実です。
なお [obtainium-migrations.json](obtainium-migrations.json) の `oldFilter` は旧フィルタの正規形の再構成であり、端末に保存された文字列とはエスケープや先読みの有無が異なる場合があります。照合は文字列の完全一致ではなく、アプリ名と旧ソース名で行ってください。
