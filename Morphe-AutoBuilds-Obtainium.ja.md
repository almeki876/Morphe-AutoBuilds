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
