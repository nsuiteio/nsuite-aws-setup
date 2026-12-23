# KMS 鍵の作成ツール（インフラ担当向け）

N Suite で署名に使う AWS KMS の鍵（secp256k1）を作り、管理するスクリプト。

N Suite の鍵は、KMS の非対称鍵（`ECC_SECG_P256K1`・`SIGN_VERIFY`）に、鍵の Ethereum アドレスを名前にした別名（`alias/0x…`。EIP-55 の大文字小文字の混ざった表記）を付けたもの。このツールは、鍵を作り、公開鍵からアドレスを求めて別名を付けるところまでを1コマンドで行う。[nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) の `new` で作った鍵と同じものができ、どちらで作った鍵も同じように扱える。

- `nsuite_kms_key.py` の1ファイルだけで動く。Python 3.9 以上と AWS CLI v2 だけを使い、インストールは要らない
- **AWS CloudShell でも、手元の PC でも動く**。手元では、AI のエージェント（Claude Code など）に流させることもできる（下の「AI のエージェントに流させる」）
- 変更を伴うコマンドは `--dry-run` で、作るもの・変えるものを先に表示できる
- 扱うのは公開鍵・アドレス・鍵 ID だけで、秘密の情報は画面にもファイルにも出ない（KMS の秘密鍵は KMS の外に出せない）

## 取得する

使う版（タグ `kms-key-v<版>`）を [Releases](https://github.com/nsuiteio/nsuite-aws-setup/releases) から選んで取得する。CloudShell でも手元の PC でも同じ。

```bash
TAG=kms-key-v1.0.1
rm -f nsuite_kms_key.py   # 前に置いた版が残っていれば消す
curl -fsSLO "https://github.com/nsuiteio/nsuite-aws-setup/releases/download/$TAG/nsuite_kms_key.py"
python3 nsuite_kms_key.py --version
```

CloudShell からインターネットに出られない場合は、手元で取得したファイルを CloudShell の「アクション」→「ファイルのアップロード」で置く。同じ名前のファイルがあるとアップロードは失敗するので、先に `rm ~/nsuite_kms_key.py` で消す。

## 使う場所

### AWS CloudShell で使う

1. AWS コンソールに、KMS の鍵を作れる権限でサインインする
2. **画面右上のリージョンを、鍵を作るリージョンにしてから** CloudShell を開く（CloudShell は開いたときのリージョンで動く）
3. 上の「取得する」を行い、`create` を流す

```bash
python3 nsuite_kms_key.py create --dry-run   # 作る鍵のアカウントとリージョンを確かめる
python3 nsuite_kms_key.py create             # 確認のプロンプトが出る
```

### 手元の PC で使う

AWS CLI v2 と Python 3.9 以上が要る。**鍵を作るためだけに長期のアクセスキーを作らない**。AWS IAM Identity Center（SSO）など、既にある一時的な認証情報のプロファイルを使う（アクセスキーを作るくらいなら、CloudShell で作るほうがよい）。

```bash
aws sso login --profile <プロファイル名>
python3 nsuite_kms_key.py --profile <プロファイル名> --region ap-northeast-1 --account-id <12桁> create --dry-run
python3 nsuite_kms_key.py --profile <プロファイル名> --region ap-northeast-1 --account-id <12桁> create
```

- `--account-id` を付けると、接続先のアカウントが違うときに何も変えずに止まる。手元ではプロファイルの取り違えが起きやすいので付ける
- リージョンは `--region` → 環境変数 `AWS_REGION` → `AWS_DEFAULT_REGION` → プロファイルの設定の順で決まる。決まらなければ何もせずに止まる

### AI のエージェントに流させる

このツールは秘密の情報を出さないので、出力が会話や端末のログに残っても問題は無い。次の作りにしてある。

- **対話できないときは作らない**: 確認のプロンプトに答えられない（標準入力が端末でない）ときは中止する。エージェントは `--dry-run` で内容を見せてから、`--yes` を付けて流す
- **`--json`**: 結果を標準出力に JSON 1つで出す。注意とエラーは標準エラーに出す（JSON の形は下の「JSON の出力」）
- **`--account-id`**: 接続先のアカウントを照合し、違えば何も変えずに止まる

勧める流れ（エージェントへの指示の例）:

1. `--account-id <12桁> --json create --dry-run` を流し、アカウント・リージョン・タグを人に見せる
2. 人が確かめたら、`--account-id <12桁> --json create --yes` を流す
3. **`create` は失敗しても自動でやり直さない**（やり直すたびに鍵が1本増え、1本ごとに料金がかかる）。鍵を作った後で止まったときは、JSON の `recoverCommand`（`set-alias`）を流す

`--profile`・`--region`・`--account-id`・`--json` は、サブコマンドの前にも後にも書ける。

## 使う流れ

1. `create` で鍵を作る（下の「`create`」）
2. 署名者の IAM ユーザーを発行する: [kms-signer](../kms-signer/README.md) の `onboard` の `--key-arn` に、`create` が表示した鍵 ARN を渡す
3. N Suite のウォレットに、`create` が表示したアドレスを登録する

## 使い方

### `create`: 鍵を作る

```bash
python3 nsuite_kms_key.py create --dry-run
python3 nsuite_kms_key.py create
python3 nsuite_kms_key.py create --tag 用途:出金 --tag 部署:経理
```

| オプション | 内容 |
|---|---|
| `--tag` | 鍵に付けるタグ（`名前:値`。最初のコロンで分けるので、値にはコロンを含められる。複数指定できる） |
| `--dry-run` | 作る鍵（アカウント・リージョン・仕様・タグ）を表示するだけ |
| `--yes` | 確認のプロンプトを省く |

1. 作る鍵のアカウント・リージョン・仕様・タグを表示する
2. 確認のプロンプトに答えると、鍵を作る（`ECC_SECG_P256K1`・`SIGN_VERIFY`・鍵の素材は KMS が作る。説明は `N Suite signing key`。キーポリシーは KMS の既定）
3. 公開鍵からアドレスを求め、別名 `alias/<アドレス>` を付ける
4. アドレス・鍵 ID・鍵 ARN と、次にやること（kms-signer の `onboard`、ウォレットへの登録）を表示する

```
鍵を作りました
  アドレス: 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf
  鍵 ID:   1234abcd-12ab-34cd-56ef-1234567890ab
  鍵 ARN:  arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
```

- **KMS の鍵は、1本ごとに月額の料金がかかる**（[AWS KMS の料金](https://aws.amazon.com/kms/pricing/)）。`create` は流すたびに鍵を1本作る
- 鍵を作る要求は自動で再試行しない（再試行すると、1回目が成功していたときに鍵が2本できる）。通信の失敗などで鍵ができたかどうか分からないときは、そう表示して終了コード 1 で終わる。やり直す前に、KMS のコンソールで説明が `N Suite signing key` で別名の無い鍵ができていないか確かめ、できていれば `set-alias` を流す
- 鍵を作った後で、公開鍵の取得や別名の作成に失敗したとき（Ctrl-C で止めたときを含む）は、鍵 ID と鍵 ARN、直すコマンド（`set-alias`）を表示して終了コード 1 で終わる。**`create` をやり直さず**、原因（権限など）を直してから表示された `set-alias` を流す。要らなければ、KMS のコンソールでその鍵の削除を予約する

### `set-alias`: 既にある鍵に、アドレスの別名を付ける

```bash
python3 nsuite_kms_key.py set-alias --key-id <鍵 ID または鍵 ARN> --dry-run
python3 nsuite_kms_key.py set-alias --key-id <鍵 ID または鍵 ARN>
```

`create` が途中で止まった鍵や、KMS のコンソールで作った secp256k1 の鍵に、アドレスの別名を付ける。

- 鍵の仕様が `ECC_SECG_P256K1`・`SIGN_VERIFY` でないとき、鍵が有効でない（無効・削除予約中）ときは、何も変えずに止める
- 鍵の素材を外から持ち込んだ鍵（`Origin` が `AWS_KMS` でない）とマルチリージョンの鍵は、注意を出して続ける
- アドレスの別名を、大文字小文字を無視して探す
  - 無い: 付ける
  - この鍵を指している: 「変更なし」。表記が EIP-55 でない（全部小文字など）ときは、そう表示するが足さない
  - **別の鍵を指している: 何も変えずに止める**（終了コード 2）。鍵の取り違えになるため
- 鍵 ARN を渡したときは、ARN のリージョンを使う（`--region`・`--account-id` と食い違えば何も呼ばずに止まる）

### `list`: N Suite の鍵を一覧する（読み取り専用）

```bash
python3 nsuite_kms_key.py list
python3 nsuite_kms_key.py list --verify --tags
```

別名がアドレスの形（`alias/0x` と16進40桁）の鍵を、1行に1本、アドレス・鍵 ID・鍵 ARN の順で表示する。

- `--verify`: 鍵ごとに公開鍵からアドレスを求め、別名と照合する。別名は付け替えられるので、別名が本当にその鍵のアドレスかを確かめるのに使う。食い違い・公開鍵を読めない鍵は `!` で示す
- `--tags`: タグも表示する。読めない鍵があっても一覧は最後まで出し、読めなかった本数を最後に表示する
- 別名の表記が EIP-55 でない鍵、鍵を指していない別名も `!` で示す
- 1本も無ければ、リージョンが合っているか確かめるよう表示する
- 終了コードは 0（注意なし）か 1（`!` がある）。タグを読めないだけなら 0

### `show-address`: 鍵のアドレスを表示する（読み取り専用）

```bash
python3 nsuite_kms_key.py show-address --key-id <鍵 ID または鍵 ARN>
```

公開鍵から求めたアドレスだけを表示する（スクリプトから使えるよう、ほかは出さない）。

### `add-tags`: 鍵にタグを付ける

```bash
python3 nsuite_kms_key.py add-tags --key-id <鍵 ID または鍵 ARN> 用途:出金 部署:経理
```

すべてのタグの形を確かめてから、1回でまとめて付ける（一部だけ付いた状態にならない）。同じ名前のタグが既にあれば、値を上書きする。

## JSON の出力

`--json` を付けると、標準出力に JSON を1つだけ出す。キーの名前は版を上げても変えない。

| 場面 | 形 |
|---|---|
| `create`・`set-alias` | `{"address", "keyId", "keyArn", "region", "accountId", "aliasName", "changed"}`（`changed` は鍵や別名を作ったか） |
| `create --dry-run` | `{"dryRun": true, "accountId", "region", "keySpec", "keyUsage", "tags"}` |
| `set-alias --dry-run` | `create` と同じ形に `"dryRun": true` を足したもの |
| `create` が鍵を作った後で止まった | `{"keyId", "keyArn", "error", "recoverCommand"}`（終了コード 1） |
| `list` | `{"keys": [{"address", "aliasName", "keyId", "keyArn", "tags"?, "tagsError"?, "verified"?, "problem"?}]}` |
| `show-address` | `{"address", "keyId"}` |
| `add-tags` | `{"keyId", "tags"}` |
| `create` で鍵ができたか分からない（通信の失敗など） | `{"keyCreated": "unknown", "error"}`（終了コード 1） |
| 確認で中止した | `{"aborted": true}`（終了コード 1） |
| エラー | `{"error"}`（終了コード 2） |

引数の誤り（知らないオプションなど）は、argparse の使い方の表示を標準エラーに出して終了コード 2 で終わり、標準出力には何も出さない。

## 終了コード

| コード | 意味 |
|---|---|
| 0 | 済んだ・注意なし |
| 1 | 注意がある（`create` が途中で止まった・鍵ができたか分からない、`list` の `!`、確認で中止した） |
| 2 | 引数や前提の誤り、AWS の呼び出しの失敗。何も変えていない |

## 実行に必要な権限

| コマンド | 権限 |
|---|---|
| `create` | `kms:CreateKey`、`kms:GetPublicKey`、`kms:CreateAlias`（`--tag` を使うときは `kms:TagResource`） |
| `set-alias` | `kms:DescribeKey`、`kms:GetPublicKey`、`kms:ListAliases`、`kms:CreateAlias` |
| `list` | `kms:ListAliases`（`--tags` で `kms:ListResourceTags`、`--verify` で `kms:GetPublicKey`） |
| `show-address` | `kms:GetPublicKey` |
| `add-tags` | `kms:TagResource` |

権限が足りずに失敗したときは、足りない権限の名前を表示する。`create` と `--account-id` は `sts:GetCallerIdentity` も呼ぶ（許可は要らない）。

## 開発

```bash
python3 -m unittest discover -s kms-key
```

AWS には接続しない。

- `test_nsuite_kms_key.py`: aws CLI の呼び出しを差し替えて、ツールの動きと表示を確かめる。アドレスの導出（keccak256・EIP-55）は、別の実装で求めた値と照合する
- `test_cli_contract.py`: 上のテストでツールが送った引数を、本物の aws CLI に通してパラメータ名と型を確かめる。aws CLI が無ければ skip する（CI では `KMS_KEY_REQUIRE_AWS_CLI=1` を付けて失敗にする）

CI は CloudShell と同じ Python 3.9 と 3.13 で実行し、分岐のカバレッジが 90% を下回ったら失敗にする。

### 検証用の AWS アカウントで一通り確かめる（手元で実行）

```bash
python3 kms-key/e2e_kms_key.py --profile <検証用アカウントの profile> --account-id <12桁> --kmscli <nsuite-kmscli の実行ファイル>
```

- 検証用アカウントの、KMS の鍵を作れる権限で実行する。profile の接続先が `--account-id` と違えば中止する。**本番や顧客のアカウントでは実行しない**
- 鍵を1本作り、`create --dry-run`・対話できないときの中止・`create`・`list --verify --tags`・`show-address`・`add-tags`・`set-alias`（変更なし／別名を外してからの付け直し）を確かめる
- `--kmscli` を渡すと、同じ鍵に `nsuite-kmscli show-address` を流し、アドレスが一致することを確かめる。**版を出す前に一度は付けて流す**（アドレスの導出を、別の実装と突き合わせる）
- 終わったら、この実行がタグ（`nsuite-kms-key-e2e`）を付けて作った鍵だけ、別名を外して削除を予約する（7日後）。消せなかったものは最後に一覧で出し、終了コード 2 で終わる
- 途中で止まって残った鍵は `--cleanup` を付けて実行すると消える（タグの付いた鍵だけ。別名の付いていない鍵も探す）
- 所要時間は1〜2分

### リリース

1. `nsuite_kms_key.py` の `VERSION` を上げる PR をマージする（公開済みの版は出し直せないので、ツールを変えたら必ず上げる）
2. GitHub の Actions で、ワークフロー「kms-key のリリース」（`.github/workflows/kms-key-release.yml`）を「Run workflow」から、ブランチ `main` を選んで実行する
3. ワークフローがテストを通し、同じ版のタグがまだ無いことを確かめてから、タグ `kms-key-v<VERSION>` を付けて Release を作り、`nsuite_kms_key.py` を添付する。最後に、添付したファイルを取得し直して SHA-256 が `main` のファイルと一致することを確かめる

タグは手で付けない（付けてもワークフローは動かない。付けた後に実行すると「既にある」で止まる）。
