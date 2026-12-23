# KMS 署名者の設定ツール（インフラ担当向け）

N Suite の AWS KMS 署名（アクセスキー方式）で、署名に MFA を必須にする設定を、発行・切り替え・確認するためのスクリプト。

N Suite のウォレットは、MFA を設定した鍵ではアクセスキーと認証アプリの6桁のコードで STS `GetSessionToken` を呼び、1時間有効な一時認証情報で KMS に署名する。KMS の許可に MFA の条件を付ければ、**アクセスキーが単体で流出しても署名できなくなる**。ただし条件が1つ抜けているだけで MFA は意味がなくなるため、このツールで設定と確認を行う。

- `nsuite_kms_signer.py` の1ファイルだけで動く。Python 3.9 以上と AWS CLI v2 だけを使い、インストールは要らない
- **AWS CloudShell でも、手元の PC でも動く**。手元では、AI のエージェント（Claude Code など）に流させることもできる（下の「AI のエージェントに流させる」）
- 変更を伴うコマンドは `--dry-run` で、作るもの・変えるものを先に表示できる
- 何度流しても同じ結果になる。既にあるものは作り直さず「変更なし」と表示する
- 署名者を Terraform で管理したい場合は、[Terraform のモジュール](terraform/README.md)も使える（任意。IAM ユーザーと KMS の許可・MFA 必須の拒否を宣言し、アクセスキーの発行はこのツールで行う）

## 取得する

使う版（タグ `kms-signer-v<版>`）を [Releases](https://github.com/nsuiteio/nsuite-aws-setup/releases) から選んで取得する。CloudShell でも手元の PC でも同じ。

```bash
TAG=kms-signer-v3.0.1
rm -f nsuite_kms_signer.py   # 前に置いた版が残っていれば消す
curl -fsSLO "https://github.com/nsuiteio/nsuite-aws-setup/releases/download/$TAG/nsuite_kms_signer.py"
python3 nsuite_kms_signer.py --version
```

CloudShell からインターネットに出られない場合は、手元で取得したファイルを CloudShell の「アクション」→「ファイルのアップロード」で置く。同じ名前のファイルがあるとアップロードは失敗するので、先に `rm ~/nsuite_kms_signer.py` で消す。

## 使う場所

### AWS CloudShell で使う

1. AWS コンソールに、IAM を管理できる権限でサインインする
2. 鍵をアドレス・別名で指定する、または一覧から選ぶ場合は、**画面右上のリージョンを鍵のあるリージョンにしてから** CloudShell を開く（CloudShell は開いたときのリージョンで鍵を探す）
3. 上の「取得する」を行い、コマンドを流す

### 手元の PC で使う

AWS CLI v2 と Python 3.9 以上が要る。AWS IAM Identity Center（SSO）など、一時的な認証情報のプロファイルを使う。

```bash
aws sso login --profile <プロファイル名>
python3 nsuite_kms_signer.py --profile <プロファイル名> --account-id <12桁> --region ap-northeast-1 check --user <ユーザー名> --key-address <鍵のアドレス 0x…>
```

| オプション | 内容 |
|---|---|
| `--profile` | aws CLI のプロファイル |
| `--account-id` | 接続先のアカウント ID（12桁）。違えば何も変えずに止まる。手元ではプロファイルの取り違えが起きやすいので付ける |
| `--region` | アドレス・別名で鍵を探すリージョン、一覧から選ぶときのリージョン。省略するとプロファイルの既定（環境変数 `AWS_REGION` があればそれ）。ARN で指定した鍵は、ARN のリージョンを使う |

この3つは、サブコマンドの前にも後にも書ける。`--dry-run` の後に表示する「次はこれを貼って」のコマンドにも引き継ぐ。

### AI のエージェントに流させる

- **対話できないときは変えない**: 確認のプロンプトに答えられない（標準入力が端末でない）ときは、`--yes` が無ければ中止する。鍵を指定しないときも、一覧から選ばずに候補を出して止まる。エージェントは `--dry-run` の結果を人に見せ、人が確かめてから `--yes` を付けて流す
- **`--account-id` を付けさせる**: 接続先のアカウントが違えば、何も変えずに止まる
- **`onboard` の本実行は人が流す**: シークレットは画面に出さずファイルにだけ書くので会話には入らないが、エージェントはシェルでファイルを読める（下の「シークレットの書き出し」）。`check`・`allow-mfa-registration`・`require-mfa` と、`onboard --dry-run` はエージェントに流させてよい
- 判定は人向けの表で出す。合否は終了コード（0 = 問題なし、1 = 注意あり）で判定できる

`python3 nsuite_kms_signer.py --help` にも同じ流れを書いてある。

## 使う流れ

KMS 鍵は先に [kms-key](../kms-key/README.md)（または [nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli)）で作っておく。このツールは鍵を作らない。kms-key の `create` が表示する鍵 ARN を、`--key-arn` にそのまま渡せる。

鍵（`check`・`onboard`・`require-mfa`）は、次のどれでも指定できる。組み合わせても、繰り返して複数指定してもよい。どれも付けなければ、一覧から選ぶ（下記）。

| オプション | 指定するもの |
|---|---|
| `--key-address` | 鍵のアドレス（`nsuite-kmscli new` が表示する `0x…`）。nsuite-kmscli が鍵に付ける別名 `alias/<アドレス>` から鍵を探す（大文字小文字は問わない） |
| `--key-alias` | 鍵の別名（`alias/` は省略できる） |
| `--key-arn` | 鍵の ARN |

アドレス・別名は、いまのリージョン（`--region`。無ければ CloudShell なら開いているリージョン、それ以外は `--profile` の既定のリージョン）で探し、`鍵: <指定> → <ARN>` と表示してから ARN で使う。

鍵を指定しなければ、いまのリージョンにある N Suite の鍵（別名がアドレスで、署名用の secp256k1 の有効な鍵）を新しい順に並べ、番号で選ばせる。複数はカンマ区切り（`1,3`）、空で中止。

```
このリージョンにある N Suite の鍵（署名用・有効なもの。新しい順）:
  1) 0x8385AE71BC9aA60EbFA288C2128b41743e160817  作成: 2026-11-02
     説明: A社テスト用
     タグ: use_for=test
     別名: sales-demo
使う鍵の番号を入力してください（複数はカンマ区切り、空で中止）:
```

- 説明欄・タグ・ほかの別名は、あるものだけ出す。鍵を見分けやすいよう、鍵にタグを付けておくとよい（[kms-key](../kms-key/README.md) の `create --tag 用途:出金` か `add-tags`）
- 同じアドレスの別名が複数の鍵にあれば、注意と ARN を出す
- `--yes` のときと対話できないとき（AI のエージェントからの実行など）は選ばずに、候補を `--key-address` 付きで出して止める（終了コード 2）

`--dry-run` の後には「次はこれを貼って実行してください」と、`--dry-run` を外した本実行のコマンドを、ARN・`--profile`・指定したオプションを埋めた形で表示する（`onboard` で `--secret-file` を付け忘れていれば、書き出し先を補う）。`onboard` の本実行の後には、署名者が MFA を登録した後に流す `check` のコマンドを表示する。

### A. 新しく署名者を発行する

始める前に、署名者が MFA を登録できる期限（`onboard` の `--registration-hours`。既定 1時間、最長 168時間 = 7日）を決める。期限内は、アクセスキーだけで MFA デバイスを登録できる。期限が長いほど、アクセスキーが漏れたときに第三者が先に MFA を登録できる時間も長くなるので、必要なだけにする。

| 場面 | 期限の目安 |
|---|---|
| 社内の署名者に、その場で登録してもらう | 既定の1時間 |
| 他社に N Suite のウォレットのテスト用のアクセスキーを渡し、先方の都合で登録してもらう | 先方が登録できる日までの日数（最長7日） |

期限を過ぎても、管理者が `allow-mfa-registration` で許可し直せる。期限を長くした場合は、登録が済んだら手順4で登録用ポリシーを外す（外さないと、期限まではアクセスキーだけで別の MFA デバイスを追加できる）。

| # | 担当 | やること |
|---|---|---|
| 1 | 管理者 | `onboard --dry-run` で作るものを確かめ、`onboard` を実行する（シークレットは `--secret-file` のファイルに書き出される） |
| 2 | 管理者 → 署名者 | 書き出したアクセスキーを、メールやチャット以外の経路で渡し、ファイルを消す |
| 3 | 署名者 | MFA の登録期限までに、N Suite のウォレットにアクセスキーを入れ、QR コードで MFA を登録する（間に合わなければ管理者が `allow-mfa-registration` で登録を許可し直す） |
| 4 | 管理者 | `check` で確かめる。登録用ポリシーが期限内なら注意が出るので、表示されたコマンドで外す |

最初から MFA が必須なので、順番を気にする必要はない。

### B. 既に使っている署名者を MFA 必須に切り替える

| # | 担当 | やること |
|---|---|---|
| 1 | 署名者 | N Suite のウォレットを MFA 対応版に更新する |
| 2 | 管理者 | `allow-mfa-registration` で、MFA の登録を許可する |
| 3 | 署名者 | 期限内に、N Suite のウォレットの「N Cloud Key 管理」から QR コードで MFA を登録する |
| 4 | 署名者 → 管理者 | 署名者が使う**すべての PC・ブラウザ**の「N Cloud Key 管理」で、各鍵に「MFA 設定済み」と出ていることを伝える（2台目以降は「ARN を入力」で設定する） |
| 5 | 管理者 | `require-mfa --dry-run` で、いまと適用後の判定を確かめる |
| 6 | 管理者 | `require-mfa` を実行する |
| 7 | 管理者 | `check` で確かめる |

**手順4より前に6を実行すると、MFA を設定していない環境では署名もアドレスの取得もできなくなる。** `require-mfa` が止められるのは MFA デバイスが1台も無いときだけで、N Suite のウォレット側の設定は AWS からは見えない。手順1〜4の間は今まで通り MFA なしでも署名できる。

**`require-mfa` のあとは、その IAM ユーザーはどの KMS 鍵でも MFA なしでは署名できない。** AWS は MFA の有無をアクセスキー（IAM ユーザー）単位で判定するため、同じ IAM ユーザーを N Suite モバイルアプリ（MFA に未対応）やほかの署名に使っていると、それも止まる。その場合は、手順2より前に IAM ユーザーを分ける。

手順5・6は、IAM コンソールで `NsuiteRequireMfa`（下の `require-mfa` の JSON）をインラインポリシーとして貼っても同じ結果になる（nst-docs の手作業の手順はこの JSON を写している）。

## MFA の条件

署名者の KMS の許可には、次の条件を付ける（`onboard` が付ける `NsuiteKmsSign` にも入っている）。

```json
"Condition": {
  "Bool": { "aws:MultiFactorAuthPresent": "true" },
  "NumericLessThanEquals": { "aws:MultiFactorAuthAge": "3600" }
}
```

- `aws:MultiFactorAuthAge` は **3600 以上**にする。N Suite のウォレットは一時認証情報を1時間で取得するため、短くすると途中で署名が拒否される
- `Bool` を使う。`BoolIfExists` は、長期のアクセスキー（MFA のキーが無いリクエスト）を素通りさせる
- MFA を強制する Deny ポリシーを使う場合は、`sts:GetSessionToken` を除外する（除外しないと N Suite のウォレットが一時認証情報を取得できない）。`require-mfa` が付ける拒否は KMS の操作だけなので、この心配は無い
- 既に使っている署名者は、既存の許可に条件を書き足すより、`require-mfa` で拒否を足すほうが確実（許可がインライン・管理ポリシー・グループ・キーポリシー・グラントのどこにあっても、どの鍵でも、明示的な拒否が優先される）

## 使い方

### `check`: MFA が効いているか確かめる（読み取り専用）

```bash
python3 nsuite_kms_signer.py check --user <署名者の IAM ユーザー名> --key-address <鍵のアドレス 0x…>
```

- 判定するのは指定した鍵だけ（複数指定できる）。N Suite のウォレットは使えるすべての鍵で MFA なしの署名を試して警告するので、ウォレットで使う鍵はすべて指定する。`require-mfa` の後は拒否がすべての鍵に掛かるため、指定した鍵の結果がほかの鍵にも当てはまる
- IAM のポリシーシミュレーター（`simulate-principal-policy`）で、次の3つの状態の判定を並べて表示する
  - **長期キー**: MFA のコンテキストキー自体を渡さない（長期のアクセスキーで呼んだときと同じ）
  - **ＭＦＡなし**（MFA なしのセッション）: `aws:MultiFactorAuthPresent=false`（MFA なしで `GetSessionToken` した一時認証情報と同じ）
  - **ＭＦＡあり**: `aws:MultiFactorAuthPresent=true`、`aws:MultiFactorAuthAge=3600`
- 判定する操作は `kms:Sign`・`kms:GetPublicKey` と、MFA を迂回できる `kms:CreateGrant`（自分に Sign のグラントを作れる）・`kms:PutKeyPolicy`（キーポリシーを書き換えられる）。グラント経由の利用には IAM の許可の MFA 条件が掛からないため、この2つも MFA なしで許可されていれば注意にする
- MFA なしで署名できるときは、`require-mfa` のコマンドを表示する
- simulate では判定しきれない次の2つも読み、MFA なしの経路があれば `!` で示す
  - **KMS のキーポリシー**: そのユーザーまたは `*` に、MFA の条件なしで `kms:Sign`・`kms:CreateGrant`・`kms:PutKeyPolicy` を許す文。アカウントの `root` への委任は IAM 側の判定なので対象外。`kms:GrantIsForAWSResource=true` 付きの `CreateGrant` も対象外
  - **グラント**: そのユーザーに `Sign` を許すグラント（グラントには MFA の条件を付けられない）
  - ただし、IAM がその操作を長期キーと MFA なしのセッションの両方で**明示的に拒否**していれば（`require-mfa` の後）、注意にせず `-` で示す。IAM の明示的な拒否は、キーポリシーの直接許可とグラントより優先される（検証用アカウントで実際に署名して確かめた）
  - MFA ありの許可がキーポリシーやグラントにしか無い署名者は、表の「MFA あり」が「拒否（暗黙）」になる（ポリシーシミュレーターは鍵側を評価しない）。その場合は「MFA ありの許可は鍵側にあります」と示し、注意にはしない
- **IAM のポリシーに、判定に使えていない条件キーがあれば注意にする**。ポリシーシミュレーターは値を知らない条件キー（`kms:ResourceAliases`・`aws:ResourceTag/...`・`aws:SourceIp` など）を不成立として扱うため、別名やタグで絞った許可は MFA の条件が無くても「拒否」と出る。どの文のキーかは分からないので、表示されたキーを使っている文に MFA の条件が付いているかを IAM コンソールで確かめる
- MFA 登録用ポリシー（`NsuiteMfaRegistration`。手作業の手順が以前付けていた `NWalletMfaRegistration` も見る）が期限内なら、その期限を表示する。**MFA デバイスの登録が済んでいるのに期限内なら注意にする**（IAM ユーザーには MFA デバイスを複数登録できるため、期限まではアクセスキーだけで別のデバイスを追加できる）。表示された `aws iam delete-user-policy` で外す
- 登録用ポリシーを読めないとき、期限の条件を読み取れないとき（無期限のおそれ）も注意にする
- 終了コードは 0（MFA なしは拒否・MFA ありは許可・注意なし）か 1（それ以外）
- **確かめないもの**: `iam:PutUserPolicy` で自分のポリシーを書き換える、`sts:AssumeRole` で MFA の無いロールに移る、といった IAM 全般の権限昇格

出力例（KMS の許可に MFA の条件を付けた後）:

```
鍵: arn:aws:kms:ap-northeast-1:123456789012:key/...
                    長期キー　　  ＭＦＡなし　  ＭＦＡあり（1時間以内）
  kms:Sign          拒否（暗黙）  拒否（暗黙）  許可
  kms:GetPublicKey  拒否（暗黙）  拒否（暗黙）  許可
  kms:CreateGrant   拒否（暗黙）  拒否（暗黙）  拒否（暗黙）
  kms:PutKeyPolicy  拒否（暗黙）  拒否（暗黙）  拒否（暗黙）
  ✓ IAM: MFA なしは拒否、MFA ありは許可
```

### `onboard`: 署名者を発行する

| オプション | 内容 |
|---|---|
| `--user` | 署名者の IAM ユーザー名（必須） |
| `--key-address`・`--key-alias`・`--key-arn` | 署名に使ってよい鍵（どれか1つ以上。複数指定できる。「使う流れ」の表） |
| `--secret-file` | 新しいアクセスキーのシークレットを書き出すファイル（アクセスキーを作るときは必須。下の「シークレットの書き出し」） |
| `--registration-hours` | 署名者が MFA を登録できる期限。今から何時間か（既定 1、最長 168 = 7日）。他社にテスト用のアクセスキーを渡すときなど、すぐ登録できない場合に延ばす。決め方は「使う流れ」の A |
| `--path` | 新しく作る IAM ユーザーのパス（例: `/sales/`） |
| `--dry-run` | 作るもの・変えるものを表示するだけ |
| `--yes` | 確認のプロンプトを省く |

```bash
# 先に作るものを確かめる
python3 nsuite_kms_signer.py onboard --user <ユーザー名> --key-address <鍵のアドレス 0x…> --secret-file ~/nsuite-<ユーザー名>-access-key.txt --dry-run
# 実行する（確認のプロンプトが出る。省略するなら --yes）
python3 nsuite_kms_signer.py onboard --user <ユーザー名> --key-address <鍵のアドレス 0x…> --secret-file ~/nsuite-<ユーザー名>-access-key.txt --registration-hours 1
# 他社に渡して7日以内に登録してもらう場合
python3 nsuite_kms_signer.py onboard --user <ユーザー名> --key-address <鍵のアドレス 0x…> --secret-file ~/nsuite-<ユーザー名>-access-key.txt --registration-hours 168
# 本人に渡したら消す（CloudShell のホームは、消すまで残り続ける）
rm ~/nsuite-<ユーザー名>-access-key.txt
```

次の4つを、無いものだけ作る。

| 作るもの | 内容 |
|---|---|
| IAM ユーザー | `--path /部署/` でパス付きにできる |
| インラインポリシー `NsuiteKmsSign` | `kms:ListKeys`・`kms:ListAliases`・`kms:DescribeKey`・`kms:GetPublicKey`・`kms:ListKeyPolicies`・`kms:Sign` を、MFA の条件（`aws:MultiFactorAuthPresent=true`、`aws:MultiFactorAuthAge<=3600`）付きで許可する。既にある鍵の許可は消さずに、指定した鍵を足す（鍵を外すのは手で行う） |
| インラインポリシー `NsuiteMfaRegistration` | MFA 登録用。期限は今から `--registration-hours` 時間後（UTC に換算して書く）。パス付きのユーザーにも一致するように、ユーザーの ARN をそのまま書く。MFA デバイスが既にあるユーザーには付けない |
| アクセスキー | ユーザーにアクセスキーが1本も無いときだけ作る。シークレットは画面に出さず、`--secret-file` のファイルにだけ書き出す（下の「シークレットの書き出し」）。既にあるアクセスキーのシークレットは AWS から取り出せないので、本人に渡したものが分からなければ `aws iam delete-access-key` で削除してから実行し直す |

`kms:ListKeyPolicies` は N Suite のモバイルアプリが「アドレスを取得」で呼ぶ（無いとアドレスを取得できない）。`kms-signer-v3.0.0` までの版で `onboard` した署名者は、この版で同じ鍵を指定して `onboard` を実行し直すと、`NsuiteKmsSign` に足される。Terraform のモジュールで作った署名者は、`ref` をこの版に上げて `apply` する。

最後に、署名者に渡す内容（アクセスキー ID とシークレットの書き出し先、MFA の登録期限、N Suite のウォレットでの登録手順、別の PC で使う手順）を表示する。**アクセスキーはメールやチャットに貼らず、別の経路で渡す。**

#### シークレットの書き出し

新しいアクセスキーを作るときは、`--secret-file <書き出し先>` が必須（無ければ何も変えずに止まり、`--dry-run` では `!` で知らせて終了コード 1）。画面に出さないのは、端末の出力が画面共有・ログ・AI のエージェント（Claude Code など）の会話の履歴に残るため。

- ファイルは新しく作る（パーミッション 600）。既にあるファイルやシンボリックリンクは上書きせずに止まる
- ファイルは、アクセスキーを作る前に空のまま確保する。キーを作れなかったら消す。キーを作った後で書けなかったときは、シークレットを出さずに止め、キーを削除して実行し直すコマンドを表示する
- アクセスキーを作らないとき（既にある）は、`--secret-file` は要らず、ファイルも作らない（付けていれば「使いませんでした」と出す）
- ファイルを `cat` などで画面に出さない。CloudShell なら「アクション」→「ファイルのダウンロード」で取り出し、パスワード管理ツールに取り込んでから消す
- AI のエージェントに `onboard` を実行させても、シークレットは会話に入らない。ただしエージェントはシェルでファイルを読めるので、書き出したファイルを読ませない手立て（サンドボックスで読める範囲を絞るなど）が無ければ、本実行（`--dry-run` を外したもの）は管理者が自分の端末で流す。Claude Code の `permissions.deny` の `Read(...)` は Read ツールしか止めず、`cat` などは止めない

`onboard` は許可を足すだけなので、**既に MFA なしで署名できる署名者に流しても、署名に MFA は必須にならない**。確認のプロンプトの前に、MFA なしの経路（IAM のポリシー・キーポリシー・グラント）を調べ、残っていれば `!` で示して `require-mfa` のコマンドを表示し、終了コード 1 で終わる（発行は止めない。`--dry-run` でも出る）。調べる権限（`iam:SimulatePrincipalPolicy`・`kms:GetKeyPolicy`・`kms:ListGrants`）が無いときも、発行は続けて「確かめきれませんでした」と出し、終了コード 1 にする。

[Terraform のモジュール](terraform/README.md)で作った署名者（タグ `ManagedBy = nsuite-kms-signer-terraform`）で `NsuiteKmsSign` を変える計画になったとき（別の鍵を足すなど）は、何も変えずに止めて終了コード 1 で終わる（`--dry-run` でも出る）。変えても次の `terraform apply` で戻されるため。鍵は Terraform の `key_arns` に足し、同じ鍵で実行し直すと、登録用ポリシーとアクセスキーだけを発行する。鍵が同じでも、モジュールの版（`ref`）とこのツールの版が違って文面が食い違うときは止まるので、`ref` をそろえて `apply` する。

### `allow-mfa-registration`: MFA の登録を許可する

```bash
python3 nsuite_kms_signer.py allow-mfa-registration --user <ユーザー名> --hours 1
```

署名者が N Suite のウォレットの QR コードで MFA を登録できるように、登録用ポリシー `NsuiteMfaRegistration` を、今から `--hours` 時間後（既定 1、最長 168 = 7日）を期限にして付ける（既にあれば期限を書き換える）。既に使っている署名者を切り替えるとき（「使う流れ」の B）と、`onboard` の登録期限に間に合わなかったときに使う。ユーザーに MFA デバイスが既にある場合は、QR コードでは登録できないので付けない（IAM コンソールで登録し、N Suite のウォレットでは「ARN を入力」で設定する）。

### `require-mfa`: 既に使っている署名者を MFA 必須に切り替える

```bash
# 先に、いまと適用後の判定を確かめる
python3 nsuite_kms_signer.py require-mfa --user <ユーザー名> --key-address <鍵のアドレス 0x…> --dry-run
# 実行する（確認のプロンプトが出る。省略するなら --yes）
python3 nsuite_kms_signer.py require-mfa --user <ユーザー名> --key-address <鍵のアドレス 0x…>
```

署名者に、インラインポリシー `NsuiteRequireMfa` を付ける。MFA が無いとき（長期キー・MFA なしのセッション）と、MFA から1時間を超えたときに、**すべての鍵**の `kms:Sign`・`kms:CreateGrant`・`kms:PutKeyPolicy` を拒否する。文面は固定で、手作業で切り替えるときに IAM コンソールで貼る JSON と同じ（テストで一致を確かめている）。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NsuiteDenyWithoutMfa",
      "Effect": "Deny",
      "Action": ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"],
      "Resource": "*",
      "Condition": { "BoolIfExists": { "aws:MultiFactorAuthPresent": "false" } }
    },
    {
      "Sid": "NsuiteDenyOldMfa",
      "Effect": "Deny",
      "Action": ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"],
      "Resource": "*",
      "Condition": { "NumericGreaterThan": { "aws:MultiFactorAuthAge": "3600" } }
    }
  ]
}
```

- 既存の許可は書き換えない。明示的な拒否は、許可がどこにあっても優先されるため、許可を探して直さずに済む
- 拒否側は `BoolIfExists` にする（長期のアクセスキーには MFA のキー自体が無いので、`Bool` では拒否できない）
- `kms:GetPublicKey` は拒否しない（公開鍵は秘密ではない。MFA を設定していない N Suite のウォレットでもアドレスの取得は続けられる）
- **拒否はすべての鍵に掛かる**（ほかのアカウントの鍵も含む）。鍵で絞ると、指定していない鍵が MFA なしで使えるまま残り、N Suite のウォレットは「MFA なしで署名できます」と警告し続ける。そのため、同じ IAM ユーザーで次も MFA なしではできなくなる
  - N Suite のウォレット以外の KMS 署名（N Suite モバイルアプリを含む）。先に IAM ユーザーを分ける
  - KMS のグラント作成・キーポリシー変更（暗号化した EBS ボリュームの作成など、AWS のサービスが本人に代わって `CreateGrant` を呼ぶ操作を含む）
- 指定した鍵はポリシーの中身には使わない。いまと適用後の判定を表示する鍵と、「適用すると MFA ありでも署名できなくなる」ときに止める確認の対象を指定する
- **6桁のコードを出せる MFA デバイス（仮想 MFA など）が1台も無ければ、何も変えずに止める**（`allow-mfa-registration` を案内する）。FIDO セキュリティキーは N Suite のウォレットの MFA に使えないので数えない
- 適用する前に、いまと適用後の判定を並べて表示する。適用後の判定は、付けるポリシーをポリシーシミュレーターに追加で渡して求める（IAM の反映を待たない。`--dry-run` でも出る）
- 適用後に MFA ありでも署名できない鍵があれば、何も変えずに止める（拒否を足すだけなので、誰も署名できなくなる）。`onboard` で MFA 条件付きの許可を付けるよう案内する。MFA ありの許可がキーポリシーやグラントにしか無い署名者には適用する
- 登録用ポリシー `NsuiteMfaRegistration`・`NWalletMfaRegistration` が残っていれば外す（MFA デバイスの登録は済んでいて、残すと期限まではアクセスキーだけで別のデバイスを追加できる）
- 既に `NsuiteRequireMfa` があれば、同じ文面なら「変更なし」、違えば上の文面で更新する
- 確認のプロンプトで、署名者のすべての環境の N Suite のウォレットで「MFA 設定済み」になっているかと、拒否がすべての鍵に掛かることを念押しする（ウォレットの設定は AWS からは見えない）
- 終了コードは 0（適用後に MFA なしの経路が残らず、MFA ありで署名できる）か 1（それ以外・中止した）
- 元に戻すときは、表示される `aws iam delete-user-policy --user-name <ユーザー名> --policy-name NsuiteRequireMfa` で外す
- [Terraform のモジュール](terraform/README.md)で作った署名者（タグ `ManagedBy = nsuite-kms-signer-terraform`）で `NsuiteRequireMfa` を付ける・更新する計画になったときは、判定の表示までは行い、何も変えずに止めて終了コード 1 で終わる。Terraform の `require_mfa = true` で `apply` してから実行し直すと、登録用ポリシーを外し、判定を確かめる。拒否が付いていても文面がこのツールの版と違うときは止まるので、モジュールの `ref` をそろえて `apply` する
- IAM ユーザーのインラインポリシーは合計 2,048 文字（空白を除く）まで。`NsuiteRequireMfa` は約410文字。超えたときは上限と、いまのインラインポリシーを確かめるコマンドを表示する

出力例（`--dry-run`）:

```
鍵: arn:aws:kms:ap-northeast-1:123456789012:key/...
                    　　　  長期キー　　  ＭＦＡなし　  ＭＦＡあり（1時間以内）
  kms:Sign          いま　  許可　　　　  許可　　　　  許可
                    適用後  拒否（明示）  拒否（明示）  許可
  ...

実行内容:（--dry-run のため変更しません）
  + NsuiteMfaRegistration（MFA 登録用）を外す（...）
  + NsuiteRequireMfa（MFA が無い・1時間を超えた署名を、すべての鍵で拒否）を付ける
```

## 実行に必要な権限

鍵を `--key-address` で指定するときは `kms:ListAliases`、`--key-alias` で指定するときは `kms:DescribeKey` も要る。鍵を一覧から選ぶときは `kms:ListAliases`・`kms:DescribeKey`、タグを出すのに `kms:ListResourceTags`（無ければタグは出さずに選べる）も要る。

| コマンド | 権限 |
|---|---|
| `check` | `iam:GetUser`、`iam:ListMFADevices`、`iam:GetUserPolicy`、`iam:SimulatePrincipalPolicy`、`kms:GetKeyPolicy`、`kms:ListGrants` |
| `onboard` | `kms:DescribeKey`、`iam:GetUser`、`iam:CreateUser`、`iam:GetUserPolicy`、`iam:PutUserPolicy`、`iam:ListMFADevices`、`iam:ListAccessKeys`、`iam:CreateAccessKey`。MFA なしの経路を調べるのに `iam:SimulatePrincipalPolicy`、`kms:GetKeyPolicy`、`kms:ListGrants`（無くても発行はできる） |
| `allow-mfa-registration` | `iam:GetUser`、`iam:ListMFADevices`、`iam:PutUserPolicy` |
| `require-mfa` | `kms:DescribeKey`、`iam:GetUser`、`iam:ListMFADevices`、`iam:GetUserPolicy`、`iam:PutUserPolicy`、`iam:DeleteUserPolicy`、`iam:SimulatePrincipalPolicy`、`kms:GetKeyPolicy`、`kms:ListGrants` |

## 開発

```bash
python3 -m unittest discover -s kms-signer
```

AWS には接続しない。

- `test_nsuite_kms_signer.py`: aws CLI の呼び出しを差し替えて、ツールの判定と表示を確かめる
- `test_cli_contract.py`: 上のテストでツールが送った引数を、本物の aws CLI に通してパラメータ名と型を確かめる。aws CLI は接続の前に引数を検証するので、接続できない宛先に向けて呼ぶ。aws CLI が無ければ skip する（CI では `KMS_SIGNER_REQUIRE_AWS_CLI=1` を付けて失敗にする）
- `test_terraform_contract.py`: [Terraform のモジュール](terraform/README.md)が書くポリシーの文面が、このツールと同じかを確かめる。terraform が無ければ skip する（CI では `KMS_SIGNER_REQUIRE_TERRAFORM=1` を付けて失敗にする）

CI は CloudShell と同じ Python 3.9 と 3.13 で実行し、分岐のカバレッジが 90% を下回ったら失敗にする。

### 検証用の AWS アカウントで一通り確かめる（手元で実行）

```bash
# 既存の鍵を使う（推奨。鍵は消さない）
python3 kms-signer/e2e_kms_signer.py --profile <検証用アカウントの profile> --account-id <12桁> --key-arn <secp256k1 の署名用の鍵の ARN>
# 鍵を作って使う（終わったら7日後の削除を予約する）
python3 kms-signer/e2e_kms_signer.py --profile <検証用アカウントの profile> --account-id <12桁> --region ap-northeast-1
```

- 検証用アカウントの管理者権限で実行する。profile の接続先が `--account-id` と違えば中止する。**本番や顧客のアカウントでは実行しない**
- IAM ユーザーを10人作り、MFA なしの経路が残る設定（MFA 条件なし、`BoolIfExists`、キーポリシーでの直接許可、グラント、別名の条件）と `onboard` で発行した署名者について、`check` の判定と実際の `kms:Sign` の結果を照合する。MFA ありの署名は、仮想 MFA デバイスの種からコードを計算して行う
- `require-mfa` は、MFA 条件なしの IAM の許可・キーポリシーでの直接許可・グラントの3つの署名者に流し、MFA なしでは署名できず MFA ありでは署名できることと、`check` が OK になることを確かめる。MFA デバイスの無い署名者では止まることも確かめる。MFA なしで署名できる署名者に `onboard` を流すと注意が出ることも確かめる
- 既存の鍵を渡すと、テストの間だけ、その鍵に別名・グラントを足し、キーポリシーに1文足す。終わったら外す（テスト中に他でキーポリシーが変わっていたら、その変更は残して足した文だけ外す）。鍵のキーポリシーにもともと MFA なしの経路があると、`onboard` のシナリオは想定と違う結果になる
- 所要時間は15〜25分（IAM とグラントの反映を待つため）。終わったら作ったものを消す。削除を予約する鍵は、その実行がタグを付けて作ったものだけ。`--key-arn` で渡した鍵は、過去にこのスクリプトが作った鍵でも消さない
- 後片付けは1つ失敗しても残りを続け、消せなかったものを最後に一覧で出して終了コード 2 で終わる
- 途中で止まって残ったものは `--cleanup` を付けて実行すると消える。`--run-id <14桁>` で1回分に絞れる（`--keep` のときに表示される。省略すると、他の人が `--keep` で残している分も含めてすべて消す）。テスト用のグラントとキーポリシーの文は、別名が残っていればその鍵から外す。別名が消えていて既存の鍵を渡していたときは `--key-arn` も付ける

### リリース

1. `nsuite_kms_signer.py` の `VERSION` を上げる PR をマージする（公開済みの版は出し直せないので、ツールを変えたら必ず上げる）
2. GitHub の Actions で、ワークフロー「リリース」（`.github/workflows/kms-signer-release.yml`）を「Run workflow」から、ブランチ `main` を選んで実行する
3. ワークフローがテストを通し、同じ版のタグがまだ無いことを確かめてから、`VERSION` からタグ `kms-signer-v<VERSION>` を付けて Release を作り、`nsuite_kms_signer.py` を添付する。最後に、添付したファイルを取得し直して SHA-256 が `main` のファイルと一致することを確かめる

タグは [Terraform のモジュール](terraform/README.md)の参照（`?ref=kms-signer-v<版>`）にも使われるので、モジュールを変えたときも `VERSION` を上げてリリースする。

タグは手で付けない（付けてもワークフローは動かない。付けた後に実行すると「既にある」で止まる）。リポジトリが非公開の間は、Release の添付ファイルもリポジトリに入れる人しか取得できない
