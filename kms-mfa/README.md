# KMS MFA 設定ツール（インフラ担当向け）

N Suite の AWS KMS 署名（アクセスキー方式）で、署名に MFA を必須にする設定を、発行・切り替え・確認するためのスクリプト。

N Suite のウォレットは、MFA を設定した鍵ではアクセスキーと認証アプリの6桁のコードで STS `GetSessionToken` を呼び、1時間有効な一時認証情報で KMS に署名する。KMS の許可に MFA の条件を付ければ、**アクセスキーが単体で流出しても署名できなくなる**。ただし条件が1つ抜けているだけで MFA は意味がなくなるため、このツールで設定と確認を行う。

- `nsuite_kms_mfa.py` の1ファイルだけで動く。Python 3.9 以上と AWS CLI v2 だけを使い、インストールは要らない（AWS CloudShell にはどちらも入っている）
- 変更を伴うコマンドは `--dry-run` で、作るもの・変えるものを先に表示できる
- 何度流しても同じ結果になる。既にあるものは作り直さず「変更なし」と表示する

## ダウンロードと検証（AWS CloudShell）

1. AWS コンソールで、IAM を管理できる権限でサインインし、CloudShell を開く
2. [Releases](https://github.com/nsuiteio/nsuite-aws-setup/releases) から使う版（タグ `kms-mfa-v<版>`）を選び、取得する

   ```bash
   TAG=kms-mfa-v1.0.0
   curl -fsSLO "https://github.com/nsuiteio/nsuite-aws-setup/releases/download/$TAG/nsuite_kms_mfa.py"
   ```

3. **実行する前に、ファイルが公開されているものと同じか確かめる**。手元のファイルの値が、下の「公開している SHA-256」の表の値と一致しなければ、実行せずに中止する

   ```bash
   sha256sum nsuite_kms_mfa.py
   ```

   表の値は、Release の添付ファイルとは別にこのリポジトリの `main` に置いている。Release の添付ファイルだけが差し替えられても、この照合で気付ける（GitHub が Release に付ける `digest` は添付ファイルと一緒に変わるので、照合には使わない）

### 公開している SHA-256

| タグ | `nsuite_kms_mfa.py` の SHA-256 |
|---|---|
| `kms-mfa-v1.0.0` | `f334a3d551102770184cec44380ce2ddb2ac3302aac0ff0855d931bf7bcc13cc` |

4. 版を確かめる: `python3 nsuite_kms_mfa.py --version`

インターネットに出られない環境では、取得したファイルを CloudShell の「アクション」→「ファイルのアップロード」で置いてもよい（その場合も手順3で確かめる）。CloudShell 以外で使う場合は、`--profile <プロファイル名>` を付ける（サブコマンドの前に書く）。

## 使う流れ

KMS 鍵は先に [nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) で作っておく。このツールは鍵を作らない。

### A. 新しく署名者を発行する

| # | 担当 | やること |
|---|---|---|
| 1 | 管理者 | `onboard --dry-run` で作るものを確かめ、`onboard` を実行する |
| 2 | 管理者 → 署名者 | 表示されたアクセスキーを、メールやチャット以外の経路で渡す |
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
- 既に使っている署名者は、既存の許可に条件を書き足すより、`require-mfa` で拒否を足すほうが確実（許可がインライン・管理ポリシー・グループ・キーポリシー・グラントのどこにあっても、明示的な拒否が優先される）

## 使い方

### `check`: MFA が効いているか確かめる（読み取り専用）

```bash
python3 nsuite_kms_mfa.py check --user <署名者の IAM ユーザー名> --key-arn <KMS 鍵の ARN>
```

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
- MFA 登録用ポリシーが期限内なら、その期限を表示する。**MFA デバイスの登録が済んでいるのに期限内なら注意にする**（IAM ユーザーには MFA デバイスを複数登録できるため、期限まではアクセスキーだけで別のデバイスを追加できる）。表示された `aws iam delete-user-policy` で外す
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

```bash
# 先に作るものを確かめる
python3 nsuite_kms_mfa.py onboard --user <ユーザー名> --key-arn <KMS 鍵の ARN> --dry-run
# 実行する（確認のプロンプトが出る。省略するなら --yes）
python3 nsuite_kms_mfa.py onboard --user <ユーザー名> --key-arn <KMS 鍵の ARN> --registration-hours 1
```

次の4つを、無いものだけ作る。

| 作るもの | 内容 |
|---|---|
| IAM ユーザー | `--path /部署/` でパス付きにできる |
| インラインポリシー `NsuiteKmsSign` | `kms:ListKeys`・`kms:ListAliases`・`kms:DescribeKey`・`kms:GetPublicKey`・`kms:Sign` を、MFA の条件（`aws:MultiFactorAuthPresent=true`、`aws:MultiFactorAuthAge<=3600`）付きで許可する。既にある鍵の許可は消さずに、指定した鍵を足す（鍵を外すのは手で行う） |
| インラインポリシー `NsuiteMfaRegistration` | MFA 登録用。期限は今から `--registration-hours` 時間後（UTC に換算して書く）。パス付きのユーザーにも一致するように、ユーザーの ARN をそのまま書く。MFA デバイスが既にあるユーザーには付けない |
| アクセスキー | ユーザーにアクセスキーが1本も無いときだけ作る。シークレットは最後に1回だけ表示する。既にあるアクセスキーのシークレットは AWS から取り出せないので、本人に渡したものが分からなければ `aws iam delete-access-key` で削除してから実行し直す |

最後に、署名者に渡す内容（アクセスキー、MFA の登録期限、N Suite のウォレットでの登録手順、別の PC で使う手順）を表示する。**アクセスキーはメールやチャットに貼らず、別の経路で渡す。**

`onboard` は許可を足すだけなので、**既に MFA なしで署名できる署名者に流しても、署名に MFA は必須にならない**。確認のプロンプトの前に、MFA なしの経路（IAM のポリシー・キーポリシー・グラント）を調べ、残っていれば `!` で示して `require-mfa` のコマンドを表示し、終了コード 1 で終わる（発行は止めない。`--dry-run` でも出る）。調べる権限（`iam:SimulatePrincipalPolicy`・`kms:GetKeyPolicy`・`kms:ListGrants`）が無いときも、発行は続けて「確かめきれませんでした」と出し、終了コード 1 にする。

### `allow-mfa-registration`: MFA の登録を許可する

```bash
python3 nsuite_kms_mfa.py allow-mfa-registration --user <ユーザー名> --hours 1
```

署名者が N Suite のウォレットの QR コードで MFA を登録できるように、登録用ポリシー `NsuiteMfaRegistration` を、今から `--hours` 時間後を期限にして付ける（既にあれば期限を書き換える）。既に使っている署名者を切り替えるとき（「使う流れ」の B）と、`onboard` の登録期限に間に合わなかったときに使う。ユーザーに MFA デバイスが既にある場合は、QR コードでは登録できないので付けない（IAM コンソールで登録し、N Suite のウォレットでは「ARN を入力」で設定する）。

### `require-mfa`: 既に使っている署名者を MFA 必須に切り替える

```bash
# 先に、いまと適用後の判定を確かめる
python3 nsuite_kms_mfa.py require-mfa --user <ユーザー名> --key-arn <KMS 鍵の ARN> --dry-run
# 実行する（確認のプロンプトが出る。省略するなら --yes）
python3 nsuite_kms_mfa.py require-mfa --user <ユーザー名> --key-arn <KMS 鍵の ARN>
```

署名者に、インラインポリシー `NsuiteRequireMfa` を付ける。MFA が無いとき（長期キー・MFA なしのセッション）と、MFA から1時間を超えたときに、指定した鍵の `kms:Sign`・`kms:CreateGrant`・`kms:PutKeyPolicy` を拒否する。

```json
{
  "Sid": "NsuiteDenyWithoutMfa",
  "Effect": "Deny",
  "Action": ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"],
  "Resource": ["<指定した鍵の ARN>"],
  "Condition": { "BoolIfExists": { "aws:MultiFactorAuthPresent": "false" } }
}
```

（もう1文は同じ操作を `"NumericGreaterThan": { "aws:MultiFactorAuthAge": "3600" }` で拒否する）

- 既存の許可は書き換えない。明示的な拒否は、許可がどこにあっても優先されるため、許可を探して直さずに済む
- 拒否側は `BoolIfExists` にする（長期のアクセスキーには MFA のキー自体が無いので、`Bool` では拒否できない）
- `kms:GetPublicKey` は拒否しない（公開鍵は秘密ではない。MFA を設定していない N Suite のウォレットでもアドレスの取得は続けられる）
- 拒否するのは指定した鍵だけ。同じユーザーをほかの用途（EBS の暗号化など）に使っていても止めない
- **6桁のコードを出せる MFA デバイス（仮想 MFA など）が1台も無ければ、何も変えずに止める**（`allow-mfa-registration` を案内する）。FIDO セキュリティキーは N Suite のウォレットの MFA に使えないので数えない
- 適用する前に、いまと適用後の判定を並べて表示する。適用後の判定は、付けるポリシーをポリシーシミュレーターに追加で渡して求める（IAM の反映を待たない。`--dry-run` でも出る）
- 適用後に MFA ありでも署名できない鍵があれば、何も変えずに止める（拒否を足すだけなので、誰も署名できなくなる）。`onboard` で MFA 条件付きの許可を付けるよう案内する。MFA ありの許可がキーポリシーやグラントにしか無い署名者には適用する
- 登録用ポリシー `NsuiteMfaRegistration` が残っていれば外す（MFA デバイスの登録は済んでいて、残すと期限まではアクセスキーだけで別のデバイスを追加できる）
- 既に `NsuiteRequireMfa` があれば、指定した鍵を足す（消さない）。同じ内容なら「変更なし」
- 確認のプロンプトで、署名者のすべての環境の N Suite のウォレットで「MFA 設定済み」になっているかを念押しする（AWS からは見えない）
- 終了コードは 0（適用後に MFA なしの経路が残らず、MFA ありで署名できる）か 1（それ以外・中止した）
- 元に戻すときは、表示される `aws iam delete-user-policy --user-name <ユーザー名> --policy-name NsuiteRequireMfa` で外す
- IAM ユーザーのインラインポリシーは合計 2,048 文字（空白を除く）まで。`NsuiteRequireMfa` は鍵1つで約610文字、1つ増えるごとに約170文字増える。超えたときは上限と、いまのインラインポリシーを確かめるコマンドを表示する

出力例（`--dry-run`）:

```
鍵: arn:aws:kms:ap-northeast-1:123456789012:key/...
                    　　　  長期キー　　  ＭＦＡなし　  ＭＦＡあり（1時間以内）
  kms:Sign          いま　  許可　　　　  許可　　　　  許可
                    適用後  拒否（明示）  拒否（明示）  許可
  ...

実行内容:（--dry-run のため変更しません）
  + NsuiteMfaRegistration（MFA 登録用）を外す（...）
  + NsuiteRequireMfa（MFA が無い・1時間を超えた署名を拒否）を付ける
```

## 実行に必要な権限

| コマンド | 権限 |
|---|---|
| `check` | `iam:GetUser`、`iam:ListMFADevices`、`iam:GetUserPolicy`、`iam:SimulatePrincipalPolicy`、`kms:GetKeyPolicy`、`kms:ListGrants` |
| `onboard` | `kms:DescribeKey`、`iam:GetUser`、`iam:CreateUser`、`iam:GetUserPolicy`、`iam:PutUserPolicy`、`iam:ListMFADevices`、`iam:ListAccessKeys`、`iam:CreateAccessKey`。MFA なしの経路を調べるのに `iam:SimulatePrincipalPolicy`、`kms:GetKeyPolicy`、`kms:ListGrants`（無くても発行はできる） |
| `allow-mfa-registration` | `iam:GetUser`、`iam:ListMFADevices`、`iam:PutUserPolicy` |
| `require-mfa` | `kms:DescribeKey`、`iam:GetUser`、`iam:ListMFADevices`、`iam:GetUserPolicy`、`iam:PutUserPolicy`、`iam:DeleteUserPolicy`、`iam:SimulatePrincipalPolicy`、`kms:GetKeyPolicy`、`kms:ListGrants` |

## 開発

```bash
python3 -m unittest discover -s kms-mfa
```

AWS には接続しない。

- `test_nsuite_kms_mfa.py`: aws CLI の呼び出しを差し替えて、ツールの判定と表示を確かめる
- `test_cli_contract.py`: 上のテストでツールが送った引数を、本物の aws CLI に通してパラメータ名と型を確かめる。aws CLI は接続の前に引数を検証するので、接続できない宛先に向けて呼ぶ。aws CLI が無ければ skip する（CI では `KMS_MFA_REQUIRE_AWS_CLI=1` を付けて失敗にする）

CI は CloudShell と同じ Python 3.9 と 3.13 で実行し、分岐のカバレッジが 90% を下回ったら失敗にする。

### 検証用の AWS アカウントで一通り確かめる（手元で実行）

```bash
# 既存の鍵を使う（推奨。鍵は消さない）
python3 kms-mfa/e2e_kms_mfa.py --profile <検証用アカウントの profile> --account-id <12桁> --key-arn <secp256k1 の署名用の鍵の ARN>
# 鍵を作って使う（終わったら7日後の削除を予約する）
python3 kms-mfa/e2e_kms_mfa.py --profile <検証用アカウントの profile> --account-id <12桁> --region ap-northeast-1
```

- 検証用アカウントの管理者権限で実行する。profile の接続先が `--account-id` と違えば中止する。**本番や顧客のアカウントでは実行しない**
- IAM ユーザーを10人作り、MFA なしの経路が残る設定（MFA 条件なし、`BoolIfExists`、キーポリシーでの直接許可、グラント、別名の条件）と `onboard` で発行した署名者について、`check` の判定と実際の `kms:Sign` の結果を照合する。MFA ありの署名は、仮想 MFA デバイスの種からコードを計算して行う
- `require-mfa` は、MFA 条件なしの IAM の許可・キーポリシーでの直接許可・グラントの3つの署名者に流し、MFA なしでは署名できず MFA ありでは署名できることと、`check` が OK になることを確かめる。MFA デバイスの無い署名者では止まることも確かめる。MFA なしで署名できる署名者に `onboard` を流すと注意が出ることも確かめる
- 既存の鍵を渡すと、テストの間だけ、その鍵に別名・グラントを足し、キーポリシーに1文足す。終わったら外す（テスト中に他でキーポリシーが変わっていたら、その変更は残して足した文だけ外す）。鍵のキーポリシーにもともと MFA なしの経路があると、`onboard` のシナリオは想定と違う結果になる
- 所要時間は15〜25分（IAM とグラントの反映を待つため）。終わったら作ったものを消す。削除を予約する鍵は、その実行がタグを付けて作ったものだけ。`--key-arn` で渡した鍵は、過去にこのスクリプトが作った鍵でも消さない
- 後片付けは1つ失敗しても残りを続け、消せなかったものを最後に一覧で出して終了コード 2 で終わる
- 途中で止まって残ったものは `--cleanup` を付けて実行すると消える。`--run-id <14桁>` で1回分に絞れる（`--keep` のときに表示される。省略すると、他の人が `--keep` で残している分も含めてすべて消す）。テスト用のグラントとキーポリシーの文は、別名が残っていればその鍵から外す。別名が消えていて既存の鍵を渡していたときは `--key-arn` も付ける

### リリース

1. `nsuite_kms_mfa.py` の `VERSION` を上げ、README の「公開している SHA-256」の表にその版の行を足す PR をマージする（値は `sha256sum kms-mfa/nsuite_kms_mfa.py`。表と合わなければテストが失敗する。公開済みの版の行は消さない）
2. GitHub の Actions で、ワークフロー「リリース」（`.github/workflows/kms-mfa-release.yml`）を「Run workflow」から実行する。ブランチは `main` のまま、`version` に `VERSION` と同じ値（例: `1.0.0`）を入れ、確認のチェックを付ける
3. ワークフローがテストを通し、入力と `VERSION` が一致すること・同じ版のタグがまだ無いことを確かめてから、タグ `kms-mfa-v<VERSION>` を付けて Release を作り、`nsuite_kms_mfa.py` を添付する。最後に、添付したファイルを取得し直して SHA-256 が `main` のファイルと一致することを確かめる

タグは手で付けない（付けてもワークフローは動かない。付けた後に実行すると「既にある」で止まる）。リポジトリが非公開の間は、Release の添付ファイルもリポジトリに入れる人しか取得できない
