# KMS 署名者の Terraform モジュール（任意）

署名者の IAM ユーザーと、その KMS の許可（`NsuiteKmsSign`）・MFA 必須の拒否（`NsuiteRequireMfa`）を Terraform で宣言するモジュール。「誰に・どの鍵の署名を許し、MFA 必須にしたか」を、別の台帳ではなく git で管理できる。

**使うかどうかは任意**。CloudShell や IAM コンソールで設定している場合は、このモジュールは要らない（[kms-signer の README](../README.md) の手順のまま）。

ポリシーの文面は `nsuite_kms_signer.py` と同じ（テストで一致を確かめている）。

## 分担

| 何を | どこで |
|---|---|
| IAM ユーザー、`NsuiteKmsSign`、`NsuiteRequireMfa` | このモジュール |
| アクセスキーの発行、MFA の登録の許可（期限付きの登録用ポリシー）、`check` | `nsuite_kms_signer.py` |

アクセスキーを Terraform で作らないのは、シークレットが tfstate に平文で残るため。登録用ポリシーは期限付きで、宣言して管理するものではないため。

## 使い方

自分の Terraform のコードから、タグを指定して参照する（ファイルのコピーは要らない）。

```hcl
module "nsuite_signers" {
  source = "git::https://github.com/nsuiteio/nsuite-aws-setup.git//kms-signer/terraform?ref=kms-signer-v3.0.1"

  signers = {
    "tanaka-signer" = {
      key_arns = ["arn:aws:kms:ap-northeast-1:123456789012:key/..."]
    }
    "sato-signer" = {
      key_arns    = ["arn:aws:kms:ap-northeast-1:123456789012:key/..."]
      path        = "/finance/"
      require_mfa = true
    }
  }
}
```

| 入力 | 内容 |
|---|---|
| `signers` | キーは IAM ユーザー名。`key_arns`（署名に使ってよい鍵の ARN、1つ以上。エイリアスは不可）、`path`（既定 `/`）、`require_mfa`（既定 `false`） |
| `tags` | IAM ユーザーに付けるタグ（任意） |

| 出力 | 内容 |
|---|---|
| `user_arns` | 署名者の IAM ユーザーの ARN |
| `onboard_commands` | `apply` の後に流す `onboard` のコマンド（`--dry-run` 付き。シークレットの書き出し先は `~/nsuite-<ユーザー名>-access-key.txt`） |

- `ref` は使う版のタグ（`kms-signer-v<版>`）。[Releases](https://github.com/nsuiteio/nsuite-aws-setup/releases) の `nsuite_kms_signer.py` と同じ版を使う
- 必要な版: Terraform 1.3 以上、AWS プロバイダー（`hashicorp/aws`）5.44 以上
- GitHub に出られない環境では、このディレクトリ（`modules/` を含む）をコピーして `source = "./modules/nsuite-signers"` のように参照してもよい

## 運用

| やること | 手順 |
|---|---|
| 署名者を増やす | `signers` に足して `apply` → `onboard_commands` のコマンドで `onboard` を実行する（ユーザーと `NsuiteKmsSign` は「変更なし」になり、登録用ポリシーとアクセスキーだけが作られる。シークレットは `--secret-file` のファイルに書き出されるので、本人に渡したら消す） |
| 鍵を足す・外す | `key_arns` を書き換えて `apply` |
| MFA 必須に切り替える | [「使う流れ」の B](../README.md#b-既に使っている署名者を-mfa-必須に切り替える) の手順4まで済ませる → `require-mfa --dry-run` で判定を確かめる → `require_mfa = true` にして `apply` → `require-mfa` を実行し直す（登録用ポリシーを外し、判定を確かめる） → `check` |
| 署名者を外す | `signers` から消して `apply` |

### 同じ署名者を2通りで管理しない

このモジュールで作った IAM ユーザーには、タグ `ManagedBy = nsuite-kms-signer-terraform` が付く。`nsuite_kms_signer.py` はこのタグを見て、`NsuiteKmsSign`・`NsuiteRequireMfa` を変える操作（`onboard` で別の鍵を足す、`require-mfa` で拒否を付ける）を何も変えずに止める。ここで変えても、次の `apply` で戻されるため。IAM コンソールで直接書き換えた場合も、次の `apply` で戻る。

`ref` の版と `nsuite_kms_signer.py` の版は同じにする。違うと文面が食い違い、`onboard`・`require-mfa` が「文面がこの版と違います」と止まる（`ref` をそろえて `apply` すれば解ける）。

### 署名者を外すと消えるもの

IAM ユーザーは `force_destroy = true` で作る。`signers` から消して `apply` すると、Terraform の外で作った次のものも一緒に消える（無いと `DeleteConflict` で止まる）。

- アクセスキー（`onboard` で発行したもの）
- MFA デバイス（N Suite のウォレットで登録したもの）
- インラインポリシー（MFA 登録用ポリシーを含む）

**`plan` の差分にはユーザーの削除しか出ない**。外す前に、その IAM ユーザーをほかの用途に使っていないかを確かめる。

## 既に使っている署名者を取り込む

Terraform 1.5 以上なら `import` ブロックで取り込める。`signers` に同じ名前・パス・鍵で書いたうえで、次を足して `plan` を確かめてから `apply` する。

```hcl
import {
  to = module.nsuite_signers.aws_iam_user.signer["tanaka-signer"]
  id = "tanaka-signer"
}

import {
  to = module.nsuite_signers.aws_iam_user_policy.kms_sign["tanaka-signer"]
  id = "tanaka-signer:NsuiteKmsSign"
}

# require_mfa = true で、既に require-mfa で付けてある場合
import {
  to = module.nsuite_signers.aws_iam_user_policy.require_mfa["tanaka-signer"]
  id = "tanaka-signer:NsuiteRequireMfa"
}
```

- 取り込んだ直後の `plan` には、タグ `ManagedBy` の追加が出る
- `NsuiteKmsSign` に差分が出たら、`key_arns` がいまの許可と違うか、文面（MFA の条件など）が違う。`apply` すると差分どおりに鍵が足される・外され、文面はこのモジュールのもの（MFA 条件付き）に置き換わる。**MFA の条件が無い許可を置き換えると、その時点で署名に MFA が必須になる**ので、[「使う流れ」の B](../README.md#b-既に使っている署名者を-mfa-必須に切り替える) の手順4まで済ませてから `apply` する
- `force_destroy` は、取り込んだ後に1回 `apply` してから効く
- 手作業の手順で別の名前のポリシーに許可を付けている場合、そのポリシーはこのモジュールの管理外のまま残る

## 開発

```bash
cd kms-signer/terraform
terraform init -backend=false
terraform test      # AWS には接続しない（mock_provider。Terraform 1.7 以上）
```

ポリシーの文面が `nsuite_kms_signer.py` と同じかは、`kms-signer/test_terraform_contract.py` で確かめる（terraform が無ければ skip。CI では `KMS_SIGNER_REQUIRE_TERRAFORM=1` で失敗にする）。
