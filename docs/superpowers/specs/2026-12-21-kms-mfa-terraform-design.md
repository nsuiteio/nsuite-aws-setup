# kms-mfa の Terraform モジュール 設計

社内の検討用。公開前に #15 と同じく外す。

## 目的

署名者の発行を Terraform で管理しているお客さんが、「誰に・どの鍵の署名を許し、MFA 必須にしたか」を、エクセルの台帳ではなく git に残せるようにする。要望を受けたわけではなく、Terraform を使っているお客さんが実際にいることからの想定。

## ゴール・非ゴール・失敗とみなすこと

- ゴール
  - 署名者の一覧（IAM ユーザー・使ってよい鍵・MFA 必須か）を `.tf` に書くと、IAM ユーザーと `NsuiteKmsSign`・`NsuiteRequireMfa` ができる
  - ポリシーの文面が Python 版（`build_kms_policy`・`build_require_mfa_policy`）と一致し、それをテストで確かめる
  - 使うかどうかはお客さんが選べる。CloudShell や手作業の手順はそのまま残る
- 非ゴール
  - アクセスキーの発行、MFA 登録用ポリシー（期限付き）、`check` の点検は Terraform に入れない（Python 版を使う）
  - Terraform Registry への公開
- 失敗とみなすこと
  - アクセスキーのシークレットが tfstate に入る
  - Terraform 管理の署名者に Python 版で鍵を足し、次の `apply` で黙って外される

## 案と選んだもの

| 案 | 内容 | 結論 |
|---|---|---|
| A | 台帳になる部分（ユーザー・`NsuiteKmsSign`・`NsuiteRequireMfa`）だけをモジュールにし、発行は `onboard` に任せる | **採用**。git に残したいのは「誰に・どの鍵」の対応で、秘密は state に入らない |
| B | アクセスキー・登録用ポリシーまで Terraform に入れる | シークレットが state に入る。登録期限が宣言型に合わない |
| C | README に `.tf` の例だけ載せる | 文面の写し間違いが起きやすく、Python 版との一致をテストできない |

## 使い方（お客さん側）

お客さんの Terraform のリポジトリから、タグを指定して git の URL で参照する。コピーはしない（GitHub に出られない場合だけコピーしてよい）。

```hcl
module "nsuite_signers" {
  source = "git::https://github.com/nsuiteio/nsuite-aws-setup.git//kms-mfa/terraform?ref=kms-mfa-v1.1.0"

  signers = {
    "tanaka-signer" = { key_arns = ["arn:aws:kms:ap-northeast-1:123456789012:key/..."] }
    "sato-signer"   = { key_arns = ["..."], path = "/finance/", require_mfa = true }
  }
}
```

タグは Python 版と共用の `kms-mfa-v<版>`。同じ版の Python 版とモジュールは文面が一致する。

| やること | 手順 |
|---|---|
| 署名者を増やす | `signers` に足す → `apply` → `onboard`（アクセスキー・登録用ポリシー。ユーザーと `NsuiteKmsSign` は「変更なし」になる） |
| 鍵を足す・外す | `key_arns` を書き換えて `apply` |
| MFA 必須にする | 「使う流れ」の B の手順4まで済ませ、`require-mfa --dry-run` で判定を確かめ、`require_mfa = true` で `apply` |
| 署名者を外す | `signers` から消して `apply`（`force_destroy` でアクセスキー・MFA デバイス・インラインポリシーごと消える） |
| 既存の署名者を取り込む | `import` ブロック（Terraform 1.5 以上） |

## モジュールの構成

```
kms-mfa/terraform/
├── README.md
├── versions.tf          # Terraform >= 1.3、aws >= 5.44
├── variables.tf         # signers、tags
├── main.tf              # aws_iam_user / aws_iam_user_policy ×2
├── outputs.tf           # ユーザーの ARN、onboard のコマンド
├── modules/policies/    # ポリシーの文面だけを作る（プロバイダー不要）
└── tests/*.tftest.hcl   # mock_provider での検証（CI 用。Terraform >= 1.7）
```

- `aws_iam_user`: `force_destroy = true`、タグ `ManagedBy = nsuite-kms-mfa-terraform`（`var.tags` とマージ）
- `aws_iam_user_policy` `NsuiteKmsSign`: 鍵は `sort(distinct(...))`。Python 版の `onboard` も鍵を並べ替えて書くので、同じ鍵なら「変更なし」になる
- `aws_iam_user_policy` `NsuiteRequireMfa`: `require_mfa = true` の署名者だけ
- 入力の検証: 鍵 ARN の形式（Python 版の `KEY_ARN_PATTERN` と同じ）、鍵が1つ以上、パスが `/` で始まり `/` で終わる
- aws プロバイダーの下限 5.44: `force_destroy` が Terraform 管理外のインラインポリシー（登録用ポリシー）も消すのは v5.44.0 から（v5.43.0 には無いことをソースで確認）。無いと署名者を外すときに `DeleteConflict` で止まる

## Python 版の変更（1.1.0）

- `onboard`: ユーザーにタグ `ManagedBy = nsuite-kms-mfa-terraform` があり、`NsuiteKmsSign` を変える計画になったら、何も変えずに止める（終了コード 1、`--dry-run` でも表示）。`key_arns` を書き換えるよう案内する。`NsuiteKmsSign` が変わらなければ、登録用ポリシーとアクセスキーはそのまま発行する
- `require-mfa`: 同じタグがあり、`NsuiteRequireMfa` を付ける・更新する計画になったら、判定の表示までは行い、何も変えずに止める。`require_mfa = true` を案内し、登録用ポリシーが残っていれば外すコマンドを示す
- タグは既に呼んでいる `iam:GetUser` の応答（`Tags`）から読む。権限は増えない

## テスト

- `test_terraform_contract.py`（Python）: `modules/policies` を一時ディレクトリから呼んで `terraform apply`（リソース無し・ローカル state）し、出力の JSON が `build_kms_policy(sorted(set(keys)))`・`build_require_mfa_policy()` と一致するかを確かめる。terraform が無ければ skip、CI では `KMS_MFA_REQUIRE_TERRAFORM=1` で失敗にする（`test_cli_contract.py` と同じ形）
- `tests/*.tftest.hcl`: mock_provider で、ユーザー・タグ・`force_destroy`・`require_mfa` による出し分け・入力の検証を確かめる
- Python のタグによる停止は `test_nsuite_kms_mfa.py` に足す
- CI: `kms-mfa-test.yml` に Terraform のジョブ（fmt・validate・test・契約テスト）を足す。リリースのワークフローでも契約テストを走らせる

## 作り手に任せること

- README の書き方の細部、出力（`outputs.tf`）の形
- Terraform のバージョン（CI で固定する版）
