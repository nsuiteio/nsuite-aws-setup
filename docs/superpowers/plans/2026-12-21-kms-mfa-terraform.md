# kms-mfa Terraform モジュール Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 署名者の IAM ユーザーと `NsuiteKmsSign`・`NsuiteRequireMfa` を宣言する Terraform モジュールを足し、Python 版が Terraform 管理の署名者を書き換えないようにする。

**Architecture:** ポリシーの文面はプロバイダー不要のサブモジュール `modules/policies` に置き、Python 版との一致を契約テストで確かめる。本体モジュールは `for_each` で署名者ごとに IAM ユーザーとインラインポリシーを作る。Python 版は `iam get-user` の `Tags` を見て止める。

**Tech Stack:** Terraform >= 1.3（テストは >= 1.7）、hashicorp/aws >= 5.44、Python 3.9 標準ライブラリ、unittest

**Spec:** `docs/superpowers/specs/2026-12-21-kms-mfa-terraform-design.md`

## Global Constraints

- タグ: `ManagedBy = nsuite-kms-mfa-terraform`
- ポリシー名: `NsuiteKmsSign`・`NsuiteRequireMfa`（Python 版の定数と同じ）
- aws プロバイダー `>= 5.44`、Terraform `>= 1.3`
- `VERSION` を `1.1.0` に上げる。参照のタグは `kms-mfa-v1.1.0`
- 文章・コメントは日本語。CI の action は SHA で固定（setup-terraform v4.0.1 = `dfe3c3f87815947d99a8997f908cb6525fc44e9e`）。CI の Terraform は 1.17.3

## Review Focus

- 同じ鍵を順番違い・重複で書いても、`onboard` が「変更なし」になる → 契約テストで鍵を逆順・重複で渡す
- 鍵が1つだけのとき `Resource` が配列のまま（Python 版も配列）→ 契約テストで1鍵のケース
- `onboard` で Terraform 管理の署名者に同じ鍵だけ渡す → 止めずに発行を続ける（Task 3 のテスト）
- タグはあるが値が違う（`ManagedBy = something-else`）→ 止めない（Task 3 のテスト）
- `require-mfa` で文面が既に同じ（Terraform で付け済み）→ 止めず「変更なし」（Task 3 のテスト）

---

### Task 1: ポリシーのサブモジュールと契約テスト

**Files:**
- Create: `kms-mfa/terraform/modules/policies/{main.tf,variables.tf,outputs.tf,versions.tf}`
- Create: `kms-mfa/test_terraform_contract.py`

**Interfaces:**
- Produces: 変数 `key_arns: list(string)`、出力 `kms_sign_policy`（JSON 文字列）、`require_mfa_policy`（JSON 文字列）

- [ ] テスト: `TerraformContractTest` — 一時ディレクトリに `module "p" { source = "<abs>/modules/policies"; key_arns = [...] }` と出力を書いて `terraform init` → `apply -auto-approve` → `output -json`。ケースは鍵1つ・逆順＋重複の2鍵。`json.loads(out['kms']) == build_kms_policy(sorted(set(keys)))`、`json.loads(out['require']) == build_require_mfa_policy()`。terraform が無ければ skip、`KMS_MFA_REQUIRE_TERRAFORM=1` なら fail
- [ ] 実装: locals で文面を組み、`jsonencode` で出力。鍵は `sort(distinct(var.key_arns))`
- [ ] 実行: `KMS_MFA_REQUIRE_TERRAFORM=1 python3 -m unittest kms-mfa/test_terraform_contract.py` が PASS
- [ ] Commit

### Task 2: 本体モジュールと tftest

**Files:**
- Create: `kms-mfa/terraform/{versions.tf,variables.tf,main.tf,outputs.tf}`、`kms-mfa/terraform/tests/signers.tftest.hcl`

**Interfaces:**
- Consumes: Task 1 の `modules/policies`
- Produces: 変数 `signers: map(object({ key_arns = list(string), path = optional(string, "/"), require_mfa = optional(bool, false) }))`、`tags: map(string)`。出力 `user_arns`（map）、`onboard_commands`（map、`python3 nsuite_kms_mfa.py onboard --user <名> --key-arn ... --dry-run`）

- [ ] テスト（mock_provider "aws"、`command = plan`）: ユーザーに `force_destroy = true` とタグ `ManagedBy`、`NsuiteKmsSign` の名前、`require_mfa = true` の署名者だけ `NsuiteRequireMfa`、鍵の ARN の形式違い・鍵0個・パスの形式違いで `expect_failures = [var.signers]`
- [ ] 実装: 設計書の「モジュールの構成」のとおり
- [ ] 実行: `terraform -chdir=kms-mfa/terraform init -backend=false && terraform -chdir=kms-mfa/terraform test` が PASS、`terraform fmt -check -recursive kms-mfa/terraform`
- [ ] Commit

### Task 3: Python 版のタグによる停止（1.1.0）

**Files:**
- Modify: `kms-mfa/nsuite_kms_mfa.py`（`plan_kms_policy` が変更の有無を返す、`run_onboard`、`run_require_mfa`、`VERSION`）
- Test: `kms-mfa/test_nsuite_kms_mfa.py`

**Interfaces:**
- Produces: `TERRAFORM_TAG = ('ManagedBy', 'nsuite-kms-mfa-terraform')`、`is_terraform_managed(user: Optional[Dict[str, Any]]) -> bool`

- [ ] テスト: onboard — タグ付きで鍵を足す計画 → 終了コード 1、`put-user-policy`・`create-access-key` を呼ばない、出力に `key_arns`。`--dry-run` でも同じ表示。タグ付きで同じ鍵 → 発行を続ける。値が違うタグ → 止めない。require-mfa — タグ付きで `NsuiteRequireMfa` が無い → 終了コード 1、変更なし、出力に `require_mfa = true`、登録用ポリシーがあれば `delete-user-policy` のコマンドを表示。タグ付きで文面が同じ → 「変わるものはありません」
- [ ] 実装、`VERSION = '1.1.0'`
- [ ] 実行: `python3 -m unittest discover -s kms-mfa` が PASS、coverage 90% 以上
- [ ] Commit

### Task 4: README と CI

**Files:**
- Create: `kms-mfa/terraform/README.md`
- Modify: `kms-mfa/README.md`、`.github/workflows/kms-mfa-test.yml`、`.github/workflows/kms-mfa-release.yml`

- [ ] `kms-mfa/terraform/README.md`: 参照の書き方、運用の表、Python 版との分担、`force_destroy` で消えるもの、`import` の例、必要な版、2通りで管理しないこと
- [ ] `kms-mfa/README.md`: Terraform の節へのリンク、`onboard`・`require-mfa` のタグによる停止
- [ ] CI: Terraform のジョブ（setup-terraform → fmt -check → init → validate → test → 契約テスト `KMS_MFA_REQUIRE_TERRAFORM=1`）。リリースにも setup-terraform と環境変数を足す
- [ ] Commit
