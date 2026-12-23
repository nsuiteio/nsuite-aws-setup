# 署名者に付けるインラインポリシーの文面だけを作る（プロバイダーを使わない）。
# 文面は nsuite_kms_signer.py の build_kms_policy・build_require_mfa_policy と同じにする
# （test_terraform_contract.py で一致を確かめている。変えるときは両方を変える）。

locals {
  # N Suite のウォレットは一時認証情報を1時間で取得するため、3600 より短いと署名が途中で拒否される
  mfa_max_age_seconds = "3600"

  # 許可側は Bool にする（BoolIfExists は、MFA のキーが無い長期のアクセスキーを素通りさせる）
  mfa_condition = {
    Bool                  = { "aws:MultiFactorAuthPresent" = "true" }
    NumericLessThanEquals = { "aws:MultiFactorAuthAge" = local.mfa_max_age_seconds }
  }

  # Python 版の onboard は鍵を並べ替えて書くので、同じ鍵なら「変更なし」になるよう順番をそろえる
  key_arns = sort(distinct(var.key_arns))

  kms_sign_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "NsuiteListKeysAndAliases"
        Effect    = "Allow"
        Action    = ["kms:ListAliases", "kms:ListKeys"]
        Resource  = "*"
        Condition = local.mfa_condition
      },
      {
        Sid       = "NsuiteUseKeys"
        Effect    = "Allow"
        Action    = ["kms:DescribeKey", "kms:GetPublicKey", "kms:ListKeyPolicies", "kms:Sign"]
        Resource  = local.key_arns
        Condition = local.mfa_condition
      },
    ]
  }

  # MFA が無い・MFA から1時間を超えたときに、すべての鍵で署名とその迂回（グラント作成・キーポリシー変更）を拒否する。
  # 長期キーには MFA のキー自体が無いので、拒否側は BoolIfExists にする
  bypass_actions = ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"]
  require_mfa_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "NsuiteDenyWithoutMfa"
        Effect    = "Deny"
        Action    = local.bypass_actions
        Resource  = "*"
        Condition = { BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" } }
      },
      {
        Sid       = "NsuiteDenyOldMfa"
        Effect    = "Deny"
        Action    = local.bypass_actions
        Resource  = "*"
        Condition = { NumericGreaterThan = { "aws:MultiFactorAuthAge" = local.mfa_max_age_seconds } }
      },
    ]
  }
}
