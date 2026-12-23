# N Suite の KMS 署名者（IAM ユーザー）と、その KMS の許可・MFA 必須の拒否を宣言する。
# アクセスキーの発行と MFA 登録の許可はここでは扱わない（シークレットを state に入れないため）。
# apply の後に nsuite_kms_signer.py の onboard で行う。

locals {
  # nsuite_kms_signer.py は、このタグが付いた署名者の NsuiteKmsSign・NsuiteRequireMfa を書き換えずに止める
  # （書き換えると次の apply で戻されるため）。値を変えるときは nsuite_kms_signer.py の TERRAFORM_TAG も変える
  managed_by_tag = { ManagedBy = "nsuite-kms-signer-terraform" }

  require_mfa_signers = { for name, s in var.signers : name => s if s.require_mfa }
}

module "policies" {
  source   = "./modules/policies"
  for_each = var.signers

  key_arns = each.value.key_arns
}

resource "aws_iam_user" "signer" {
  for_each = var.signers

  name = each.key
  path = each.value.path

  # 署名者を外すときは、Terraform の外で作ったアクセスキー・MFA デバイス・MFA 登録用ポリシーごと消す
  # （無いと DeleteConflict で止まる。外す = もう署名させない、なので一緒に消してよい）
  force_destroy = true
  tags          = merge(var.tags, local.managed_by_tag)
}

resource "aws_iam_user_policy" "kms_sign" {
  for_each = var.signers

  name   = "NsuiteKmsSign"
  user   = aws_iam_user.signer[each.key].name
  policy = module.policies[each.key].kms_sign_policy
}

resource "aws_iam_user_policy" "require_mfa" {
  for_each = local.require_mfa_signers

  name   = "NsuiteRequireMfa"
  user   = aws_iam_user.signer[each.key].name
  policy = module.policies[each.key].require_mfa_policy
}
