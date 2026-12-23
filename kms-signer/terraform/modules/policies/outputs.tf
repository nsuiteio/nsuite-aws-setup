output "kms_sign_policy" {
  description = "NsuiteKmsSign の文面（JSON）。MFA 条件付きで、指定した鍵の署名を許可する"
  value       = jsonencode(local.kms_sign_policy)
}

output "require_mfa_policy" {
  description = "NsuiteRequireMfa の文面（JSON）。MFA が無い・1時間を超えた署名を、すべての鍵で拒否する"
  value       = jsonencode(local.require_mfa_policy)
}
