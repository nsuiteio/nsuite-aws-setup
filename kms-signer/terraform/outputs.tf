output "user_arns" {
  description = "署名者の IAM ユーザーの ARN（キーはユーザー名）"
  value       = { for name, user in aws_iam_user.signer : name => user.arn }
}

output "onboard_commands" {
  description = "apply の後に流す、アクセスキーの発行と MFA 登録の許可のコマンド（まず --dry-run で確かめる。シークレットは --secret-file にだけ書き出す）"
  value = {
    for name, s in var.signers : name => join(" ", concat(
      ["python3 nsuite_kms_signer.py onboard --user", name],
      [for arn in sort(distinct(s.key_arns)) : "--key-arn ${arn}"],
      ["--secret-file", "~/nsuite-${name}-access-key.txt", "--dry-run"],
    ))
  }
}
