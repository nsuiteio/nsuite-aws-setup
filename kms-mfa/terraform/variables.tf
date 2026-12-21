variable "signers" {
  description = <<-EOT
    署名者の一覧。キーは IAM ユーザー名。
    key_arns:    署名に使ってよい KMS 鍵の ARN（1つ以上）
    path:        IAM ユーザーのパス（既定 "/"。例: "/finance/"）
    require_mfa: true にすると NsuiteRequireMfa を付け、MFA なしの署名をすべての鍵で拒否する（既定 false）
  EOT
  type = map(object({
    key_arns    = list(string)
    path        = optional(string, "/")
    require_mfa = optional(bool, false)
  }))

  validation {
    condition     = alltrue([for name in keys(var.signers) : can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", name))])
    error_message = "IAM ユーザー名は英数字と +=,.@_- の 64 文字以内にしてください。"
  }

  validation {
    condition     = alltrue([for s in values(var.signers) : length(s.key_arns) > 0])
    error_message = "key_arns に KMS 鍵の ARN を1つ以上書いてください。"
  }

  validation {
    condition = alltrue(flatten([
      for s in values(var.signers) : [
        for arn in s.key_arns : can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", arn))
      ]
    ]))
    error_message = "key_arns には KMS 鍵の ARN（arn:aws:kms:<リージョン>:<アカウント>:key/<鍵 ID>）を書いてください。エイリアスは使えません。"
  }

  validation {
    condition     = alltrue([for s in values(var.signers) : can(regex("^/([!-~]+/)?$", s.path))])
    error_message = "path は \"/\" で始まり \"/\" で終わるようにしてください（例: \"/finance/\"）。"
  }
}

variable "tags" {
  description = "IAM ユーザーに付けるタグ。ManagedBy はモジュールが上書きする"
  type        = map(string)
  default     = {}
}
