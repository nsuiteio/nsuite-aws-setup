terraform {
  # optional() の既定値を使うため 1.3 以上
  required_version = ">= 1.3"

  required_providers {
    aws = {
      source = "hashicorp/aws"

      # 5.44.0 から、force_destroy が Terraform 管理外のインラインポリシー（MFA 登録用ポリシー）も消す。
      # それより前だと、署名者を外すときに DeleteConflict で止まる
      version = ">= 5.44"
    }
  }
}
