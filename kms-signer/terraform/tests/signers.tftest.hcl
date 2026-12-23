# AWS に接続せずに、モジュールが作るものを確かめる（mock_provider は Terraform 1.7 以上）。
# ポリシーの文面が Python 版と同じかは、test_terraform_contract.py で確かめる。

mock_provider "aws" {}

variables {
  signers = {
    "tanaka-signer" = {
      key_arns = ["arn:aws:kms:ap-northeast-1:123456789012:key/aaaaaaaa-0000-0000-0000-000000000000"]
    }
    "sato-signer" = {
      key_arns    = ["arn:aws:kms:ap-northeast-1:123456789012:key/bbbbbbbb-0000-0000-0000-000000000000"]
      path        = "/finance/"
      require_mfa = true
    }
  }
  tags = { Team = "infra", ManagedBy = "someone-else" }
}

run "署名者ごとにユーザーとKMSの許可を作る" {
  command = plan

  assert {
    condition     = aws_iam_user.signer["sato-signer"].path == "/finance/" && aws_iam_user.signer["tanaka-signer"].path == "/"
    error_message = "path が既定値 / と指定した値にならない"
  }

  assert {
    condition     = alltrue([for u in aws_iam_user.signer : u.force_destroy])
    error_message = "署名者を外すときに DeleteConflict で止まらないよう、force_destroy を true にする"
  }

  assert {
    # ManagedBy は利用者の tags より優先する（Python 版はこの値で Terraform 管理かを見分ける）
    condition     = aws_iam_user.signer["tanaka-signer"].tags == tomap({ Team = "infra", ManagedBy = "nsuite-kms-signer-terraform" })
    error_message = "タグ ManagedBy = nsuite-kms-signer-terraform が付かない"
  }

  assert {
    condition     = alltrue([for p in aws_iam_user_policy.kms_sign : p.name == "NsuiteKmsSign"]) && length(aws_iam_user_policy.kms_sign) == 2
    error_message = "NsuiteKmsSign がすべての署名者に付かない"
  }

  assert {
    condition     = length(aws_iam_user_policy.require_mfa) == 1 && aws_iam_user_policy.require_mfa["sato-signer"].name == "NsuiteRequireMfa"
    error_message = "NsuiteRequireMfa が require_mfa = true の署名者だけに付かない"
  }

  assert {
    condition     = output.onboard_commands["tanaka-signer"] == "python3 nsuite_kms_signer.py onboard --user tanaka-signer --key-arn arn:aws:kms:ap-northeast-1:123456789012:key/aaaaaaaa-0000-0000-0000-000000000000 --secret-file ~/nsuite-tanaka-signer-access-key.txt --dry-run"
    error_message = "onboard のコマンドが想定と違う"
  }
}

run "鍵が無い署名者は拒否する" {
  command = plan
  variables {
    signers = { "tanaka-signer" = { key_arns = [] } }
  }
  expect_failures = [var.signers]
}

run "エイリアスは鍵のARNとして受け付けない" {
  command = plan
  variables {
    signers = { "tanaka-signer" = { key_arns = ["arn:aws:kms:ap-northeast-1:123456789012:alias/nsuite"] } }
  }
  expect_failures = [var.signers]
}

run "末尾にスラッシュの無いパスは拒否する" {
  command = plan
  variables {
    signers = {
      "tanaka-signer" = {
        key_arns = ["arn:aws:kms:ap-northeast-1:123456789012:key/aaaaaaaa-0000-0000-0000-000000000000"]
        path     = "/finance"
      }
    }
  }
  expect_failures = [var.signers]
}

run "使えない文字を含むユーザー名は拒否する" {
  command = plan
  variables {
    signers = {
      "tanaka signer" = {
        key_arns = ["arn:aws:kms:ap-northeast-1:123456789012:key/aaaaaaaa-0000-0000-0000-000000000000"]
      }
    }
  }
  expect_failures = [var.signers]
}
