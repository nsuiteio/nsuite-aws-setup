# N Suite AWS Setup Tools

[日本語](#日本語) | [English](#english)

## 日本語

N Suite の顧客が、自分の AWS アカウントの KMS 鍵で N Suite から署名するための設定を行うツール集です。

| ツール | 内容 |
|---|---|
| [nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) | N Suite で使う AWS KMS の署名鍵（secp256k1）を作成・管理する |
| [kms-mfa](kms-mfa/README.md) | 署名者の IAM ユーザーを、KMS の署名に MFA を必須にした状態で発行する。既に使っている署名者を MFA 必須に切り替える。MFA なしで署名できる経路が残っていないか確かめる |

各ツールは、AWS アカウントの管理者（インフラ担当）が実行することを想定しています。

## English

Tools for N Suite customers to configure their own AWS account so that N Suite can sign with their KMS keys.

| Tool | Description |
|---|---|
| [nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) | Create and manage AWS KMS signing keys (secp256k1) for N Suite |
| [kms-mfa](kms-mfa/README.md) | Issue IAM users whose KMS signing requires MFA, switch existing signers to require MFA, and check that no signing path without MFA remains (Japanese only) |

These tools are intended to be run by the administrator of the AWS account.

## License

[MIT](LICENSE)
