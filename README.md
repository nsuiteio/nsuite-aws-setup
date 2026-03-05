# N Wallet AWS Setup

N Wallet Chrome拡張機能のための AWS 環境（Cognito + IAM）をワンクリックでセットアップします。

[日本語](#セットアップ手順) | [English](#setup-instructions)

## このリポジトリと nsuite-kmscli の関係

| ステップ | リポジトリ | 内容 |
|----------|-----------|------|
| **1. インフラ構築** | **nsuite-aws-setup（ここ）** | Cognito User Pool + IAM Role + OIDCプロバイダーを構築 |
| **2. KMSキー管理** | [nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) | secp256k1署名キーの作成・管理・署名 |

---

## セットアップ手順

### Quick Start

[![Launch Stack](https://s3.amazonaws.com/cloudformation-examples/cloudformation-launch-stack.png)](https://ap-northeast-1.console.aws.amazon.com/cloudformation/home?region=ap-northeast-1#/stacks/new?stackName=nwallet-setup&templateURL=https://<PUBLIC-S3-BUCKET>.s3.amazonaws.com/template.yaml)

> **リージョン別リンク**:
> - [東京 (ap-northeast-1)](https://ap-northeast-1.console.aws.amazon.com/cloudformation/home?region=ap-northeast-1#/stacks/new?stackName=nwallet-setup&templateURL=https://<PUBLIC-S3-BUCKET>.s3.amazonaws.com/template.yaml)
> - [バージニア北部 (us-east-1)](https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/new?stackName=nwallet-setup&templateURL=https://<PUBLIC-S3-BUCKET>.s3.amazonaws.com/template.yaml)
> - [オレゴン (us-west-2)](https://us-west-2.console.aws.amazon.com/cloudformation/home?region=us-west-2#/stacks/new?stackName=nwallet-setup&templateURL=https://<PUBLIC-S3-BUCKET>.s3.amazonaws.com/template.yaml)

### 前提条件

- AWSアカウント
- N Wallet Chrome拡張機能がインストール済み
- Chrome拡張機能IDを確認済み（`chrome://extensions` → デベロッパーモード → ID をコピー）

### パラメータ

| パラメータ | 必須 | デフォルト | 説明 |
|-----------|------|----------|------|
| ChromeExtensionId | はい | - | Chrome拡張機能のID（32文字の英小文字 a-p） |
| CognitoDomainPrefix | はい | - | Cognito Hosted UIのドメインプレフィックス（グローバルに一意） |
| RoleName | いいえ | NWalletRole | IAMロール名 |
| IdTokenValidityHours | いいえ | 1 | IDトークン有効期限（1-24時間） |
| RefreshTokenValidityDays | いいえ | 30 | リフレッシュトークン有効期限（1-3650日） |

### デプロイ後の手順

#### Step 1: ウォレット設定値の取得

CloudFormation の「出力」タブから以下の4つの値をコピーします:

| 出力キー | ウォレットの入力フィールド | 例 |
|---------|----------------------|---|
| `IssuerUrl` | Issuer URL | `https://cognito-idp.ap-northeast-1.amazonaws.com/ap-northeast-1_AbCdEf` |
| `ClientId` | Client ID | `1abc2def3ghi4jkl5mno` |
| `AwsAccountId` | AWS Account ID | `123456789012` |
| `RoleName` | IAMロール名 | `NWalletRole` |

#### Step 2: KMS署名キーの作成

[nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) を使用してKMS署名キーを作成します:

```bash
# nsuite-kmscli をインストール後
nsuite-kmscli new
```

#### Step 3: N Wallet に設定値を入力

N Wallet Chrome拡張機能の設定画面に Step 1 の4つの値を入力します。

#### Step 4: Cognitoユーザーの作成

AWSコンソールから、またはスクリプトで作成:

```bash
./scripts/create-user.sh nwallet-setup user@example.com
```

### CLIでのデプロイ

```bash
# 対話式デプロイ
./scripts/deploy.sh

# または直接実行
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name nwallet-setup \
  --parameter-overrides \
    ChromeExtensionId=<YOUR_EXTENSION_ID> \
    CognitoDomainPrefix=<YOUR_DOMAIN_PREFIX> \
  --capabilities CAPABILITY_NAMED_IAM \
  --region ap-northeast-1
```

### 作成されるリソースと料金

| リソース | 月額料金 |
|---------|---------|
| Cognito User Pool | $0（50,000 MAUまで無料） |
| Cognito App Client | $0 |
| IAM OIDCプロバイダー | $0 |
| IAMロール | $0 |
| STS API | $0 |
| **合計** | **$0** |

※ KMS署名キーは nsuite-kmscli で別途作成（1キーあたり $1/月）

### スタック削除

CloudFormation コンソールからスタックを削除するか、CLI で実行:

```bash
aws cloudformation delete-stack --stack-name nwallet-setup --region ap-northeast-1
```

> **注意**: Cognito User Pool は `DeletionPolicy: Retain` が設定されているため、スタック削除後も残ります。完全に削除するにはAWSコンソールから手動で削除してください。

### トラブルシューティング

[トラブルシューティングガイド](docs/troubleshooting.md) を参照してください。

---

## Setup Instructions

### Quick Start

Click the "Launch Stack" button above to deploy the CloudFormation stack to your AWS account.

### Prerequisites

- AWS account
- N Wallet Chrome extension installed
- Chrome extension ID (found at `chrome://extensions` with Developer Mode enabled)

### Post-Deployment Steps

1. Copy the 4 output values from CloudFormation "Outputs" tab (IssuerUrl, ClientId, AwsAccountId, RoleName)
2. Create KMS signing keys using [nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli): `nsuite-kmscli new`
3. Enter the 4 values into N Wallet Chrome extension settings
4. Create a Cognito user: `./scripts/create-user.sh nwallet-setup user@example.com`

### CLI Deployment

```bash
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name nwallet-setup \
  --parameter-overrides \
    ChromeExtensionId=<YOUR_EXTENSION_ID> \
    CognitoDomainPrefix=<YOUR_DOMAIN_PREFIX> \
  --capabilities CAPABILITY_NAMED_IAM \
  --region ap-northeast-1
```

### Resources and Costs

| Resource | Monthly Cost |
|----------|-------------|
| Cognito User Pool | $0 (free up to 50,000 MAU) |
| IAM resources | $0 |
| STS API | $0 |
| **Total** | **$0** |

※ KMS signing keys are created separately via nsuite-kmscli ($1/month per key)

### Stack Deletion

> **Warning**: Cognito User Pool has `DeletionPolicy: Retain` and will persist after stack deletion. Delete manually from the AWS Console if needed.

## License

[MIT](LICENSE)
