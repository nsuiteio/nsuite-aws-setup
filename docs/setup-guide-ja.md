# N Wallet AWS セットアップガイド

## はじめに

このガイドでは、N Wallet Chrome拡張機能を使用するためのAWS環境をセットアップする手順を説明します。

### セットアップの全体像

```
Step 1: このリポジトリの CloudFormation でインフラ構築
        → Cognito User Pool + IAM Role + OIDCプロバイダー

Step 2: nsuite-kmscli で KMS署名キーを作成
        → https://github.com/nsuiteio/nsuite-kmscli

Step 3: N Wallet に設定値を入力して利用開始
```

## 前提条件

- AWSアカウント（[作成方法](https://aws.amazon.com/jp/premiumsupport/knowledge-center/create-and-activate-aws-account/)）
- N Wallet Chrome拡張機能がインストール済み
- Chrome拡張機能IDを確認済み

### Chrome拡張機能IDの確認方法

1. Chromeで `chrome://extensions` を開く
2. 右上の「デベロッパーモード」をオンにする
3. N Wallet拡張機能のIDをコピーする（32文字の英小文字）

## デプロイ方法

### 方法A: Deploy to AWSボタン（推奨）

1. [README](../README.md) の「Deploy to AWS」ボタンをクリック
2. AWSマネジメントコンソールにログイン
3. パラメータを入力（下記参照）
4. 「スタックの作成」をクリック

### 方法B: AWS CLI

```bash
./scripts/deploy.sh
```

対話式でパラメータを入力し、デプロイを実行します。

または直接コマンドを実行:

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

## パラメータの入力

| パラメータ | 必須 | デフォルト | 説明 |
|-----------|------|----------|------|
| ChromeExtensionId | はい | - | Chrome拡張機能のID（32文字の英小文字a-p） |
| CognitoDomainPrefix | はい | - | Cognito Hosted UIのドメインプレフィックス（グローバルに一意） |
| RoleName | いいえ | NWalletRole | IAMロール名 |
| IdTokenValidityHours | いいえ | 1 | IDトークン有効期限（1-24時間） |
| RefreshTokenValidityDays | いいえ | 30 | リフレッシュトークン有効期限（1-3650日） |

### CognitoDomainPrefix の選び方

- グローバルに一意である必要があります
- 例: `yourcompany-nwallet`, `acme-corp-wallet`
- 英小文字、数字、ハイフンのみ使用可能

## デプロイ後の設定

### Step 1: CloudFormation出力値の確認

1. AWSコンソール → CloudFormation → スタック → 「出力」タブ
2. 以下の4つの値をメモ:

| 出力キー | ウォレット入力フィールド |
|---------|----------------------|
| IssuerUrl | Issuer URL |
| ClientId | Client ID |
| AwsAccountId | AWS Account ID |
| RoleName | IAMロール名 |

### Step 2: KMS署名キーの作成

[nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) を使用してKMS署名キーを作成します:

```bash
# nsuite-kmscli のインストール（GitHub Releasesからダウンロード）
# https://github.com/nsuiteio/nsuite-kmscli/releases

# AWS認証情報の設定
export AWS_REGION=ap-northeast-1
export AWS_PROFILE=your-profile

# 新しい署名キーの作成
nsuite-kmscli new

# 作成したキーの確認
nsuite-kmscli list
```

### Step 3: N Wallet への入力

1. N Wallet Chrome拡張機能を開く
2. 設定画面でStep 1の4つの値を入力
3. 保存して認証テスト

### Step 4: Cognitoユーザーの作成

#### AWSコンソールから

1. AWSコンソール → Cognito → User Pools → NWalletUserPool-xxx
2. 「ユーザーを作成」→ メールアドレスとパスワードを入力

#### CLIスクリプトで

```bash
./scripts/create-user.sh nwallet-setup user@example.com
```

## 動作確認

1. N Walletでログインし、Cognito Hosted UIが表示されることを確認
2. 作成したユーザーでログインが成功することを確認
3. KMS署名操作（nsuite-kmscliで作成したキーでの署名）が動作することを確認

## 作成されるリソースと料金

| リソース | 月額料金 |
|---------|---------|
| Cognito User Pool | $0（50,000 MAUまで無料） |
| Cognito App Client | $0 |
| IAM OIDCプロバイダー | $0 |
| IAMロール | $0 |
| STS API | $0 |
| **合計** | **$0** |

※ KMS署名キーは nsuite-kmscli で別途作成します（1キーあたり$1/月）

## スタック削除

```bash
aws cloudformation delete-stack --stack-name nwallet-setup --region ap-northeast-1
```

> **注意**: Cognito User Poolは `DeletionPolicy: Retain` が設定されているため、スタック削除後も残ります。ユーザーデータを完全に削除する場合は、AWSコンソールから手動で削除してください。
