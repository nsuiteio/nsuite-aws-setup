#!/bin/bash
set -euo pipefail

# Cognitoテストユーザー作成スクリプト
# 使い方: ./scripts/create-user.sh <スタック名> <メールアドレス> [パスワード]

STACK_NAME="${1:-}"
EMAIL="${2:-}"

if [[ -z "$STACK_NAME" || -z "$EMAIL" ]]; then
  echo "使い方: $0 <スタック名> <メールアドレス> [パスワード]"
  echo ""
  echo "例: $0 nwallet-setup user@example.com"
  exit 1
fi

if ! command -v aws &> /dev/null; then
  echo "エラー: AWS CLI がインストールされていません"
  exit 1
fi

# リージョンの取得（スタックのリージョンに合わせる）
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-ap-northeast-1}}"

# CloudFormation出力からUser Pool IDを取得
echo "User Pool ID を取得中..."
USER_POOL_ID=$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --region "$REGION" \
  --query 'Stacks[0].Outputs[?OutputKey==`UserPoolId`].OutputValue' \
  --output text)

if [[ -z "$USER_POOL_ID" || "$USER_POOL_ID" == "None" ]]; then
  echo "エラー: スタック '$STACK_NAME' からUser Pool IDを取得できませんでした"
  echo "スタック名とリージョンを確認してください（AWS_REGION=$REGION）"
  exit 1
fi

echo "User Pool ID: $USER_POOL_ID"
echo ""

# パスワードの取得
PASSWORD="${3:-}"
if [[ -z "$PASSWORD" ]]; then
  echo "パスワード要件: 12文字以上、大文字・小文字・数字・記号を含む"
  while true; do
    read -rsp "パスワード: " PASSWORD
    echo ""
    # パスワードバリデーション
    if [[ ${#PASSWORD} -lt 12 ]]; then
      echo "  エラー: 12文字以上にしてください"
      continue
    fi
    if ! [[ "$PASSWORD" =~ [A-Z] ]]; then
      echo "  エラー: 大文字を含めてください"
      continue
    fi
    if ! [[ "$PASSWORD" =~ [a-z] ]]; then
      echo "  エラー: 小文字を含めてください"
      continue
    fi
    if ! [[ "$PASSWORD" =~ [0-9] ]]; then
      echo "  エラー: 数字を含めてください"
      continue
    fi
    if ! [[ "$PASSWORD" =~ [^a-zA-Z0-9] ]]; then
      echo "  エラー: 記号を含めてください"
      continue
    fi
    read -rsp "パスワード（確認）: " PASSWORD_CONFIRM
    echo ""
    if [[ "$PASSWORD" != "$PASSWORD_CONFIRM" ]]; then
      echo "  エラー: パスワードが一致しません"
      continue
    fi
    break
  done
fi

echo ""
echo "ユーザーを作成中..."

# ユーザー作成（招待メール抑制）
aws cognito-idp admin-create-user \
  --user-pool-id "$USER_POOL_ID" \
  --username "$EMAIL" \
  --user-attributes "Name=email,Value=$EMAIL" "Name=email_verified,Value=true" \
  --message-action SUPPRESS \
  --region "$REGION" \
  --output text > /dev/null

# パスワードを確定（FORCE_CHANGE_PASSWORDをスキップ）
aws cognito-idp admin-set-user-password \
  --user-pool-id "$USER_POOL_ID" \
  --username "$EMAIL" \
  --password "$PASSWORD" \
  --permanent \
  --region "$REGION"

echo ""
echo "ユーザーを作成しました:"
echo "  メールアドレス: $EMAIL"
echo "  User Pool ID:   $USER_POOL_ID"
echo ""
echo "このユーザーで N Wallet にログインできます。"
