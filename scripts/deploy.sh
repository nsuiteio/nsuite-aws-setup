#!/bin/bash
set -euo pipefail

# N Wallet AWS セットアップ - 対話式CLIデプロイスクリプト
# 使い方: ./scripts/deploy.sh

TEMPLATE_FILE="template.yaml"
DEFAULT_STACK_NAME="nwallet-setup"
DEFAULT_REGION="ap-northeast-1"
DEFAULT_ROLE_NAME="NWalletRole"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

if [[ ! -f "$PROJECT_ROOT/$TEMPLATE_FILE" ]]; then
  echo "エラー: $TEMPLATE_FILE が見つかりません"
  exit 1
fi

if ! command -v aws &> /dev/null; then
  echo "エラー: AWS CLI がインストールされていません"
  echo "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
  exit 1
fi

echo "========================================="
echo " N Wallet AWS セットアップ"
echo "========================================="
echo ""

# Chrome拡張機能ID
while true; do
  read -rp "Chrome拡張機能ID (32文字): " EXTENSION_ID
  if [[ "$EXTENSION_ID" =~ ^[a-p]{32}$ ]]; then
    break
  fi
  echo "  エラー: 32文字の英小文字(a-p)で入力してください"
done

# Cognitoドメインプレフィックス
while true; do
  read -rp "Cognitoドメインプレフィックス (例: my-company-nwallet): " DOMAIN_PREFIX
  if [[ "$DOMAIN_PREFIX" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; then
    break
  fi
  echo "  エラー: 英小文字・数字・ハイフンのみ（先頭はハイフン不可）"
done

# IAMロール名
read -rp "IAMロール名 [${DEFAULT_ROLE_NAME}]: " ROLE_NAME
ROLE_NAME="${ROLE_NAME:-$DEFAULT_ROLE_NAME}"

# リージョン
read -rp "AWSリージョン [${DEFAULT_REGION}]: " REGION
REGION="${REGION:-$DEFAULT_REGION}"

# スタック名
read -rp "スタック名 [${DEFAULT_STACK_NAME}]: " STACK_NAME
STACK_NAME="${STACK_NAME:-$DEFAULT_STACK_NAME}"

# IDトークン有効期限
read -rp "IDトークン有効期限（時間） [1]: " ID_TOKEN_HOURS
ID_TOKEN_HOURS="${ID_TOKEN_HOURS:-1}"

# リフレッシュトークン有効期限
read -rp "リフレッシュトークン有効期限（日） [30]: " REFRESH_TOKEN_DAYS
REFRESH_TOKEN_DAYS="${REFRESH_TOKEN_DAYS:-30}"

echo ""
echo "========================================="
echo " デプロイ設定の確認"
echo "========================================="
echo "  スタック名:           $STACK_NAME"
echo "  リージョン:           $REGION"
echo "  Chrome拡張機能ID:     $EXTENSION_ID"
echo "  ドメインプレフィックス: $DOMAIN_PREFIX"
echo "  IAMロール名:          $ROLE_NAME"
echo "  IDトークン有効期限:    ${ID_TOKEN_HOURS}時間"
echo "  リフレッシュトークン:  ${REFRESH_TOKEN_DAYS}日"
echo "========================================="
echo ""

read -rp "この設定でデプロイしますか？ (y/N): " CONFIRM
if [[ "$CONFIRM" != "y" && "$CONFIRM" != "Y" ]]; then
  echo "デプロイを中止しました"
  exit 0
fi

echo ""
echo "デプロイ中..."
echo ""

aws cloudformation deploy \
  --template-file "$PROJECT_ROOT/$TEMPLATE_FILE" \
  --stack-name "$STACK_NAME" \
  --parameter-overrides \
    "ChromeExtensionId=$EXTENSION_ID" \
    "CognitoDomainPrefix=$DOMAIN_PREFIX" \
    "RoleName=$ROLE_NAME" \
    "IdTokenValidityHours=$ID_TOKEN_HOURS" \
    "RefreshTokenValidityDays=$REFRESH_TOKEN_DAYS" \
  --capabilities CAPABILITY_NAMED_IAM \
  --region "$REGION"

echo ""
echo -e "${GREEN}=========================================${NC}"
echo -e "${GREEN} デプロイ完了${NC}"
echo -e "${GREEN}=========================================${NC}"
echo ""

# 出力値を取得・表示
OUTPUTS=$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --region "$REGION" \
  --query 'Stacks[0].Outputs' \
  --output json)

echo -e "${CYAN}--- ウォレット設定値 ---${NC}"
echo ""

for KEY in IssuerUrl ClientId AwsAccountId RoleName; do
  VALUE=$(echo "$OUTPUTS" | python3 -c "
import sys, json
outputs = json.load(sys.stdin)
for o in outputs:
    if o['OutputKey'] == '$KEY':
        print(o['OutputValue'])
        break
")
  LABEL=$(echo "$OUTPUTS" | python3 -c "
import sys, json
outputs = json.load(sys.stdin)
for o in outputs:
    if o['OutputKey'] == '$KEY':
        print(o['Description'])
        break
")
  echo -e "  ${YELLOW}${LABEL}${NC}"
  echo "  $VALUE"
  echo ""
done

echo "--- 管理情報 ---"
echo ""
USER_POOL_ID=$(echo "$OUTPUTS" | python3 -c "
import sys, json
outputs = json.load(sys.stdin)
for o in outputs:
    if o['OutputKey'] == 'UserPoolId':
        print(o['OutputValue'])
        break
")
echo "  User Pool ID: $USER_POOL_ID"
echo ""

echo -e "${CYAN}--- 次のステップ ---${NC}"
echo ""
echo "  1. 上記の4つの値を N Wallet の設定画面に入力してください"
echo ""
echo "  2. Cognitoユーザーを作成してください:"
echo "     ./scripts/create-user.sh $STACK_NAME user@example.com"
echo ""
echo "  3. KMS署名キーを作成してください（nsuite-kmscli を使用）:"
echo "     https://github.com/nsuiteio/nsuite-kmscli"
echo ""
echo "     インストール後:"
echo "     nsuite-kmscli new"
echo ""
