#!/bin/bash
set -euo pipefail

# テンプレートの構文検証スクリプト
# 使い方: ./scripts/validate.sh

TEMPLATE_FILE="template.yaml"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

if [[ ! -f "$PROJECT_ROOT/$TEMPLATE_FILE" ]]; then
  echo "エラー: $TEMPLATE_FILE が見つかりません"
  exit 1
fi

echo "=== CloudFormation テンプレート検証 ==="
echo ""

ERRORS=0

# cfn-lint チェック
if command -v cfn-lint &> /dev/null; then
  echo "[1/2] cfn-lint を実行中..."
  if cfn-lint "$PROJECT_ROOT/$TEMPLATE_FILE"; then
    echo "  ✓ cfn-lint: OK"
  else
    echo "  ✗ cfn-lint: エラーあり"
    ERRORS=$((ERRORS + 1))
  fi
else
  echo "[1/2] cfn-lint がインストールされていません（スキップ）"
  echo "  インストール: pip install cfn-lint"
fi

echo ""

# AWS CLI バリデーション
if command -v aws &> /dev/null; then
  echo "[2/2] aws cloudformation validate-template を実行中..."
  if aws cloudformation validate-template \
    --template-body "file://$PROJECT_ROOT/$TEMPLATE_FILE" \
    --output text > /dev/null 2>&1; then
    echo "  ✓ validate-template: OK"
  else
    echo "  ✗ validate-template: エラーあり"
    ERRORS=$((ERRORS + 1))
  fi
else
  echo "[2/2] AWS CLI がインストールされていません（スキップ）"
fi

echo ""
if [[ $ERRORS -eq 0 ]]; then
  echo "検証完了: すべてのチェックに合格しました"
else
  echo "検証完了: $ERRORS 件のエラーがあります"
  exit 1
fi
