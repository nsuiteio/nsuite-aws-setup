# トラブルシューティング / Troubleshooting

## デプロイエラー / Deployment Errors

### `CognitoDomainPrefix already exists`

**原因**: 指定したドメインプレフィックスが既に使用されています。

**対処**: 別のプレフィックスを指定してください（例: `mycompany-nwallet-2`）。
Cognitoドメインプレフィックスはグローバルに一意である必要があります。

---

### `CAPABILITY_NAMED_IAM` エラー

**原因**: IAMリソースの作成にはCAPABILITY_NAMED_IAMの承認が必要です。

**対処**:
- コンソール: 「AWS CloudFormationによってIAMリソースが作成される場合があることを承認します」にチェックを入れる
- CLI: `--capabilities CAPABILITY_NAMED_IAM` を付ける

---

### `ChromeExtensionId` バリデーションエラー

**原因**: 拡張機能IDが32文字の英小文字(a-p)ではありません。

**対処**:
1. `chrome://extensions` を開く
2. デベロッパーモードを有効にする
3. N Wallet拡張機能のIDをコピーする

---

## 認証エラー / Authentication Errors

### `redirect_mismatch`

**原因**: リダイレクトURIがCognito App Clientの設定と一致しません。

**対処**:
- CloudFormationのパラメータ `ChromeExtensionId` が正しいか確認
- 拡張機能を再インストールするとIDが変わることがあります。その場合はスタックを更新してください:
  ```bash
  aws cloudformation update-stack \
    --stack-name nwallet-setup \
    --use-previous-template \
    --parameters ParameterKey=ChromeExtensionId,ParameterValue=<NEW_ID> \
    --capabilities CAPABILITY_NAMED_IAM
  ```

---

### `invalid_client`

**原因**: Client IDが正しくありません。

**対処**:
- CloudFormation出力の `ClientId` をN Walletに正しくコピーしているか確認
- スペースや改行が混入していないか確認

---

## STS / KMS エラー / STS / KMS Errors

### `AccessDenied` on AssumeRoleWithWebIdentity

**原因**: IAMロールの信頼ポリシーとIDトークンが一致していません。

**対処**:
1. `IssuerUrl` と `ClientId` がCloudFormation出力と一致しているか確認
2. `AwsAccountId` と `RoleName` が正しいか確認
3. IDトークンの有効期限が切れていないか確認

---

### KMS `AccessDeniedException`

**原因**: IAMロールにKMS操作の権限がないか、キーがsecp256k1ではありません。

**対処**:
1. KMSキーの `KeySpec` が `ECC_SECG_P256K1` であることを確認:
   ```bash
   aws kms describe-key --key-id <KEY_ID>
   ```
2. nsuite-kmscli で作成したキーは自動的に正しいスペックで作成されます

---

### KMSキーが見つからない

**原因**: KMS署名キーがまだ作成されていません。

**対処**: [nsuite-kmscli](https://github.com/nsuiteio/nsuite-kmscli) でキーを作成してください:
```bash
nsuite-kmscli new
nsuite-kmscli list
```

---

## スタック削除後の問題 / Post-Deletion Issues

### Retainリソースの手動削除

スタック削除後、以下のリソースは `DeletionPolicy: Retain` により残ります:

- **Cognito User Pool**: AWSコンソール → Cognito → User Pools から手動削除

> **警告**: KMS署名キー（nsuite-kmscliで作成）を削除すると、そのキーに紐づく暗号通貨ウォレットの資金にアクセスできなくなります。KMSキーの削除には7-30日の待機期間があります。

---

## よくある質問 / FAQ

### Q: 複数の環境（開発/本番）をデプロイできますか？

A: はい。異なるスタック名を指定してデプロイしてください:
```bash
aws cloudformation deploy \
  --stack-name nwallet-setup-dev \
  ...
```

### Q: MFAは必須ですか？

A: オプショナル（OPTIONAL）です。Cognito User Pool の設定で TOTP ベースの MFA を有効にできます。

### Q: IDトークンの有効期限を変更できますか？

A: はい。スタック更新で `IdTokenValidityHours` パラメータを変更してください。
