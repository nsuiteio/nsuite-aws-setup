# kms-mfa: 既存の署名者を MFA 必須に切り替える（設計）

日付: 2026-12-13 / 対象: `kms-mfa/nsuite_kms_mfa.py`（未公開の v1.0.0 に含める）

## 何のために

MFA 対応を出した時点の顧客は、全員が「MFA なしで署名できる既存の署名者」を持っている。いまのツールは新しい署名者の発行（`onboard`）と確認（`check`）しかできず、既存の署名者を MFA 必須にする手順（README「MFA の条件」の手順4）は手作業のまま残っている。ここは順番を間違えると署名できなくなり、条件を間違えると MFA が効かない。

加えて、既存の署名者に `onboard` を流すと、MFA 条件付きの許可が足されるだけで元の許可が残り、MFA は効かない。`onboard` はそれを知らせない。

この設計は次の3つを行う。

1. `onboard` が、MFA なしで署名できる経路が残るときに知らせる
2. 新しいコマンド `require-mfa` が、既存の署名者を MFA 必須に切り替える
3. `extend-registration` を `allow-mfa-registration` に改名する

## 目標・やらないこと

目標:

- 管理者が1コマンドで、既存の署名者を「MFA なしでは署名できない」状態にできる
- 適用する前に、適用後の判定（MFA なし＝拒否、MFA あり＝許可）を表で見られる。`--dry-run` でも同じ表が出る
- 元に戻すのはポリシーを1つ消すだけ
- `onboard` を既存の署名者に流した管理者が「MFA を付けた」と誤解したまま終わらない

やらないこと:

- 既存のポリシー（インライン・管理ポリシー・グループ・キーポリシー）の書き換えや削除、グラントの取り消し
- N Suite のウォレット側で MFA が設定済みかの確認（AWS からは見えない。確認のプロンプトで念を押す）
- `iam:PutUserPolicy` や `sts:AssumeRole` など IAM 全般の権限昇格の確認（`check` と同じ）
- ロールやフェデレーションの署名者、SCP

失敗とみなすもの（動いていても）:

- MFA デバイスが無い署名者に適用して、署名できなくする
- 「✓」を出したのに、実際は MFA なしで署名できる
- 署名に関係のない KMS の利用（EBS の暗号化など）を巻き込んで止める

## 方式の比較

| 方式 | 内容 | 判断 |
|---|---|---|
| **A. 拒否のポリシーを足す（採用）** | 署名者に、MFA が無ければ対象の鍵の `kms:Sign` などを拒否するインラインポリシーを1つ足す | 許可がどこにあっても効く。既存のものに触れない。戻すのは1つ消すだけ |
| B. 既存の許可に条件を書き足す | MFA なしの許可を探し、それぞれに MFA の条件を足す | 許可はインライン・管理ポリシー・グループ・キーポリシーのどこにでもあり、他のユーザーと共有されていることもある。書き換えの影響範囲を保証できない |
| C. 許可を付け替える | `NsuiteKmsSign` を足し、元の許可を外す | B と同じ問題に加え、外した許可を戻す手段が要る |

A を採用する（2026-12-13 の会話で田中さんが選択）。

## 1. `onboard`: MFA なしの経路が残るときに知らせる

`onboard` が足すのは許可だけなので、「適用前に MFA なしで許可されている操作」は適用後も必ず許可されたままになる。だから適用後に確かめ直す必要はなく、**計画を表示する時点で**判定できる。IAM の反映を待つ必要がなく、`--dry-run` でも出せる。

- 既存のユーザーのとき: `check` と同じ判定（長期キー・MFA なしのセッションの simulate と、キーポリシー・グラントの読み取り）を行う
- 新しいユーザーのとき: キーポリシーとグラントだけ読む（ユーザーがまだ無いので simulate できない。`Principal: *` の文は新しいユーザーにも届く）
- 経路があれば、計画の表示の直後（確認のプロンプトの前）に出す

  ```
  ! この IAM ユーザーは、既に MFA なしで kms:Sign が許可されています（鍵: arn:aws:kms:...）。
    NsuiteKmsSign を足しても、署名に MFA は必須になりません。
    発行のあと、require-mfa で MFA を必須にしてください:
      python3 nsuite_kms_mfa.py require-mfa --user <ユーザー名> --key-arn <鍵の ARN>
  ```

- 適用は止めない（許可を足すこと自体は害がない）。経路があれば終了コードは 1（`--dry-run` でも、変えるものが無いときも）。経路が無ければ今まで通り 0
- 判定に必要な権限（`iam:SimulatePrincipalPolicy`・`kms:GetKeyPolicy`・`kms:ListGrants`）が無いときは、発行は続け、「MFA なしの経路が残っていないかを確かめられませんでした。`check` を実行してください」と出して終了コード 1 にする
- `check` の判定部分（simulate と鍵側の読み取り）を、表示から切り離した関数に取り出し、`check`・`onboard`・`require-mfa` で共用する

## 2. `require-mfa`: 既存の署名者を MFA 必須にする

```bash
python3 nsuite_kms_mfa.py require-mfa --user <ユーザー名> --key-arn <KMS 鍵の ARN> --dry-run
python3 nsuite_kms_mfa.py require-mfa --user <ユーザー名> --key-arn <KMS 鍵の ARN>
```

`--key-arn` は複数指定できる。`--dry-run`・`--yes` は `onboard` と同じ。

### 付けるポリシー

インラインポリシー `NsuiteRequireMfa`。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NsuiteDenyWithoutMfa",
      "Effect": "Deny",
      "Action": ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"],
      "Resource": ["<指定した鍵の ARN>"],
      "Condition": { "BoolIfExists": { "aws:MultiFactorAuthPresent": "false" } }
    },
    {
      "Sid": "NsuiteDenyOldMfa",
      "Effect": "Deny",
      "Action": ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"],
      "Resource": ["<指定した鍵の ARN>"],
      "Condition": { "NumericGreaterThan": { "aws:MultiFactorAuthAge": "3600" } }
    }
  ]
}
```

- 拒否する操作は `BYPASS_ACTIONS`（`check` が「MFA なしで許されると抜け道になる」と見ている3つ）。`kms:GetPublicKey` は拒否しない。公開鍵は秘密ではなく、拒否しなければ MFA 未設定のウォレットでもアドレスの取得は続けられる
- 拒否側は `BoolIfExists`。長期のアクセスキーには MFA のキー自体が無いので、`Bool` では拒否が掛からない（許可側が `Bool` なのと逆）
- 2文目で、MFA から1時間を超えたセッションを拒否する。`onboard` の許可（`MultiFactorAuthAge <= 3600`）と同じ境界
- `Resource` は指定した鍵だけ。`*` にすると、その IAM ユーザーが他の用途（EBS の暗号化など、AWS のサービスが本人に代わって `CreateGrant` を呼ぶもの）に使っているとき、それを止めてしまう
- 既に `NsuiteRequireMfa` があれば、その鍵に指定した鍵を足す（消さない。`onboard` の `NsuiteKmsSign` と同じ扱い）。同じ内容なら「変更なし」

### 流れ

1. 鍵の ARN を検証する（`validate_signing_key`）。ユーザーが無ければ何もせず止める
2. **6桁のコードを出せる MFA デバイスが1台も無ければ、何もせず止める**（終了コード 1）。FIDO セキュリティキー（シリアルが `:u2f/`）は `GetSessionToken` の MFA に使えないので数えない（実装後のレビューで追加）。`allow-mfa-registration` と N Suite のウォレットでの登録を案内する。これを飛ばすオプションは作らない
3. いまの判定と、**適用後の判定**を並べて表示する。適用後の判定は、`simulate-principal-policy` の `PolicyInputList` に `NsuiteRequireMfa` を渡して、適用する前に求める（IAM の反映を待たない。`--dry-run` でも出る）

   ```
   鍵: arn:aws:kms:ap-northeast-1:123456789012:key/...
     操作                        長期キー            MFA なしのセッション   MFA あり（1時間以内）
     kms:Sign          いま      許可                許可                  許可
                       適用後    拒否（明示）        拒否（明示）          許可
     kms:CreateGrant   いま      拒否（暗黙）        拒否（暗黙）          拒否（暗黙）
                       適用後    拒否（明示）        拒否（明示）          拒否（暗黙）
     ...
   ```

4. 適用後に MFA ありでも `kms:Sign` が許可されない鍵があれば、何もせず止める（終了コード 1）。`require-mfa` は拒否しか足さないので、許可が無い署名者に流すと「誰も署名できない」状態を作るだけになる。`onboard` で許可を付けるよう案内する
   - 「MFA ありで許可」は、次のどちらかで成り立つとみなす
     - IAM の simulate が、MFA ありで `kms:Sign` を許可と判定する
     - 鍵側に、そのユーザーへの `kms:Sign` の許可がある（キーポリシーの直接許可、または Sign のグラント。MFA の条件の有無は問わない）。simulate はキーポリシーとグラントを評価しないので、許可が鍵側にしか無い署名者は simulate では「拒否（暗黙）」と出る。この署名者も `require-mfa` の対象にする。表には「MFA ありの許可は鍵側（キーポリシー／グラント）にあります」と添える
   - 例外: 判定に使えていない条件キー（`kms:ResourceAliases` など）があるときは、MFA ありの許可を simulate で確かめられない。止めずに「MFA ありで署名できるかを確かめられません」と出し、確認のプロンプトに進む
5. 計画を表示する
   - `NsuiteRequireMfa` を付ける（または更新する）
   - `NsuiteMfaRegistration` があれば外す。MFA デバイスの登録は済んでいるので要らず、残すと期限内はアクセスキーだけで別のデバイスを足せる（`check` が外すよう促しているもの）。インラインポリシーの合計 2,048 文字の上限も空く
6. 確認のプロンプト。ウォレット側は AWS から見えないので、ここで念を押す

   ```
   適用すると、MFA を設定していない N Suite のウォレットでは署名できなくなります。
   N Suite のウォレットの「N Cloud Key 管理」で、各鍵に「MFA 設定済み」と出ていることを確かめましたか。
   AWS アカウント 123456789012 に上記を適用します。続けますか [y/N]:
   ```

7. 適用する（登録用ポリシーを外す → `NsuiteRequireMfa` を付ける、の順）。そのあと次を表示する
   - 元に戻すコマンド: `aws iam delete-user-policy --user-name <ユーザー名> --policy-name NsuiteRequireMfa`
   - 反映には1分ほどかかることがある。`check` で確かめられる
8. 終了コード: 適用後の判定で MFA なしがすべて拒否、MFA ありの `kms:Sign` が許可（手順4の2通りのどちらか）、鍵側の注意なし（下の「`check` の変更」で注意から外れるものは数えない）→ 0。それ以外 → 1

### エラー

- `put-user-policy` が `LimitExceeded` で失敗したとき: インラインポリシーの合計が 2,048 文字（空白を除く）を超えている。上限と、いまあるインラインポリシーの名前を表示し、不要なものを外すか、鍵を分けて別の IAM ユーザーにするよう案内する
  - 実測（鍵 ARN 75 文字）: `NsuiteRequireMfa` は鍵1つで 約610文字、1つ増えるごとに 約170文字。`NsuiteKmsSign` と両方ある署名者は、鍵5つで 約2,190文字になり超える。`NsuiteRequireMfa` だけの既存の署名者は、鍵8つで 約1,780文字（本人の他のインラインポリシーと合算される）

## `check` の変更

- 「✗ MFA なしで署名できます」の案内を、`require-mfa` のコマンドに変える
- **キーポリシーの直接許可・グラントがあっても、IAM がその操作を長期キーと MFA なしのセッションの両方で明示的に拒否していれば、注意にしない**。「IAM の明示的な拒否が優先されるため、MFA なしでは使えません」と情報として出す。こうしないと、`require-mfa` を流したあとも `check` が終了コード 1 のままになる
- 上と同じ条件（IAM が MFA なしを明示的に拒否していて、鍵側に `kms:Sign` の許可がある）のときは、「✗ MFA ありでも拒否されます」も出さない。手順4と同じく「MFA ありの許可は鍵側にあります」と出す
  - **前提: IAM の明示的な拒否が、キーポリシーの直接許可とグラントに勝つこと。** AWS の公式ドキュメントには明記が無い（KMS の「ポリシーの評価」は拒否がありうることしか述べていない）。2026-12-13 に検証用アカウントで実際に署名して確かめ、成り立った: キーポリシーで直接許可したユーザーと Sign のグラントを持つユーザーのどちらも、`NsuiteRequireMfa` と同じ拒否を付けると長期キー・MFA なしのセッションは拒否、MFA ありは許可になった。E2E の H・I で毎回確かめる

## 3. `extend-registration` を `allow-mfa-registration` に改名する

既存の署名者の切り替え（下の「利用の流れ」の B）では、このコマンドで登録用ポリシーを初めて付ける。「延ばす」という名前では、延ばす対象がまだ無い顧客がこのコマンドにたどり着けない。

- 新しい名前 `allow-mfa-registration`（今から `--hours` 時間、MFA の登録を許可する）。初めて付ける場合も、期限を延ばす場合も同じ名前で通る
- 動作と引数（`--user`・`--hours`・`--dry-run`・`--yes`）は変えない
- 旧名は残さない。Release もタグも無く、リポジトリも非公開なので、旧名を使っている顧客はいない（2026-12-13 に確認）
- 「切り替え」の流れは `allow-mfa-registration` → 署名者が登録 → `require-mfa` になり、許可してから必須にする順番が名前から読める

## 利用の流れ

A. 新しく署名者を発行する: `onboard --dry-run` → `onboard` → アクセスキーを渡す → 署名者が期限内にウォレットで QR 登録 → `check`（登録用ポリシーが期限内なら外す）

B. 既存の署名者を MFA 必須に切り替える: 署名者がウォレットを MFA 対応版に更新 → `allow-mfa-registration` → 署名者がウォレットで QR 登録 → 署名者が「N Cloud Key 管理」で全鍵「MFA 設定済み」を確かめて伝える（同じアクセスキーを使う全ての PC・ブラウザで）→ `require-mfa --dry-run` → `require-mfa` → `check`

## 確かめ方

- 単体テスト（AWS に接続しない、分岐カバレッジ 90% 以上を維持）: 上の流れの各分岐。`test_cli_contract.py` に `PolicyInputList` と `delete-user-policy` の引数が載ること
- E2E（`e2e_kms_mfa.py`、検証用アカウントで手元から1回）にシナリオを足す。どれも `check` の判定と実際の `kms:Sign` の結果を照合する
  - G: MFA 条件なしの IAM の許可（B と同じ）＋ MFA デバイス → `require-mfa` → 長期キー・MFA なしのセッションは拒否、MFA ありは許可、`check` は 0
  - H: キーポリシーの直接許可（D と同じ。IAM の許可は無い）＋ MFA デバイス ＋ `require-mfa` → 長期キーは拒否、MFA ありは許可、`check` は 0
  - I: Sign のグラント（E と同じ。IAM の許可は無い）＋ MFA デバイス ＋ `require-mfa` → 長期キーは拒否、MFA ありは許可、`check` は 0
  - J: MFA デバイスが無いユーザー → `require-mfa` は止まり、`NsuiteRequireMfa` は付いていない
- 前提（IAM の明示的な拒否が鍵側の許可に勝つ）は、実装の前に H・I と同じ手順を手で流して確かめた（上の「`check` の変更」）

## 文書とリリース

- README「MFA の条件」の手順4を `require-mfa` に置き換え、「使い方」と「実行に必要な権限」に足す
  - `require-mfa`: `kms:DescribeKey`、`iam:GetUser`、`iam:ListMFADevices`、`iam:GetUserPolicy`、`iam:PutUserPolicy`、`iam:DeleteUserPolicy`、`iam:SimulatePrincipalPolicy`、`kms:GetKeyPolicy`、`kms:ListGrants`
  - `onboard`: `iam:SimulatePrincipalPolicy`・`kms:GetKeyPolicy`・`kms:ListGrants` を「無くても発行はできる」として足す
- PR は1つにまとめ、コミットを (1) 判定の共用化と `onboard` の注意、(2) 改名、(3) `require-mfa` と `check` の変更、(4) E2E、(5) README に分ける
- `VERSION` は 1.0.0 のまま、README の SHA-256 の表の v1.0.0 の行を書き換える。v1.0.0 は Release もタグも無く未公開なので、表の「公開済みの版の行は消さない」に当たらない。nst-docs の PR #20 の `TAG=kms-mfa-v1.0.0` もそのまま使える（Claude の判断）
- nst-docs の利用者向け手順（PR #20、Draft）にも切り替えの手順と新しいコマンド名が要る。この設計の範囲外

## 実装する人に任せること

- 判定を共用する関数の切り方と、鍵側の注意を文字列から構造に変えるかどうか
- 「いま／適用後」の表の桁そろえ
- E2E で「拒否に変わるまで待つ」ための `probe` の拡張

## 田中さんが決めたこと・Claude が決めたこと

田中さんが決めたこと: 既存の署名者の切り替えを作ること、`onboard` の注意を足すこと、拒否のポリシーを足す方式（A）、`extend-registration` を分かりやすい名前に変えること（名前 `allow-mfa-registration` は Claude の提案を承認）。

Claude が決めたこと（読んで違えば直す）:

- コマンド名 `require-mfa`、ポリシー名 `NsuiteRequireMfa`
- 拒否の範囲は指定した鍵だけ（`*` にしない）
- `kms:GetPublicKey` は拒否しない
- 許可がキーポリシーの直接許可やグラントにしか無い署名者も `require-mfa` の対象にする
- MFA デバイスが無いときに止め、飛ばすオプションを作らない
- `require-mfa` が `NsuiteMfaRegistration` も外す
- `onboard` は経路が残っていても適用を止めず、終了コード 1 で知らせる
- 取り消し用のコマンドは作らず、`aws iam delete-user-policy` を表示する
