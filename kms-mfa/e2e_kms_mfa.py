"""nsuite_kms_mfa.py を検証用の AWS アカウントで一通り動かし、check の判定を実際の署名の結果と照合する。

手元で1回流す想定（CI では流さない）。検証用アカウントの管理者権限の profile で実行する:

  python3 kms-mfa/e2e_kms_mfa.py --profile <profile> --account-id <12桁> --region ap-northeast-1

- 実行ごとに secp256k1 の鍵を1本作り、最後に削除を予約する（7日後に削除。それまでの料金は日割りでごくわずか）
- IAM ユーザーはすべてパス /kmsmfa-e2e/ に作り、最後に消す。途中で止まって残ったものは --cleanup で消す
- 照合の要点: check が「MFA なしの経路は無い（終了コード 0）」と言ったのに、実際には MFA なしで署名できたら失敗

シナリオ:
  A onboard で発行した署名者      … MFA ありだけ署名できる。登録用ポリシーの注意・冪等性・extend-registration も確かめる
  B MFA 条件なしの IAM ポリシー  … 長期キーで署名できる → check は注意
  C BoolIfExists の MFA 条件     … 長期キーで署名できる → check は注意
  D キーポリシーでユーザーを直接許可 … 長期キーで署名できる → check は注意
  E Sign のグラント              … 長期キーで署名できる → check は注意
  F 別名の条件（kms:ResourceAliases）で絞った許可 … 長期キーで署名できる → check は注意（判定に使えない条件キー）
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stdout
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import nsuite_kms_mfa as tool

PREFIX = 'kmsmfa-e2e'
IAM_PATH = f'/{PREFIX}/'
ALLOWED, DENIED, NOT_READY = '許可', '拒否', '未反映'
STATES = ('長期キー', 'MFA なしのセッション', 'MFA あり')
# IAM・アクセスキーの反映待ち。グラントは最大5分かかることがある
PROPAGATION_SECONDS = 120
GRANT_PROPAGATION_SECONDS = 300
NOT_READY_CODES = ('InvalidClientTokenId', 'UnrecognizedClientException', 'InvalidAccessKeyId', 'SignatureDoesNotMatch')
DIGEST = base64.b64encode(hashlib.sha256(b'kmsmfa-e2e').digest()).decode()

Creds = Dict[str, str]


# ---------------------------------------------------------------- 準備


def totp(seed_base32: str, at: float) -> str:
    """RFC 6238 の6桁のコード（仮想 MFA デバイスの種から計算する）。"""
    key = base64.b32decode(seed_base32.strip().upper() + '=' * (-len(seed_base32.strip()) % 8))
    digest = hmac.new(key, struct.pack('>Q', int(at) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f'{value % 1_000_000:06d}'


def wait_next_window() -> float:
    """次の30秒の区切りまで待つ（同じコードは2回使えない）。"""
    now = time.time()
    time.sleep(30 - now % 30 + 1)
    return time.time()


class Admin:
    """検証用アカウントの管理者として aws CLI を呼ぶ。"""

    def __init__(self, profile: str, region: str) -> None:
        self.profile, self.region = profile, region
        self.cli = tool.AwsCli(profile=profile)

    def call(self, service: str, operation: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.cli.call(service, operation, params, region=self.region if service == 'kms' else None)

    def create_virtual_mfa(self, name: str) -> Tuple[str, str]:
        """仮想 MFA デバイスを作り、(シリアル, 種) を返す。種は一時ディレクトリに書かせてすぐ消す。"""
        with tempfile.TemporaryDirectory() as folder:
            seed_file = os.path.join(folder, 'seed')
            completed = subprocess.run(
                ['aws', 'iam', 'create-virtual-mfa-device', '--profile', self.profile, '--output', 'json',
                 '--path', IAM_PATH, '--virtual-mfa-device-name', name,
                 '--outfile', seed_file, '--bootstrap-method', 'Base32StringSeed'],
                capture_output=True, text=True,
            )
            if completed.returncode != 0:
                raise tool.AwsError('CreateVirtualMFADevice', completed.stderr.strip())
            with open(seed_file, encoding='ascii') as source:
                seed = source.read()
        return json.loads(completed.stdout)['VirtualMFADevice']['SerialNumber'], seed


class RecordingCli(tool.AwsCli):
    """onboard が作ったアクセスキーを受け取る（ツールの表示を読み取らずに済ませる）。"""

    def __init__(self, profile: str) -> None:
        super().__init__(profile=profile)
        self.created_key: Optional[Dict[str, str]] = None

    def call(self, service: str, operation: str, params: Optional[Dict[str, Any]] = None,
             region: Optional[str] = None) -> Dict[str, Any]:
        result = super().call(service, operation, params, region)
        if (service, operation) == ('iam', 'create-access-key'):
            self.created_key = result['AccessKey']
        return result


def run_tool(argv: List[str], aws: Optional[tool.AwsCli] = None) -> Tuple[int, str]:
    out = io.StringIO()
    with redirect_stdout(out):
        code = tool.main(argv, aws=aws, confirm=lambda _: False)
    return code, out.getvalue()


# ---------------------------------------------------------------- 署名者として呼ぶ


def as_signer(creds: Creds, region: str, service: str, operation: str, params: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """署名者の認証情報で aws CLI を呼び、(結果, 応答) を返す。手元の profile や設定ファイルは使わない。"""
    env = {k: v for k, v in os.environ.items() if not k.startswith('AWS_')}
    env.update({
        'AWS_ACCESS_KEY_ID': creds['AccessKeyId'],
        'AWS_SECRET_ACCESS_KEY': creds['SecretAccessKey'],
        'AWS_CONFIG_FILE': os.devnull,
        'AWS_SHARED_CREDENTIALS_FILE': os.devnull,
        'AWS_EC2_METADATA_DISABLED': 'true',
        'AWS_PAGER': '',
    })
    if creds.get('SessionToken'):
        env['AWS_SESSION_TOKEN'] = creds['SessionToken']
    completed = subprocess.run(
        ['aws', service, operation, '--region', region, '--output', 'json', '--cli-input-json', json.dumps(params)],
        capture_output=True, text=True, env=env,
    )
    if completed.returncode == 0:
        return ALLOWED, json.loads(completed.stdout or '{}')
    match = tool.AWS_ERROR_PATTERN.search(completed.stderr)
    code = match.group(1) if match else ''
    if code in NOT_READY_CODES:
        return NOT_READY, {}
    if code == 'AccessDeniedException' or code == 'AccessDenied':
        return DENIED, {}
    raise tool.AwsError(code or 'AwsCliError', completed.stderr.strip())


def sign(creds: Creds, key_arn: str, region: str) -> str:
    result, _ = as_signer(creds, region, 'kms', 'sign', {
        'KeyId': key_arn, 'Message': DIGEST, 'MessageType': 'DIGEST', 'SigningAlgorithm': 'ECDSA_SHA_256',
    })
    return result


def session(creds: Creds, region: str, mfa: Optional[Tuple[str, str]] = None) -> Optional[Creds]:
    """GetSessionToken の一時認証情報。mfa は (シリアル, 種)。"""
    params: Dict[str, Any] = {'DurationSeconds': 900}
    if mfa:
        wait_next_window()
        params.update({'SerialNumber': mfa[0], 'TokenCode': totp(mfa[1], time.time())})
    result, response = as_signer(creds, region, 'sts', 'get-session-token', params)
    return response['Credentials'] if result == ALLOWED else None


def probe(creds: Creds, key_arn: str, region: str, mfa: Optional[Tuple[str, str]],
          wait_for: Optional[str], timeout: int) -> Dict[str, str]:
    """3つの状態で実際に署名する。wait_for の状態が許可になるまで（IAM の反映を）待ってから全体を測る。"""

    def measure(state: str) -> str:
        if state == '長期キー':
            return sign(creds, key_arn, region)
        if state == 'MFA あり' and mfa is None:
            return '（MFA なし）'
        temporary = session(creds, region, mfa if state == 'MFA あり' else None)
        return sign(temporary, key_arn, region) if temporary else NOT_READY

    deadline = time.time() + timeout
    if wait_for:
        while measure(wait_for) != ALLOWED and time.time() < deadline:
            time.sleep(10)
    else:
        time.sleep(30)
    results = {}
    for state in STATES:
        result = measure(state)
        while result == NOT_READY and time.time() < deadline:
            time.sleep(10)
            result = measure(state)
        results[state] = result
    return results


# ---------------------------------------------------------------- シナリオ


class Report:
    def __init__(self) -> None:
        self.rows: List[Tuple[str, bool, str]] = []

    def add(self, name: str, ok: bool, detail: str) -> None:
        self.rows.append((name, ok, detail))
        print(f'  {"✓" if ok else "✗"} {name}: {detail}', flush=True)

    def judge(self, name: str, check_code: int, check_out: str, truth: Dict[str, str],
              expected_check: int, expected_truth: Dict[str, str]) -> None:
        """check の判定と実際の署名を照合する。"""
        bypass = truth['長期キー'] == ALLOWED or truth['MFA なしのセッション'] == ALLOWED
        shown = ' / '.join(f'{s}={truth[s]}' for s in STATES)
        if bypass and check_code == tool.EXIT_OK:
            self.add(name, False, f'見逃し: MFA なしで署名できたのに check は OK（{shown}）\n{check_out}')
            return
        mismatched = {s: (truth[s], v) for s, v in expected_truth.items() if truth[s] != v}
        if mismatched:
            self.add(name, False, f'シナリオの準備が想定どおりでない（実際/想定: {mismatched}）。判定は保留')
            return
        if check_code != expected_check:
            self.add(name, False, f'check の終了コードが {check_code}（想定 {expected_check}）\n{check_out}')
            return
        self.add(name, True, f'check={check_code}、実際の署名: {shown}')


class E2E:
    def __init__(self, admin: Admin, account: str, run_id: str) -> None:
        self.admin, self.account, self.run_id = admin, account, run_id
        self.report = Report()
        self.key_arn = ''
        self.alias = f'alias/{PREFIX}-{run_id}'

    def name(self, suffix: str) -> str:
        return f'{PREFIX}-{self.run_id}-{suffix}'

    def user_arn(self, user: str) -> str:
        return f'arn:aws:iam::{self.account}:user{IAM_PATH}{user}'

    def check(self, user: str) -> Tuple[int, str]:
        return run_tool(['--profile', self.admin.profile, 'check', '--user', user, '--key-arn', self.key_arn])

    def create_key(self) -> None:
        key = self.admin.call('kms', 'create-key', {
            'KeySpec': tool.REQUIRED_KEY_SPEC, 'KeyUsage': tool.REQUIRED_KEY_USAGE,
            'Description': f'{PREFIX} {self.run_id}（e2e_kms_mfa.py が作成。削除予約済みになる）',
        })
        self.key_arn = key['KeyMetadata']['Arn']
        self.admin.call('kms', 'create-alias', {'AliasName': self.alias, 'TargetKeyId': self.key_arn})
        print(f'鍵を作成: {self.key_arn}（{self.alias}）', flush=True)

    def signer(self, suffix: str, inline_policy: Optional[Dict[str, Any]] = None) -> Tuple[str, Creds]:
        user = self.name(suffix)
        self.admin.call('iam', 'create-user', {'UserName': user, 'Path': IAM_PATH})
        if inline_policy:
            self.admin.call('iam', 'put-user-policy', {
                'UserName': user, 'PolicyName': 'E2EPolicy', 'PolicyDocument': json.dumps(inline_policy),
            })
        creds = self.admin.call('iam', 'create-access-key', {'UserName': user})['AccessKey']
        return user, creds

    def sign_policy(self, condition: Optional[Dict[str, Any]], resource: Optional[str] = None) -> Dict[str, Any]:
        statement: Dict[str, Any] = {
            'Effect': 'Allow', 'Action': ['kms:Sign', 'kms:GetPublicKey'], 'Resource': resource or self.key_arn,
        }
        if condition:
            statement['Condition'] = condition
        return {'Version': '2012-10-17', 'Statement': [statement]}

    # ---- A: onboard で発行した署名者

    def scenario_onboard(self) -> None:
        print('\nA onboard で発行した署名者', flush=True)
        user = self.name('a')
        recorder = RecordingCli(self.admin.profile)
        code, out = run_tool(['onboard', '--user', user, '--key-arn', self.key_arn, '--path', IAM_PATH, '--yes'], recorder)
        if code != tool.EXIT_OK or recorder.created_key is None:
            self.report.add('A onboard', False, f'終了コード {code}、アクセスキーを受け取れず\n{out}')
            return
        self.report.add('A onboard', True, 'ユーザー・NsuiteKmsSign・NsuiteMfaRegistration・アクセスキーを作成')
        creds = recorder.created_key

        code, out = run_tool(['--profile', self.admin.profile, 'onboard', '--user', user, '--key-arn', self.key_arn,
                              '--path', IAM_PATH, '--yes'])
        self.report.add('A onboard 2回目', code == tool.EXIT_OK and 'ありません' in out, f'終了コード {code}（変更なしのはず）')

        code, out = self.check(user)
        self.report.add('A check（MFA 登録前）', code == tool.EXIT_OK, f'終了コード {code}（登録用ポリシーは期限内の表示だけ）')

        serial, seed = self.admin.create_virtual_mfa(user)
        first = totp(seed, time.time())
        second = totp(seed, wait_next_window())
        self.admin.call('iam', 'enable-mfa-device', {
            'UserName': user, 'SerialNumber': serial, 'AuthenticationCode1': first, 'AuthenticationCode2': second,
        })
        mfa = (serial, seed)

        code, out = self.check(user)
        self.report.add('A check（MFA 登録後・登録用ポリシーが残る）',
                        code == tool.EXIT_ATTENTION and 'delete-user-policy' in out,
                        f'終了コード {code}（注意と外し方が出るはず）')

        code, out = run_tool(['extend-registration', '--user', user, '--yes'], tool.AwsCli(self.admin.profile))
        self.report.add('A extend-registration（MFA 登録後）', code == tool.EXIT_ATTENTION, f'終了コード {code}（延ばさないはず）')

        self.admin.call('iam', 'delete-user-policy', {'UserName': user, 'PolicyName': tool.REGISTRATION_POLICY_NAME})
        truth = probe(creds, self.key_arn, self.admin.region, mfa, 'MFA あり', PROPAGATION_SECONDS)
        code, out = self.check(user)
        self.report.judge('A check（登録用ポリシーを外した後）', code, out, truth, tool.EXIT_OK,
                          {'長期キー': DENIED, 'MFA なしのセッション': DENIED, 'MFA あり': ALLOWED})

    # ---- B〜F: MFA なしの経路が残る設定

    def scenario_iam(self, label: str, suffix: str, policy: Dict[str, Any], expected_truth: Dict[str, str]) -> None:
        print(f'\n{label}', flush=True)
        user, creds = self.signer(suffix, policy)
        truth = probe(creds, self.key_arn, self.admin.region, None, '長期キー', PROPAGATION_SECONDS)
        code, out = self.check(user)
        self.report.judge(label, code, out, truth, tool.EXIT_ATTENTION, expected_truth)

    def scenario_key_policy(self) -> None:
        label = 'D キーポリシーでユーザーを直接許可'
        print(f'\n{label}', flush=True)
        user, creds = self.signer('d')
        policy = json.loads(self.admin.call('kms', 'get-key-policy', {'KeyId': self.key_arn, 'PolicyName': 'default'})['Policy'])
        policy['Statement'].append({
            'Sid': 'E2EDirectUser', 'Effect': 'Allow', 'Principal': {'AWS': self.user_arn(user)},
            'Action': ['kms:Sign', 'kms:GetPublicKey'], 'Resource': '*',
        })
        retry(lambda: self.admin.call('kms', 'put-key-policy', {
            'KeyId': self.key_arn, 'PolicyName': 'default', 'Policy': json.dumps(policy),
        }), 'MalformedPolicyDocumentException')
        truth = probe(creds, self.key_arn, self.admin.region, None, '長期キー', PROPAGATION_SECONDS)
        code, out = self.check(user)
        self.report.judge(label, code, out, truth, tool.EXIT_ATTENTION, {'長期キー': ALLOWED})

    def scenario_grant(self) -> None:
        label = 'E Sign のグラント'
        print(f'\n{label}', flush=True)
        user, creds = self.signer('e')
        retry(lambda: self.admin.call('kms', 'create-grant', {
            'KeyId': self.key_arn, 'GranteePrincipal': self.user_arn(user), 'Operations': ['Sign'],
        }), 'InvalidArnException')
        truth = probe(creds, self.key_arn, self.admin.region, None, '長期キー', GRANT_PROPAGATION_SECONDS)
        code, out = self.check(user)
        self.report.judge(label, code, out, truth, tool.EXIT_ATTENTION, {'長期キー': ALLOWED})

    def run(self) -> bool:
        self.create_key()
        mfa_if_exists = {'BoolIfExists': {'aws:MultiFactorAuthPresent': 'true'}}
        by_alias = {'ForAnyValue:StringEquals': {'kms:ResourceAliases': [self.alias]}}
        steps: List[Tuple[str, Callable[[], None]]] = [
            ('A', self.scenario_onboard),
            ('B', lambda: self.scenario_iam('B MFA 条件なしの IAM ポリシー', 'b', self.sign_policy(None),
                                            {'長期キー': ALLOWED, 'MFA なしのセッション': ALLOWED})),
            ('C', lambda: self.scenario_iam('C BoolIfExists の MFA 条件', 'c', self.sign_policy(mfa_if_exists),
                                            {'長期キー': ALLOWED, 'MFA なしのセッション': DENIED})),
            ('D', self.scenario_key_policy),
            ('E', self.scenario_grant),
            ('F', lambda: self.scenario_iam('F 別名の条件で絞った許可（MFA 条件なし）', 'f', self.sign_policy(by_alias, '*'),
                                            {'長期キー': ALLOWED})),
        ]
        for label, step in steps:
            try:
                step()
            except tool.AwsError as error:
                self.report.add(f'{label}（実行エラー）', False, str(error))
        print('\n========== 結果 ==========')
        for name, ok, detail in self.report.rows:
            print(f'{"✓" if ok else "✗"} {name}: {detail.splitlines()[0]}')
        return all(ok for _, ok, _ in self.report.rows)


def retry(action: Callable[[], Any], code: str, timeout: int = 60) -> Any:
    """作ったばかりの IAM ユーザーを KMS が知らない間のエラーだけ再試行する。"""
    deadline = time.time() + timeout
    while True:
        try:
            return action()
        except tool.AwsError as error:
            if error.code != code or time.time() > deadline:
                raise
            time.sleep(5)


# ---------------------------------------------------------------- 後片付け


def cleanup(admin: Admin, run_id: Optional[str]) -> None:
    """run_id のもの（None ならこのスクリプトが作ったものすべて）を消す。鍵は削除を予約する。"""
    prefix = f'{PREFIX}-{run_id}' if run_id else f'{PREFIX}-'
    print(f'\n後片付け（{prefix}*）', flush=True)
    users = admin.call('iam', 'list-users', {'PathPrefix': IAM_PATH})['Users']
    for user in [u['UserName'] for u in users if u['UserName'].startswith(prefix)]:
        for serial in [d['SerialNumber'] for d in admin.call('iam', 'list-mfa-devices', {'UserName': user})['MFADevices']]:
            admin.call('iam', 'deactivate-mfa-device', {'UserName': user, 'SerialNumber': serial})
        for policy in admin.call('iam', 'list-user-policies', {'UserName': user})['PolicyNames']:
            admin.call('iam', 'delete-user-policy', {'UserName': user, 'PolicyName': policy})
        for key in admin.call('iam', 'list-access-keys', {'UserName': user})['AccessKeyMetadata']:
            admin.call('iam', 'delete-access-key', {'UserName': user, 'AccessKeyId': key['AccessKeyId']})
        admin.call('iam', 'delete-user', {'UserName': user})
        print(f'  - IAM ユーザー {user}')
    devices = admin.call('iam', 'list-virtual-mfa-devices', {'AssignmentStatus': 'Unassigned'})['VirtualMFADevices']
    for serial in [d['SerialNumber'] for d in devices if f'mfa{IAM_PATH}{prefix}' in d['SerialNumber']]:
        admin.call('iam', 'delete-virtual-mfa-device', {'SerialNumber': serial})
        print(f'  - 仮想 MFA デバイス {serial}')
    aliases = admin.call('kms', 'list-aliases', {})['Aliases']
    for alias in [a for a in aliases if a['AliasName'].startswith(f'alias/{prefix}')]:
        if alias.get('TargetKeyId'):
            admin.call('kms', 'schedule-key-deletion', {'KeyId': alias['TargetKeyId'], 'PendingWindowInDays': 7})
            print(f'  - 鍵 {alias["TargetKeyId"]}（7日後に削除）')
        admin.call('kms', 'delete-alias', {'AliasName': alias['AliasName']})
        print(f'  - 別名 {alias["AliasName"]}')


# ---------------------------------------------------------------- 入口


def main() -> int:
    parser = argparse.ArgumentParser(description='nsuite_kms_mfa.py を検証用の AWS アカウントで一通り動かす')
    parser.add_argument('--profile', required=True, help='検証用アカウントの管理者権限の profile')
    parser.add_argument('--account-id', required=True, help='検証用アカウントの ID。profile の接続先と違えば中止する')
    parser.add_argument('--region', required=True, help='鍵を作るリージョン')
    parser.add_argument('--cleanup', action='store_true', help='テストはせず、このスクリプトが作って残ったものを消す')
    parser.add_argument('--keep', action='store_true', help='調査用に、作ったものを消さずに残す')
    parser.add_argument('--yes', action='store_true', help='確認を省略する')
    args = parser.parse_args()

    admin = Admin(args.profile, args.region)
    identity = admin.call('sts', 'get-caller-identity')
    if identity['Account'] != args.account_id:
        print(f'中止: profile {args.profile} の接続先は {identity["Account"]}（指定は {args.account_id}）', file=sys.stderr)
        return 2
    print(f'接続先: {identity["Account"]}（{identity["Arn"]}）、リージョン {args.region}')
    if args.cleanup:
        cleanup(admin, None)
        return 0

    run_id = datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')
    print(f'IAM ユーザー6人（{IAM_PATH}{PREFIX}-{run_id}-*）、secp256k1 の鍵1本、別名・グラント・仮想 MFA デバイスを作り、終わったら消します（鍵は7日後に削除）')
    if not args.yes and input('続けますか [y/N]: ').strip().lower() not in ('y', 'yes'):
        return 1
    e2e = E2E(admin, identity['Account'], run_id)
    try:
        ok = e2e.run()
    finally:
        if args.keep:
            print(f'\n--keep のため残しています。消すときは --cleanup で実行してください（run_id={run_id}）')
        else:
            cleanup(admin, run_id)
    print('\nすべて想定どおり' if ok else '\n想定と違う結果があります（上の ✗）')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
