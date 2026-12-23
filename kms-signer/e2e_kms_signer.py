"""nsuite_kms_signer.py を検証用の AWS アカウントで一通り動かし、check の判定を実際の署名の結果と照合する。

手元で1回流す想定（CI では流さない）。検証用アカウントの管理者権限の profile で実行する:

  python3 kms-signer/e2e_kms_signer.py --profile <profile> --account-id <12桁> --region ap-northeast-1

- 鍵は --key-arn で既存の鍵（secp256k1 の署名用）を渡せる。渡した鍵は消さず、キーポリシーに足した文を外し
  （テスト中に他で変わっていなければ元の文字列のまま戻す）、足したグラントと別名も外す。
  渡さなければ実行ごとに鍵を1本作り、最後に削除を予約する（7日後に削除）
- IAM ユーザーはすべてパス /kmssigner-e2e/ に作り、最後に消す。後片付けは1つ失敗しても残りを続け、
  消せなかったものを最後に一覧で出す。途中で止まって残ったものは --cleanup（--run-id で実行を絞れる）で消す
- 照合の要点: check が「MFA なしの経路は無い（終了コード 0）」と言ったのに、実際には MFA なしで署名できたら失敗

シナリオ:
  A onboard で発行した署名者      … MFA ありだけ署名できる。登録用ポリシーの注意・冪等性・allow-mfa-registration も確かめる
  B MFA 条件なしの IAM ポリシー  … 長期キーで署名できる → check は注意。onboard を流しても注意が出る
  C BoolIfExists の MFA 条件     … 長期キーで署名できる → check は注意
  D キーポリシーでユーザーを直接許可 … 長期キーで署名できる → check は注意
  E Sign のグラント              … 長期キーで署名できる → check は注意
  F 別名の条件（kms:ResourceAliases）で絞った許可 … 長期キーで署名できる → check は注意（判定に使えない条件キー）
  G B と同じ署名者（許可は全部の鍵）に require-mfa … 長期キー・MFA なしのセッションは拒否、MFA ありは許可 → check は OK。
    --key-arn に指定していない鍵でも、MFA なしの署名が拒否される（simulate で確かめる）
  H D と同じ署名者に require-mfa … 同上（IAM の拒否がキーポリシーの直接許可に勝つこと）
  I E と同じ署名者に require-mfa … 同上（IAM の拒否がグラントに勝つこと）
  J MFA デバイスの無い署名者に require-mfa … 何も変更せずに止まる
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

import nsuite_kms_signer as tool

PREFIX = 'kmssigner-e2e'
# このスクリプトが作った鍵に付けるタグ。値は作った実行の run_id。後片付けで削除を予約するのは、
# このタグの値が別名の run_id と同じ鍵だけ（--key-arn で渡された鍵や、別の実行が作った鍵は消さない）
CREATED_TAG = 'kmssigner-e2e-created'
# キーポリシーに足す文の Sid。後ろに run_id を付け、実行ごとに外せるようにする
DIRECT_USER_SID = 'E2EDirectUser'
IAM_PATH = f'/{PREFIX}/'
ALIAS_PREFIX = f'alias/{PREFIX}-'
RUN_ID_FORMAT = '%Y%m%d%H%M%S'
RUN_ID_PATTERN = re.compile(r'^\d{14}$')
ALLOWED, DENIED, NOT_READY = '許可', '拒否', '未反映'
STATES = ('長期キー', 'MFA なしのセッション', 'MFA あり')
# IAM・アクセスキーの反映待ち。グラントは最大5分かかることがある
PROPAGATION_SECONDS = 120
GRANT_PROPAGATION_SECONDS = 300
NOT_READY_CODES = ('InvalidClientTokenId', 'UnrecognizedClientException', 'InvalidAccessKeyId', 'SignatureDoesNotMatch')
DIGEST = base64.b64encode(hashlib.sha256(b'kmssigner-e2e').digest()).decode()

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


def read_secret_file(path: str) -> Optional[Creds]:
    """onboard が --secret-file に書き出したアクセスキーを読む。読めなければ None。"""
    labels = {'アクセスキー ID': 'AccessKeyId', 'シークレットアクセスキー': 'SecretAccessKey'}
    creds: Dict[str, str] = {}
    try:
        with open(path, encoding='utf-8') as source:
            for line in source:
                label, _, value = line.rstrip('\n').partition(': ')
                if label in labels:
                    creds[labels[label]] = value
    except OSError:
        return None
    return creds if len(creds) == len(labels) else None


def run_tool(argv: List[str], aws: Optional[tool.AwsCli] = None) -> Tuple[int, str]:
    """ツールを実行し、(終了コード, 表示) を返す。失敗の理由は stderr に出るので、それも同じ表示に含める。"""
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(out):
        code = tool.main(argv, aws=aws, confirm=lambda _: False)
    return code, out.getvalue()


@contextmanager
def region_env(region: str) -> Iterator[None]:
    """aws CLI の既定のリージョンを一時的に変える（--key-alias・--key-address はこのリージョンで鍵を引く）。"""
    previous = os.environ.get('AWS_REGION')
    os.environ['AWS_REGION'] = region
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop('AWS_REGION', None)
        else:
            os.environ['AWS_REGION'] = previous


def wait_until(condition: Callable[[], bool], timeout: int = 60, interval: int = 5,
               sleep: Callable[[float], None] = time.sleep) -> bool:
    """IAM の書き込みが読み取りに反映されるまで待つ。時間内に満たされなければ False。"""
    deadline = time.time() + timeout
    while True:
        if condition():
            return True
        if time.time() >= deadline:
            return False
        sleep(interval)


def run_id_arg(value: str) -> str:
    """--run-id の値。実行時に作る run_id と同じ14桁の数字（UTC の年月日時分秒）だけを受け付ける。"""
    if not RUN_ID_PATTERN.match(value):
        raise argparse.ArgumentTypeError(f'run_id は14桁の数字です（例: 20261211093000）: {value}')
    return value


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
          wait_for: Optional[str], timeout: int, expect: str = ALLOWED) -> Dict[str, str]:
    """3つの状態で実際に署名する。wait_for の状態が expect になるまで（IAM の反映を）待ってから全体を測る。"""

    def measure(state: str) -> str:
        if state == '長期キー':
            return sign(creds, key_arn, region)
        if state == 'MFA あり' and mfa is None:
            return '（MFA なし）'
        temporary = session(creds, region, mfa if state == 'MFA あり' else None)
        return sign(temporary, key_arn, region) if temporary else NOT_READY

    deadline = time.time() + timeout
    if wait_for:
        while measure(wait_for) != expect and time.time() < deadline:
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
    def __init__(self, admin: Admin, identity: Dict[str, Any], run_id: str, existing_key: Optional[str] = None) -> None:
        self.admin, self.identity, self.run_id = admin, identity, run_id
        self.report = Report()
        self.existing_key = existing_key
        self.key_arn = ''
        self.alias = f'{ALIAS_PREFIX}{run_id}'

    def name(self, suffix: str) -> str:
        return f'{PREFIX}-{self.run_id}-{suffix}'

    def user_arn(self, user: str) -> str:
        # aws-cn / aws-us-gov でも動くよう、パーティションは接続先の ARN から取る
        return tool.user_arn_for(self.identity, IAM_PATH, user)

    def check(self, user: str) -> Tuple[int, str]:
        return run_tool(['--profile', self.admin.profile, 'check', '--user', user, '--key-arn', self.key_arn])

    def prepare_key(self) -> None:
        """既存の鍵を確かめて使うか、鍵を作る。F のシナリオ用に、このテスト専用の別名をその鍵に付ける。"""
        if self.existing_key:
            metadata = self.admin.call('kms', 'describe-key', {'KeyId': self.existing_key})['KeyMetadata']
            actual = (metadata['KeyUsage'], metadata.get('KeySpec'), metadata['KeyState'])
            if actual != (tool.REQUIRED_KEY_USAGE, tool.REQUIRED_KEY_SPEC, 'Enabled'):
                raise tool.UsageError(
                    f'{self.existing_key} は使えません（{tool.REQUIRED_KEY_USAGE} / {tool.REQUIRED_KEY_SPEC} / Enabled が必要。'
                    f'実際は {" / ".join(str(v) for v in actual)}）'
                )
            self.key_arn = metadata['Arn']
            print(f'既存の鍵を使う: {self.key_arn}', flush=True)
        else:
            key = self.admin.call('kms', 'create-key', {
                'KeySpec': tool.REQUIRED_KEY_SPEC, 'KeyUsage': tool.REQUIRED_KEY_USAGE,
                'Description': f'{PREFIX} {self.run_id}（e2e_kms_signer.py が作成。削除予約済みになる）',
                'Tags': [{'TagKey': CREATED_TAG, 'TagValue': self.run_id}],
            })
            self.key_arn = key['KeyMetadata']['Arn']
            print(f'鍵を作成: {self.key_arn}', flush=True)
        self.admin.call('kms', 'create-alias', {'AliasName': self.alias, 'TargetKeyId': self.key_arn})
        print(f'別名を付与: {self.alias}', flush=True)

    def signer(self, suffix: str, inline_policy: Optional[Dict[str, Any]] = None) -> Tuple[str, Creds]:
        user = self.name(suffix)
        self.admin.call('iam', 'create-user', {'UserName': user, 'Path': IAM_PATH})
        if inline_policy:
            self.admin.call('iam', 'put-user-policy', {
                'UserName': user, 'PolicyName': 'E2EPolicy', 'PolicyDocument': json.dumps(inline_policy),
            })
        creds = self.admin.call('iam', 'create-access-key', {'UserName': user})['AccessKey']
        return user, creds

    def user_policies(self, user: str) -> Set[str]:
        return set(self.admin.call('iam', 'list-user-policies', {'UserName': user})['PolicyNames'])

    def access_key_count(self, user: str) -> int:
        return len(self.admin.call('iam', 'list-access-keys', {'UserName': user})['AccessKeyMetadata'])

    def mfa_device_count(self, user: str) -> int:
        return len(self.admin.call('iam', 'list-mfa-devices', {'UserName': user})['MFADevices'])

    def enable_mfa(self, user: str) -> Tuple[str, str]:
        """仮想 MFA デバイスを作ってユーザーに登録し、(シリアル, 種) を返す。登録が読み取れるまで待つ。"""
        serial, seed = self.admin.create_virtual_mfa(user)
        first = totp(seed, time.time())
        second = totp(seed, wait_next_window())
        self.admin.call('iam', 'enable-mfa-device', {
            'UserName': user, 'SerialNumber': serial, 'AuthenticationCode1': first, 'AuthenticationCode2': second,
        })
        if not wait_until(lambda: self.mfa_device_count(user) > 0):
            raise tool.AwsError('MfaDeviceNotVisible', f'{user} に登録した MFA デバイスが60秒待っても読み取れない')
        return serial, seed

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
        with tempfile.TemporaryDirectory() as folder:
            secret_file = os.path.join(folder, 'access-key.txt')
            code, out = run_tool(['--profile', self.admin.profile, 'onboard', '--user', user, '--key-arn', self.key_arn,
                                  '--path', IAM_PATH, '--secret-file', secret_file, '--yes'])
            creds = read_secret_file(secret_file)
            mode = os.stat(secret_file).st_mode & 0o777 if os.path.exists(secret_file) else None
        if code != tool.EXIT_OK or creds is None:
            self.report.add('A onboard', False, f'終了コード {code}、--secret-file からアクセスキーを読めず\n{out}')
            return
        hidden = creds['SecretAccessKey'] not in out and mode == 0o600
        self.report.add('A onboard', hidden, 'ユーザー・NsuiteKmsSign・NsuiteMfaRegistration・アクセスキーを作成'
                        + ('。シークレットは画面に出ずファイル（600）にだけ書き出す' if hidden
                           else f'。シークレットが画面に出たか、ファイルのパーミッションが 600 でない（{mode and oct(mode)}）'))

        # IAM は書き込み直後の読み取りに古い状態を返すことがある。onboard が作ったものが見えてから先へ進む
        expected = {tool.KMS_POLICY_NAME, tool.REGISTRATION_POLICY_NAME}
        if not wait_until(lambda: expected <= self.user_policies(user) and self.access_key_count(user) > 0):
            self.report.add('A onboard 2回目', False, 'onboard が作ったポリシーとアクセスキーが60秒待っても読み取れない')
            return

        code, out = run_tool(['--profile', self.admin.profile, 'onboard', '--user', user, '--key-arn', self.key_arn,
                              '--path', IAM_PATH, '--yes'])
        self.report.add('A onboard 2回目', code == tool.EXIT_OK and 'ありません' in out, f'終了コード {code}（変更なしのはず）')

        code, out = self.check(user)
        self.report.add('A check（MFA 登録前）', code == tool.EXIT_OK, f'終了コード {code}（登録用ポリシーは期限内の表示だけ）')

        mfa = self.enable_mfa(user)
        code, out = self.check(user)
        self.report.add('A check（MFA 登録後・登録用ポリシーが残る）',
                        code == tool.EXIT_ATTENTION and 'delete-user-policy' in out,
                        f'終了コード {code}（注意と外し方が出るはず）')

        code, out = run_tool(['allow-mfa-registration', '--user', user, '--yes'], tool.AwsCli(self.admin.profile))
        self.report.add('A allow-mfa-registration（MFA 登録後）', code == tool.EXIT_ATTENTION,
                        f'終了コード {code}（登録用ポリシーは付けないはず）')

        self.admin.call('iam', 'delete-user-policy', {'UserName': user, 'PolicyName': tool.REGISTRATION_POLICY_NAME})
        truth = probe(creds, self.key_arn, self.admin.region, mfa, 'MFA あり', PROPAGATION_SECONDS)
        code, out = self.check(user)
        self.report.judge('A check（登録用ポリシーを外した後）', code, out, truth, tool.EXIT_OK,
                          {'長期キー': DENIED, 'MFA なしのセッション': DENIED, 'MFA あり': ALLOWED})

        # 鍵を別名で指定しても、ARN で指定したときと同じ判定になる（別名は鍵のリージョンで引く。CloudShell と同じ）
        with region_env(self.admin.region):
            alias_code, alias_out = run_tool(['--profile', self.admin.profile, 'check', '--user', user, '--key-alias', self.alias])
        self.report.add('A check（--key-alias で指定）', alias_code == code and f'→ {self.key_arn}' in alias_out,
                        f'終了コード {alias_code}（ARN 指定は {code}）。{self.alias} を {self.key_arn} に直せたか')

    # ---- B〜F: MFA なしの経路が残る設定

    def scenario_iam(self, label: str, suffix: str, policy: Dict[str, Any], expected_truth: Dict[str, str]) -> str:
        print(f'\n{label}', flush=True)
        user, creds = self.signer(suffix, policy)
        truth = probe(creds, self.key_arn, self.admin.region, None, '長期キー', PROPAGATION_SECONDS)
        code, out = self.check(user)
        self.report.judge(label, code, out, truth, tool.EXIT_ATTENTION, expected_truth)
        return user

    def onboard_warns(self, label: str, user: str) -> None:
        """MFA なしで署名できる署名者に onboard を流すと、MFA が必須にならないことを知らせる。"""
        code, out = run_tool(['--profile', self.admin.profile, 'onboard', '--user', user, '--key-arn', self.key_arn, '--dry-run'])
        self.report.add(f'{label} onboard の注意', code == tool.EXIT_ATTENTION and 'require-mfa' in out,
                        f'終了コード {code}（注意と require-mfa の案内が出るはず）')

    def scenario_key_policy(self) -> None:
        label = 'D キーポリシーでユーザーを直接許可'
        print(f'\n{label}', flush=True)
        user, creds = self.signer('d')
        sid = f'{DIRECT_USER_SID}{self.run_id}'
        original = self.admin.call('kms', 'get-key-policy', {'KeyId': self.key_arn, 'PolicyName': 'default'})['Policy']
        policy = json.loads(original)
        applied = json.dumps({**policy, 'Statement': tool._as_list(policy.get('Statement')) + [{
            'Sid': sid, 'Effect': 'Allow', 'Principal': {'AWS': self.user_arn(user)},
            'Action': ['kms:Sign', 'kms:GetPublicKey'], 'Resource': '*',
        }]})
        retry(lambda: self.admin.call('kms', 'put-key-policy', {
            'KeyId': self.key_arn, 'PolicyName': 'default', 'Policy': applied,
        }), 'MalformedPolicyDocumentException')
        try:
            truth = probe(creds, self.key_arn, self.admin.region, None, '長期キー', PROPAGATION_SECONDS)
            code, out = self.check(user)
        finally:
            restore_key_policy(self.admin, self.key_arn, original, applied, sid)
        self.report.judge(label, code, out, truth, tool.EXIT_ATTENTION, {'長期キー': ALLOWED})

    def scenario_grant(self) -> None:
        label = 'E Sign のグラント'
        print(f'\n{label}', flush=True)
        user, creds = self.signer('e')
        retry(lambda: self.admin.call('kms', 'create-grant', {
            # 名前は後片付けで探す目印（ユーザーを消した後は、宛先の ARN では探せなくなることがある）
            'KeyId': self.key_arn, 'GranteePrincipal': self.user_arn(user), 'Operations': ['Sign'], 'Name': user,
        }), 'InvalidArnException')
        truth = probe(creds, self.key_arn, self.admin.region, None, '長期キー', GRANT_PROPAGATION_SECONDS)
        code, out = self.check(user)
        self.report.judge(label, code, out, truth, tool.EXIT_ATTENTION, {'長期キー': ALLOWED})

    # ---- G〜J: require-mfa で既存の署名者を MFA 必須に切り替える

    def require_mfa(self, label: str, user: str, creds: Creds, mfa: Tuple[str, str], timeout: int) -> None:
        """MFA なしで署名できることを確かめてから require-mfa を流し、拒否に変わってから check と実際の署名を照合する。"""
        before = probe(creds, self.key_arn, self.admin.region, None, '長期キー', timeout)
        if before['長期キー'] != ALLOWED:
            self.report.add(label, False, f'シナリオの準備が想定どおりでない（require-mfa の前に長期キーで署名できない: {before}）')
            return
        code, out = run_tool(['--profile', self.admin.profile, 'require-mfa', '--user', user, '--key-arn', self.key_arn, '--yes'])
        self.report.add(f'{label} require-mfa', code == tool.EXIT_OK, f'終了コード {code}' + ('' if code == tool.EXIT_OK else f'\n{out}'))
        truth = probe(creds, self.key_arn, self.admin.region, mfa, '長期キー', timeout, expect=DENIED)
        code, out = self.check(user)
        self.report.judge(f'{label} check（require-mfa の後）', code, out, truth, tool.EXIT_OK,
                          {'長期キー': DENIED, 'MFA なしのセッション': DENIED, 'MFA あり': ALLOWED})

    def other_key_sign(self, user: str) -> Optional[str]:
        """--key-arn に指定していない鍵での、長期キーの kms:Sign の判定（simulate は鍵が実在しなくても評価できる）。"""
        other_key = self.key_arn.rsplit('/', 1)[0] + '/00000000-0000-0000-0000-000000000000'
        decisions, _ = tool.simulate(self.admin.cli, self.user_arn(user), [other_key], 'absent', datetime.now(timezone.utc))
        return decisions.get((other_key, 'kms:Sign'))

    def scenario_require_iam(self) -> None:
        label = 'G MFA 条件なしの IAM ポリシー（全部の鍵）'
        print(f'\n{label} → require-mfa', flush=True)
        # 2026-12-14 の手動テストと同じ形。拒否を指定した鍵だけにすると、ほかの鍵が MFA なしで使えるまま残る
        user, creds = self.signer('g', self.sign_policy(None, resource='*'))
        before = self.other_key_sign(user)
        self.require_mfa(label, user, creds, self.enable_mfa(user), PROPAGATION_SECONDS)
        after = self.other_key_sign(user)
        self.report.add(f'{label} 指定していない鍵', before == 'allowed' and after == 'explicitDeny',
                        f'長期キーの kms:Sign: require-mfa の前 {before}、後 {after}（allowed → explicitDeny のはず）')

    def scenario_require_key_policy(self) -> None:
        label = 'H キーポリシーでユーザーを直接許可'
        print(f'\n{label} → require-mfa', flush=True)
        user, creds = self.signer('h')
        mfa = self.enable_mfa(user)
        sid = f'{DIRECT_USER_SID}{self.run_id}'
        original = self.admin.call('kms', 'get-key-policy', {'KeyId': self.key_arn, 'PolicyName': 'default'})['Policy']
        policy = json.loads(original)
        applied = json.dumps({**policy, 'Statement': tool._as_list(policy.get('Statement')) + [{
            'Sid': sid, 'Effect': 'Allow', 'Principal': {'AWS': self.user_arn(user)},
            'Action': ['kms:Sign', 'kms:GetPublicKey'], 'Resource': '*',
        }]})
        retry(lambda: self.admin.call('kms', 'put-key-policy', {
            'KeyId': self.key_arn, 'PolicyName': 'default', 'Policy': applied,
        }), 'MalformedPolicyDocumentException')
        try:
            self.require_mfa(label, user, creds, mfa, PROPAGATION_SECONDS)
        finally:
            restore_key_policy(self.admin, self.key_arn, original, applied, sid)

    def scenario_require_grant(self) -> None:
        label = 'I Sign のグラント'
        print(f'\n{label} → require-mfa', flush=True)
        user, creds = self.signer('i')
        mfa = self.enable_mfa(user)
        retry(lambda: self.admin.call('kms', 'create-grant', {
            'KeyId': self.key_arn, 'GranteePrincipal': self.user_arn(user), 'Operations': ['Sign'], 'Name': user,
        }), 'InvalidArnException')
        self.require_mfa(label, user, creds, mfa, GRANT_PROPAGATION_SECONDS)

    def scenario_require_without_device(self) -> None:
        label = 'J MFA デバイスの無い署名者に require-mfa'
        print(f'\n{label}', flush=True)
        user, _ = self.signer('j', self.sign_policy(None))
        code, out = run_tool(['--profile', self.admin.profile, 'require-mfa', '--user', user, '--key-arn', self.key_arn, '--yes'])
        attached = tool.REQUIRE_MFA_POLICY_NAME in self.user_policies(user)
        self.report.add(label, code == tool.EXIT_ATTENTION and not attached and 'allow-mfa-registration' in out,
                        f'終了コード {code}、{tool.REQUIRE_MFA_POLICY_NAME} は{"付いた" if attached else "付いていない"}（止まるはず）')

    def run(self) -> bool:
        self.prepare_key()
        mfa_if_exists = {'BoolIfExists': {'aws:MultiFactorAuthPresent': 'true'}}
        by_alias = {'ForAnyValue:StringEquals': {'kms:ResourceAliases': [self.alias]}}
        steps: List[Tuple[str, Callable[[], None]]] = [
            ('A', self.scenario_onboard),
            ('B', lambda: self.onboard_warns('B', self.scenario_iam(
                'B MFA 条件なしの IAM ポリシー', 'b', self.sign_policy(None),
                {'長期キー': ALLOWED, 'MFA なしのセッション': ALLOWED}))),
            ('C', lambda: self.scenario_iam('C BoolIfExists の MFA 条件', 'c', self.sign_policy(mfa_if_exists),
                                            {'長期キー': ALLOWED, 'MFA なしのセッション': DENIED})),
            ('D', self.scenario_key_policy),
            ('E', self.scenario_grant),
            ('F', lambda: self.scenario_iam('F 別名の条件で絞った許可（MFA 条件なし）', 'f', self.sign_policy(by_alias, '*'),
                                            {'長期キー': ALLOWED})),
            ('G', self.scenario_require_iam),
            ('H', self.scenario_require_key_policy),
            ('I', self.scenario_require_grant),
            ('J', self.scenario_require_without_device),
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


def run_id_of(name: str) -> Optional[str]:
    """このスクリプトが付けた名前（kmssigner-e2e-<run_id> または kmssigner-e2e-<run_id>-<記号>）から run_id を取る。"""
    if not name.startswith(f'{PREFIX}-'):
        return None
    found = name[len(PREFIX) + 1:].split('-', 1)[0]
    return found if RUN_ID_PATTERN.match(found) else None


def owned(name: str, run_id: Optional[str]) -> bool:
    """run_id の実行が付けた名前か（run_id が None なら、どの実行のものでも）。"""
    found = run_id_of(name)
    return found is not None and (run_id is None or found == run_id)


def is_test_sid(sid: str, run_id: Optional[str]) -> bool:
    """run_id の実行がキーポリシーに足した文の Sid か（run_id が None なら、どの実行のものでも）。"""
    if not sid.startswith(DIRECT_USER_SID):
        return False
    found = sid[len(DIRECT_USER_SID):]
    return bool(RUN_ID_PATTERN.match(found)) and (run_id is None or found == run_id)


def without_statements(policy: Dict[str, Any], remove: Callable[[str], bool]) -> Tuple[Dict[str, Any], int]:
    """Sid が remove に当たる文を除いたキーポリシーと、除いた数を返す。Statement が1つだけのオブジェクトでも扱う。"""
    statements = tool._as_list(policy.get('Statement'))
    kept = [st for st in statements if not remove(str(st.get('Sid', '')))]
    return {**policy, 'Statement': kept}, len(statements) - len(kept)


def restore_key_policy(admin: Admin, key_arn: str, original: str, applied: str, sid: str) -> None:
    """シナリオ D で足した文を外す。テスト中に他で変わっていなければ、取得したときの文字列のまま戻す。

    変わっていたら、その変更を巻き戻さないよう、今のキーポリシーから足した文だけを外す。
    """
    current = admin.call('kms', 'get-key-policy', {'KeyId': key_arn, 'PolicyName': 'default'})['Policy']
    if json.loads(current) == json.loads(applied):
        restored = original
        message = 'キーポリシーを元に戻した'
    else:
        restored = json.dumps(without_statements(json.loads(current), lambda found: found == sid)[0])
        message = 'テスト中にキーポリシーが他で変わっていたため、足した文だけを外した'
    admin.call('kms', 'put-key-policy', {'KeyId': key_arn, 'PolicyName': 'default', 'Policy': restored})
    print(f'  {message}', flush=True)


class Cleanup:
    """run_id の実行が作ったもの（None ならすべての実行の分）を消す。

    - 1つ失敗しても残りを続け、失敗したものの一覧を返す（MFA なしで署名できるテスト用ユーザーを残さないため）
    - 鍵のグラントとキーポリシーの文は、ユーザーより先に外す（ユーザーを消すと、宛先の ARN で探せなくなることがある）
    - 削除を予約する鍵は、作成タグの値が別名の run_id と同じもの（その実行が作った鍵）だけ。
      --key-arn で渡された鍵と、削除予約済みの鍵は予約しない
    - 鍵の扱いが決まらないうちは別名を外さない（次の --cleanup で、別名から鍵を探せるようにする）
    """

    def __init__(self, admin: Admin, run_id: Optional[str], existing_key: Optional[str]) -> None:
        self.admin, self.run_id, self.existing_key = admin, run_id, existing_key
        self.protected = existing_key.rsplit('/', 1)[-1] if existing_key else None
        self.failures: List[str] = []

    def attempt(self, what: str, action: Callable[[], Any]) -> Any:
        """action を実行し、AWS のエラーなら記録して None を返す。"""
        try:
            return action()
        except tool.AwsError as error:
            self.failures.append(f'{what}: {error}')
            print(f'  ✗ {what}: {error}', flush=True)
            return None

    def run(self) -> List[str]:
        scope = f'{PREFIX}-{self.run_id}' if self.run_id else f'{PREFIX}-（すべての実行）'
        print(f'\n後片付け（{scope}）', flush=True)
        listed = self.attempt('別名の一覧', lambda: self.admin.call('kms', 'list-aliases', {}))
        aliases = [a for a in (listed or {}).get('Aliases', [])
                   if a['AliasName'].startswith('alias/') and owned(a['AliasName'][len('alias/'):], self.run_id)]
        keys = self.describe_keys([a.get('TargetKeyId') for a in aliases] + [self.existing_key])
        for metadata in keys.values():
            self.clean_key(metadata)
        self.delete_users()
        self.delete_devices()
        for alias in aliases:
            self.retire_alias(alias, keys)
        return self.failures

    def describe_keys(self, refs: List[Optional[str]]) -> Dict[str, Dict[str, Any]]:
        """鍵 ID ごとの KeyMetadata。別名の指す先（鍵 ID）と --key-arn（ARN）の重なりは1つにまとめる。"""
        keys: Dict[str, Dict[str, Any]] = {}
        for ref in [r for r in refs if r]:
            key_id = ref.rsplit('/', 1)[-1]
            if key_id in keys:
                continue
            described = self.attempt(f'鍵 {ref} の確認', lambda: self.admin.call('kms', 'describe-key', {'KeyId': ref}))
            if described:
                keys[key_id] = described['KeyMetadata']
        return keys

    def clean_key(self, metadata: Dict[str, Any]) -> None:
        """鍵に残ったテスト用のグラントとキーポリシーの文を外す。"""
        key_arn = metadata['Arn']
        if metadata.get('KeyState') == 'PendingDeletion':
            print(f'  鍵 {key_arn} は削除予約済みのため、グラントとキーポリシーはそのまま')
            return
        listed = self.attempt(f'鍵 {key_arn} のグラントの一覧',
                              lambda: self.admin.call('kms', 'list-grants', {'KeyId': key_arn}))
        for grant in [g for g in (listed or {}).get('Grants', []) if self.is_test_grant(g)]:
            revoked = self.attempt(f'グラント {grant["GrantId"]}', lambda: self.admin.call(
                'kms', 'revoke-grant', {'KeyId': key_arn, 'GrantId': grant['GrantId']}))
            if revoked is not None:
                print(f'  - グラント {grant["GrantId"]}（{grant.get("Name") or grant.get("GranteePrincipal")}）')
        fetched = self.attempt(f'鍵 {key_arn} のキーポリシー', lambda: self.admin.call(
            'kms', 'get-key-policy', {'KeyId': key_arn, 'PolicyName': 'default'}))
        if not fetched:
            return
        policy, removed = without_statements(json.loads(fetched['Policy']), lambda sid: is_test_sid(sid, self.run_id))
        if removed and self.attempt(f'鍵 {key_arn} のキーポリシーの文', lambda: self.admin.call(
                'kms', 'put-key-policy', {'KeyId': key_arn, 'PolicyName': 'default', 'Policy': json.dumps(policy)},
        )) is not None:
            print(f'  - キーポリシーの文 {removed} 件（{DIRECT_USER_SID}...）')

    def is_test_grant(self, grant: Dict[str, Any]) -> bool:
        principal = grant.get('GranteePrincipal', '')
        marker = f':user{IAM_PATH}'
        user = principal.split(marker, 1)[1] if marker in principal else ''
        return owned(grant.get('Name', ''), self.run_id) or owned(user, self.run_id)

    def delete_users(self) -> None:
        listed = self.attempt('IAM ユーザーの一覧', lambda: self.admin.call('iam', 'list-users', {'PathPrefix': IAM_PATH}))
        for user in [u['UserName'] for u in (listed or {}).get('Users', []) if owned(u['UserName'], self.run_id)]:
            if self.attempt(f'IAM ユーザー {user}', lambda: self.delete_user(user)) is not None:
                print(f'  - IAM ユーザー {user}')

    def delete_user(self, user: str) -> bool:
        call = self.admin.call
        for serial in [d['SerialNumber'] for d in call('iam', 'list-mfa-devices', {'UserName': user})['MFADevices']]:
            call('iam', 'deactivate-mfa-device', {'UserName': user, 'SerialNumber': serial})
        for policy in call('iam', 'list-user-policies', {'UserName': user})['PolicyNames']:
            call('iam', 'delete-user-policy', {'UserName': user, 'PolicyName': policy})
        for key in call('iam', 'list-access-keys', {'UserName': user})['AccessKeyMetadata']:
            call('iam', 'delete-access-key', {'UserName': user, 'AccessKeyId': key['AccessKeyId']})
        call('iam', 'delete-user', {'UserName': user})
        return True

    def delete_devices(self) -> None:
        listed = self.attempt('仮想 MFA デバイスの一覧', lambda: self.admin.call(
            'iam', 'list-virtual-mfa-devices', {'AssignmentStatus': 'Unassigned'}))
        marker = f':mfa{IAM_PATH}'
        for serial in [d['SerialNumber'] for d in (listed or {}).get('VirtualMFADevices', [])]:
            if marker not in serial or not owned(serial.split(marker, 1)[1], self.run_id):
                continue
            if self.attempt(f'仮想 MFA デバイス {serial}', lambda: self.admin.call(
                    'iam', 'delete-virtual-mfa-device', {'SerialNumber': serial})) is not None:
                print(f'  - 仮想 MFA デバイス {serial}')

    def retire_alias(self, alias: Dict[str, Any], keys: Dict[str, Dict[str, Any]]) -> None:
        name, target = alias['AliasName'], alias.get('TargetKeyId')
        if target and (target not in keys or not self.settle_key(name, keys[target])):
            print(f'  別名 {name} は、鍵の扱いが決まらないため残す（--cleanup で再実行できる）')
            return
        if self.attempt(f'別名 {name}', lambda: self.admin.call('kms', 'delete-alias', {'AliasName': name})) is not None:
            print(f'  - 別名 {name}')

    def settle_key(self, alias_name: str, metadata: Dict[str, Any]) -> bool:
        """別名の指す鍵について、削除を予約するかを決めて実行する。決まらなかったら False。"""
        key_arn = metadata['Arn']
        if metadata['KeyId'] == self.protected:
            print(f'  鍵 {key_arn} は --key-arn で渡された鍵のため消さない')
            return True
        if metadata.get('KeyState') == 'PendingDeletion':
            print(f'  鍵 {key_arn} は削除予約済み')
            return True
        listed = self.attempt(f'鍵 {key_arn} のタグ', lambda: self.admin.call(
            'kms', 'list-resource-tags', {'KeyId': key_arn}))
        if listed is None:
            return False
        created_by = next((t['TagValue'] for t in listed.get('Tags', []) if t['TagKey'] == CREATED_TAG), None)
        if created_by is None or created_by != run_id_of(alias_name[len('alias/'):]):
            if created_by:
                print(f'  鍵 {key_arn} は別の実行（{created_by}）が作った鍵のため消さない')
            return True
        scheduled = self.attempt(f'鍵 {key_arn} の削除予約', lambda: self.admin.call(
            'kms', 'schedule-key-deletion', {'KeyId': key_arn, 'PendingWindowInDays': 7}))
        if scheduled is None:
            return False
        print(f'  - 鍵 {key_arn}（このスクリプトが作った鍵。7日後に削除）')
        return True


def cleanup(admin: Admin, run_id: Optional[str], existing_key: Optional[str] = None) -> List[str]:
    """run_id の実行が作ったもの（None ならすべての実行の分）を消し、消せなかったものの一覧を返す。"""
    return Cleanup(admin, run_id, existing_key).run()


def report_cleanup(failures: List[str]) -> int:
    if not failures:
        return tool.EXIT_OK
    print('\n後片付けで失敗したもの（残っている可能性があります。原因を直してから --cleanup で実行し直してください）:')
    for failure in failures:
        print(f'  ✗ {failure}')
    return tool.EXIT_ERROR


# ---------------------------------------------------------------- 入口


def main() -> int:
    parser = argparse.ArgumentParser(description='nsuite_kms_signer.py を検証用の AWS アカウントで一通り動かす')
    parser.add_argument('--profile', required=True, help='検証用アカウントの管理者権限の profile')
    parser.add_argument('--account-id', required=True, help='検証用アカウントの ID。profile の接続先と違えば中止する')
    parser.add_argument('--key-arn', help='テストに使う既存の鍵（secp256k1 の署名用）の ARN。省略すると鍵を作る')
    parser.add_argument('--region', help='鍵を作るリージョン（--key-arn を渡すときは ARN から取る）')
    parser.add_argument('--cleanup', action='store_true', help='テストはせず、このスクリプトが作って残ったものを消す')
    parser.add_argument('--run-id', type=run_id_arg,
                        help='--cleanup で、この実行の分だけを消す（省略するとすべての実行の分。--keep のときに表示される）')
    parser.add_argument('--keep', action='store_true', help='調査用に、作ったものを消さずに残す')
    parser.add_argument('--yes', action='store_true', help='確認を省略する')
    args = parser.parse_args()
    if args.run_id and not args.cleanup:
        parser.error('--run-id は --cleanup と一緒に使う')

    region = args.region
    if args.key_arn:
        try:
            key_region, key_account = tool.parse_key_arn(args.key_arn)
        except tool.UsageError as error:
            parser.error(str(error))
        if key_account != args.account_id:
            parser.error(f'--key-arn のアカウント {key_account} が --account-id と違う')
        if region and region != key_region:
            parser.error(f'--region {region} が --key-arn のリージョン {key_region} と違う')
        region = key_region
    if not region:
        parser.error('--key-arn か --region のどちらかが必要')

    admin = Admin(args.profile, region)
    try:
        identity = admin.call('sts', 'get-caller-identity')
    except tool.AwsError as error:
        print(f'中止: profile {args.profile} で AWS に接続できません: {error}', file=sys.stderr)
        return 2
    if identity['Account'] != args.account_id:
        print(f'中止: profile {args.profile} の接続先は {identity["Account"]}（指定は {args.account_id}）', file=sys.stderr)
        return 2
    print(f'接続先: {identity["Account"]}（{identity["Arn"]}）、リージョン {region}')
    if args.cleanup:
        return run_cleanup(admin, args)

    run_id = datetime.now(timezone.utc).strftime(RUN_ID_FORMAT)
    if args.key_arn:
        key_plan = (f'既存の鍵 {args.key_arn} に、別名とグラントを足し、キーポリシーに一時的に1文足します'
                    '（終わったら外します。テスト中に他でキーポリシーが変わっても、その変更は残します。'
                    '鍵は消しません。テスト中はこの鍵を使う他の処理に注意）')
    else:
        key_plan = 'secp256k1 の鍵を1本作ります（終わったら7日後の削除を予約します）'
    print(f'IAM ユーザー10人（{IAM_PATH}{PREFIX}-{run_id}-*）と仮想 MFA デバイスを作り、終わったら消します。{key_plan}')
    if not args.yes and not confirmed():
        return 1
    e2e = E2E(admin, identity, run_id, args.key_arn)
    failures: List[str] = []
    try:
        ok = e2e.run()
    except (tool.UsageError, tool.AwsError) as error:
        print(f'中止: {error}', file=sys.stderr)
        ok = False
    finally:
        if args.keep:
            hint = f'--cleanup --run-id {run_id}' + (f' --key-arn {args.key_arn}' if args.key_arn else '')
            print(f'\n--keep のため残しています。消すときは {hint} を付けて実行してください')
        else:
            # 鍵を確かめる前に止まった場合は、渡された鍵に何も足していないので触れない
            failures = cleanup(admin, run_id, (e2e.key_arn or None) if args.key_arn else None)
    print('\nすべて想定どおり' if ok else '\n想定と違う結果があります（上の ✗）')
    return report_cleanup(failures) or (tool.EXIT_OK if ok else tool.EXIT_ATTENTION)


def confirmed() -> bool:
    return input('続けますか [y/N]: ').strip().lower() in ('y', 'yes')


def run_cleanup(admin: Admin, args: argparse.Namespace) -> int:
    if args.run_id:
        scope = f'run_id {args.run_id} の実行'
    else:
        scope = 'すべての実行（他の人が --keep で残している分も含む）'
    key_note = f'。{args.key_arn} からはテスト用のグラントと文だけを外し、鍵は消しません' if args.key_arn else ''
    print(f'{scope}が作ったもの（{IAM_PATH} の {PREFIX}-* のユーザー、{ALIAS_PREFIX}* の別名など）を消します{key_note}')
    if not args.yes and not confirmed():
        return 1
    return report_cleanup(cleanup(admin, args.run_id, args.key_arn))


if __name__ == '__main__':
    sys.exit(main())
