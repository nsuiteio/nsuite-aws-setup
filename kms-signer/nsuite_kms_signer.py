#!/usr/bin/env python3
"""N Suite の AWS KMS 署名（アクセスキー方式）の MFA 設定を、インフラ担当が検証・発行するためのツール。

AWS CloudShell にこのファイルをアップロードして、そのまま実行できる（Python 3.9 以上と AWS CLI v2 だけを使う）。
使い方は同じフォルダの README.md を参照。

  python3 nsuite_kms_signer.py check --user <IAM ユーザー名> --key-address <鍵のアドレス 0x…>
  python3 nsuite_kms_signer.py onboard --user <IAM ユーザー名> --key-address <鍵のアドレス 0x…> --secret-file <書き出し先> --dry-run
  python3 nsuite_kms_signer.py allow-mfa-registration --user <IAM ユーザー名> --hours 1
  python3 nsuite_kms_signer.py require-mfa --user <IAM ユーザー名> --key-address <鍵のアドレス 0x…> --dry-run

鍵は --key-address（アドレス）・--key-alias（別名）・--key-arn（ARN）のどれでも指定できる。
--dry-run の後には、--dry-run を外した次のコマンドを表示する。

終了コード: 0 = 問題なし / 1 = 注意あり・中止した / 2 = 引数の誤り・AWS の呼び出しの失敗
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

VERSION = '3.0.1'
KMS_POLICY_NAME = 'NsuiteKmsSign'
REGISTRATION_POLICY_NAME = 'NsuiteMfaRegistration'
# 手作業の手順（nst-docs）が以前付けていた登録用ポリシーの名前。check と require-mfa は両方を登録用として扱う
LEGACY_REGISTRATION_POLICY_NAME = 'NWalletMfaRegistration'
REGISTRATION_POLICY_NAMES = (REGISTRATION_POLICY_NAME, LEGACY_REGISTRATION_POLICY_NAME)
# 既存の署名者を MFA 必須に切り替える拒否のポリシー（require-mfa が付ける）
REQUIRE_MFA_POLICY_NAME = 'NsuiteRequireMfa'
# Terraform のモジュール（kms-signer/terraform）で作った署名者に付くタグ。NsuiteKmsSign・NsuiteRequireMfa を
# このツールで書き換えると次の apply で戻されるため、付いていれば書き換えずに止める。値は main.tf と合わせる
TERRAFORM_TAG = ('ManagedBy', 'nsuite-kms-signer-terraform')
# IAM ユーザーのインラインポリシーの合計の上限（空白は数えない）
INLINE_POLICY_LIMIT = '2,048'
# N Suite のウォレットは一時認証情報を1時間で取得するため、これより短い MultiFactorAuthAge は署名が途中で拒否される
MFA_MAX_AGE_SECONDS = 3600
# 期限内はアクセスキーだけで MFA デバイスを追加できるので短いほど安全。他社に試用のアクセスキーを渡して
# 先方の都合で登録してもらう場合に備えて、7日まで取れるようにする
MAX_REGISTRATION_HOURS = 168
# N Suite のウォレットとモバイルアプリが鍵ごとに呼ぶ KMS の操作。N Suite のウォレット（nst-wallet の
# lib/offscreen/kmsCandidateScan.ts と KmsOffscreenSigner.ts）・モバイルアプリ（nst-mobile-app の lib/KmsNCloudKey.ts）で
# 呼ぶ操作が変わったら、ここも合わせる。ListKeyPolicies はモバイルアプリが「アドレスを取得」で DescribeKey と並べて呼び、
# ListKeyPolicies だけが拒否されると取得全体が失敗する（両方拒否された鍵は一覧から外すだけ）
NSUITE_KEY_ACTIONS = ['kms:DescribeKey', 'kms:GetPublicKey', 'kms:ListKeyPolicies', 'kms:Sign']
# 鍵を限定できない一覧の操作。ListAliases は「鍵を選択」画面でエイリアス名（アドレス）を出すのに使う
# （nst-wallet の lib/offscreen/kmsCandidateScan.ts。失敗しても画面は出るが、エイリアス名が出なくなる）
NSUITE_LIST_ACTIONS = ['kms:ListAliases', 'kms:ListKeys']
# MFA なしで許されると署名の MFA を迂回できる操作。グラント経由の利用には IAM の MFA 条件が掛からないため、
# 自分にグラントを作れる（CreateGrant）・キーポリシーを書き換えられる（PutKeyPolicy）のも抜け道になる
BYPASS_ACTIONS = ['kms:Sign', 'kms:CreateGrant', 'kms:PutKeyPolicy']
CHECK_ACTIONS = ['kms:Sign', 'kms:GetPublicKey', 'kms:CreateGrant', 'kms:PutKeyPolicy']
# simulate する MFA の状態: absent = 長期キー（MFA のキー自体が無い）/ false = MFA なしの GetSessionToken / true = MFA あり
MFA_STATES = ('absent', 'false', 'true')
# simulate に渡す（または長期キーを表すためにわざと渡さない）MFA の条件キー
MFA_CONTEXT_KEYS = ('aws:multifactorauthpresent', 'aws:multifactorauthage')
REQUIRED_KEY_USAGE = 'SIGN_VERIFY'
REQUIRED_KEY_SPEC = 'ECC_SECG_P256K1'
JST = timezone(timedelta(hours=9))

KEY_ARN_PATTERN = re.compile(r'^arn:aws[a-z-]*:kms:([a-z0-9-]+):(\d{12}):key/[A-Za-z0-9-]+$')
# 鍵のアドレス。nsuite-kmscli は鍵の別名を alias/<アドレス>（EIP-55 の大文字小文字）にする
ADDRESS_PATTERN = re.compile(r'^0x[0-9a-fA-F]{40}$')
USER_ARN_PATTERN = re.compile(r'^arn:(aws[a-z-]*):iam::(\d{12}):user/')
ACCOUNT_ID_PATTERN = re.compile(r'^\d{12}$')
AWS_ERROR_PATTERN = re.compile(r'An error occurred \(([^)]+)\)')

EXIT_OK = 0
EXIT_ATTENTION = 1
EXIT_ERROR = 2


class UsageError(Exception):
    """引数や前提が誤っていて、何も変更せずに止める。"""


class AwsError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f'{code}: {message}')
        self.code = code
        self.message = message


class AwsCli:
    """aws CLI を呼ぶ。パラメータは API の名前のまま --cli-input-json で渡す（クォートや一時ファイルを避ける）。"""

    def __init__(self, profile: Optional[str] = None, runner: Callable[..., Any] = subprocess.run) -> None:
        self.profile = profile
        self.runner = runner

    def call(
        self,
        service: str,
        operation: str,
        params: Optional[Dict[str, Any]] = None,
        region: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = ['aws', service, operation, '--output', 'json']
        if self.profile:
            args += ['--profile', self.profile]
        if region:
            args += ['--region', region]
        if params:
            args += ['--cli-input-json', json.dumps(params, ensure_ascii=False)]
        try:
            completed = self.runner(args, capture_output=True, text=True)
        except FileNotFoundError:
            raise AwsError('AwsCliNotFound', 'aws コマンドが見つかりません（AWS CLI v2 が必要です）') from None
        if completed.returncode != 0:
            stderr = completed.stderr.strip()
            match = AWS_ERROR_PATTERN.search(stderr)
            raise AwsError(match.group(1) if match else 'AwsCliError', stderr)
        return json.loads(completed.stdout) if completed.stdout.strip() else {}


# ---------------------------------------------------------------- 純粋関数


def parse_key_arn(value: str) -> Tuple[str, str]:
    """KMS 鍵の ARN から (リージョン, アカウント ID) を返す。simulate には ARN が要るので、エイリアスや鍵 ID は受け付けない。"""
    match = KEY_ARN_PATTERN.match(value)
    if not match:
        raise UsageError(
            f'KMS 鍵の ARN を指定してください（例: arn:aws:kms:ap-northeast-1:123456789012:key/...）: {value}'
        )
    return match.group(1), match.group(2)


def registration_deadline(now: datetime, hours: float) -> str:
    """登録用ポリシーの期限（aws:CurrentTime と比べる UTC の ISO 8601）。"""
    if not 0 < hours <= MAX_REGISTRATION_HOURS:
        raise UsageError(
            f'期限の長さは 0 より大きく {MAX_REGISTRATION_HOURS} 時間（{MAX_REGISTRATION_HOURS // 24}日）以下にしてください: {hours}'
        )
    deadline = now.astimezone(timezone.utc) + timedelta(hours=hours)
    return deadline.replace(microsecond=0).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_deadline(value: str) -> datetime:
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def format_jst(deadline: str) -> str:
    return parse_deadline(deadline).astimezone(JST).strftime('%Y-%m-%d %H:%M（日本時間）')


def mfa_condition() -> Dict[str, Any]:
    return {
        'Bool': {'aws:MultiFactorAuthPresent': 'true'},
        'NumericLessThanEquals': {'aws:MultiFactorAuthAge': str(MFA_MAX_AGE_SECONDS)},
    }


def build_kms_policy(key_arns: Sequence[str]) -> Dict[str, Any]:
    """署名者に付ける KMS の許可。MFA の条件（1時間以内の MFA）をすべての文に付ける。"""
    return {
        'Version': '2012-10-17',
        'Statement': [
            {
                'Sid': 'NsuiteListKeysAndAliases',
                'Effect': 'Allow',
                'Action': list(NSUITE_LIST_ACTIONS),
                'Resource': '*',
                'Condition': mfa_condition(),
            },
            {
                'Sid': 'NsuiteUseKeys',
                'Effect': 'Allow',
                'Action': list(NSUITE_KEY_ACTIONS),
                'Resource': list(key_arns),
                'Condition': mfa_condition(),
            },
        ],
    }


def build_require_mfa_policy() -> Dict[str, Any]:
    """MFA が無い、または MFA から1時間を超えたときに、すべての鍵で署名とその迂回を拒否する。

    明示的な拒否は、許可がインライン・管理ポリシー・グループ・キーポリシー・グラントのどこにあっても優先されるため、
    既存の許可を探して直さずに済む。長期キーには MFA のキー自体が無いので、拒否側は BoolIfExists にする
    （許可側の Bool とは逆。Bool では長期キーを拒否できない）。公開鍵の取得は秘密ではないので拒否しない。
    文面は固定で、README と nst-docs の手作業の手順で貼る JSON と同じ（鍵で絞ると、指定していない鍵が
    MFA なしで使えるまま残り、手作業の結果とも食い違う）。
    """
    statement = {'Effect': 'Deny', 'Action': list(BYPASS_ACTIONS), 'Resource': '*'}
    return {
        'Version': '2012-10-17',
        'Statement': [
            {
                'Sid': 'NsuiteDenyWithoutMfa',
                **statement,
                'Condition': {'BoolIfExists': {'aws:MultiFactorAuthPresent': 'false'}},
            },
            {
                'Sid': 'NsuiteDenyOldMfa',
                **statement,
                'Condition': {'NumericGreaterThan': {'aws:MultiFactorAuthAge': str(MFA_MAX_AGE_SECONDS)}},
            },
        ],
    }


def build_registration_policy(user_arn: str, deadline: str) -> Dict[str, Any]:
    """MFA 登録用ポリシー。docs の `${aws:username}` の代わりにユーザーの ARN を書き、パス付きのユーザーにも一致させる。"""
    match = USER_ARN_PATTERN.match(user_arn)
    if not match:
        raise UsageError(f'IAM ユーザーの ARN ではありません: {user_arn}')
    partition, account = match.groups()
    until = {'DateLessThan': {'aws:CurrentTime': deadline}}
    return {
        'Version': '2012-10-17',
        'Statement': [
            {
                'Sid': 'AllowCreateMfaDeviceUntilDeadline',
                'Effect': 'Allow',
                'Action': 'iam:CreateVirtualMFADevice',
                'Resource': f'arn:{partition}:iam::{account}:mfa/*',
                'Condition': until,
            },
            {
                'Sid': 'AllowEnableOwnMfaUntilDeadline',
                'Effect': 'Allow',
                'Action': ['iam:EnableMFADevice', 'iam:ListMFADevices'],
                'Resource': user_arn,
                'Condition': until,
            },
        ],
    }


# 期限の条件として読む演算子（IAM の演算子・条件キーは大文字小文字を区別しない）
DEADLINE_OPERATORS = ('datelessthan', 'datelessthanequals', 'datelessthanifexists', 'datelessthanequalsifexists')


def _normalize_deadline(value: Any) -> Optional[str]:
    """ISO 8601 の日時を UTC の `YYYY-MM-DDTHH:MM:SSZ` にそろえる。読めなければ None。"""
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def registration_deadline_of(policy: Dict[str, Any]) -> Optional[str]:
    """登録用ポリシーの期限（UTC）。手で直したポリシーも読めるように書き方の揺れを許し、読めなければ None（無期限扱い）。"""
    for statement in _as_list(policy.get('Statement')):
        condition = statement.get('Condition') if isinstance(statement, dict) else None
        if not isinstance(condition, dict):
            continue
        for operator, entries in condition.items():
            if operator.lower() not in DEADLINE_OPERATORS or not isinstance(entries, dict):
                continue
            for key, value in entries.items():
                if key.lower() == 'aws:currenttime':
                    deadlines = [_normalize_deadline(v) for v in _as_list(value)]
                    if deadlines and all(deadlines):
                        return max(d for d in deadlines if d)
    return None


def decode_policy_document(document: Any) -> Dict[str, Any]:
    """get-user-policy の PolicyDocument は API では URL エンコードの文字列。CLI が展開した dict でも受け付ける。"""
    if isinstance(document, dict):
        return document
    return json.loads(urllib.parse.unquote(document))


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _matches_action(patterns: Sequence[str], action: str) -> bool:
    return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in patterns)


def _covers_action(statement: Dict[str, Any], action: str) -> bool:
    if statement.get('NotAction') is not None:
        return not _matches_action(_as_list(statement['NotAction']), action)
    return _matches_action(_as_list(statement.get('Action')), action)


def _principal_reaches_user(principal: Any, user_arn: str) -> bool:
    """アカウントの root への委任は IAM の判定（simulate）に任せるので含めない。"""
    if principal == '*':
        return True
    if not isinstance(principal, dict):
        return False
    for value in _as_list(principal.get('AWS')):
        if value == '*' or value == user_arn:
            return True
    return False


def _requires_bool_true(condition: Any, condition_key: str) -> bool:
    """Bool で condition_key=true を求めているか。BoolIfExists はキーが無いリクエスト（長期キー）を素通りさせる。"""
    if not isinstance(condition, dict):
        return False
    for operator, entries in condition.items():
        if operator.lower() != 'bool' or not isinstance(entries, dict):
            continue
        for key, value in entries.items():
            if key.lower() == condition_key.lower() and [str(v).lower() for v in _as_list(value)] == ['true']:
                return True
    return False


class Bypass(NamedTuple):
    """鍵側（キーポリシー・グラント）にある、MFA なしで署名（またはその迂回）ができる経路。"""

    message: str
    actions: Tuple[str, ...]


def _bypass_actions_of(statement: Dict[str, Any]) -> List[str]:
    condition = statement.get('Condition')
    if _requires_bool_true(condition, 'aws:MultiFactorAuthPresent'):
        return []
    actions = [a for a in BYPASS_ACTIONS if _covers_action(statement, a)]
    # AWS のサービス（EBS など）のためだけのグラントは、自分に Sign のグラントを作る用途に使えない
    if _requires_bool_true(condition, 'kms:GrantIsForAWSResource'):
        actions = [a for a in actions if a != 'kms:CreateGrant']
    return actions


def _user_allow_statements(policy: Dict[str, Any], user_arn: str) -> List[Tuple[int, Dict[str, Any]]]:
    """キーポリシーのうち、そのユーザー（または全員）に何かを許可している文と、その位置。"""
    return [
        (index, statement)
        for index, statement in enumerate(_as_list(policy.get('Statement')))
        if statement.get('Effect') == 'Allow' and _principal_reaches_user(statement.get('Principal'), user_arn)
    ]


def find_key_policy_bypasses(policy: Dict[str, Any], user_arn: str) -> List[Bypass]:
    """キーポリシーで、そのユーザーに MFA の条件なしで署名（またはその迂回）を許している文を探す。"""
    found = []
    for index, statement in _user_allow_statements(policy, user_arn):
        actions = _bypass_actions_of(statement)
        if actions:
            sid = statement.get('Sid') or f'{index + 1} 番目の文'
            message = f'キーポリシーの「{sid}」が MFA の条件なしで {", ".join(actions)} を許可しています'
            found.append(Bypass(message, tuple(actions)))
    return found


def key_policy_allows_sign(policy: Dict[str, Any], user_arn: str) -> bool:
    """キーポリシーがそのユーザーに kms:Sign を許しているか（条件は問わない）。simulate はキーポリシーを評価しない。"""
    return any(_covers_action(statement, 'kms:Sign') for _, statement in _user_allow_statements(policy, user_arn))


def _sign_grants(grants: Sequence[Dict[str, Any]], user_arn: str) -> List[Dict[str, Any]]:
    return [g for g in grants if g.get('GranteePrincipal') == user_arn and 'Sign' in _as_list(g.get('Operations'))]


def find_grant_bypasses(grants: Sequence[Dict[str, Any]], user_arn: str) -> List[Bypass]:
    """グラントは MFA の条件を付けられないため、そのユーザーへの Sign のグラントは抜け道になる。"""
    return [
        Bypass(
            f'グラント {g.get("GrantId")} が MFA なしで Sign を許可しています（kms revoke-grant で取り消せます）',
            ('kms:Sign',),
        )
        for g in _sign_grants(grants, user_arn)
    ]


def _context_entry(name: str, value: str, value_type: str) -> Dict[str, Any]:
    return {'ContextKeyName': name, 'ContextKeyValues': [value], 'ContextKeyType': value_type}


def simulation_context(mfa_state: str, now: datetime) -> List[Dict[str, Any]]:
    """長期キー（absent）は MFA のキー自体を渡さない。MFA なしの GetSessionToken（false）はキーが false で存在する。

    時刻と TLS は実際のリクエストに必ず付くので、どの状態でも渡す（渡さないと、期限付きの登録用ポリシーなどが
    「判定に使えていない条件キー」に出る）。
    """
    utc = now.astimezone(timezone.utc)
    entries = [
        _context_entry('aws:CurrentTime', utc.strftime('%Y-%m-%dT%H:%M:%SZ'), 'date'),
        _context_entry('aws:EpochTime', str(int(utc.timestamp())), 'date'),
        _context_entry('aws:SecureTransport', 'true', 'boolean'),
    ]
    if mfa_state == 'absent':
        return entries
    entries.append(_context_entry('aws:MultiFactorAuthPresent', mfa_state, 'boolean'))
    if mfa_state == 'true':
        entries.append(_context_entry('aws:MultiFactorAuthAge', str(MFA_MAX_AGE_SECONDS), 'numeric'))
    return entries


class Connection(NamedTuple):
    """接続先の指定（--profile・--region・--account-id）。次に貼るコマンドにも引き継ぐ。"""

    profile: Optional[str] = None
    region: Optional[str] = None
    account_id: Optional[str] = None

    def words(self) -> List[str]:
        words: List[str] = []
        for option, value in (('--profile', self.profile), ('--region', self.region), ('--account-id', self.account_id)):
            if value:
                words += [option, value]
        return words


def connection_of(args: argparse.Namespace) -> Connection:
    return Connection(getattr(args, 'profile', None), getattr(args, 'region', None), getattr(args, 'account_id', None))


class RegionalAws:
    """--region を、リージョンを指定しない呼び出し（アドレス・別名からの鍵の検索など）の既定にする。
    鍵の ARN のリージョンを指定する呼び出しは、そのリージョンのまま。"""

    def __init__(self, aws: Any, region: str) -> None:
        self.aws = aws
        self.region = region

    def call(
        self, service: str, operation: str, params: Optional[Dict[str, Any]] = None, region: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.aws.call(service, operation, params, region=region or self.region)


def verify_account(aws: Any, expected: str) -> None:
    actual = aws.call('sts', 'get-caller-identity')['Account']
    if actual != expected:
        raise UsageError(
            f'接続先のアカウントは {actual} で、--account-id {expected} と違います。--profile を確かめてください（何も変えていません）'
        )


# ---------------------------------------------------------------- AWS の読み取り


def get_identity(aws: AwsCli) -> Dict[str, Any]:
    identity = aws.call('sts', 'get-caller-identity')
    print(f'AWS アカウント: {identity["Account"]}（実行者: {identity["Arn"]}）')
    return identity


def get_user(aws: AwsCli, user_name: str) -> Optional[Dict[str, Any]]:
    try:
        return aws.call('iam', 'get-user', {'UserName': user_name})['User']
    except AwsError as error:
        if error.code == 'NoSuchEntity':
            return None
        raise


def is_terraform_managed(user: Optional[Dict[str, Any]]) -> bool:
    """get-user の応答に、Terraform のモジュールが付けるタグがあるか。"""
    key, value = TERRAFORM_TAG
    return any(tag.get('Key') == key and tag.get('Value') == value for tag in (user or {}).get('Tags') or [])


def print_terraform_managed(user_name: str, guidance: str) -> None:
    key, value = TERRAFORM_TAG
    print(
        f'\n! {user_name} は Terraform（kms-signer/terraform のモジュール）で管理されています（タグ {key} = {value}）。'
        f'ここで変えると次の terraform apply で戻されるため、何も変えずに止めました。\n  {guidance}'
    )


def outdated_policy_guidance(policy_name: str) -> str:
    """Terraform が書いた文面がこの版と違うとき（モジュールの ref とこのファイルの版がずれている）の案内。"""
    return (
        f'{policy_name} の文面が、この nsuite_kms_signer.py（{VERSION}）と違います。Terraform のモジュールの source を'
        f' ?ref=kms-signer-v{VERSION} にそろえて apply してから、実行し直してください。'
    )


def get_inline_policy(aws: AwsCli, user_name: str, policy_name: str) -> Optional[Dict[str, Any]]:
    try:
        response = aws.call('iam', 'get-user-policy', {'UserName': user_name, 'PolicyName': policy_name})
    except AwsError as error:
        if error.code == 'NoSuchEntity':
            return None
        raise
    return decode_policy_document(response['PolicyDocument'])


def list_mfa_devices(aws: AwsCli, user_name: str) -> List[Dict[str, Any]]:
    return aws.call('iam', 'list-mfa-devices', {'UserName': user_name}).get('MFADevices', [])


def simulate(
    aws: AwsCli,
    user_arn: str,
    key_arns: Sequence[str],
    mfa_state: str,
    now: datetime,
    extra_policies: Sequence[Dict[str, Any]] = (),
) -> Tuple[Dict[Tuple[str, str], str], List[str]]:
    """(判定, 値を渡していない条件キー) を返す。

    simulate は値を知らない条件キーを不成立として扱うため、別名やタグで絞った許可は MFA の条件が無くても
    「拒否」と出る。MissingContextValues に MFA 以外のキーがあれば、判定をそのまま信じてはいけない。
    extra_policies は、ユーザーに付いているポリシーに加えて評価する（付ける前に、付けた後の判定を求める）。
    """
    params: Dict[str, Any] = {
        'PolicySourceArn': user_arn,
        'ActionNames': list(CHECK_ACTIONS),
        'ResourceArns': list(key_arns),
        'ContextEntries': simulation_context(mfa_state, now),
    }
    if extra_policies:
        params['PolicyInputList'] = [json.dumps(policy) for policy in extra_policies]
    decisions: Dict[Tuple[str, str], str] = {}
    unknown: set = set()
    while True:
        response = aws.call('iam', 'simulate-principal-policy', params)
        for result in response.get('EvaluationResults', []):
            # 鍵が2つ以上だと EvalResourceName は雛形（arn:aws:kms:${Region}:...）になり、鍵ごとの判定は
            # ResourceSpecificResults にだけ入る（sand で確認）。1つのときも入っていればそちらを使う
            per_resource = result.get('ResourceSpecificResults') or []
            for specific in per_resource:
                decisions[(specific['EvalResourceName'], result['EvalActionName'])] = specific['EvalResourceDecision']
            if not per_resource:
                decisions[(result['EvalResourceName'], result['EvalActionName'])] = result['EvalDecision']
            for entry in [result, *per_resource]:
                unknown.update(
                    k for k in entry.get('MissingContextValues', []) if k.lower() not in MFA_CONTEXT_KEYS
                )
        if not response.get('IsTruncated'):
            return decisions, sorted(unknown)
        params = {**params, 'Marker': response['Marker']}


def list_grants(aws: AwsCli, key_arn: str, region: str) -> List[Dict[str, Any]]:
    grants: List[Dict[str, Any]] = []
    params: Dict[str, Any] = {'KeyId': key_arn}
    while True:
        response = aws.call('kms', 'list-grants', params, region=region)
        grants += response.get('Grants', [])
        if not response.get('Truncated'):
            return grants
        params = {**params, 'Marker': response['NextMarker']}


# ---------------------------------------------------------------- 判定（check・onboard・require-mfa で共用）

# 状態 → (鍵の ARN, 操作) → simulate の判定（allowed / implicitDeny / explicitDeny）
Decisions = Dict[str, Dict[Tuple[str, str], str]]


class KeySide(NamedTuple):
    """simulate では判定しきれない、鍵側（キーポリシー・グラント）の読み取り結果。"""

    bypasses: List[Bypass]
    allows_sign: bool
    errors: List[str]


def simulate_states(
    aws: AwsCli, user_arn: str, key_arns: Sequence[str], now: datetime, extra_policies: Sequence[Dict[str, Any]] = ()
) -> Tuple[Decisions, List[str]]:
    """3つの MFA の状態それぞれの判定と、値を渡していない条件キー（MFA 以外）を返す。"""
    results = {state: simulate(aws, user_arn, key_arns, state, now, extra_policies) for state in MFA_STATES}
    unknown = sorted({key for _, keys in results.values() for key in keys})
    return {state: result[0] for state, result in results.items()}, unknown


def read_key_side(aws: AwsCli, key_arn: str, user_arn: str) -> KeySide:
    """キーポリシーとグラントを読む。読めなかったものは errors に入れる（「無い」とは区別する）。"""
    region, _ = parse_key_arn(key_arn)
    bypasses: List[Bypass] = []
    errors: List[str] = []
    allows_sign = False
    try:
        policy_text = aws.call('kms', 'get-key-policy', {'KeyId': key_arn, 'PolicyName': 'default'}, region=region)
        policy = json.loads(policy_text['Policy'])
        bypasses += find_key_policy_bypasses(policy, user_arn)
        allows_sign = key_policy_allows_sign(policy, user_arn)
    except AwsError as error:
        errors.append(f'キーポリシーを読めませんでした（kms:GetKeyPolicy の権限が要ります）: {error.code}')
    try:
        grants = list_grants(aws, key_arn, region)
        bypasses += find_grant_bypasses(grants, user_arn)
        allows_sign = allows_sign or bool(_sign_grants(grants, user_arn))
    except AwsError as error:
        errors.append(f'グラントを読めませんでした（kms:ListGrants の権限が要ります）: {error.code}')
    return KeySide(bypasses, allows_sign, errors)


def without_mfa_actions(decisions: Decisions, key_arn: str) -> List[str]:
    """IAM が、長期キーか MFA なしのセッションで許可している、署名とその迂回の操作。"""
    return [
        a
        for a in BYPASS_ACTIONS
        if any(decisions.get(state, {}).get((key_arn, a)) == 'allowed' for state in ('absent', 'false'))
    ]


def _denied_without_mfa(decisions: Decisions, key_arn: str, action: str) -> bool:
    """IAM が、長期キーと MFA なしのセッションの両方で明示的に拒否しているか。

    明示的な拒否は、キーポリシーの直接許可やグラントより優先される（sand で実際に署名して確認した）。
    """
    return all(decisions.get(state, {}).get((key_arn, action)) == 'explicitDeny' for state in ('absent', 'false'))


def split_bypasses(side: KeySide, decisions: Decisions, key_arn: str) -> Tuple[List[Bypass], List[Bypass]]:
    """鍵側の経路を (使える経路, IAM の明示的な拒否で塞がっている経路) に分ける。"""
    covered = [b for b in side.bypasses if all(_denied_without_mfa(decisions, key_arn, a) for a in b.actions)]
    return [b for b in side.bypasses if b not in covered], covered


def mfa_sign_source(decisions: Decisions, side: KeySide, key_arn: str) -> Optional[str]:
    """MFA ありの署名を許可しているところ（'iam' / 'key'）。どこも許可していなければ None。"""
    decision = decisions.get('true', {}).get((key_arn, 'kms:Sign'))
    if decision == 'allowed':
        return 'iam'
    if side.allows_sign and decision != 'explicitDeny':
        return 'key'
    return None


def _shell_word(word: str) -> str:
    """そのまま貼って実行できるように引用する。~/ はシェルに展開させるため引用の外に残す。"""
    if word.startswith('~/'):
        return '~/' + shlex.quote(word[2:])
    return shlex.quote(word)


def tool_command(connection: Optional[Connection], command: str, *options: str) -> str:
    """このツールのコマンド。接続先の指定（--profile など）はサブコマンドの前に置く。"""
    words = ['python3', 'nsuite_kms_signer.py', *(connection.words() if connection else []), command, *options]
    return ' '.join(_shell_word(word) for word in words)


def key_options(key_arns: Sequence[str]) -> List[str]:
    return [word for key_arn in key_arns for word in ('--key-arn', key_arn)]


def print_next(message: str, command: str) -> None:
    print(f'\n{message}:\n    {command}')


def require_mfa_command(user_name: str, key_arns: Sequence[str], connection: Optional[Connection] = None) -> str:
    return '    ' + tool_command(connection, 'require-mfa', '--user', user_name, *key_options(key_arns))


def _decision_label(decision: Optional[str]) -> str:
    return {'allowed': '許可', 'implicitDeny': '拒否（暗黙）', 'explicitDeny': '拒否（明示）'}.get(
        decision or '', f'不明（{decision}）'
    )


# 全角スペース。判定の表は、各列の手前にある半角と全角の数を全行でそろえる。
# CloudShell の端末は全角を2マスちょうどで描かないため、表示幅で埋めても列がずれる
WIDE_SPACE = '\u3000'


def _wide_cell(text: str, chars: int) -> str:
    """全角だけの text を、全角スペースで chars 文字になるまで埋める。"""
    return text + WIDE_SPACE * max(chars - len(text), 0)


def print_decision_table(key_arn: str, columns: Sequence[Tuple[str, Decisions]]) -> None:
    """simulate の判定の表。columns が2つ以上なら（いま／適用後）、操作ごとに行を並べる。"""
    labeled = len(columns) > 1
    # 見出しも全角だけにする（判定の「拒否（明示）」と同じ全角6文字に埋める）
    titles = [_wide_cell('長期キー', 6), _wide_cell('ＭＦＡなし', 6), 'ＭＦＡあり（1時間以内）']
    print('  ' + ' ' * 18 + (WIDE_SPACE * 3 + '  ' if labeled else '') + '  '.join(titles))
    for action in CHECK_ACTIONS:
        for index, (label, decisions) in enumerate(columns):
            cells = [_wide_cell(_decision_label(decisions[state].get((key_arn, action))), 6) for state in MFA_STATES]
            name = action if index == 0 else ''
            row_label = _wide_cell(label, 3) + '  ' if labeled else ''
            print(f'  {name:<18}{row_label}' + '  '.join(cells).rstrip(WIDE_SPACE))


def print_key_side(side: KeySide, decisions: Decisions, key_arn: str) -> bool:
    """鍵側の経路を表示し、使える経路か読めなかったものがあれば True を返す。"""
    open_bypasses, covered = split_bypasses(side, decisions, key_arn)
    for bypass in covered:
        print(f'  - {bypass.message}。IAM の明示的な拒否が優先されるため、MFA なしでは使えません')
    for note in [b.message for b in open_bypasses] + side.errors:
        print(f'  ! {note}')
    return bool(open_bypasses or side.errors)


# ---------------------------------------------------------------- check


def _unknown_keys_message(unknown_keys: Sequence[str]) -> str:
    return (
        f'IAM のポリシーに、判定に使えていない条件キーがあります: {", ".join(unknown_keys)}。'
        'この条件が付いた文は上の表に正しく出ません（条件付きの許可は MFA なしで使えても「拒否」と出ます）。'
        'その文に MFA の条件が付いているかを IAM コンソールで確かめてください'
    )


def report_simulation(
    user_name: str, key_arn: str, decisions: Decisions, side: KeySide, unknown_keys: Sequence[str] = (),
    connection: Optional[Connection] = None,
) -> bool:
    """1つの鍵の IAM の判定を表示し、注意があれば True を返す。"""
    print_decision_table(key_arn, [('', decisions)])
    without_mfa = without_mfa_actions(decisions, key_arn)
    if 'kms:Sign' in without_mfa:
        print(
            '  ✗ MFA なしで署名できます。署名者が N Suite のウォレットで MFA を設定した後、require-mfa で MFA を必須に'
            'してください\n' + require_mfa_command(user_name, [key_arn], connection)
        )
    for action in without_mfa:
        if action != 'kms:Sign':
            print(f'  ✗ MFA なしで {action} ができます。自分へのグラントやキーポリシーの書き換えで MFA を迂回できます')
    if without_mfa:
        return True
    source = mfa_sign_source(decisions, side, key_arn)
    if source is None:
        print('  ✗ MFA ありでも拒否されます。KMS の許可が無いか、MFA の条件が厳しすぎます（MultiFactorAuthAge は 3600 以上）')
        return True
    if unknown_keys:
        print(f'  ✗ {_unknown_keys_message(unknown_keys)}')
        return True
    if source == 'key':
        print('  - MFA ありの許可は鍵側（キーポリシー／グラント）にあります（simulate は鍵側を評価しないため、表では拒否と出ます）')
    print('  ✓ IAM: MFA なしは拒否、MFA ありは許可')
    return False


def _remove_registration_command(user_name: str, policy_name: str) -> str:
    return f'    aws iam delete-user-policy --user-name {user_name} --policy-name {policy_name}'


def report_registration_policy(aws: AwsCli, user_name: str, has_device: bool, now: datetime) -> bool:
    """登録用ポリシー（今の名前と、手作業の前の名前）の期限を知らせ、注意があれば True を返す。

    登録用ポリシーは MFA なしのアクセスキーに MFA デバイスの登録を許す。IAM ユーザーには MFA デバイスを複数登録
    できるため、本人の登録が済んだ後も期限内は、流出したアクセスキーだけで別のデバイスを足して署名できる。
    """
    attention = False
    for policy_name in REGISTRATION_POLICY_NAMES:
        try:
            policy = get_inline_policy(aws, user_name, policy_name)
        except AwsError as error:
            print(
                f'  ✗ {policy_name}: 読めませんでした（iam:GetUserPolicy の権限が要ります）: {error.code}。'
                '期限が切れているかを確かめられません'
            )
            return True
        if policy is not None:
            attention = _report_registration(user_name, policy_name, policy, has_device, now) or attention
    return attention


def _report_registration(
    user_name: str, policy_name: str, policy: Dict[str, Any], has_device: bool, now: datetime
) -> bool:
    deadline = registration_deadline_of(policy)
    if deadline is None:
        print(
            f'  ✗ {policy_name}: 期限を読み取れません。無期限で MFA デバイスを登録できる状態の'
            'おそれがあります。登録が済んでいれば次のコマンドで外し、まだなら allow-mfa-registration で付け直してください\n'
            + _remove_registration_command(user_name, policy_name)
        )
        return True
    if parse_deadline(deadline) <= now:
        return False
    print(f'{policy_name}: 期限 {format_jst(deadline)} まで有効')
    if not has_device:
        return False
    print(
        '  ✗ MFA デバイスの登録が済んでいるのに、登録用ポリシーが期限内です。期限まではアクセスキーだけで別の '
        'MFA デバイスを追加できます。次のコマンドで外してください\n' + _remove_registration_command(user_name, policy_name)
    )
    return True


def run_check(aws: AwsCli, args: argparse.Namespace, now: datetime) -> int:
    key_arns = args.key_arn
    for key_arn in key_arns:
        parse_key_arn(key_arn)
    get_identity(aws)
    user = get_user(aws, args.user)
    if user is None:
        raise UsageError(f'IAM ユーザー {args.user} が見つかりません')
    user_arn = user['Arn']
    print(f'IAM ユーザー: {user_arn}')
    devices = list_mfa_devices(aws, args.user)
    print(f'MFA デバイス: {len(devices)} 台' + ('（未登録）' if not devices else ''))
    attention = report_registration_policy(aws, args.user, bool(devices), now)

    decisions, unknown_keys = simulate_states(aws, user_arn, key_arns, now)
    for key_arn in key_arns:
        print(f'\n鍵: {key_arn}')
        side = read_key_side(aws, key_arn, user_arn)
        attention = report_simulation(args.user, key_arn, decisions, side, unknown_keys, connection_of(args)) or attention
        attention = print_key_side(side, decisions, key_arn) or attention

    print(
        '\n※ simulate-principal-policy はユーザー・グループのポリシーとアクセス許可の境界を評価します。'
        'キーポリシーとグラントは別に読み、MFA なしの経路があれば「!」で示します。'
        'iam:PutUserPolicy や sts:AssumeRole など IAM 全般の権限昇格は確かめていません。'
        '最終的な確認は、N Suite のウォレットの「N Cloud Key 管理」の警告（DryRun の署名）で行えます。'
    )
    return EXIT_ATTENTION if attention else EXIT_OK


# ---------------------------------------------------------------- onboard / allow-mfa-registration / require-mfa


def _key_not_found(name: str, hint: str = '') -> UsageError:
    return UsageError(
        f'{name} の鍵が見つかりません。いまのリージョン（--region、無ければ CloudShell なら開いているリージョン、'
        f'それ以外は --profile の既定のリージョン）に鍵があるかを確かめてください{hint}'
    )


def _arn_of_alias(aws: AwsCli, alias_name: str, hint: str = '') -> str:
    try:
        return str(aws.call('kms', 'describe-key', {'KeyId': alias_name})['KeyMetadata']['Arn'])
    except AwsError as error:
        if error.code == 'NotFoundException':
            raise _key_not_found(alias_name, hint) from None
        raise


def _arn_of_address(aws: AwsCli, aliases: Sequence[Dict[str, Any]], address: str) -> str:
    """アドレスの別名（alias/<アドレス>）の鍵の ARN。大文字小文字は問わない（EIP-55 の形でも小文字でも貼れる）。"""
    wanted = f'alias/{address}'.lower()
    matches = [a for a in aliases if str(a.get('AliasName', '')).lower() == wanted]
    if not matches:
        raise _key_not_found(f'alias/{address}', '。nsuite-kmscli で作った鍵は、別名がアドレスになっています')
    if len({a.get('TargetKeyId') for a in matches}) > 1:
        names = '、'.join(str(a['AliasName']) for a in matches)
        raise UsageError(f'アドレス {address} の別名が複数の鍵にあり、決められません（{names}）。--key-alias か --key-arn で指定してください')
    return _arn_of_alias(aws, str(matches[0]['AliasName']))


def resolve_key_arns(
    aws: AwsCli, arns: Sequence[str], addresses: Sequence[str], aliases: Sequence[str],
) -> List[str]:
    """--key-arn・--key-address・--key-alias を、重複を除いた ARN の並びにする。ARN 以外は直した結果を表示する。"""
    if not (arns or addresses or aliases):
        raise UsageError('鍵を --key-address <アドレス>・--key-alias <別名>・--key-arn <ARN> のどれかで指定してください（複数指定できます）')
    for address in addresses:
        if not ADDRESS_PATTERN.match(address):
            raise UsageError(f'アドレスは 0x で始まる40桁の16進数で指定してください: {address}')
    for arn in arns:
        parse_key_arn(arn)
    resolved = list(arns)
    if addresses:
        listed = aws.call('kms', 'list-aliases').get('Aliases', [])  # aws CLI がページをまとめて返す
        for address in addresses:
            arn = _arn_of_address(aws, listed, address)
            print(f'鍵: {address} → {arn}')
            resolved.append(arn)
    for alias in aliases:
        alias_name = alias if alias.startswith('alias/') else f'alias/{alias}'
        arn = _arn_of_alias(aws, alias_name)
        print(f'鍵: {alias_name} → {arn}')
        resolved.append(arn)
    return list(dict.fromkeys(resolved))


class KeyCandidate(NamedTuple):
    """一覧から選ぶときの鍵。tags が None なら、タグを読む権限が無い。"""
    address: str
    arn: str
    description: str
    created: str
    tags: Optional[List[Tuple[str, str]]]
    other_aliases: List[str]
    shared_address: bool  # 同じアドレスの別名が別の鍵にもある（どちらが本物か別名だけでは決められない）


PICK_ATTEMPTS = 3
DETAIL_LIMIT = 80
LOOKUP_WORKERS = 8  # aws CLI を1本ずつ呼ぶと鍵20本で15秒ほどかかるため、並べて呼ぶ


def _printable(text: str) -> str:
    """AWS から来た自由な文字列を1行で安全に出す。改行・制御文字・表示の向きを変える文字は置き換え、長ければ切る。"""
    cleaned = ''.join(' ' if c.isspace() else c if c.isprintable() else '?' for c in text)
    return cleaned if len(cleaned) <= DETAIL_LIMIT else cleaned[:DETAIL_LIMIT] + '…'


def _tags_of(aws: AwsCli, key_arn: str) -> Optional[List[Tuple[str, str]]]:
    try:
        listed = aws.call('kms', 'list-resource-tags', {'KeyId': key_arn}).get('Tags', [])
    except AwsError as error:
        if error.code == 'AccessDeniedException':
            return None
        raise
    return [(str(t.get('TagKey', '')), str(t.get('TagValue', ''))) for t in listed]


def _candidate(
    aws: AwsCli, address: str, key_id: str, other_aliases: List[str], shared_address: bool,
) -> Optional[KeyCandidate]:
    metadata = aws.call('kms', 'describe-key', {'KeyId': key_id})['KeyMetadata']
    spec = metadata.get('KeySpec') or metadata.get('CustomerMasterKeySpec')
    if metadata.get('KeyUsage') != REQUIRED_KEY_USAGE or spec != REQUIRED_KEY_SPEC:
        return None
    if metadata.get('KeyState') != 'Enabled':
        return None
    arn = str(metadata['Arn'])
    return KeyCandidate(
        address, arn, str(metadata.get('Description') or ''), str(metadata.get('CreationDate') or '')[:10],
        _tags_of(aws, arn), other_aliases, shared_address,
    )


def list_signing_keys(aws: AwsCli) -> List[KeyCandidate]:
    """いまのリージョンで、別名がアドレス（nsuite-kmscli で作った形）の、署名に使える有効な鍵。新しく作ったものから並べる。"""
    names_by_key: Dict[str, List[str]] = {}
    for alias in aws.call('kms', 'list-aliases').get('Aliases', []):
        if alias.get('TargetKeyId'):
            names_by_key.setdefault(str(alias['TargetKeyId']), []).append(str(alias.get('AliasName', ''))[len('alias/'):])
    keys_by_address: Dict[str, set] = {}
    for key_id, names in names_by_key.items():
        for name in names:
            if ADDRESS_PATTERN.match(name):
                keys_by_address.setdefault(name.lower(), set()).add(key_id)
    lookups = []
    for key_id, names in names_by_key.items():
        addresses = [n for n in names if ADDRESS_PATTERN.match(n)]
        if not addresses:
            continue
        primary = addresses[0]
        # 大文字小文字だけ違う同じアドレスは省き、別のアドレスの別名は隠さずに出す
        others = [n for n in names if n.lower() != primary.lower()]
        shared = any(len(keys_by_address[a.lower()]) > 1 for a in addresses)
        lookups.append((primary, key_id, list(dict.fromkeys(others)), shared))
    with ThreadPoolExecutor(max_workers=LOOKUP_WORKERS) as pool:
        found = list(pool.map(lambda lookup: _candidate(aws, *lookup), lookups))
    return sorted((c for c in found if c), key=lambda c: c.created, reverse=True)


def print_key_candidates(candidates: Sequence[KeyCandidate]) -> None:
    print('このリージョンにある N Suite の鍵（署名用・有効なもの。新しい順）:')
    width = len(str(len(candidates)))
    for number, key in enumerate(candidates, 1):
        print(f'  {number:>{width}}) {key.address}  作成: {key.created or "（不明）"}')
        details = []
        if key.shared_address:
            details.append('注意: 同じアドレスの別名が別の鍵にもあります。ARN を確かめてから選んでください')
            details.append(f'ARN: {key.arn}')
        if key.description:
            details.append(f'説明: {_printable(key.description)}')
        if key.tags is None:
            details.append('タグ: （読む権限がありません）')
        elif key.tags:
            details.append('タグ: ' + _printable(', '.join(f'{k}={v}' for k, v in key.tags)))
        if key.other_aliases:
            details.append('別名: ' + _printable(', '.join(key.other_aliases)))
        for detail in details:
            print(f'  {" " * width}  {detail}')


def _parse_choice(answer: str, count: int) -> Optional[List[int]]:
    """'1, 3' を [0, 2] にする。範囲外・数字以外が1つでもあれば None。"""
    numbers = [part.strip() for part in answer.split(',')]
    if not all(n.isdigit() and 1 <= int(n) <= count for n in numbers):
        return None
    return list(dict.fromkeys(int(n) - 1 for n in numbers))


def pick_key_arns(aws: AwsCli, ask: Optional[Callable[[str], Optional[str]]]) -> List[str]:
    """鍵を指定しなかったときに一覧から選ばせる。ask が None（--yes）か、対話できなければ選ばずに止める。"""
    candidates = list_signing_keys(aws)
    if not candidates:
        raise _key_not_found(
            'N Suite の', '。--key-address <アドレス>・--key-alias <別名>・--key-arn <ARN> で指定することもできます',
        )
    print_key_candidates(candidates)
    for _ in range(PICK_ATTEMPTS if ask else 0):
        answer = ask('使う鍵の番号を入力してください（複数はカンマ区切り、空で中止）: ')
        if answer is None:
            break
        if not answer.strip():
            raise UsageError('鍵を選ばなかったため中止しました')
        chosen = _parse_choice(answer, len(candidates))
        if chosen is None:
            print(f'1〜{len(candidates)} の番号で入力してください')
            continue
        for index in chosen:
            print(f'鍵: {candidates[index].address} → {candidates[index].arn}')
        return [candidates[index].arn for index in chosen]
    else:
        if ask:
            raise UsageError(f'番号を {PICK_ATTEMPTS} 回続けて読み取れなかったため中止しました')
    lines = '\n'.join(f'    --key-address {key.address}' for key in candidates)
    raise UsageError(f'鍵を選べないため止めました。使う鍵を次のどれかで指定して実行し直してください:\n{lines}')


def validate_signing_key(aws: AwsCli, key_arn: str) -> None:
    region, _ = parse_key_arn(key_arn)
    metadata = aws.call('kms', 'describe-key', {'KeyId': key_arn}, region=region)['KeyMetadata']
    spec = metadata.get('KeySpec') or metadata.get('CustomerMasterKeySpec')
    if metadata.get('KeyUsage') != REQUIRED_KEY_USAGE or spec != REQUIRED_KEY_SPEC:
        raise UsageError(
            f'{key_arn} は N Suite で使えない鍵です（{REQUIRED_KEY_USAGE} / {REQUIRED_KEY_SPEC} が必要。'
            f'実際は {metadata.get("KeyUsage")} / {spec}）'
        )
    if metadata.get('KeyState') != 'Enabled':
        print(f'注意: {key_arn} は有効ではありません（{metadata.get("KeyState")}）')


def normalize_path(path: str) -> str:
    if not path.startswith('/') or not path.endswith('/'):
        raise UsageError(f'パスは / で始まり / で終わる形にしてください（例: /sales/）: {path}')
    return path


def user_arn_for(identity: Dict[str, Any], path: str, user_name: str) -> str:
    match = USER_ARN_PATTERN.match(identity['Arn']) or re.match(r'^arn:(aws[a-z-]*):', identity['Arn'])
    partition = match.group(1) if match else 'aws'
    return f'arn:{partition}:iam::{identity["Account"]}:user{path}{user_name}'


def default_ask(prompt: str) -> Optional[str]:
    """対話できなければ None。"""
    if not sys.stdin.isatty():
        return None
    try:
        return input(prompt)
    except EOFError:
        return ''


def default_confirm(message: str) -> bool:
    if not sys.stdin.isatty():
        print('対話できないため中止しました。内容を確かめたうえで --yes を付けて実行してください。', file=sys.stderr)
        return False
    return input(f'{message} [y/N]: ').strip().lower() in ('y', 'yes')


class Plan:
    """作るもの・変えるものを先に集め、--dry-run では表示だけ、実行では順に適用する。"""

    def __init__(self) -> None:
        self.steps: List[Tuple[str, Callable[[], None]]] = []
        self.unchanged: List[str] = []

    def add(self, description: str, action: Callable[[], None]) -> None:
        self.steps.append((description, action))

    def keep(self, description: str) -> None:
        self.unchanged.append(description)

    def show(self) -> None:
        for description in self.unchanged:
            print(f'  = 変更なし: {description}')
        for description, _ in self.steps:
            print(f'  + {description}')

    def apply(self) -> None:
        for description, action in self.steps:
            action()
            print(f'  ✓ {description}')


def put_policy(aws: AwsCli, user_name: str, policy_name: str, policy: Dict[str, Any]) -> Callable[[], None]:
    def action() -> None:
        aws.call(
            'iam',
            'put-user-policy',
            {'UserName': user_name, 'PolicyName': policy_name, 'PolicyDocument': json.dumps(policy)},
        )

    return action


def _key_arns_of(policy: Dict[str, Any]) -> List[str]:
    for statement in _as_list(policy.get('Statement')):
        if statement.get('Sid') == 'NsuiteUseKeys':
            return [str(arn) for arn in _as_list(statement.get('Resource'))]
    return []


def plan_kms_policy(
    plan: Plan, aws: AwsCli, user_name: str, exists: bool, key_arns: Sequence[str]
) -> Optional[List[str]]:
    """既にある鍵の許可は消さずに足す（鍵を外すのは手で行う）。鍵は並べ替えて、指定の順に関係なく同じ内容にする。

    変えないなら None、変えるなら足す鍵（文面だけを直すときは空）を返す。
    """
    current = get_inline_policy(aws, user_name, KMS_POLICY_NAME) if exists else None
    current_keys = _key_arns_of(current) if current else []
    desired = build_kms_policy(sorted(set(current_keys) | set(key_arns)))
    label = f'{KMS_POLICY_NAME}（MFA 条件付きの KMS の許可）'
    if current == desired:
        plan.keep(label)
        return None
    added = sorted(set(key_arns) - set(current_keys))
    verb = '付ける' if current is None else '更新する' + (f'（鍵を追加: {", ".join(added)}）' if added else '')
    plan.add(f'{label}を{verb}', put_policy(aws, user_name, KMS_POLICY_NAME, desired))
    return added


def plan_registration_policy(
    plan: Plan, aws: AwsCli, user_name: str, exists: bool, user_arn: str, deadline: str, now: datetime
) -> Tuple[Optional[str], List[str]]:
    """登録用ポリシーの計画を立て、(本人に伝える期限, 案内) を返す。MFA デバイスがあれば QR 登録はできないので付けない。"""
    if exists and list_mfa_devices(aws, user_name):
        return None, ['この IAM ユーザーには MFA デバイスがあるため、登録用ポリシーは付けません。N Suite のウォレットでは「ARN を入力」で設定します']
    current = get_inline_policy(aws, user_name, REGISTRATION_POLICY_NAME) if exists else None
    current_deadline = registration_deadline_of(current) if current else None
    if current_deadline and parse_deadline(current_deadline) > now:
        plan.keep(f'{REGISTRATION_POLICY_NAME}（期限 {format_jst(current_deadline)}）')
        return current_deadline, []
    if current_deadline:
        return None, [
            f'{REGISTRATION_POLICY_NAME} の期限（{format_jst(current_deadline)}）が切れています。'
            f'本人が登録できる時間に allow-mfa-registration で登録を許可し直してください'
        ]
    policy = build_registration_policy(user_arn, deadline)
    plan.add(
        f'{REGISTRATION_POLICY_NAME}（MFA 登録用、期限 {format_jst(deadline)} = {deadline}）を付ける',
        put_policy(aws, user_name, REGISTRATION_POLICY_NAME, policy),
    )
    return deadline, []


def access_key_notes(user_name: str, keys: Sequence[Dict[str, Any]]) -> List[str]:
    """既存のアクセスキーのシークレットは AWS から取り出せないため、分からないときの手順を示す。"""
    notes = []
    if not any(k.get('Status') == 'Active' for k in keys):
        notes.append('有効なアクセスキーがありません。IAM コンソールで有効にするか、削除してから onboard を実行し直してください')
    key_id = keys[0]['AccessKeyId']
    notes.append(
        '既存のアクセスキーのシークレットはこのツールでは表示できません。本人に渡したものが分からなければ、'
        f'aws iam delete-access-key --user-name {user_name} --access-key-id {key_id} で削除してから onboard を実行し直してください'
    )
    return notes


def secret_file_problem(path: Optional[str]) -> Optional[str]:
    """--secret-file に書けない理由。書けるなら None（実際の確保は reserve_secret_file で、適用の直前に行う）。"""
    if path is None:
        return ('新しいアクセスキーを作るには --secret-file <書き出し先> を付けてください。シークレットは画面に出さず、'
                'このファイルにだけ書き出します（本人だけが読めるパーミッション 600）')
    if os.path.lexists(path):
        return f'{path} は既にあります。上書きしないので、別のパスを指定するか、中身を確かめて消してから実行し直してください'
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        return f'書き出し先のディレクトリ {folder} がありません'
    return None


def reserve_secret_file(path: str) -> int:
    """アクセスキーを作る前に、空のファイルを本人だけが読める形で確保する（作った後で書けずにシークレットを失わないため）。"""
    try:
        # O_EXCL は既存のファイルにもシンボリックリンクにも失敗する（他人が置いたリンク先へ書かない）
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as error:
        raise UsageError(f'{path} を作れませんでした（{error.strerror}）。何も変更していません') from error
    # 作成時の 0o600 は umask で削られる（umask 077 より厳しいと本人も読めない）ので、作った後に付け直す
    os.fchmod(fd, 0o600)
    return fd


def discard_secret_file(fd: int, path: str) -> None:
    os.close(fd)
    try:
        os.unlink(path)
    except OSError:
        pass


def write_secret_file(fd: int, user_name: str, access_key: Dict[str, str]) -> None:
    text = (
        f'# N Suite の署名者 {user_name} のアクセスキー。本人に渡したら、このファイルを消してください\n'
        f'アクセスキー ID: {access_key["AccessKeyId"]}\n'
        f'シークレットアクセスキー: {access_key["SecretAccessKey"]}\n'
    )
    try:
        data = text.encode('utf-8')
        while data:
            data = data[os.write(fd, data):]
    finally:
        os.close(fd)


def print_secret_write_failed(user_name: str, access_key_id: str, error: OSError) -> None:
    print(
        f'\nエラー: アクセスキー {access_key_id} は作りましたが、シークレットを書き出せませんでした（{error.strerror}）。'
        'シークレットは AWS から取り出し直せないので、このキーを削除してから onboard を実行し直してください:\n'
        f'    aws iam delete-access-key --user-name {user_name} --access-key-id {access_key_id}',
        file=sys.stderr,
    )


def print_handoff(
    user_name: str, deadline: Optional[str], access_key: Optional[Dict[str, str]], notes: List[str],
    secret_path: Optional[str] = None,
) -> None:
    print('\n========== 署名者に渡す内容 ==========')
    if access_key:
        print(f'アクセスキー ID: {access_key["AccessKeyId"]}')
        print(
            f'シークレットアクセスキー: {os.path.abspath(secret_path or "")} に書き出しました（本人だけが読めるパーミッション 600）。'
            'メールやチャットに貼らず、パスワード管理ツールなど別の経路で渡し、渡したらファイルを消してください'
        )
    print(f'\nIAM ユーザー: {user_name}')
    if deadline:
        print(f'MFA の登録期限: {format_jst(deadline)}（この時刻までに N Suite のウォレットで登録してください）')
        print(
            '\n1. N Suite のウォレットの初期設定（または「N Cloud Key 管理」の追加）でアクセスキーを入力する\n'
            '2. MFA は「新しく登録する（QR コード）」のまま「登録」する\n'
            '3. 表示された QR コードを自分のスマホの認証アプリで読み取り、連続した2つのコードを入力する'
        )
    else:
        print(
            '\n1. N Suite のウォレットの初期設定（または「N Cloud Key 管理」の追加）でアクセスキーを入力する\n'
            '2. MFA は「ほかの PC・ブラウザで使っている（ARN を入力）」を選び、MFA デバイスの ARN とコードを入力する'
        )
    print(
        '\n別の PC・ブラウザで使うとき: 同じアクセスキーを入力し、MFA は「ARN を入力」を選ぶ。'
        'ARN は元の環境の「N Cloud Key 管理」→ 鍵のメニュー →「別の環境で使う」でコピーできる'
    )
    for note in notes:
        print(f'\n! {note}')


def find_paths_without_mfa(
    aws: AwsCli, user_arn: str, key_arns: Sequence[str], now: datetime, exists: bool
) -> Tuple[List[str], List[str]]:
    """MFA なしで署名（またはその迂回）ができる経路と、確かめきれなかったことを返す。

    onboard は許可を足すだけなので、ここで見つかった経路は onboard の後も残る（適用する前に判定できる）。
    ユーザーがまだ無ければ IAM のポリシーも無いので、キーポリシーとグラントだけ見る。
    """
    decisions: Decisions = {}
    unverified: List[str] = []
    if exists:
        try:
            decisions, unknown_keys = simulate_states(aws, user_arn, key_arns, now)
            if unknown_keys:
                unverified.append(f'IAM のポリシーに、判定に使えていない条件キーがあります: {", ".join(unknown_keys)}')
        except AwsError as error:
            unverified.append(f'IAM のポリシーを判定できませんでした（iam:SimulatePrincipalPolicy の権限が要ります）: {error.code}')
    paths: List[str] = []
    for key_arn in key_arns:
        actions = without_mfa_actions(decisions, key_arn)
        if actions:
            paths.append(f'IAM のポリシーが MFA なしで {", ".join(actions)} を許可しています（鍵: {key_arn}）')
        side = read_key_side(aws, key_arn, user_arn)
        open_bypasses, _ = split_bypasses(side, decisions, key_arn)
        paths += [f'{bypass.message}（鍵: {key_arn}）' for bypass in open_bypasses]
        unverified += side.errors
    return paths, unverified


def report_paths_without_mfa(
    user_name: str, key_arns: Sequence[str], paths: List[str], unverified: List[str], connection: Optional[Connection] = None,
) -> bool:
    """MFA なしの経路が残るか、確かめきれなければ知らせて True を返す。"""
    if paths:
        print('\n! この IAM ユーザーは、既に MFA なしで署名（またはその迂回）ができます:')
        for path in paths:
            print(f'    - {path}')
        print(
            f'  {KMS_POLICY_NAME} は許可を足すだけなので、付けても署名に MFA は必須になりません。'
            '署名者が N Suite のウォレットで MFA を設定した後、require-mfa で MFA を必須にしてください:\n'
            + require_mfa_command(user_name, key_arns, connection)
        )
    if unverified:
        print('\n! MFA なしの経路が残っていないかを確かめきれませんでした。発行のあと check で確かめてください:')
        for note in unverified:
            print(f'    - {note}')
    return bool(paths or unverified)


def plan_access_key(
    plan: Plan, aws: AwsCli, user_name: str, exists: bool,
) -> Tuple[bool, Dict[str, Dict[str, str]], List[str]]:
    """アクセスキーが1本も無いときだけ作る。(作るか, 作ったキーを入れる箱, 案内) を返す。"""
    created: Dict[str, Dict[str, str]] = {}
    keys = aws.call('iam', 'list-access-keys', {'UserName': user_name})['AccessKeyMetadata'] if exists else []
    if keys:
        plan.keep('アクセスキー ' + ', '.join(f'{k["AccessKeyId"]}（{k["Status"]}）' for k in keys) + '。新しくは作りません')
        return False, created, access_key_notes(user_name, keys)

    def create_key() -> None:
        created['key'] = aws.call('iam', 'create-access-key', {'UserName': user_name})['AccessKey']

    plan.add('アクセスキーを作成（シークレットは --secret-file にだけ書き出す）', create_key)
    return True, created, []


def onboard_command(args: argparse.Namespace, creates_key: bool) -> str:
    """--dry-run を外した onboard。アクセスキーを作るのに --secret-file が無ければ、書き出し先を補う。"""
    options = ['--user', args.user, *key_options(args.key_arn)]
    if args.path:
        options += ['--path', args.path]
    if args.registration_hours != 1:
        options += ['--registration-hours', f'{args.registration_hours:g}']
    if args.secret_file or creates_key:
        options += ['--secret-file', args.secret_file or f'~/nsuite-{args.user}-access-key.txt']
    return tool_command(connection_of(args), 'onboard', *options)


def run_onboard(aws: AwsCli, args: argparse.Namespace, now: datetime, confirm: Callable[[str], bool]) -> int:
    path = normalize_path(args.path) if args.path else None
    deadline = registration_deadline(now, args.registration_hours)
    identity = get_identity(aws)
    for key_arn in args.key_arn:
        validate_signing_key(aws, key_arn)

    plan = Plan()
    user = get_user(aws, args.user)
    if user is None:
        user_arn = user_arn_for(identity, path or '/', args.user)

        def create_user() -> None:
            aws.call('iam', 'create-user', {'UserName': args.user, 'Path': path or '/'})

        plan.add(f'IAM ユーザーを作成: {user_arn}', create_user)
    else:
        if path and user.get('Path') != path:
            raise UsageError(f'IAM ユーザー {args.user} は既にパス {user.get("Path")} で存在します（指定: {path}）')
        user_arn = user['Arn']
        plan.keep(f'IAM ユーザー {user_arn}')
    exists = user is not None

    kms_added = plan_kms_policy(plan, aws, args.user, exists, args.key_arn)
    shown_deadline, notes = plan_registration_policy(plan, aws, args.user, exists, user_arn, deadline, now)
    creates_key, created, key_notes = plan_access_key(plan, aws, args.user, exists)
    notes = notes + key_notes
    paths, unverified = find_paths_without_mfa(aws, user_arn, args.key_arn, now, exists)

    print('\n実行内容:' + ('（--dry-run のため変更しません）' if args.dry_run else ''))
    plan.show()
    # 確認のプロンプトより前に出す（発行しても MFA が必須にならないことを、適用する前に知らせる）
    warned = report_paths_without_mfa(args.user, args.key_arn, paths, unverified, connection_of(args))
    if kms_added is not None and is_terraform_managed(user):
        print_terraform_managed(
            args.user,
            f'鍵を足すときは、Terraform の signers の key_arns に書き足して apply し、同じ鍵で onboard を実行し直してください'
            f'（{KMS_POLICY_NAME} が「変更なし」になり、アクセスキーと登録用ポリシーだけを発行します）。'
            if kms_added else outdated_policy_guidance(KMS_POLICY_NAME),
        )
        return EXIT_ATTENTION
    result = EXIT_ATTENTION if warned else EXIT_OK
    secret_problem = secret_file_problem(args.secret_file) if creates_key else None
    if args.secret_file and not creates_key:
        notes = notes + [f'既にアクセスキーがあるため、--secret-file は使いませんでした（{args.secret_file} は作っていません）']
    if args.dry_run or not plan.steps:
        if not plan.steps:
            print('作るもの・変えるものはありません')
        for note in notes + ([secret_problem] if secret_problem else []):
            print(f'! {note}')
        if plan.steps:
            print_next('次はこれを貼って実行してください（--dry-run を外したもの。確認のプロンプトが出ます）',
                       onboard_command(args, creates_key))
        return EXIT_ATTENTION if secret_problem else result
    if secret_problem:
        raise UsageError(secret_problem + '。何も変更していません')
    if not args.yes and not confirm(f'AWS アカウント {identity["Account"]} に上記を適用します。続けますか'):
        print('中止しました')
        return EXIT_ATTENTION
    secret_fd = reserve_secret_file(args.secret_file) if creates_key else None
    try:
        plan.apply()
    except BaseException:
        if secret_fd is not None:
            if 'key' in created:
                # キーを作った後の表示（BrokenPipeError や Ctrl-C）で落ちた。シークレットは AWS から取り出し直せないので書いて残す
                write_secret_file(secret_fd, args.user, created['key'])
            else:
                discard_secret_file(secret_fd, args.secret_file)
        raise
    key = created.get('key')
    if secret_fd is not None and key is not None:
        try:
            write_secret_file(secret_fd, args.user, key)
        except OSError as error:
            try:
                os.unlink(args.secret_file)
            except OSError:
                pass
            print_secret_write_failed(args.user, key['AccessKeyId'], error)
            return EXIT_ERROR
    if warned:
        notes = notes + ['MFA なしの経路が残っています（上の「!」）。この発行だけでは署名に MFA は必須になりません']
    print_handoff(args.user, shown_deadline, key, notes, args.secret_file)
    print_next('署名者が MFA を登録したら、次はこれを貼って確かめてください',
               tool_command(connection_of(args), 'check', '--user', args.user, *key_options(args.key_arn)))
    return result


def run_allow_mfa_registration(aws: AwsCli, args: argparse.Namespace, now: datetime, confirm: Callable[[str], bool]) -> int:
    """MFA の登録を、今から --hours 時間許可する（登録用ポリシーを付ける。既にあれば期限を書き換える）。"""
    deadline = registration_deadline(now, args.hours)
    identity = get_identity(aws)
    user = get_user(aws, args.user)
    if user is None:
        raise UsageError(f'IAM ユーザー {args.user} が見つかりません')
    if list_mfa_devices(aws, args.user):
        print(
            f'{args.user} には MFA デバイスがあります。2台目以降は N Suite のウォレットの QR コードでは登録できないため、登録用ポリシーは付けません。'
            'IAM コンソールで登録し、N Suite のウォレットでは「ARN を入力」で設定してください'
        )
        return EXIT_ATTENTION
    description = f'MFA の登録を {format_jst(deadline)}（{deadline}）まで許可する（{REGISTRATION_POLICY_NAME}）'
    print(('（--dry-run のため変更しません）' if args.dry_run else '') + f'\n  + {description}')
    if args.dry_run:
        print_next('次はこれを貼って実行してください（--dry-run を外したもの。確認のプロンプトが出ます）',
                   tool_command(connection_of(args), 'allow-mfa-registration', '--user', args.user, '--hours', f'{args.hours:g}'))
        return EXIT_OK
    if not args.yes and not confirm(f'AWS アカウント {identity["Account"]} に適用します。続けますか'):
        print('中止しました')
        return EXIT_ATTENTION
    put_policy(aws, args.user, REGISTRATION_POLICY_NAME, build_registration_policy(user['Arn'], deadline))()
    print(f'  ✓ {description}')
    return EXIT_OK


def delete_policy(aws: AwsCli, user_name: str, policy_name: str) -> Callable[[], None]:
    def action() -> None:
        aws.call('iam', 'delete-user-policy', {'UserName': user_name, 'PolicyName': policy_name})

    return action


def report_require_preview(
    key_arns: Sequence[str], before: Decisions, after: Decisions, sides: Dict[str, KeySide], unknown_keys: List[str]
) -> Tuple[List[str], bool]:
    """鍵ごとに、いまと適用後の判定を並べる。(適用すると誰も署名できなくなる鍵, 適用後に注意が残るか) を返す。"""
    blocked: List[str] = []
    attention = bool(unknown_keys)
    for key_arn in key_arns:
        print(f'\n鍵: {key_arn}')
        print_decision_table(key_arn, [('いま', before), ('適用後', after)])
        remaining = without_mfa_actions(after, key_arn)
        if remaining:
            print(f'  ✗ 適用後も MFA なしで {", ".join(remaining)} が許可されます')
        source = mfa_sign_source(after, sides[key_arn], key_arn)
        if source is None and not unknown_keys:
            blocked.append(key_arn)
            print('  ✗ MFA ありでも kms:Sign が許可されません')
        elif source == 'key':
            print('  - MFA ありの許可は鍵側（キーポリシー／グラント）にあります（simulate は鍵側を評価しないため、表では拒否と出ます）')
        side_attention = print_key_side(sides[key_arn], after, key_arn)
        attention = attention or side_attention or bool(remaining) or source is None
    if unknown_keys:
        print(f'\n✗ MFA ありで署名できるかを確かめられません。{_unknown_keys_message(unknown_keys)}')
    return blocked, attention


def plan_require_mfa(aws: AwsCli, user_name: str, current: Optional[Dict[str, Any]], desired: Dict[str, Any]) -> Plan:
    """登録用ポリシーを外し（デバイスの登録は済んでいる）、拒否のポリシーを付ける。この順に適用する。

    拒否のポリシーは固定の文面なので、違っていれば（鍵を指定した前の形を含む）そのまま置き換える。
    """
    plan = Plan()
    for policy_name in REGISTRATION_POLICY_NAMES:
        if get_inline_policy(aws, user_name, policy_name) is not None:
            plan.add(
                f'{policy_name}（MFA 登録用）を外す（MFA デバイスの登録は済んでいて、'
                '残すと期限まではアクセスキーだけで別のデバイスを追加できる）',
                delete_policy(aws, user_name, policy_name),
            )
    label = f'{REQUIRE_MFA_POLICY_NAME}（MFA が無い・1時間を超えた署名を、すべての鍵で拒否）'
    if current == desired:
        plan.keep(label)
        return plan
    verb = '付ける' if current is None else '更新する'
    plan.add(f'{label}を{verb}', put_policy(aws, user_name, REQUIRE_MFA_POLICY_NAME, desired))
    return plan


def require_confirm_message(account: str) -> str:
    """ウォレット側で MFA が設定済みかは AWS から見えないので、確認のプロンプトで念を押す。

    拒否はすべての鍵に掛かるため、同じ IAM ユーザーのアクセスキーを使うほかの署名も止まることを伝える。
    """
    return (
        '適用すると、この IAM ユーザーは、どの KMS 鍵でも MFA なしでは署名できなくなります\n'
        '（N Suite のウォレット以外で同じアクセスキーを使っている署名と、N Suite モバイルアプリを含みます。\n'
        '　モバイルアプリで同じ IAM ユーザーを使っているなら、先に IAM ユーザーを分けてください）。\n'
        '署名者が使うすべての PC・ブラウザの N Suite のウォレットで、「N Cloud Key 管理」の各鍵に'
        '「MFA 設定済み」と出ていることを確かめましたか。\n'
        f'AWS アカウント {account} に上記を適用します。続けますか'
    )


def print_limit_exceeded(user_name: str) -> None:
    print(
        f'\n✗ インラインポリシーの合計が上限（空白を除いて {INLINE_POLICY_LIMIT} 文字）を超えるため、'
        f'{REQUIRE_MFA_POLICY_NAME} を付けられませんでした。不要なインラインポリシーを外してください。'
        'いまのインラインポリシーは次のコマンドで確かめられます:\n'
        f'    aws iam list-user-policies --user-name {user_name}'
    )


def print_require_done(user_name: str, key_arns: Sequence[str], connection: Optional[Connection] = None) -> None:
    print(
        '\n元に戻すときは、次のコマンドで外します:\n'
        f'    aws iam delete-user-policy --user-name {user_name} --policy-name {REQUIRE_MFA_POLICY_NAME}\n'
        'IAM の反映には1分ほどかかることがあります。反映後に check で確かめてください:\n'
        '    ' + tool_command(connection, 'check', '--user', user_name, *key_options(key_arns))
    )


def code_mfa_devices(devices: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """6桁のコードを出せる MFA デバイス（仮想 MFA・ハードウェア TOTP）。

    FIDO セキュリティキー（シリアルが :u2f/）は GetSessionToken の MFA に使えないため、N Suite のウォレットでは使えない。
    """
    return [d for d in devices if ':u2f/' not in str(d.get('SerialNumber', ''))]


def print_no_code_mfa_device(user_name: str, has_fido: bool, connection: Optional[Connection] = None) -> None:
    if has_fido:
        print(
            f'{user_name} の MFA デバイスは FIDO セキュリティキーだけです。FIDO は N Suite のウォレットの MFA に使えず、'
            'このまま MFA を必須にすると署名できなくなるため、何も変更せずに止めました。\n'
            'IAM コンソールで仮想 MFA デバイスを追加し、署名者が N Suite のウォレットで「ARN を入力」で設定してから、'
            'もう一度実行してください'
        )
        return
    print(
        f'{user_name} には MFA デバイスがありません。このまま MFA を必須にすると署名できなくなるため、何も変更せずに止めました。\n'
        '次のコマンドで MFA の登録を許可し、署名者が N Suite のウォレットで MFA を設定してから、もう一度実行してください:\n'
        '    ' + tool_command(connection, 'allow-mfa-registration', '--user', user_name, '--hours', '1')
    )


def run_require_mfa(aws: AwsCli, args: argparse.Namespace, now: datetime, confirm: Callable[[str], bool]) -> int:
    """既存の署名者を MFA 必須にする。適用する前に、付けた後の判定を simulate で求めて見せる。"""
    for key_arn in args.key_arn:
        validate_signing_key(aws, key_arn)
    identity = get_identity(aws)
    user = get_user(aws, args.user)
    if user is None:
        raise UsageError(f'IAM ユーザー {args.user} が見つかりません')
    devices = list_mfa_devices(aws, args.user)
    if not code_mfa_devices(devices):
        print_no_code_mfa_device(args.user, bool(devices), connection_of(args))
        return EXIT_ATTENTION
    user_arn = user['Arn']
    current = get_inline_policy(aws, args.user, REQUIRE_MFA_POLICY_NAME)
    desired = build_require_mfa_policy()
    before, unknown_before = simulate_states(aws, user_arn, args.key_arn, now)
    after, unknown_after = simulate_states(aws, user_arn, args.key_arn, now, [desired])
    sides = {key_arn: read_key_side(aws, key_arn, user_arn) for key_arn in args.key_arn}
    unknown_keys = sorted(set(unknown_before) | set(unknown_after))
    blocked, attention = report_require_preview(args.key_arn, before, after, sides, unknown_keys)
    if blocked:
        print(
            '\n何も変更せずに止めました。require-mfa は拒否を足すだけなので、MFA ありの許可が無いまま適用すると、'
            '誰も署名できなくなります。先に onboard で MFA 条件付きの許可を付けてください:\n'
            '    ' + tool_command(connection_of(args), 'onboard', '--user', args.user, *key_options(blocked), '--dry-run')
        )
        return EXIT_ATTENTION
    result = EXIT_ATTENTION if attention else EXIT_OK
    plan = plan_require_mfa(aws, args.user, current, desired)
    print('\n実行内容:' + ('（--dry-run のため変更しません）' if args.dry_run else ''))
    plan.show()
    if current != desired and is_terraform_managed(user):
        print_terraform_managed(
            args.user,
            f'{REQUIRE_MFA_POLICY_NAME} は Terraform で付けます。signers の require_mfa = true にして apply し、'
            'require-mfa を実行し直してください（登録用ポリシーを外し、判定を確かめます）。'
            if current is None else outdated_policy_guidance(REQUIRE_MFA_POLICY_NAME),
        )
        return EXIT_ATTENTION
    if args.dry_run or not plan.steps:
        if not plan.steps:
            print('変えるものはありません')
        else:
            print_next('次はこれを貼って実行してください（--dry-run を外したもの。確認のプロンプトが出ます）',
                       tool_command(connection_of(args), 'require-mfa', '--user', args.user, *key_options(args.key_arn)))
        return result
    if not args.yes and not confirm(require_confirm_message(identity['Account'])):
        print('中止しました')
        return EXIT_ATTENTION
    try:
        plan.apply()
    except AwsError as error:
        if error.code != 'LimitExceeded':
            raise
        print_limit_exceeded(args.user)
        return EXIT_ERROR
    print_require_done(args.user, args.key_arn, connection_of(args))
    return result


# ---------------------------------------------------------------- 入口

# --help だけで使えるようにする。顧客は Release のファイル1つだけを置くので、人も AI のエージェントもコードでなくヘルプを読む
EXIT_CODES_HELP = (
    '終了コード: 0 = 問題なし / 1 = 注意あり・中止した / 2 = 引数の誤り・AWS の呼び出しの失敗。'
    '1 と 2 のときは、表示された ✗・!・エラーの内容を読んで対処する'
)
TOOL = 'python3 nsuite_kms_signer.py'
USER_AND_KEY = '--user <ユーザー名> --key-address <鍵のアドレス 0x…>'

MAIN_EPILOG = f'''\
鍵は --key-address（nsuite-kmscli が表示するアドレス 0x…）・--key-alias・--key-arn のどれでも指定できる。
鍵を指定しなければ、いまのリージョンの鍵を一覧にして番号で選ばせる（--yes のときと対話できないときは、候補を出して止める）。
--dry-run の後に「次はこれを貼って実行してください」と、そのまま貼れる本実行のコマンドを表示する。

使う順番（新しい署名者）: onboard → 署名者が N Suite のウォレットで MFA を登録 → check
使う順番（既存の署名者を MFA 必須に）: allow-mfa-registration → 署名者が MFA を登録 → require-mfa → check
各コマンドの使い方: {TOOL} <コマンド> --help

AWS CloudShell では、コンソールのアカウントとリージョンでそのまま動く。
手元の PC では、プロファイル・接続先のアカウント・リージョンを付ける（違うアカウントなら何も変えずに止まる）:
  {TOOL} --profile <プロファイル名> --account-id <12桁> --region ap-northeast-1 check {USER_AND_KEY}
--profile・--region・--account-id は、コマンドの前にも後にも書ける。

AI のエージェントに流させるとき:
  - 変更を伴うコマンドは、まず --dry-run の結果を人に見せ、人が確かめてから --yes を付けて流す
    （対話できないときは --yes が無いと中止し、鍵を指定しなければ一覧から選ばずに止まる）
  - onboard の本実行（--dry-run を外したもの）は、書き出したシークレットのファイルをエージェントが読めるので、
    読ませない手立てが無ければ人が流す

{EXIT_CODES_HELP}
'''

CHECK_HELP = (
    'MFA なし／ありで kms:Sign が許可されるかを確かめる（読み取り専用。何も変更しない）',
    f'''\
例:
  {TOOL} check {USER_AND_KEY}

IAM のポリシーを simulate し、キーポリシーとグラントも読んで、MFA なしで署名できる経路が無いかを判定する。

{EXIT_CODES_HELP}
''',
)

ONBOARD_HELP = (
    '署名者の IAM ユーザー・KMS の許可（MFA 条件付き）・MFA 登録用ポリシー・アクセスキーを、無いものだけ作る',
    f'''\
例（まず --dry-run で作るものを確かめてから、外して実行する）:
  {TOOL} onboard {USER_AND_KEY} --secret-file ~/nsuite-<ユーザー名>-access-key.txt --dry-run
  {TOOL} onboard {USER_AND_KEY} --secret-file ~/nsuite-<ユーザー名>-access-key.txt
  他社に渡して7日以内に MFA を登録してもらうなら --registration-hours 168

注意:
  - シークレットは画面に出さず --secret-file のファイルにだけ書く。cat などで画面に出さず、別の経路で渡したら消す
  - AI のエージェントはファイルを読めるので、読ませない手立てが無ければ、--dry-run を外した実行は人が流す
  - MFA 登録の期限を延ばしたら、登録が済んだあと check で登録用ポリシーを外す

{EXIT_CODES_HELP}
''',
)

ALLOW_HELP = (
    '署名者が N Suite のウォレットで MFA を登録できるように、登録用ポリシーを期限付きで付ける',
    f'''\
例（まず --dry-run で確かめてから、外して実行する）:
  {TOOL} allow-mfa-registration --user <ユーザー名> --hours 1 --dry-run
  {TOOL} allow-mfa-registration --user <ユーザー名> --hours 1

既存の署名者を MFA 必須に切り替えるときと、onboard の登録期限に間に合わなかったときに使う。
MFA デバイスが既にあるユーザーには付けない（IAM コンソールで登録し、ウォレットでは「ARN を入力」）。

{EXIT_CODES_HELP}
''',
)

REQUIRE_HELP = (
    '既存の署名者を、どの KMS 鍵でも MFA なしでは署名できないようにする（拒否のポリシーを足し、登録用ポリシーを外す）',
    f'''\
例（まず --dry-run で、いまと適用後の判定を確かめてから、外して実行する）:
  {TOOL} require-mfa {USER_AND_KEY} --dry-run
  {TOOL} require-mfa {USER_AND_KEY}

注意:
  - 署名者が使うすべての PC・ブラウザの N Suite のウォレットで、MFA の設定を済ませてから流す。
    ウォレット側の設定は AWS からは見えず、済んでいない環境では署名もアドレスの取得もできなくなる
  - 同じ IAM ユーザーを MFA に未対応の用途（N Suite モバイルアプリなど）にも使っていると、それも止まる

{EXIT_CODES_HELP}
''',
)


def account_id(value: str) -> str:
    if not ACCOUNT_ID_PATTERN.match(value):
        raise argparse.ArgumentTypeError('12桁の数字で指定してください')
    return value


def add_connection_options(parser: argparse.ArgumentParser, suppress: bool) -> None:
    """接続先の指定。コマンドの前にも後にも書けるよう、コマンド側は既定値を持たない（前に書いた値を消さない）。"""

    def default(value: Any) -> Any:
        return argparse.SUPPRESS if suppress else value

    parser.add_argument('--profile', default=default(None), help='aws CLI のプロファイル（CloudShell では不要）')
    parser.add_argument(
        '--region', default=default(None),
        help='アドレス・別名で鍵を探すリージョン（省略時は CloudShell のリージョン・プロファイルの既定）。ARN で指定した鍵は ARN のリージョン',
    )
    parser.add_argument(
        '--account-id', type=account_id, default=default(None),
        help='接続先のアカウント ID（12桁）。違えば何も変えずに止める。手元の PC では付ける',
    )


CONNECTION_PARENT = argparse.ArgumentParser(add_help=False)
add_connection_options(CONNECTION_PARENT, suppress=True)


def add_command(sub: Any, name: str, texts: Tuple[str, str]) -> argparse.ArgumentParser:
    summary, epilog = texts
    return sub.add_parser(
        name, parents=[CONNECTION_PARENT], help=summary, description=summary, epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )


def add_key_arguments(command: argparse.ArgumentParser) -> None:
    """鍵の指定。どれか1つ以上（組み合わせてもよい）。ARN 以外は ARN に直して使う。"""
    keys = command.add_argument_group('鍵の指定（複数指定できる。指定しなければ一覧から選ぶ）')
    keys.add_argument('--key-address', action='append', default=[], help='鍵のアドレス（nsuite-kmscli が表示する 0x…）')
    keys.add_argument('--key-alias', action='append', default=[], help='鍵の別名（alias/ は省略できる）')
    keys.add_argument('--key-arn', action='append', default=[], help='鍵の ARN')


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='N Suite の AWS KMS 署名の MFA 設定を検証・発行する',
        epilog=MAIN_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--version', action='version', version=f'nsuite_kms_signer.py {VERSION}')
    add_connection_options(parser, suppress=False)
    sub = parser.add_subparsers(dest='command', required=True)

    check = add_command(sub, 'check', CHECK_HELP)
    check.add_argument('--user', required=True, help='署名者の IAM ユーザー名')
    add_key_arguments(check)

    onboard = add_command(sub, 'onboard', ONBOARD_HELP)
    onboard.add_argument('--user', required=True, help='署名者の IAM ユーザー名')
    add_key_arguments(onboard)
    onboard.add_argument('--path', help='新しく作るユーザーのパス（例: /sales/）')
    onboard.add_argument('--registration-hours', type=float, default=1, help='署名者が MFA を登録できる期限（今から何時間か。既定 1、最長 168 = 7日）')
    onboard.add_argument(
        '--secret-file',
        type=os.path.expanduser,  # シェルを通さずに渡された ~ も展開する
        help='新しいアクセスキーのシークレットを書き出すファイル（新しく作る。画面には出さない。アクセスキーを作るときは必須）',
    )
    onboard.add_argument('--dry-run', action='store_true', help='作るもの・変えるものを表示するだけ')
    onboard.add_argument('--yes', action='store_true', help='確認を省略する')

    allow = add_command(sub, 'allow-mfa-registration', ALLOW_HELP)
    allow.add_argument('--user', required=True, help='署名者の IAM ユーザー名')
    allow.add_argument('--hours', type=float, default=1, help='今から何時間、登録を許可するか（既定 1、最長 168 = 7日）')
    allow.add_argument('--dry-run', action='store_true', help='表示するだけ')
    allow.add_argument('--yes', action='store_true', help='確認を省略する')

    require = add_command(sub, 'require-mfa', REQUIRE_HELP)
    require.add_argument('--user', required=True, help='署名者の IAM ユーザー名')
    add_key_arguments(require)
    require.add_argument('--dry-run', action='store_true', help='いまと適用後の判定、変えるものを表示するだけ')
    require.add_argument('--yes', action='store_true', help='確認を省略する')
    return parser


def main(
    argv: Optional[Sequence[str]] = None,
    aws: Any = None,
    now: Optional[Callable[[], datetime]] = None,
    confirm: Callable[[str], bool] = default_confirm,
    ask: Callable[[str], Optional[str]] = default_ask,
) -> int:
    args = build_parser().parse_args(argv)
    client = aws or AwsCli(profile=args.profile)
    if args.region:
        client = RegionalAws(client, args.region)
    current = (now or (lambda: datetime.now(timezone.utc)))()
    try:
        if args.account_id:
            verify_account(client, args.account_id)
        if args.command in ('check', 'onboard', 'require-mfa'):
            if args.key_arn or args.key_address or args.key_alias:
                resolved = resolve_key_arns(client, args.key_arn, args.key_address, args.key_alias)
            else:
                resolved = pick_key_arns(client, None if getattr(args, 'yes', False) else ask)
            args = argparse.Namespace(**{**vars(args), 'key_arn': resolved})
        if args.command == 'check':
            return run_check(client, args, current)
        if args.command == 'onboard':
            return run_onboard(client, args, current, confirm)
        if args.command == 'require-mfa':
            return run_require_mfa(client, args, current, confirm)
        return run_allow_mfa_registration(client, args, current, confirm)
    except UsageError as error:
        sys.stdout.flush()  # 先に出した一覧などより後にエラーを出す（パイプでは stdout だけがバッファされる）
        print(f'エラー: {error}', file=sys.stderr)
        return EXIT_ERROR
    except AwsError as error:
        sys.stdout.flush()
        print(f'AWS の呼び出しに失敗しました: {error}', file=sys.stderr)
        return EXIT_ERROR


if __name__ == '__main__':
    sys.exit(main())
