#!/usr/bin/env python3
"""N Suite の AWS KMS 署名（アクセスキー方式）の MFA 設定を、インフラ担当が検証・発行するためのツール。

AWS CloudShell にこのファイルをアップロードして、そのまま実行できる（Python 3.9 以上と AWS CLI v2 だけを使う）。
使い方は同じフォルダの README.md を参照。

  python3 nsuite_kms_mfa.py check --user <IAM ユーザー名> --key-arn <KMS 鍵の ARN>
  python3 nsuite_kms_mfa.py onboard --user <IAM ユーザー名> --key-arn <KMS 鍵の ARN> --dry-run
  python3 nsuite_kms_mfa.py extend-registration --user <IAM ユーザー名> --hours 1

終了コード: 0 = 問題なし / 1 = 注意あり・中止した / 2 = 引数の誤り・AWS の呼び出しの失敗
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

VERSION = '1.0.0'
KMS_POLICY_NAME = 'NsuiteKmsSign'
REGISTRATION_POLICY_NAME = 'NsuiteMfaRegistration'
# N Suite のウォレットは一時認証情報を1時間で取得するため、これより短い MultiFactorAuthAge は署名が途中で拒否される
MFA_MAX_AGE_SECONDS = 3600
MAX_REGISTRATION_HOURS = 72
# N Suite のウォレットが呼ぶ KMS の操作。N Suite のウォレット（nst-wallet の lib/offscreen/kmsCandidateScan.ts と KmsOffscreenSigner.ts）で
# 呼ぶ操作が変わったら、ここも合わせる
NSUITE_KEY_ACTIONS = ['kms:DescribeKey', 'kms:GetPublicKey', 'kms:Sign']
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
USER_ARN_PATTERN = re.compile(r'^arn:(aws[a-z-]*):iam::(\d{12}):user/')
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
        raise UsageError(f'期限の長さは 0 より大きく {MAX_REGISTRATION_HOURS} 時間以下にしてください: {hours}')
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


def _bypass_actions_of(statement: Dict[str, Any]) -> List[str]:
    condition = statement.get('Condition')
    if _requires_bool_true(condition, 'aws:MultiFactorAuthPresent'):
        return []
    actions = [a for a in BYPASS_ACTIONS if _covers_action(statement, a)]
    # AWS のサービス（EBS など）のためだけのグラントは、自分に Sign のグラントを作る用途に使えない
    if _requires_bool_true(condition, 'kms:GrantIsForAWSResource'):
        actions = [a for a in actions if a != 'kms:CreateGrant']
    return actions


def find_key_policy_bypasses(policy: Dict[str, Any], user_arn: str) -> List[str]:
    """キーポリシーで、そのユーザーに MFA の条件なしで署名（またはその迂回）を許している文を探す。"""
    found = []
    for index, statement in enumerate(_as_list(policy.get('Statement'))):
        if statement.get('Effect') != 'Allow':
            continue
        if not _principal_reaches_user(statement.get('Principal'), user_arn):
            continue
        actions = _bypass_actions_of(statement)
        if actions:
            sid = statement.get('Sid') or f'{index + 1} 番目の文'
            found.append(f'キーポリシーの「{sid}」が MFA の条件なしで {", ".join(actions)} を許可しています')
    return found


def find_grant_bypasses(grants: Sequence[Dict[str, Any]], user_arn: str) -> List[str]:
    """グラントは MFA の条件を付けられないため、そのユーザーへの Sign のグラントは抜け道になる。"""
    return [
        f'グラント {g.get("GrantId")} が MFA なしで Sign を許可しています（kms revoke-grant で取り消せます）'
        for g in grants
        if g.get('GranteePrincipal') == user_arn and 'Sign' in _as_list(g.get('Operations'))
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
    aws: AwsCli, user_arn: str, key_arns: Sequence[str], mfa_state: str, now: datetime
) -> Tuple[Dict[Tuple[str, str], str], List[str]]:
    """(判定, 値を渡していない条件キー) を返す。

    simulate は値を知らない条件キーを不成立として扱うため、別名やタグで絞った許可は MFA の条件が無くても
    「拒否」と出る。MissingContextValues に MFA 以外のキーがあれば、判定をそのまま信じてはいけない。
    """
    params: Dict[str, Any] = {
        'PolicySourceArn': user_arn,
        'ActionNames': list(CHECK_ACTIONS),
        'ResourceArns': list(key_arns),
        'ContextEntries': simulation_context(mfa_state, now),
    }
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


# ---------------------------------------------------------------- check


def _decision_label(decision: Optional[str]) -> str:
    return {'allowed': '許可', 'implicitDeny': '拒否（暗黙）', 'explicitDeny': '拒否（明示）'}.get(
        decision or '', f'不明（{decision}）'
    )


def check_key_side(aws: AwsCli, key_arn: str, user_arn: str) -> List[str]:
    """simulate では判定しきれないキーポリシーとグラントを読む。"""
    region, _ = parse_key_arn(key_arn)
    notes: List[str] = []
    try:
        policy_text = aws.call('kms', 'get-key-policy', {'KeyId': key_arn, 'PolicyName': 'default'}, region=region)
        notes += find_key_policy_bypasses(json.loads(policy_text['Policy']), user_arn)
    except AwsError as error:
        notes.append(f'キーポリシーを読めませんでした（kms:GetKeyPolicy の権限が要ります）: {error.code}')
    try:
        notes += find_grant_bypasses(list_grants(aws, key_arn, region), user_arn)
    except AwsError as error:
        notes.append(f'グラントを読めませんでした（kms:ListGrants の権限が要ります）: {error.code}')
    return notes


def report_simulation(
    key_arn: str, decisions: Dict[str, Dict[Tuple[str, str], str]], unknown_keys: Sequence[str] = ()
) -> bool:
    """1つの鍵の simulate の結果を表示し、注意があれば True を返す。"""
    print(f'  {"操作":<18}{"長期キー":<12}{"MFA なしのセッション":<14}MFA あり（1時間以内）')
    for action in CHECK_ACTIONS:
        labels = [_decision_label(decisions[state].get((key_arn, action))) for state in MFA_STATES]
        print(f'  {action:<18}{labels[0]:<12}{labels[1]:<14}{labels[2]}')
    without_mfa = [
        a for a in BYPASS_ACTIONS if any(decisions[state].get((key_arn, a)) == 'allowed' for state in ('absent', 'false'))
    ]
    if 'kms:Sign' in without_mfa:
        print('  ✗ MFA なしで署名できます。KMS の許可に MFA の条件を付けてください（README の「MFA の条件」）')
    for action in without_mfa:
        if action != 'kms:Sign':
            print(f'  ✗ MFA なしで {action} ができます。自分へのグラントやキーポリシーの書き換えで MFA を迂回できます')
    if without_mfa:
        return True
    if decisions['true'].get((key_arn, 'kms:Sign')) != 'allowed':
        print('  ✗ MFA ありでも拒否されます。KMS の許可が無いか、MFA の条件が厳しすぎます（MultiFactorAuthAge は 3600 以上）')
        return True
    if unknown_keys:
        print(
            f'  ✗ IAM のポリシーに、判定に使えていない条件キーがあります: {", ".join(unknown_keys)}。'
            'この条件が付いた文は上の表に正しく出ません（条件付きの許可は MFA なしで使えても「拒否」と出ます）。'
            'その文に MFA の条件が付いているかを IAM コンソールで確かめてください'
        )
        return True
    print('  ✓ IAM: MFA なしは拒否、MFA ありは許可')
    return False


def _remove_registration_command(user_name: str) -> str:
    return f'    aws iam delete-user-policy --user-name {user_name} --policy-name {REGISTRATION_POLICY_NAME}'


def report_registration_policy(aws: AwsCli, user_name: str, has_device: bool, now: datetime) -> bool:
    """登録用ポリシーの期限を知らせ、注意があれば True を返す。

    登録用ポリシーは MFA なしのアクセスキーに MFA デバイスの登録を許す。IAM ユーザーには MFA デバイスを複数登録
    できるため、本人の登録が済んだ後も期限内は、流出したアクセスキーだけで別のデバイスを足して署名できる。
    """
    try:
        policy = get_inline_policy(aws, user_name, REGISTRATION_POLICY_NAME)
    except AwsError as error:
        print(
            f'  ✗ {REGISTRATION_POLICY_NAME}: 読めませんでした（iam:GetUserPolicy の権限が要ります）: {error.code}。'
            '期限が切れているかを確かめられません'
        )
        return True
    if policy is None:
        return False
    deadline = registration_deadline_of(policy)
    if deadline is None:
        print(
            f'  ✗ {REGISTRATION_POLICY_NAME}: 期限を読み取れません。無期限で MFA デバイスを登録できる状態の'
            'おそれがあります。登録が済んでいれば次のコマンドで外し、まだなら extend-registration で付け直してください\n'
            + _remove_registration_command(user_name)
        )
        return True
    if parse_deadline(deadline) <= now:
        return False
    print(f'{REGISTRATION_POLICY_NAME}: 期限 {format_jst(deadline)} まで有効')
    if not has_device:
        return False
    print(
        '  ✗ MFA デバイスの登録が済んでいるのに、登録用ポリシーが期限内です。期限まではアクセスキーだけで別の '
        'MFA デバイスを追加できます。次のコマンドで外してください\n' + _remove_registration_command(user_name)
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

    results = {state: simulate(aws, user_arn, key_arns, state, now) for state in MFA_STATES}
    decisions = {state: result[0] for state, result in results.items()}
    unknown_keys = sorted({key for _, keys in results.values() for key in keys})
    for key_arn in key_arns:
        print(f'\n鍵: {key_arn}')
        attention = report_simulation(key_arn, decisions, unknown_keys) or attention
        notes = check_key_side(aws, key_arn, user_arn)
        for note in notes:
            print(f'  ! {note}')
        attention = attention or bool(notes)

    print(
        '\n※ simulate-principal-policy はユーザー・グループのポリシーとアクセス許可の境界を評価します。'
        'キーポリシーとグラントは上の「!」で別に確かめています。'
        'iam:PutUserPolicy や sts:AssumeRole など IAM 全般の権限昇格は確かめていません。'
        '最終的な確認は、N Suite のウォレットの「N Cloud Key 管理」の警告（DryRun の署名）で行えます。'
    )
    return EXIT_ATTENTION if attention else EXIT_OK


# ---------------------------------------------------------------- onboard / extend-registration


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


def default_confirm(message: str) -> bool:
    if not sys.stdin.isatty():
        print('対話できないため中止しました。内容を確かめたうえで --yes を付けて実行してください。')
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


def plan_kms_policy(plan: Plan, aws: AwsCli, user_name: str, exists: bool, key_arns: Sequence[str]) -> None:
    """既にある鍵の許可は消さずに足す（鍵を外すのは手で行う）。鍵は並べ替えて、指定の順に関係なく同じ内容にする。"""
    current = get_inline_policy(aws, user_name, KMS_POLICY_NAME) if exists else None
    current_keys = _key_arns_of(current) if current else []
    desired = build_kms_policy(sorted(set(current_keys) | set(key_arns)))
    label = f'{KMS_POLICY_NAME}（MFA 条件付きの KMS の許可）'
    if current == desired:
        plan.keep(label)
        return
    added = sorted(set(key_arns) - set(current_keys))
    verb = '付ける' if current is None else '更新する' + (f'（鍵を追加: {", ".join(added)}）' if added else '')
    plan.add(f'{label}を{verb}', put_policy(aws, user_name, KMS_POLICY_NAME, desired))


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
            f'本人が登録できる時間に extend-registration で延ばしてください'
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


def print_handoff(user_name: str, deadline: Optional[str], access_key: Optional[Dict[str, str]], notes: List[str]) -> None:
    print('\n========== 署名者に渡す内容 ==========')
    if access_key:
        print('アクセスキー（この画面でしか表示されません。メールやチャットに貼らず、パスワード管理ツールなど別の経路で渡してください）')
        print(f'  アクセスキー ID:         {access_key["AccessKeyId"]}')
        print(f'  シークレットアクセスキー: {access_key["SecretAccessKey"]}')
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

    plan_kms_policy(plan, aws, args.user, exists, args.key_arn)
    shown_deadline, notes = plan_registration_policy(plan, aws, args.user, exists, user_arn, deadline, now)

    created: Dict[str, Dict[str, str]] = {}
    keys = aws.call('iam', 'list-access-keys', {'UserName': args.user})['AccessKeyMetadata'] if exists else []
    if keys:
        plan.keep('アクセスキー ' + ', '.join(f'{k["AccessKeyId"]}（{k["Status"]}）' for k in keys) + '。新しくは作りません')
        notes = notes + access_key_notes(args.user, keys)
    else:
        def create_key() -> None:
            created['key'] = aws.call('iam', 'create-access-key', {'UserName': args.user})['AccessKey']

        plan.add('アクセスキーを作成（最後に1回だけ表示）', create_key)

    print('\n実行内容:' + ('（--dry-run のため変更しません）' if args.dry_run else ''))
    plan.show()
    if args.dry_run or not plan.steps:
        if not plan.steps:
            print('作るもの・変えるものはありません')
        for note in notes:
            print(f'! {note}')
        return EXIT_OK
    if not args.yes and not confirm(f'AWS アカウント {identity["Account"]} に上記を適用します。続けますか'):
        print('中止しました')
        return EXIT_ATTENTION
    plan.apply()
    print_handoff(args.user, shown_deadline, created.get('key'), notes)
    return EXIT_OK


def run_extend_registration(aws: AwsCli, args: argparse.Namespace, now: datetime, confirm: Callable[[str], bool]) -> int:
    deadline = registration_deadline(now, args.hours)
    identity = get_identity(aws)
    user = get_user(aws, args.user)
    if user is None:
        raise UsageError(f'IAM ユーザー {args.user} が見つかりません')
    if list_mfa_devices(aws, args.user):
        print(
            f'{args.user} には MFA デバイスがあります。2台目以降は N Suite のウォレットの QR コードでは登録できないため、期限を延ばしません。'
            'IAM コンソールで登録し、N Suite のウォレットでは「ARN を入力」で設定してください'
        )
        return EXIT_ATTENTION
    description = f'{REGISTRATION_POLICY_NAME} の期限を {format_jst(deadline)}（{deadline}）にする'
    print(('（--dry-run のため変更しません）' if args.dry_run else '') + f'\n  + {description}')
    if args.dry_run:
        return EXIT_OK
    if not args.yes and not confirm(f'AWS アカウント {identity["Account"]} に適用します。続けますか'):
        print('中止しました')
        return EXIT_ATTENTION
    put_policy(aws, args.user, REGISTRATION_POLICY_NAME, build_registration_policy(user['Arn'], deadline))()
    print(f'  ✓ {description}')
    return EXIT_OK


# ---------------------------------------------------------------- 入口


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='N Suite の AWS KMS 署名の MFA 設定を検証・発行する')
    parser.add_argument('--version', action='version', version=f'nsuite_kms_mfa.py {VERSION}')
    parser.add_argument('--profile', help='aws CLI のプロファイル（CloudShell では不要）')
    sub = parser.add_subparsers(dest='command', required=True)

    check = sub.add_parser('check', help='MFA なし／ありで kms:Sign が許可されるかを確かめる（読み取り専用）')
    check.add_argument('--user', required=True, help='署名者の IAM ユーザー名')
    check.add_argument('--key-arn', required=True, action='append', help='KMS 鍵の ARN（複数指定できる）')

    onboard = sub.add_parser('onboard', help='署名者の IAM ユーザー・KMS の許可・登録用ポリシー・アクセスキーを作る')
    onboard.add_argument('--user', required=True, help='署名者の IAM ユーザー名')
    onboard.add_argument('--key-arn', required=True, action='append', help='KMS 鍵の ARN（複数指定できる）')
    onboard.add_argument('--path', help='新しく作るユーザーのパス（例: /sales/）')
    onboard.add_argument('--registration-hours', type=float, default=1, help='MFA 登録の期限（時間、既定 1）')
    onboard.add_argument('--dry-run', action='store_true', help='作るもの・変えるものを表示するだけ')
    onboard.add_argument('--yes', action='store_true', help='確認を省略する')

    extend = sub.add_parser('extend-registration', help='MFA 登録用ポリシーの期限を延ばす')
    extend.add_argument('--user', required=True, help='署名者の IAM ユーザー名')
    extend.add_argument('--hours', type=float, default=1, help='今から何時間後を期限にするか（既定 1）')
    extend.add_argument('--dry-run', action='store_true', help='表示するだけ')
    extend.add_argument('--yes', action='store_true', help='確認を省略する')
    return parser


def main(
    argv: Optional[Sequence[str]] = None,
    aws: Any = None,
    now: Optional[Callable[[], datetime]] = None,
    confirm: Callable[[str], bool] = default_confirm,
) -> int:
    args = build_parser().parse_args(argv)
    client = aws or AwsCli(profile=args.profile)
    current = (now or (lambda: datetime.now(timezone.utc)))()
    try:
        if args.command == 'check':
            return run_check(client, args, current)
        if args.command == 'onboard':
            return run_onboard(client, args, current, confirm)
        return run_extend_registration(client, args, current, confirm)
    except UsageError as error:
        print(f'エラー: {error}', file=sys.stderr)
        return EXIT_ERROR
    except AwsError as error:
        print(f'AWS の呼び出しに失敗しました: {error}', file=sys.stderr)
        return EXIT_ERROR


if __name__ == '__main__':
    sys.exit(main())
