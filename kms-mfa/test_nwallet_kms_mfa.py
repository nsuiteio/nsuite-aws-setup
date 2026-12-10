"""nwallet_kms_mfa.py のテスト。AWS には接続せず、aws CLI の呼び出しを FakeAws に差し替える。

実行: python3 -m unittest discover -s tools/kms-mfa
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

import nwallet_kms_mfa as tool

ACCOUNT = '123456789012'
USER = 'signer-a'
USER_ARN = f'arn:aws:iam::{ACCOUNT}:user/{USER}'
KEY_ID = '1234abcd-12ab-34cd-56ef-1234567890ab'
KEY_ARN = f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:key/{KEY_ID}'
NOW = datetime(2026, 10, 27, 6, 0, 0, tzinfo=timezone.utc)

Response = Union[Dict[str, Any], tool.AwsError, Callable[[Dict[str, Any]], Dict[str, Any]]]


def no_such_entity() -> tool.AwsError:
    return tool.AwsError('NoSuchEntity', 'not found')


class FakeAws:
    """(service, operation) ごとに応答を返し、呼び出しを記録する。"""

    def __init__(self, responses: Dict[Tuple[str, str], Response]) -> None:
        self.responses = responses
        self.calls: List[Tuple[str, str, Dict[str, Any], Optional[str]]] = []

    def call(
        self,
        service: str,
        operation: str,
        params: Optional[Dict[str, Any]] = None,
        region: Optional[str] = None,
    ) -> Dict[str, Any]:
        params = params or {}
        self.calls.append((service, operation, params, region))
        key = (service, operation)
        if key not in self.responses:
            raise AssertionError(f'想定外の AWS 呼び出し: {service} {operation}')
        response = self.responses[key]
        if isinstance(response, tool.AwsError):
            raise response
        if callable(response):
            return response(params)
        return response

    def operations(self) -> List[str]:
        return [f'{s} {o}' for s, o, _, _ in self.calls]

    def params_of(self, service: str, operation: str) -> Dict[str, Any]:
        for s, o, p, _ in self.calls:
            if (s, o) == (service, operation):
                return p
        raise AssertionError(f'{service} {operation} は呼ばれていない')


MUTATING = {
    'iam create-user',
    'iam put-user-policy',
    'iam create-access-key',
}


def eval_result(action: str, decision: str) -> Dict[str, Any]:
    return {'EvalActionName': action, 'EvalResourceName': KEY_ARN, 'EvalDecision': decision}


def mfa_state(params: Dict[str, Any]) -> str:
    """simulate に渡したコンテキストの MFA の状態（absent = 長期キー / false = MFA なしのセッション / true）。"""
    for entry in params.get('ContextEntries', []):
        if entry['ContextKeyName'] == 'aws:MultiFactorAuthPresent':
            return entry['ContextKeyValues'][0]
    return 'absent'


def simulate_by_mfa(
    no_mfa: str, with_mfa: str, overrides: Optional[Dict[Tuple[str, str], str]] = None
) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """MFA の状態で判定を返し分ける simulate-principal-policy。overrides は (操作, 状態) ごとの判定。"""

    def respond(params: Dict[str, Any]) -> Dict[str, Any]:
        state = mfa_state(params)
        default = with_mfa if state == 'true' else no_mfa
        return {
            'EvaluationResults': [
                eval_result(a, (overrides or {}).get((a, state), default)) for a in params['ActionNames']
            ],
            'IsTruncated': False,
        }

    return respond


def root_only_key_policy() -> Dict[str, Any]:
    return {
        'Policy': json.dumps(
            {
                'Version': '2012-10-17',
                'Statement': [
                    {
                        'Sid': 'Enable IAM User Permissions',
                        'Effect': 'Allow',
                        'Principal': {'AWS': f'arn:aws:iam::{ACCOUNT}:root'},
                        'Action': 'kms:*',
                        'Resource': '*',
                    }
                ],
            }
        )
    }


def check_responses(no_mfa: str, with_mfa: str) -> Dict[Tuple[str, str], Response]:
    return {
        ('sts', 'get-caller-identity'): {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/admin'},
        ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
        ('iam', 'list-mfa-devices'): {'MFADevices': []},
        ('iam', 'simulate-principal-policy'): simulate_by_mfa(no_mfa, with_mfa),
        ('kms', 'get-key-policy'): root_only_key_policy(),
        ('kms', 'list-grants'): {'Grants': [], 'Truncated': False},
        ('iam', 'get-user-policy'): no_such_entity(),
    }


class ParseKeyArnTest(unittest.TestCase):
    def test_鍵のARNからリージョンとアカウントを取り出す(self) -> None:
        self.assertEqual(tool.parse_key_arn(KEY_ARN), ('ap-northeast-1', ACCOUNT))

    def test_エイリアスや鍵IDだけは受け付けない(self) -> None:
        for value in [KEY_ID, f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:alias/nwallet', 'alias/x']:
            with self.subTest(value=value):
                with self.assertRaises(tool.UsageError):
                    tool.parse_key_arn(value)


class RegistrationDeadlineTest(unittest.TestCase):
    def test_期限はUTCのISO8601で秒まで書く(self) -> None:
        self.assertEqual(tool.registration_deadline(NOW, 1), '2026-10-27T07:00:00Z')

    def test_ドキュメントの例と同じく日本時間15時の1時間後はUTC7時(self) -> None:
        jst_1400 = datetime(2026, 10, 27, 5, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(tool.registration_deadline(jst_1400, 2), '2026-10-27T07:00:00Z')

    def test_期限の長さは0より大きく72時間以下(self) -> None:
        for hours in [0, -1, 72.5]:
            with self.subTest(hours=hours):
                with self.assertRaises(tool.UsageError):
                    tool.registration_deadline(NOW, hours)

    def test_日本時間の表示(self) -> None:
        self.assertEqual(tool.format_jst('2026-10-27T07:00:00Z'), '2026-10-27 16:00（日本時間）')


class BuildPolicyTest(unittest.TestCase):
    def test_KMSポリシーはdocsの移行の順番4と同じMFA条件を全文に付ける(self) -> None:
        policy = tool.build_kms_policy([KEY_ARN])
        for statement in policy['Statement']:
            with self.subTest(sid=statement['Sid']):
                self.assertEqual(
                    statement['Condition'],
                    {
                        'Bool': {'aws:MultiFactorAuthPresent': 'true'},
                        'NumericLessThanEquals': {'aws:MultiFactorAuthAge': '3600'},
                    },
                )

    def test_KMSポリシーはN_Walletが呼ぶ5つの操作を許可する(self) -> None:
        # ListAliases は N Wallet の「鍵を選択」画面でエイリアス名（アドレス）を出すのに使う
        policy = tool.build_kms_policy([KEY_ARN])
        by_sid = {s['Sid']: s for s in policy['Statement']}
        self.assertEqual(by_sid['NWalletListKeysAndAliases']['Action'], ['kms:ListAliases', 'kms:ListKeys'])
        self.assertEqual(by_sid['NWalletListKeysAndAliases']['Resource'], '*')
        self.assertEqual(
            by_sid['NWalletUseKeys']['Action'],
            ['kms:DescribeKey', 'kms:GetPublicKey', 'kms:Sign'],
        )
        self.assertEqual(by_sid['NWalletUseKeys']['Resource'], [KEY_ARN])

    def test_登録用ポリシーはdocsと同じ操作に期限を付ける(self) -> None:
        policy = tool.build_registration_policy(USER_ARN, '2026-10-27T07:00:00Z')
        deadline = {'DateLessThan': {'aws:CurrentTime': '2026-10-27T07:00:00Z'}}
        create, enable = policy['Statement']
        self.assertEqual(create['Action'], 'iam:CreateVirtualMFADevice')
        self.assertEqual(create['Resource'], f'arn:aws:iam::{ACCOUNT}:mfa/*')
        self.assertEqual(create['Condition'], deadline)
        self.assertEqual(enable['Action'], ['iam:EnableMFADevice', 'iam:ListMFADevices'])
        self.assertEqual(enable['Condition'], deadline)

    def test_パス付きユーザーには登録用ポリシーにARNそのものを書く(self) -> None:
        path_arn = f'arn:aws:iam::{ACCOUNT}:user/sales/{USER}'
        policy = tool.build_registration_policy(path_arn, '2026-10-27T07:00:00Z')
        self.assertEqual(policy['Statement'][1]['Resource'], path_arn)
        self.assertNotIn('${aws:username}', json.dumps(policy))

    def test_取得したポリシーがURLエンコードの文字列でも読める(self) -> None:
        policy = tool.build_kms_policy([KEY_ARN])
        encoded = json.dumps(policy).replace('{', '%7B').replace('}', '%7D')
        self.assertEqual(tool.decode_policy_document(encoded), policy)
        self.assertEqual(tool.decode_policy_document(policy), policy)


class KeyPolicyBypassTest(unittest.TestCase):
    def statement(self, **overrides: Any) -> Dict[str, Any]:
        base: Dict[str, Any] = {
            'Effect': 'Allow',
            'Principal': {'AWS': USER_ARN},
            'Action': 'kms:Sign',
            'Resource': '*',
        }
        base.update(overrides)
        return base

    def bypasses(self, *statements: Dict[str, Any]) -> List[str]:
        return tool.find_key_policy_bypasses({'Version': '2012-10-17', 'Statement': list(statements)}, USER_ARN)

    def test_アカウントのrootへの委任はIAMで判定するので注意しない(self) -> None:
        for principal in [{'AWS': f'arn:aws:iam::{ACCOUNT}:root'}, {'AWS': ACCOUNT}]:
            with self.subTest(principal=principal):
                self.assertEqual(self.bypasses(self.statement(Principal=principal, Action='kms:*')), [])

    def test_ユーザーを直接MFA条件なしで許可していたら注意する(self) -> None:
        self.assertEqual(len(self.bypasses(self.statement())), 1)

    def test_全員許可やワイルドカードの操作も注意する(self) -> None:
        cases = [
            self.statement(Principal='*'),
            self.statement(Principal={'AWS': ['arn:aws:iam::999999999999:root', '*']}),
            self.statement(Action='kms:*'),
            self.statement(Action=['kms:Get*', 'kms:Si*']),
            self.statement(Action='*'),
            self.statement(NotAction='kms:Decrypt', Action=None),
        ]
        for statement in cases:
            with self.subTest(statement=statement):
                self.assertEqual(len(self.bypasses(statement)), 1)

    def test_自分にグラントを作れるかキーポリシーを書き換えられるなら注意する(self) -> None:
        for action in ['kms:CreateGrant', 'kms:PutKeyPolicy']:
            with self.subTest(action=action):
                found = self.bypasses(self.statement(Action=action))
                self.assertEqual(len(found), 1)
                self.assertIn(action, found[0])

    def test_NotActionでSignだけを除いてもCreateGrantが残れば注意する(self) -> None:
        found = self.bypasses(self.statement(NotAction=['kms:Sign'], Action=None))
        self.assertEqual(len(found), 1)
        self.assertIn('kms:CreateGrant', found[0])

    def test_AWSのサービス用に限ったCreateGrantは注意しない(self) -> None:
        condition = {'Bool': {'kms:GrantIsForAWSResource': 'true'}}
        self.assertEqual(self.bypasses(self.statement(Action='kms:CreateGrant', Condition=condition)), [])

    def test_パス付きユーザーを直接許可していても注意する(self) -> None:
        path_arn = f'arn:aws:iam::{ACCOUNT}:user/sales/{USER}'
        statement = self.statement(Principal={'AWS': path_arn})
        found = tool.find_key_policy_bypasses({'Statement': [statement]}, path_arn)
        self.assertEqual(len(found), 1)

    def test_MFA条件があれば注意しない(self) -> None:
        condition = {'Bool': {'aws:MultiFactorAuthPresent': 'true'}}
        self.assertEqual(self.bypasses(self.statement(Condition=condition)), [])

    def test_BoolIfExistsのMFA条件は長期キーで素通りするので注意する(self) -> None:
        condition = {'BoolIfExists': {'aws:MultiFactorAuthPresent': 'true'}}
        self.assertEqual(len(self.bypasses(self.statement(Condition=condition))), 1)

    def test_Signを含まない許可やDenyや別ユーザーは注意しない(self) -> None:
        cases = [
            self.statement(Action='kms:GetPublicKey'),
            self.statement(NotAction=['kms:Sign', 'kms:CreateGrant', 'kms:PutKeyPolicy'], Action=None),
            self.statement(Effect='Deny'),
            self.statement(Principal={'AWS': f'arn:aws:iam::{ACCOUNT}:user/other'}),
        ]
        for statement in cases:
            with self.subTest(statement=statement):
                self.assertEqual(self.bypasses(statement), [])


class GrantBypassTest(unittest.TestCase):
    def test_そのユーザーにSignを許すグラントを注意する(self) -> None:
        grants = [
            {'GrantId': 'g1', 'GranteePrincipal': USER_ARN, 'Operations': ['Sign', 'GetPublicKey']},
            {'GrantId': 'g2', 'GranteePrincipal': USER_ARN, 'Operations': ['GetPublicKey']},
            {'GrantId': 'g3', 'GranteePrincipal': 'arn:aws:iam::1:user/other', 'Operations': ['Sign']},
        ]
        found = tool.find_grant_bypasses(grants, USER_ARN)
        self.assertEqual(len(found), 1)
        self.assertIn('g1', found[0])


class CheckCommandTest(unittest.TestCase):
    def run_check(self, aws: FakeAws) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(['check', '--user', USER, '--key-arn', KEY_ARN], aws=aws)
        return code, out.getvalue()

    def test_完了条件_KMSの条件を付ける前はMFAなしで許可と出る(self) -> None:
        aws = FakeAws(check_responses(no_mfa='allowed', with_mfa='allowed'))
        code, out = self.run_check(aws)
        self.assertEqual(code, 1)
        self.assertIn('MFA なしで署名できます', out)

    def test_完了条件_付けた後はMFAなしは拒否MFAありは許可と出る(self) -> None:
        aws = FakeAws(check_responses(no_mfa='implicitDeny', with_mfa='allowed'))
        code, out = self.run_check(aws)
        self.assertEqual(code, 0)
        self.assertIn('MFA なしは拒否、MFA ありは許可', out)

    def test_長期キーはMFAのキーを渡さず_MFAなしのセッションはfalse_ありは1時間を渡す(self) -> None:
        aws = FakeAws(check_responses(no_mfa='implicitDeny', with_mfa='allowed'))
        self.run_check(aws)
        contexts = [
            {
                e['ContextKeyName']: e['ContextKeyValues']
                for e in p.get('ContextEntries', [])
                if e['ContextKeyName'].startswith('aws:MultiFactorAuth')
            }
            for s, o, p, _ in aws.calls
            if o == 'simulate-principal-policy'
        ]
        self.assertEqual(
            contexts,
            [
                {},
                {'aws:MultiFactorAuthPresent': ['false']},
                {'aws:MultiFactorAuthPresent': ['true'], 'aws:MultiFactorAuthAge': ['3600']},
            ],
        )

    def test_MFAありでも拒否なら設定が締めすぎと出す(self) -> None:
        aws = FakeAws(check_responses(no_mfa='implicitDeny', with_mfa='implicitDeny'))
        code, out = self.run_check(aws)
        self.assertEqual(code, 1)
        self.assertIn('MFA ありでも拒否', out)

    def test_キーポリシーの抜け道があればIAMが正しくても注意で終わる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('kms', 'get-key-policy')] = {
            'Policy': json.dumps(
                {'Statement': [{'Effect': 'Allow', 'Principal': {'AWS': USER_ARN}, 'Action': 'kms:Sign', 'Resource': '*'}]}
            )
        }
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('キーポリシー', out)

    def test_キーポリシーを読めなければ注意で終わる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('kms', 'get-key-policy')] = tool.AwsError('AccessDeniedException', 'denied')
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('kms:GetKeyPolicy', out)

    def test_MFAなしで自分にグラントを作れるなら注意で終わる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = simulate_by_mfa(
            'implicitDeny', 'allowed', {('kms:CreateGrant', 'absent'): 'allowed'}
        )
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('kms:CreateGrant', out)

    def test_MFAなしのセッションで許可されるなら注意で終わる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = simulate_by_mfa(
            'implicitDeny', 'allowed', {('kms:Sign', 'false'): 'allowed'}
        )
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('MFA なしで署名できます', out)

    def test_グラントの抜け道があれば注意で終わる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('kms', 'list-grants')] = {
            'Grants': [{'GrantId': 'g1', 'GranteePrincipal': USER_ARN, 'Operations': ['Sign']}],
            'Truncated': False,
        }
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('g1', out)

    def test_simulateとグラントの続きのページも読む(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        base = simulate_by_mfa('implicitDeny', 'allowed')

        def paged_simulate(params: Dict[str, Any]) -> Dict[str, Any]:
            response = base(params)
            if 'Marker' in params:
                return {'EvaluationResults': response['EvaluationResults'][1:], 'IsTruncated': False}
            return {'EvaluationResults': response['EvaluationResults'][:1], 'IsTruncated': True, 'Marker': 'm1'}

        def paged_grants(params: Dict[str, Any]) -> Dict[str, Any]:
            if params.get('Marker') == 'g-next':
                return {'Grants': [{'GrantId': 'g2', 'GranteePrincipal': USER_ARN, 'Operations': ['Sign']}], 'Truncated': False}
            return {'Grants': [], 'Truncated': True, 'NextMarker': 'g-next'}

        responses[('iam', 'simulate-principal-policy')] = paged_simulate
        responses[('kms', 'list-grants')] = paged_grants
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('g2', out)
        self.assertNotIn('不明', out)

    def test_期限内の登録用ポリシーが残っていれば知らせる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'get-user-policy')] = {
            'PolicyDocument': tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')
        }
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 0)
        self.assertIn('NWalletMfaRegistration', out)

    def test_MFAデバイスがあるのに登録用ポリシーが期限内なら注意で終わり外し方を出す(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'list-mfa-devices')] = {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]}
        responses[('iam', 'get-user-policy')] = {
            'PolicyDocument': tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')
        }
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('MFA デバイスを追加できます', out)
        self.assertIn(f'aws iam delete-user-policy --user-name {USER} --policy-name NWalletMfaRegistration', out)

    def test_期限が切れた登録用ポリシーはMFAデバイスがあっても注意しない(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'list-mfa-devices')] = {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]}
        responses[('iam', 'get-user-policy')] = {
            'PolicyDocument': tool.build_registration_policy(USER_ARN, '2020-01-01T00:00:00Z')
        }
        code, _ = self.run_check(FakeAws(responses))
        self.assertEqual(code, 0)

    def test_実際のリクエストに必ず付く時刻とTLSの条件キーは3つの状態すべてで渡す(self) -> None:
        # 渡さないと、登録用ポリシーの aws:CurrentTime が「判定に使えていない条件キー」に出る（sand で確認）
        aws = FakeAws(check_responses(no_mfa='implicitDeny', with_mfa='allowed'))
        with redirect_stdout(io.StringIO()):
            tool.main(['check', '--user', USER, '--key-arn', KEY_ARN], aws=aws, now=lambda: NOW)
        simulations = [p for s, o, p, _ in aws.calls if o == 'simulate-principal-policy']
        self.assertEqual(len(simulations), 3)
        for params in simulations:
            entries = {e['ContextKeyName']: (e['ContextKeyValues'], e['ContextKeyType']) for e in params['ContextEntries']}
            self.assertEqual(entries['aws:CurrentTime'], (['2026-10-27T06:00:00Z'], 'date'))
            self.assertEqual(entries['aws:EpochTime'], ([str(int(NOW.timestamp()))], 'date'))
            self.assertEqual(entries['aws:SecureTransport'], (['true'], 'boolean'))

    def simulate_with_missing(self, missing: List[str]) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
        """sand の simulate と同じく、判定は拒否のまま MissingContextValues に渡していない条件キーを返す。"""
        base = simulate_by_mfa('implicitDeny', 'allowed')

        def respond(params: Dict[str, Any]) -> Dict[str, Any]:
            response = base(params)
            given = {e['ContextKeyName'] for e in params.get('ContextEntries', [])}
            for result in response['EvaluationResults']:
                result['MissingContextValues'] = [k for k in missing if k not in given]
            return response

        return respond

    def test_simulateが値を知らない条件キーがあれば拒否と出ていても注意で終わる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = self.simulate_with_missing(
            ['aws:MultiFactorAuthPresent', 'kms:ResourceAliases', 'aws:ResourceTag/app']
        )
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('aws:ResourceTag/app, kms:ResourceAliases', out)
        self.assertNotIn('✓ IAM', out)

    def test_渡していない条件キーがMFAのものだけなら注意しない(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = self.simulate_with_missing(
            ['aws:MultiFactorAuthPresent', 'aws:multifactorauthage']
        )
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 0)
        self.assertIn('✓ IAM', out)

    def test_鍵が複数なら鍵ごとの判定をResourceSpecificResultsから読む(self) -> None:
        # sand で確認: 鍵が2つ以上だと EvalResourceName は雛形になり、鍵ごとの判定と不足キーは ResourceSpecificResults に入る
        key_b = KEY_ARN.replace(KEY_ID, 'bbbbbbbb-12ab-34cd-56ef-1234567890ab')

        def respond(params: Dict[str, Any]) -> Dict[str, Any]:
            state = mfa_state(params)
            return {
                'EvaluationResults': [
                    {
                        'EvalActionName': action,
                        'EvalResourceName': 'arn:aws:kms:${Region}:${Account}:${ResourceType}/${Id}',
                        'EvalDecision': 'implicitDeny',
                        'ResourceSpecificResults': [
                            {
                                'EvalResourceName': key,
                                'EvalResourceDecision': 'allowed' if state == 'true' else 'implicitDeny',
                                'MissingContextValues': ['kms:ResourceAliases'] if key == key_b else [],
                            }
                            for key in params['ResourceArns']
                        ],
                    }
                    for action in params['ActionNames']
                ],
                'IsTruncated': False,
            }

        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = respond
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(['check', '--user', USER, '--key-arn', KEY_ARN, '--key-arn', key_b], aws=FakeAws(responses))
        text = out.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn('不明', text)
        self.assertNotIn('MFA ありでも拒否', text)
        self.assertIn('kms:ResourceAliases', text)

    def test_登録用ポリシーを読めなければ注意で終わる(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'get-user-policy')] = tool.AwsError('AccessDenied', 'denied')
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('読めませんでした', out)

    def registration_policy_with(self, condition: Any) -> Dict[str, Any]:
        return {
            'PolicyDocument': {
                'Version': '2012-10-17',
                'Statement': {
                    'Effect': 'Allow',
                    'Action': ['iam:CreateVirtualMFADevice', 'iam:EnableMFADevice'],
                    'Resource': '*',
                    **({'Condition': condition} if condition is not None else {}),
                },
            }
        }

    def test_期限の書き方が違う登録用ポリシーも期限内と読む(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'list-mfa-devices')] = {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]}
        responses[('iam', 'get-user-policy')] = self.registration_policy_with(
            {'datelessthanequals': {'AWS:CurrentTime': '2099-01-01T09:00:00+09:00'}}
        )
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('2099-01-01 09:00（日本時間）', out)
        self.assertIn('delete-user-policy', out)

    def test_期限を読めない登録用ポリシーは無期限とみなして注意で終わる(self) -> None:
        for condition in (None, {'DateLessThan': {'aws:CurrentTime': 'next week'}}):
            with self.subTest(condition=condition):
                responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
                responses[('iam', 'get-user-policy')] = self.registration_policy_with(condition)
                code, out = self.run_check(FakeAws(responses))
                self.assertEqual(code, 1)
                self.assertIn('期限を読み取れません', out)
                self.assertIn('delete-user-policy', out)

    def test_KMSの呼び出しは鍵のリージョンに向ける(self) -> None:
        aws = FakeAws(check_responses(no_mfa='implicitDeny', with_mfa='allowed'))
        self.run_check(aws)
        regions = {r for s, _, _, r in aws.calls if s == 'kms'}
        self.assertEqual(regions, {'ap-northeast-1'})

    def test_checkは読み取り専用(self) -> None:
        aws = FakeAws(check_responses(no_mfa='allowed', with_mfa='allowed'))
        self.run_check(aws)
        self.assertEqual(set(aws.operations()) & MUTATING, set())


def onboard_responses(overrides: Optional[Dict[Tuple[str, str], Response]] = None) -> Dict[Tuple[str, str], Response]:
    responses: Dict[Tuple[str, str], Response] = {
        ('sts', 'get-caller-identity'): {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/admin'},
        ('kms', 'describe-key'): {
            'KeyMetadata': {
                'Arn': KEY_ARN,
                'KeyUsage': 'SIGN_VERIFY',
                'KeySpec': 'ECC_SECG_P256K1',
                'KeyState': 'Enabled',
            }
        },
        ('iam', 'get-user'): no_such_entity(),
        ('iam', 'create-user'): lambda p: {
            'User': {'UserName': p['UserName'], 'Path': p['Path'], 'Arn': f"arn:aws:iam::{ACCOUNT}:user{p['Path']}{p['UserName']}"}
        },
        ('iam', 'get-user-policy'): no_such_entity(),
        ('iam', 'put-user-policy'): {},
        ('iam', 'list-mfa-devices'): {'MFADevices': []},
        ('iam', 'list-access-keys'): {'AccessKeyMetadata': []},
        ('iam', 'create-access-key'): {
            'AccessKey': {'AccessKeyId': 'AKIAEXAMPLE0000000001', 'SecretAccessKey': 'secret-example', 'UserName': USER}
        },
    }
    responses.update(overrides or {})
    return responses


class OnboardCommandTest(unittest.TestCase):
    def run_onboard(self, aws: FakeAws, *extra: str) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(
                ['onboard', '--user', USER, '--key-arn', KEY_ARN, *extra],
                aws=aws,
                now=lambda: NOW,
            )
        return code, out.getvalue()

    def put_policies(self, aws: FakeAws) -> Dict[str, Dict[str, Any]]:
        return {
            p['PolicyName']: json.loads(p['PolicyDocument'])
            for s, o, p, _ in aws.calls
            if o == 'put-user-policy'
        }

    def test_dry_runは変更を伴う呼び出しをしない(self) -> None:
        aws = FakeAws(onboard_responses())
        code, out = self.run_onboard(aws, '--dry-run')
        self.assertEqual(code, 0)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        for expected in ['ユーザーを作成', 'NWalletKmsSign', 'NWalletMfaRegistration', 'アクセスキーを作成']:
            self.assertIn(expected, out)

    def test_実行するとdocsの手順と同じ設定を作る(self) -> None:
        aws = FakeAws(onboard_responses())
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertEqual(
            [op for op in aws.operations() if op in MUTATING],
            ['iam create-user', 'iam put-user-policy', 'iam put-user-policy', 'iam create-access-key'],
        )
        policies = self.put_policies(aws)
        self.assertEqual(policies['NWalletKmsSign'], tool.build_kms_policy([KEY_ARN]))
        self.assertEqual(
            policies['NWalletMfaRegistration'],
            tool.build_registration_policy(USER_ARN, '2026-10-27T07:00:00Z'),
        )

    def test_本人に渡す文面に期限とアクセスキーを出す(self) -> None:
        _, out = self.run_onboard(FakeAws(onboard_responses()), '--yes')
        for expected in ['AKIAEXAMPLE0000000001', 'secret-example', '2026-10-27 16:00（日本時間）', 'QR コード', 'ARN を入力']:
            self.assertIn(expected, out)

    def test_パス付きユーザーを作り登録用ポリシーにそのARNを書く(self) -> None:
        aws = FakeAws(onboard_responses())
        self.run_onboard(aws, '--yes', '--path', '/sales/')
        self.assertEqual(aws.params_of('iam', 'create-user'), {'UserName': USER, 'Path': '/sales/'})
        registration = self.put_policies(aws)['NWalletMfaRegistration']
        self.assertEqual(registration['Statement'][1]['Resource'], f'arn:aws:iam::{ACCOUNT}:user/sales/{USER}')

    def test_2回目は何も作らず差分なしと報告する(self) -> None:
        existing = {
            'NWalletKmsSign': tool.build_kms_policy([KEY_ARN]),
            'NWalletMfaRegistration': tool.build_registration_policy(USER_ARN, '2026-10-27T07:00:00Z'),
        }
        aws = FakeAws(
            onboard_responses(
                {
                    ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
                    ('iam', 'get-user-policy'): lambda p: {'PolicyDocument': existing[p['PolicyName']]},
                    ('iam', 'list-access-keys'): {
                        'AccessKeyMetadata': [{'AccessKeyId': 'AKIAEXAMPLE0000000001', 'Status': 'Active'}]
                    },
                }
            )
        )
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('変更なし', out)
        self.assertNotIn('secret', out)

    def test_MFAデバイスがあるユーザーには登録用ポリシーを付けずARNの入力を案内する(self) -> None:
        aws = FakeAws(
            onboard_responses(
                {
                    ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
                    ('iam', 'list-mfa-devices'): {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]},
                }
            )
        )
        _, out = self.run_onboard(aws, '--yes')
        self.assertNotIn('NWalletMfaRegistration', self.put_policies(aws))
        self.assertIn('ARN を入力', out)

    def test_署名用でない鍵なら何も作らずに止める(self) -> None:
        aws = FakeAws(
            onboard_responses(
                {('kms', 'describe-key'): {'KeyMetadata': {'KeyUsage': 'ENCRYPT_DECRYPT', 'KeySpec': 'SYMMETRIC_DEFAULT', 'KeyState': 'Enabled'}}}
            )
        )
        code, _ = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_既存ユーザーのパスが指定と違えば止める(self) -> None:
        aws = FakeAws(
            onboard_responses({('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}}})
        )
        code, _ = self.run_onboard(aws, '--yes', '--path', '/sales/')
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_yesが無く対話もできなければ変更しない(self) -> None:
        aws = FakeAws(onboard_responses())
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(
                ['onboard', '--user', USER, '--key-arn', KEY_ARN],
                aws=aws,
                now=lambda: NOW,
                confirm=lambda _: False,
            )
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_期限切れの登録用ポリシーは上書きせずextend_registrationを案内する(self) -> None:
        expired = tool.build_registration_policy(USER_ARN, '2026-10-01T00:00:00Z')
        aws = FakeAws(
            onboard_responses(
                {
                    ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
                    ('iam', 'get-user-policy'): lambda p: (
                        {'PolicyDocument': expired} if p['PolicyName'] == 'NWalletMfaRegistration' else {'PolicyDocument': tool.build_kms_policy([KEY_ARN])}
                    ),
                    ('iam', 'list-access-keys'): {'AccessKeyMetadata': [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}]},
                }
            )
        )
        _, out = self.run_onboard(aws, '--yes')
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('extend-registration', out)


class OnboardKeysAndAccessKeyTest(unittest.TestCase):
    OTHER_KEY_ARN = f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:key/0000aaaa-12ab-34cd-56ef-1234567890ab'

    def existing_user(self, kms_policy: Dict[str, Any], keys: List[Dict[str, str]]) -> FakeAws:
        return FakeAws(
            onboard_responses(
                {
                    ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
                    ('iam', 'get-user-policy'): lambda p: (
                        {'PolicyDocument': kms_policy} if p['PolicyName'] == 'NWalletKmsSign' else (_ for _ in ()).throw(no_such_entity())
                    ),
                    ('iam', 'list-mfa-devices'): {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]},
                    ('iam', 'list-access-keys'): {'AccessKeyMetadata': keys},
                }
            )
        )

    def run_onboard(self, aws: FakeAws, *key_arns: str) -> str:
        out = io.StringIO()
        argv = ['onboard', '--user', USER, '--yes']
        for key_arn in key_arns:
            argv += ['--key-arn', key_arn]
        with redirect_stdout(out):
            tool.main(argv, aws=aws, now=lambda: NOW)
        return out.getvalue()

    def test_ListAliasesが無い既存の許可には足し既存の鍵は残す(self) -> None:
        without_aliases = tool.build_kms_policy([KEY_ARN])
        without_aliases['Statement'][0] = {
            'Sid': 'NWalletListKeys',
            'Effect': 'Allow',
            'Action': 'kms:ListKeys',
            'Resource': '*',
            'Condition': tool.mfa_condition(),
        }
        aws = self.existing_user(without_aliases, [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}])
        out = self.run_onboard(aws, self.OTHER_KEY_ARN)
        document = json.loads(aws.params_of('iam', 'put-user-policy')['PolicyDocument'])
        self.assertEqual(document, tool.build_kms_policy(sorted([KEY_ARN, self.OTHER_KEY_ARN])))
        self.assertIn('更新する', out)

    def test_別の鍵で実行しても既存の鍵の許可を消さずに足す(self) -> None:
        aws = self.existing_user(tool.build_kms_policy([KEY_ARN]), [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}])
        self.run_onboard(aws, self.OTHER_KEY_ARN)
        document = json.loads(aws.params_of('iam', 'put-user-policy')['PolicyDocument'])
        self.assertEqual(document, tool.build_kms_policy(sorted([KEY_ARN, self.OTHER_KEY_ARN])))

    def test_鍵の指定順が違っても変更なし(self) -> None:
        both = sorted([KEY_ARN, self.OTHER_KEY_ARN])
        aws = self.existing_user(tool.build_kms_policy(both), [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}])
        self.run_onboard(aws, both[1], both[0])
        self.assertNotIn('iam put-user-policy', aws.operations())

    def test_有効なアクセスキーが無ければ知らせる(self) -> None:
        aws = self.existing_user(tool.build_kms_policy([KEY_ARN]), [{'AccessKeyId': 'AKIAX', 'Status': 'Inactive'}])
        out = self.run_onboard(aws, KEY_ARN)
        self.assertIn('有効なアクセスキーがありません', out)

    def test_既存のアクセスキーのシークレットが分からないときの手順を出す(self) -> None:
        aws = self.existing_user(tool.build_kms_policy([KEY_ARN]), [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}])
        out = self.run_onboard(aws, KEY_ARN)
        self.assertIn('delete-access-key', out)


class ExtendRegistrationTest(unittest.TestCase):
    def run_extend(self, aws: FakeAws, *extra: str) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(['extend-registration', '--user', USER, *extra], aws=aws, now=lambda: NOW)
        return code, out.getvalue()

    def responses(self, mfa_devices: List[Dict[str, str]]) -> Dict[Tuple[str, str], Response]:
        return {
            ('sts', 'get-caller-identity'): {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/admin'},
            ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
            ('iam', 'list-mfa-devices'): {'MFADevices': mfa_devices},
            ('iam', 'put-user-policy'): {},
        }

    def test_期限を延ばして付け直す(self) -> None:
        aws = FakeAws(self.responses([]))
        code, out = self.run_extend(aws, '--hours', '2', '--yes')
        self.assertEqual(code, 0)
        params = aws.params_of('iam', 'put-user-policy')
        self.assertEqual(
            json.loads(params['PolicyDocument']),
            tool.build_registration_policy(USER_ARN, '2026-10-27T08:00:00Z'),
        )
        self.assertIn('2026-10-27 17:00（日本時間）', out)

    def test_dry_runでは付け直さない(self) -> None:
        aws = FakeAws(self.responses([]))
        code, _ = self.run_extend(aws, '--dry-run')
        self.assertEqual(code, 0)
        self.assertNotIn('iam put-user-policy', aws.operations())

    def test_MFAデバイスがあれば延ばしても意味が無いので止める(self) -> None:
        aws = FakeAws(self.responses([{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]))
        code, out = self.run_extend(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertNotIn('iam put-user-policy', aws.operations())
        self.assertIn('ARN を入力', out)


class AwsCliTest(unittest.TestCase):
    def test_パラメータはcli_input_jsonで渡しエラーコードを取り出す(self) -> None:
        recorded: List[List[str]] = []

        class Completed:
            def __init__(self, returncode: int, stdout: str, stderr: str) -> None:
                self.returncode, self.stdout, self.stderr = returncode, stdout, stderr

        def runner(args: List[str], **_: Any) -> Completed:
            recorded.append(args)
            if args[2] == 'get-user':
                return Completed(254, '', 'An error occurred (NoSuchEntity) when calling the GetUser operation: no')
            return Completed(0, '{"Account": "1"}', '')

        cli = tool.AwsCli(profile='sand', runner=runner)
        self.assertEqual(cli.call('sts', 'get-caller-identity'), {'Account': '1'})
        with self.assertRaises(tool.AwsError) as ctx:
            cli.call('iam', 'get-user', {'UserName': 'x'}, region='us-east-1')
        self.assertEqual(ctx.exception.code, 'NoSuchEntity')
        self.assertEqual(
            recorded[1],
            ['aws', 'iam', 'get-user', '--output', 'json', '--profile', 'sand', '--region', 'us-east-1',
             '--cli-input-json', '{"UserName": "x"}'],
        )


class VersionTest(unittest.TestCase):
    def test_versionで版を表示する(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            tool.main(['--version'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f'nwallet_kms_mfa.py {tool.VERSION}')

    def test_版はセマンティックバージョニングの形(self) -> None:
        self.assertRegex(tool.VERSION, r'^\d+\.\d+\.\d+$')


class ReadmeDigestTest(unittest.TestCase):
    """README に載せる SHA-256 は、Release の添付ファイルとは別の経路で顧客が照合するための値。"""

    def test_READMEのSHA256は配布するファイルと一致する(self) -> None:
        folder = os.path.dirname(os.path.abspath(tool.__file__))
        with open(os.path.join(folder, 'nwallet_kms_mfa.py'), 'rb') as source:
            digest = hashlib.sha256(source.read()).hexdigest()
        with open(os.path.join(folder, 'README.md'), encoding='utf-8') as readme:
            text = readme.read()
        self.assertIn(
            f'| `kms-mfa-v{tool.VERSION}` | `{digest}` |',
            text,
            'nwallet_kms_mfa.py を変えたら、README の「公開している SHA-256」の表を '
            f'kms-mfa-v{tool.VERSION} / {digest} に直す',
        )


class AwsCliMissingTest(unittest.TestCase):
    def test_awsコマンドが無ければAwsErrorにする(self) -> None:
        def runner(args: List[str], **_: Any) -> Any:
            raise FileNotFoundError('aws')

        with self.assertRaises(tool.AwsError) as ctx:
            tool.AwsCli(runner=runner).call('sts', 'get-caller-identity')
        self.assertEqual(ctx.exception.code, 'AwsCliNotFound')


if __name__ == '__main__':
    unittest.main()
