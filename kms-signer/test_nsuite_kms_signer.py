"""nsuite_kms_signer.py のテスト。AWS には接続せず、aws CLI の呼び出しを FakeAws に差し替える。

実行: python3 -m unittest discover -s kms-signer
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from unittest import mock

import nsuite_kms_signer as tool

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
    'iam delete-user-policy',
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


def direct_key_policy(condition: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """そのユーザーに kms:Sign を直接許すキーポリシー（root への委任も残す）。"""
    statement: Dict[str, Any] = {'Sid': 'Direct', 'Effect': 'Allow', 'Principal': {'AWS': USER_ARN}, 'Action': 'kms:Sign', 'Resource': '*'}
    if condition:
        statement['Condition'] = condition
    root = json.loads(root_only_key_policy()['Policy'])['Statement'][0]
    return {'Policy': json.dumps({'Version': '2012-10-17', 'Statement': [root, statement]})}


def sign_grant() -> Dict[str, Any]:
    return {'Grants': [{'GrantId': 'g1', 'GranteePrincipal': USER_ARN, 'Operations': ['Sign']}], 'Truncated': False}


def simulate_with_deny(no_mfa: str, with_mfa: str) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """IAM の判定。NsuiteRequireMfa が付いている（PolicyInputList で渡された）ときは、MFA なしの BYPASS_ACTIONS を明示的に拒否する。"""

    def respond(params: Dict[str, Any]) -> Dict[str, Any]:
        state = mfa_state(params)
        denied = state != 'true' and bool(params.get('PolicyInputList'))
        results = []
        for action in params['ActionNames']:
            decision = with_mfa if state == 'true' else no_mfa
            if denied and action in tool.BYPASS_ACTIONS:
                decision = 'explicitDeny'
            results.append(eval_result(action, decision))
        return {'EvaluationResults': results, 'IsTruncated': False}

    return respond


def denied_without_mfa(with_mfa: str) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """NsuiteRequireMfa が既に付いている署名者の IAM の判定。"""
    return simulate_by_mfa(
        'implicitDeny', with_mfa, {(a, s): 'explicitDeny' for a in tool.BYPASS_ACTIONS for s in ('absent', 'false')}
    )


class ParseKeyArnTest(unittest.TestCase):
    def test_鍵のARNからリージョンとアカウントを取り出す(self) -> None:
        self.assertEqual(tool.parse_key_arn(KEY_ARN), ('ap-northeast-1', ACCOUNT))

    def test_エイリアスや鍵IDだけは受け付けない(self) -> None:
        for value in [KEY_ID, f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:alias/nsuite', 'alias/x']:
            with self.subTest(value=value):
                with self.assertRaises(tool.UsageError):
                    tool.parse_key_arn(value)


class RegistrationDeadlineTest(unittest.TestCase):
    def test_期限はUTCのISO8601で秒まで書く(self) -> None:
        self.assertEqual(tool.registration_deadline(NOW, 1), '2026-10-27T07:00:00Z')

    def test_ドキュメントの例と同じく日本時間15時の1時間後はUTC7時(self) -> None:
        jst_1400 = datetime(2026, 10, 27, 5, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(tool.registration_deadline(jst_1400, 2), '2026-10-27T07:00:00Z')

    def test_期限の長さは0より大きく7日以下(self) -> None:
        for hours in [0, -1, 168.5]:
            with self.subTest(hours=hours):
                with self.assertRaises(tool.UsageError):
                    tool.registration_deadline(NOW, hours)

    def test_他社に渡すときのために7日まで取れる(self) -> None:
        self.assertEqual(tool.registration_deadline(NOW, 168), '2026-11-03T06:00:00Z')

    def test_上限を超えたら日数でも伝える(self) -> None:
        with self.assertRaisesRegex(tool.UsageError, '168 時間（7日）'):
            tool.registration_deadline(NOW, 200)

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

    def test_KMSポリシーはN_Suiteのウォレットとモバイルアプリが呼ぶ6つの操作を許可する(self) -> None:
        # ListAliases は N Suite のウォレットの「鍵を選択」画面でエイリアス名（アドレス）を出すのに使う。
        # ListKeyPolicies はモバイルアプリが「アドレスを取得」で鍵ごとに呼び、拒否されると取得全体が失敗する
        policy = tool.build_kms_policy([KEY_ARN])
        by_sid = {s['Sid']: s for s in policy['Statement']}
        self.assertEqual(by_sid['NsuiteListKeysAndAliases']['Action'], ['kms:ListAliases', 'kms:ListKeys'])
        self.assertEqual(by_sid['NsuiteListKeysAndAliases']['Resource'], '*')
        self.assertEqual(
            by_sid['NsuiteUseKeys']['Action'],
            ['kms:DescribeKey', 'kms:GetPublicKey', 'kms:ListKeyPolicies', 'kms:Sign'],
        )
        self.assertEqual(by_sid['NsuiteUseKeys']['Resource'], [KEY_ARN])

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


class BuildRequireMfaPolicyTest(unittest.TestCase):
    def test_MFAが無いか1時間を超えたら抜け道になる3つの操作をすべての鍵で拒否する(self) -> None:
        policy = tool.build_require_mfa_policy()
        without, old = policy['Statement']
        for statement in (without, old):
            with self.subTest(sid=statement['Sid']):
                self.assertEqual(statement['Effect'], 'Deny')
                self.assertEqual(statement['Action'], ['kms:Sign', 'kms:CreateGrant', 'kms:PutKeyPolicy'])
                # 手作業で貼る JSON と同じ固定の文面にするため、鍵で絞らない
                self.assertEqual(statement['Resource'], '*')
        # 長期キーには MFA のキー自体が無いので、拒否側は IfExists（Bool だと長期キーを拒否できない）
        self.assertEqual(without['Condition'], {'BoolIfExists': {'aws:MultiFactorAuthPresent': 'false'}})
        self.assertEqual(old['Condition'], {'NumericGreaterThan': {'aws:MultiFactorAuthAge': '3600'}})

    def test_公開鍵の取得は拒否しない(self) -> None:
        self.assertNotIn('kms:GetPublicKey', json.dumps(tool.build_require_mfa_policy()))

    def test_READMEに載せたJSONはツールが付けるポリシーと同じ(self) -> None:
        # nst-docs の手作業の手順は README の JSON を写す。手作業とツールの結果が食い違わないようにここで止める
        readme = (Path(__file__).parent / 'README.md').read_text(encoding='utf-8')
        section = readme.split('### `require-mfa`', 1)[1]
        block = section.split('```json\n', 1)[1].split('```', 1)[0]
        self.assertEqual(json.loads(block), tool.build_require_mfa_policy())


class KeySideSignTest(unittest.TestCase):
    def test_キーポリシーでそのユーザーにSignを許していれば条件に関係なく鍵側の許可とみなす(self) -> None:
        for condition in (None, {'Bool': {'aws:MultiFactorAuthPresent': 'true'}}):
            with self.subTest(condition=condition):
                policy = json.loads(direct_key_policy(condition)['Policy'])
                self.assertTrue(tool.key_policy_allows_sign(policy, USER_ARN))

    def test_rootへの委任や拒否の文は鍵側の許可とみなさない(self) -> None:
        policy = json.loads(root_only_key_policy()['Policy'])
        self.assertFalse(tool.key_policy_allows_sign(policy, USER_ARN))
        deny = {'Statement': [{'Effect': 'Deny', 'Principal': '*', 'Action': 'kms:Sign', 'Resource': '*'}]}
        self.assertFalse(tool.key_policy_allows_sign(deny, USER_ARN))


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
                self.assertIn(action, found[0].message)
                self.assertEqual(found[0].actions, (action,))

    def test_NotActionでSignだけを除いてもCreateGrantが残れば注意する(self) -> None:
        found = self.bypasses(self.statement(NotAction=['kms:Sign'], Action=None))
        self.assertEqual(len(found), 1)
        self.assertIn('kms:CreateGrant', found[0].message)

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
        self.assertIn('g1', found[0].message)
        self.assertEqual(found[0].actions, ('kms:Sign',))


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
        self.assertIn('NsuiteMfaRegistration', out)

    def test_MFAデバイスがあるのに登録用ポリシーが期限内なら注意で終わり外し方を出す(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'list-mfa-devices')] = {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]}
        responses[('iam', 'get-user-policy')] = {
            'PolicyDocument': tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')
        }
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('MFA デバイスを追加できます', out)
        self.assertIn(f'aws iam delete-user-policy --user-name {USER} --policy-name NsuiteMfaRegistration', out)

    def test_手作業で付けた前の名前の登録用ポリシーも期限内なら外し方を出す(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'list-mfa-devices')] = {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]}
        responses[('iam', 'get-user-policy')] = inline_policies(
            {'NWalletMfaRegistration': tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')}
        )
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn(f'aws iam delete-user-policy --user-name {USER} --policy-name NWalletMfaRegistration', out)

    def test_末尾の注記は鍵側の注意が無いときも通じる(self) -> None:
        _, out = self.run_check(FakeAws(check_responses(no_mfa='implicitDeny', with_mfa='allowed')))
        self.assertNotIn('上の「!」で別に確かめています', out)
        self.assertIn('キーポリシーとグラントは別に読み、MFA なしの経路があれば「!」で示します', out)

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

    def test_MFAなしで署名できればrequire_mfaのコマンドを案内する(self) -> None:
        code, out = self.run_check(FakeAws(check_responses(no_mfa='allowed', with_mfa='allowed')))
        self.assertEqual(code, 1)
        self.assertIn(f'require-mfa --user {USER} --key-arn {KEY_ARN}', out)

    def test_キーポリシーの直接許可もIAMが明示的に拒否していれば注意しない(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = denied_without_mfa('allowed')
        responses[('kms', 'get-key-policy')] = direct_key_policy()
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 0)
        self.assertIn('IAM の明示的な拒否が優先', out)

    def test_グラントもIAMが明示的に拒否していれば注意しない(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = denied_without_mfa('allowed')
        responses[('kms', 'list-grants')] = sign_grant()
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 0)
        self.assertIn('IAM の明示的な拒否が優先', out)

    def test_明示的な拒否が長期キーだけならMFAなしのセッションが残るので注意する(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='allowed')
        responses[('iam', 'simulate-principal-policy')] = simulate_by_mfa(
            'implicitDeny', 'allowed', {(a, 'absent'): 'explicitDeny' for a in tool.BYPASS_ACTIONS}
        )
        responses[('kms', 'list-grants')] = sign_grant()
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 1)
        self.assertIn('! グラント g1', out)

    def test_MFAありの許可が鍵側にしか無くても拒否とは言わない(self) -> None:
        # simulate はキーポリシーとグラントを評価しないので、MFA ありの列は「拒否（暗黙）」と出る
        for label, overrides in (
            ('キーポリシー', {('kms', 'get-key-policy'): direct_key_policy()}),
            ('グラント', {('kms', 'list-grants'): sign_grant()}),
        ):
            with self.subTest(label):
                responses = check_responses(no_mfa='implicitDeny', with_mfa='implicitDeny')
                responses[('iam', 'simulate-principal-policy')] = denied_without_mfa('implicitDeny')
                responses.update(overrides)
                code, out = self.run_check(FakeAws(responses))
                self.assertEqual(code, 0)
                self.assertIn('MFA ありの許可は鍵側', out)
                self.assertNotIn('MFA ありでも拒否', out)

    def test_MFA条件付きのキーポリシーだけで許可している署名者も正しい設定と判定する(self) -> None:
        responses = check_responses(no_mfa='implicitDeny', with_mfa='implicitDeny')
        responses[('kms', 'get-key-policy')] = direct_key_policy({'Bool': {'aws:MultiFactorAuthPresent': 'true'}})
        code, out = self.run_check(FakeAws(responses))
        self.assertEqual(code, 0)
        self.assertIn('MFA ありの許可は鍵側', out)

    def test_KMSの呼び出しは鍵のリージョンに向ける(self) -> None:
        aws = FakeAws(check_responses(no_mfa='implicitDeny', with_mfa='allowed'))
        self.run_check(aws)
        regions = {r for s, _, _, r in aws.calls if s == 'kms'}
        self.assertEqual(regions, {'ap-northeast-1'})

    def test_checkは読み取り専用(self) -> None:
        aws = FakeAws(check_responses(no_mfa='allowed', with_mfa='allowed'))
        self.run_check(aws)
        self.assertEqual(set(aws.operations()) & MUTATING, set())


def secret_file_args(test: unittest.TestCase) -> List[str]:
    """アクセスキーを作る onboard に付ける --secret-file。テストが終わればディレクトリごと消える。"""
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    return ['--secret-file', os.path.join(folder.name, 'access-key.txt')]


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
        # MFA なしの経路が残っていないかを確かめる（既定は、経路が無い署名者）
        ('iam', 'simulate-principal-policy'): simulate_by_mfa('implicitDeny', 'allowed'),
        ('kms', 'get-key-policy'): root_only_key_policy(),
        ('kms', 'list-grants'): {'Grants': [], 'Truncated': False},
    }
    responses.update(overrides or {})
    return responses


class OnboardCommandTest(unittest.TestCase):
    def run_onboard(self, aws: FakeAws, *extra: str) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(
                ['onboard', '--user', USER, '--key-arn', KEY_ARN, *secret_file_args(self), *extra],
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
        for expected in ['ユーザーを作成', 'NsuiteKmsSign', 'NsuiteMfaRegistration', 'アクセスキーを作成']:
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
        self.assertEqual(policies['NsuiteKmsSign'], tool.build_kms_policy([KEY_ARN]))
        self.assertEqual(
            policies['NsuiteMfaRegistration'],
            tool.build_registration_policy(USER_ARN, '2026-10-27T07:00:00Z'),
        )

    def test_本人に渡す文面に期限とアクセスキーを出す(self) -> None:
        _, out = self.run_onboard(FakeAws(onboard_responses()), '--yes')
        for expected in ['AKIAEXAMPLE0000000001', '2026-10-27 16:00（日本時間）', 'QR コード', 'ARN を入力']:
            self.assertIn(expected, out)
        self.assertNotIn('secret-example', out)

    def test_パス付きユーザーを作り登録用ポリシーにそのARNを書く(self) -> None:
        aws = FakeAws(onboard_responses())
        self.run_onboard(aws, '--yes', '--path', '/sales/')
        self.assertEqual(aws.params_of('iam', 'create-user'), {'UserName': USER, 'Path': '/sales/'})
        registration = self.put_policies(aws)['NsuiteMfaRegistration']
        self.assertEqual(registration['Statement'][1]['Resource'], f'arn:aws:iam::{ACCOUNT}:user/sales/{USER}')

    def test_2回目は何も作らず差分なしと報告する(self) -> None:
        existing = {
            'NsuiteKmsSign': tool.build_kms_policy([KEY_ARN]),
            'NsuiteMfaRegistration': tool.build_registration_policy(USER_ARN, '2026-10-27T07:00:00Z'),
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
        self.assertNotIn('secret-example', out)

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
        self.assertNotIn('NsuiteMfaRegistration', self.put_policies(aws))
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
                ['onboard', '--user', USER, '--key-arn', KEY_ARN, *secret_file_args(self)],
                aws=aws,
                now=lambda: NOW,
                confirm=lambda _: False,
            )
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_期限切れの登録用ポリシーは上書きせずallow_mfa_registrationを案内する(self) -> None:
        expired = tool.build_registration_policy(USER_ARN, '2026-10-01T00:00:00Z')
        aws = FakeAws(
            onboard_responses(
                {
                    ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
                    ('iam', 'get-user-policy'): lambda p: (
                        {'PolicyDocument': expired} if p['PolicyName'] == 'NsuiteMfaRegistration' else {'PolicyDocument': tool.build_kms_policy([KEY_ARN])}
                    ),
                    ('iam', 'list-access-keys'): {'AccessKeyMetadata': [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}]},
                }
            )
        )
        _, out = self.run_onboard(aws, '--yes')
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('allow-mfa-registration', out)


class OnboardSecretFileTest(unittest.TestCase):
    """シークレットアクセスキーは画面に出さず、--secret-file のファイルにだけ書く（AI や画面共有に載せない）。"""

    EXISTING_WITH_KEY = {
        ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
        ('iam', 'list-access-keys'): {'AccessKeyMetadata': [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}]},
    }

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.secret_path = os.path.join(self.folder, 'access-key.txt')

    def run_onboard(self, aws: FakeAws, *extra: str, confirm: Callable[[str], bool] = lambda _: True) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = tool.main(['onboard', '--user', USER, '--key-arn', KEY_ARN, *extra], aws=aws, now=lambda: NOW, confirm=confirm)
        return code, out.getvalue()

    def test_シークレットはファイルにだけ書き画面にはIDと書き出し先を出す(self) -> None:
        code, out = self.run_onboard(FakeAws(onboard_responses()), '--yes', '--secret-file', self.secret_path)
        self.assertEqual(code, 0)
        self.assertNotIn('secret-example', out)
        self.assertIn('AKIAEXAMPLE0000000001', out)
        self.assertIn(self.secret_path, out)
        content = Path(self.secret_path).read_text(encoding='utf-8')
        self.assertIn('アクセスキー ID: AKIAEXAMPLE0000000001', content)
        self.assertIn('シークレットアクセスキー: secret-example', content)

    def test_ファイルは本人だけが読み書きできる(self) -> None:
        self.run_onboard(FakeAws(onboard_responses()), '--yes', '--secret-file', self.secret_path)
        self.assertEqual(os.stat(self.secret_path).st_mode & 0o777, 0o600)

    def test_umaskが厳しくても本人は読める(self) -> None:
        previous = os.umask(0o777)
        try:
            self.run_onboard(FakeAws(onboard_responses()), '--yes', '--secret-file', self.secret_path)
        finally:
            os.umask(previous)
        self.assertEqual(os.stat(self.secret_path).st_mode & 0o777, 0o600)

    def test_シェルを通さずに渡されたチルダもホームに展開する(self) -> None:
        with mock.patch.dict(os.environ, {'HOME': self.folder}):
            code, out = self.run_onboard(FakeAws(onboard_responses()), '--yes', '--secret-file', '~/access-key.txt')
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(self.secret_path))
        self.assertIn(self.secret_path, out)

    def test_確認の後に置かれたファイルも上書きせず何も変えずに止める(self) -> None:
        # 事前の確認と作成の間にファイルが置かれても（TOCTOU）、キーを作る前に止まる
        def place_file(_: str) -> bool:
            Path(self.secret_path).write_text('keep', encoding='utf-8')
            return True

        aws = FakeAws(onboard_responses())
        code, out = self.run_onboard(aws, '--secret-file', self.secret_path, confirm=place_file)
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('何も変更していません', out)
        self.assertEqual(Path(self.secret_path).read_text(encoding='utf-8'), 'keep')

    def test_reserve_secret_fileは既存のファイルにもシンボリックリンクにも書かない(self) -> None:
        existing = os.path.join(self.folder, 'existing')
        Path(existing).write_text('keep', encoding='utf-8')
        dangling = os.path.join(self.folder, 'dangling')
        os.symlink(os.path.join(self.folder, 'target'), dangling)
        linked = os.path.join(self.folder, 'linked')
        os.symlink(existing, linked)
        for path in (existing, dangling, linked):
            with self.subTest(path=path):
                with self.assertRaises(tool.UsageError):
                    tool.reserve_secret_file(path)
        self.assertFalse(os.path.lexists(os.path.join(self.folder, 'target')))
        self.assertEqual(Path(existing).read_text(encoding='utf-8'), 'keep')

    def test_キーを作った直後に中断されてもシークレットはファイルに残す(self) -> None:
        # Plan.apply の「✓」の表示（BrokenPipeError や Ctrl-C）で落ちても、作ったキーのシークレットを失わない
        original_print = print

        def interrupted_print(*args: Any, **kwargs: Any) -> None:
            if args and 'アクセスキーを作成' in str(args[0]) and '✓' in str(args[0]):
                raise KeyboardInterrupt
            original_print(*args, **kwargs)

        with mock.patch('builtins.print', interrupted_print):
            with self.assertRaises(KeyboardInterrupt):
                self.run_onboard(FakeAws(onboard_responses()), '--yes', '--secret-file', self.secret_path)
        self.assertIn('シークレットアクセスキー: secret-example', Path(self.secret_path).read_text(encoding='utf-8'))

    def test_アクセスキーを作らないときにsecret_fileを付けたら使わなかったと知らせる(self) -> None:
        aws = FakeAws(onboard_responses(dict(self.EXISTING_WITH_KEY)))
        _, out = self.run_onboard(aws, '--yes', '--secret-file', self.secret_path)
        self.assertIn('--secret-file は使いませんでした', out)

    def test_アクセスキーを作るのにsecret_fileが無ければ何も変えずに止める(self) -> None:
        aws = FakeAws(onboard_responses())
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('--secret-file', out)

    def test_確認の前に止める(self) -> None:
        asked: List[str] = []
        code, _ = self.run_onboard(FakeAws(onboard_responses()), confirm=lambda m: asked.append(m) or True)
        self.assertEqual(code, 2)
        self.assertEqual(asked, [])

    def test_dry_runでsecret_fileが無ければ注意する(self) -> None:
        aws = FakeAws(onboard_responses())
        code, out = self.run_onboard(aws, '--dry-run')
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('--secret-file', out)

    def test_dry_runではファイルを作らない(self) -> None:
        code, _ = self.run_onboard(FakeAws(onboard_responses()), '--dry-run', '--secret-file', self.secret_path)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.lexists(self.secret_path))

    def test_既にあるファイルは上書きせずに止める(self) -> None:
        Path(self.secret_path).write_text('keep', encoding='utf-8')
        for extra in (['--yes'], ['--dry-run']):
            with self.subTest(extra=extra):
                aws = FakeAws(onboard_responses())
                code, out = self.run_onboard(aws, *extra, '--secret-file', self.secret_path)
                self.assertEqual(code, 2 if '--yes' in extra else 1)
                self.assertEqual(set(aws.operations()) & MUTATING, set())
                self.assertIn('既にあります', out)
                self.assertEqual(Path(self.secret_path).read_text(encoding='utf-8'), 'keep')

    def test_シンボリックリンクも上書きしない(self) -> None:
        target = os.path.join(self.folder, 'target')
        os.symlink(target, self.secret_path)
        aws = FakeAws(onboard_responses())
        code, _ = self.run_onboard(aws, '--yes', '--secret-file', self.secret_path)
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertFalse(os.path.exists(target))

    def test_書き出し先のディレクトリが無ければ止める(self) -> None:
        aws = FakeAws(onboard_responses())
        code, out = self.run_onboard(aws, '--yes', '--secret-file', os.path.join(self.folder, 'missing', 'key.txt'))
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('ディレクトリ', out)

    def test_確認で中止したらファイルを作らない(self) -> None:
        code, _ = self.run_onboard(FakeAws(onboard_responses()), '--secret-file', self.secret_path, confirm=lambda _: False)
        self.assertEqual(code, 1)
        self.assertFalse(os.path.lexists(self.secret_path))

    def test_アクセスキーを作れなかったら確保したファイルを消す(self) -> None:
        aws = FakeAws(onboard_responses({('iam', 'create-access-key'): tool.AwsError('LimitExceeded', 'too many keys')}))
        code, _ = self.run_onboard(aws, '--yes', '--secret-file', self.secret_path)
        self.assertEqual(code, 2)
        self.assertFalse(os.path.lexists(self.secret_path))

    def test_キーを作った後に書けなければシークレットを出さず削除と再発行を案内する(self) -> None:
        def broken_write(fd: int, data: bytes) -> int:
            raise OSError(28, 'No space left on device')

        with mock.patch.object(tool.os, 'write', broken_write):
            code, out = self.run_onboard(FakeAws(onboard_responses()), '--yes', '--secret-file', self.secret_path)
        self.assertEqual(code, 2)
        self.assertNotIn('secret-example', out)
        self.assertIn(f'delete-access-key --user-name {USER} --access-key-id AKIAEXAMPLE0000000001', out)
        self.assertFalse(os.path.lexists(self.secret_path))

    def test_アクセスキーを作らないならsecret_fileは要らずファイルも作らない(self) -> None:
        for extra in ([], ['--secret-file', self.secret_path]):
            with self.subTest(extra=extra):
                aws = FakeAws(onboard_responses(dict(self.EXISTING_WITH_KEY)))
                code, _ = self.run_onboard(aws, '--yes', *extra)
                self.assertEqual(code, 0)
                self.assertNotIn('iam create-access-key', aws.operations())
                self.assertFalse(os.path.lexists(self.secret_path))


class OnboardKeysAndAccessKeyTest(unittest.TestCase):
    OTHER_KEY_ARN = f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:key/0000aaaa-12ab-34cd-56ef-1234567890ab'

    def existing_user(self, kms_policy: Dict[str, Any], keys: List[Dict[str, str]]) -> FakeAws:
        return FakeAws(
            onboard_responses(
                {
                    ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
                    ('iam', 'get-user-policy'): lambda p: (
                        {'PolicyDocument': kms_policy} if p['PolicyName'] == 'NsuiteKmsSign' else (_ for _ in ()).throw(no_such_entity())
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
            'Sid': 'NsuiteListKeys',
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

    def test_ListKeyPoliciesが無い既存の許可は同じ鍵で実行し直すと足す(self) -> None:
        # kms-signer-v3.0.0 までの onboard が付けた文面。同じ鍵で onboard し直せば移行できる
        without_key_policies = tool.build_kms_policy([KEY_ARN])
        without_key_policies['Statement'][1]['Action'] = ['kms:DescribeKey', 'kms:GetPublicKey', 'kms:Sign']
        aws = self.existing_user(without_key_policies, [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}])
        out = self.run_onboard(aws, KEY_ARN)
        document = json.loads(aws.params_of('iam', 'put-user-policy')['PolicyDocument'])
        self.assertEqual(document, tool.build_kms_policy([KEY_ARN]))
        self.assertIn('kms:ListKeyPolicies', document['Statement'][1]['Action'])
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


class AllowMfaRegistrationTest(unittest.TestCase):
    def run_extend(self, aws: FakeAws, *extra: str) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(['allow-mfa-registration', '--user', USER, *extra], aws=aws, now=lambda: NOW)
        return code, out.getvalue()

    def responses(self, mfa_devices: List[Dict[str, str]]) -> Dict[Tuple[str, str], Response]:
        return {
            ('sts', 'get-caller-identity'): {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/admin'},
            ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
            ('iam', 'list-mfa-devices'): {'MFADevices': mfa_devices},
            ('iam', 'put-user-policy'): {},
        }

    def test_登録用ポリシーを今からの期限で付ける(self) -> None:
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

    def test_旧名のextend_registrationは受け付けない(self) -> None:
        # v1.0.0 の公開前に改名した（旧名で使っている顧客はいない）
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            tool.main(['extend-registration', '--user', USER], aws=FakeAws({}), now=lambda: NOW)
        self.assertEqual(ctx.exception.code, 2)


class OnboardPathsWithoutMfaTest(unittest.TestCase):
    """onboard は許可を足すだけなので、元から MFA なしで署名できる署名者に流しても MFA は必須にならない。"""

    EXISTING = {('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}}}

    def run_onboard(self, aws: FakeAws, *extra: str, confirm: Optional[Callable[[str], bool]] = None) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(
                ['onboard', '--user', USER, '--key-arn', KEY_ARN, *secret_file_args(self), *extra],
                aws=aws,
                now=lambda: NOW,
                confirm=confirm or (lambda _: True),
            )
        return code, out.getvalue()

    def test_既存の署名者がMFAなしで署名できれば発行はしてrequire_mfaを案内し注意で終わる(self) -> None:
        aws = FakeAws(onboard_responses({**self.EXISTING, ('iam', 'simulate-principal-policy'): simulate_by_mfa('allowed', 'allowed')}))
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertIn('iam put-user-policy', aws.operations())
        self.assertIn('MFA は必須になりません', out)
        self.assertIn(f'require-mfa --user {USER} --key-arn {KEY_ARN}', out)

    def test_注意は確認のプロンプトより前に出す(self) -> None:
        aws = FakeAws(onboard_responses({**self.EXISTING, ('iam', 'simulate-principal-policy'): simulate_by_mfa('allowed', 'allowed')}))
        out = io.StringIO()
        shown: List[str] = []

        def confirm(_: str) -> bool:
            shown.append(out.getvalue())
            return False

        with redirect_stdout(out):
            code = tool.main(['onboard', '--user', USER, '--key-arn', KEY_ARN, *secret_file_args(self)],
                             aws=aws, now=lambda: NOW, confirm=confirm)
        self.assertEqual(code, 1)
        self.assertIn('require-mfa', shown[0])
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_dry_runでも注意して終了コード1(self) -> None:
        aws = FakeAws(onboard_responses({**self.EXISTING, ('kms', 'list-grants'): sign_grant()}))
        code, out = self.run_onboard(aws, '--dry-run')
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('グラント g1', out)

    def test_新しいユーザーはsimulateせずキーポリシーとグラントだけ見る(self) -> None:
        aws = FakeAws(onboard_responses())
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertNotIn('iam simulate-principal-policy', aws.operations())
        self.assertIn('kms get-key-policy', aws.operations())
        self.assertNotIn('require-mfa', out)

    def test_新しいユーザーでもキーポリシーが全員に署名を許していれば注意する(self) -> None:
        everyone = {'Policy': json.dumps({'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 'kms:Sign', 'Resource': '*'}]})}
        aws = FakeAws(onboard_responses({('kms', 'get-key-policy'): everyone}))
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertIn('require-mfa', out)

    def test_既にrequire_mfaで塞いであればキーポリシーの直接許可があっても注意しない(self) -> None:
        aws = FakeAws(onboard_responses({
            **self.EXISTING,
            ('iam', 'simulate-principal-policy'): denied_without_mfa('allowed'),
            ('kms', 'get-key-policy'): direct_key_policy(),
        }))
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertNotIn('MFA は必須になりません', out)

    def test_確かめる権限が無くても発行は続けてcheckを案内する(self) -> None:
        aws = FakeAws(onboard_responses({
            **self.EXISTING,
            ('iam', 'simulate-principal-policy'): tool.AwsError('AccessDenied', 'denied'),
            ('kms', 'list-grants'): tool.AwsError('AccessDeniedException', 'denied'),
        }))
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertIn('iam put-user-policy', aws.operations())
        self.assertIn('確かめきれませんでした', out)
        self.assertIn('iam:SimulatePrincipalPolicy', out)
        self.assertIn('kms:ListGrants', out)

    def test_判定に使えない条件キーがあれば確かめきれないと出す(self) -> None:
        def respond(params: Dict[str, Any]) -> Dict[str, Any]:
            response = simulate_by_mfa('implicitDeny', 'allowed')(params)
            for result in response['EvaluationResults']:
                result['MissingContextValues'] = ['kms:ResourceAliases']
            return response

        aws = FakeAws(onboard_responses({**self.EXISTING, ('iam', 'simulate-principal-policy'): respond}))
        code, out = self.run_onboard(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertIn('kms:ResourceAliases', out)


def require_responses(overrides: Optional[Dict[Tuple[str, str], Response]] = None) -> Dict[Tuple[str, str], Response]:
    """MFA なしで署名できる既存の署名者（MFA デバイスは登録済み）。"""
    responses: Dict[Tuple[str, str], Response] = {
        ('sts', 'get-caller-identity'): {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/admin'},
        ('kms', 'describe-key'): {
            'KeyMetadata': {'Arn': KEY_ARN, 'KeyUsage': 'SIGN_VERIFY', 'KeySpec': 'ECC_SECG_P256K1', 'KeyState': 'Enabled'}
        },
        ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
        ('iam', 'list-mfa-devices'): {'MFADevices': [{'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/x'}]},
        ('iam', 'get-user-policy'): no_such_entity(),
        ('iam', 'put-user-policy'): {},
        ('iam', 'delete-user-policy'): {},
        ('iam', 'simulate-principal-policy'): simulate_with_deny('allowed', 'allowed'),
        ('kms', 'get-key-policy'): root_only_key_policy(),
        ('kms', 'list-grants'): {'Grants': [], 'Truncated': False},
    }
    responses.update(overrides or {})
    return responses


def inline_policies(policies: Dict[str, Dict[str, Any]]) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    def respond(params: Dict[str, Any]) -> Dict[str, Any]:
        if params['PolicyName'] not in policies:
            raise no_such_entity()
        return {'PolicyDocument': policies[params['PolicyName']]}

    return respond


class RequireMfaTest(unittest.TestCase):
    OTHER_KEY_ARN = f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:key/0000aaaa-12ab-34cd-56ef-1234567890ab'

    def run_require(self, aws: FakeAws, *extra: str, confirm: Optional[Callable[[str], bool]] = None) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = tool.main(
                ['require-mfa', '--user', USER, '--key-arn', KEY_ARN, *extra],
                aws=aws,
                now=lambda: NOW,
                confirm=confirm or (lambda _: True),
            )
        return code, out.getvalue()

    def put_policy(self, aws: FakeAws) -> Dict[str, Any]:
        params = aws.params_of('iam', 'put-user-policy')
        self.assertEqual(params['PolicyName'], 'NsuiteRequireMfa')
        return json.loads(params['PolicyDocument'])

    def test_拒否のポリシーを付け元に戻すコマンドを出す(self) -> None:
        aws = FakeAws(require_responses())
        code, out = self.run_require(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertEqual(self.put_policy(aws), tool.build_require_mfa_policy())
        self.assertIn(f'aws iam delete-user-policy --user-name {USER} --policy-name NsuiteRequireMfa', out)
        self.assertIn(f'check --user {USER} --key-arn {KEY_ARN}', out)

    def test_dry_runは変更せず今と適用後の判定を並べる(self) -> None:
        aws = FakeAws(require_responses())
        code, out = self.run_require(aws, '--dry-run')
        self.assertEqual(code, 0)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        for expected in ['いま', '適用後', '拒否（明示）', 'NsuiteRequireMfa']:
            self.assertIn(expected, out)

    def test_適用後の判定は付けるポリシーをPolicyInputListに渡して適用前に求める(self) -> None:
        aws = FakeAws(require_responses())
        self.run_require(aws, '--dry-run')
        inputs = [p.get('PolicyInputList') for s, o, p, _ in aws.calls if o == 'simulate-principal-policy']
        expected = [json.dumps(tool.build_require_mfa_policy())]
        self.assertEqual(inputs, [None, None, None, expected, expected, expected])

    def test_MFAデバイスが無ければ何もせず止めてallow_mfa_registrationを案内する(self) -> None:
        aws = FakeAws(require_responses({('iam', 'list-mfa-devices'): {'MFADevices': []}}))
        code, out = self.run_require(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn(f'allow-mfa-registration --user {USER}', out)

    def test_FIDOセキュリティキーしか無ければ使えないので止める(self) -> None:
        # FIDO は GetSessionToken の MFA に使えないため、N Suite のウォレットは MFA ありの一時認証情報を取れない
        u2f = {'SerialNumber': f'arn:aws:iam::{ACCOUNT}:u2f/user/{USER}/fido-abc'}
        aws = FakeAws(require_responses({('iam', 'list-mfa-devices'): {'MFADevices': [u2f]}}))
        code, out = self.run_require(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('FIDO', out)
        self.assertIn('ARN を入力', out)

    def test_FIDOと仮想MFAの両方があれば適用する(self) -> None:
        devices = [
            {'SerialNumber': f'arn:aws:iam::{ACCOUNT}:u2f/user/{USER}/fido-abc'},
            {'SerialNumber': f'arn:aws:iam::{ACCOUNT}:mfa/{USER}'},
        ]
        aws = FakeAws(require_responses({('iam', 'list-mfa-devices'): {'MFADevices': devices}}))
        code, _ = self.run_require(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertIn('iam put-user-policy', aws.operations())

    def test_MFAありでも許可が無ければ誰も署名できなくなるので止めてonboardを案内する(self) -> None:
        aws = FakeAws(require_responses({('iam', 'simulate-principal-policy'): simulate_with_deny('implicitDeny', 'implicitDeny')}))
        code, out = self.run_require(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('onboard', out)

    def test_許可が鍵側にしか無い署名者にも適用する(self) -> None:
        for label, overrides in (
            ('キーポリシー', {('kms', 'get-key-policy'): direct_key_policy()}),
            ('グラント', {('kms', 'list-grants'): sign_grant()}),
        ):
            with self.subTest(label):
                aws = FakeAws(require_responses({
                    ('iam', 'simulate-principal-policy'): simulate_with_deny('implicitDeny', 'implicitDeny'),
                    **overrides,
                }))
                code, out = self.run_require(aws, '--yes')
                self.assertEqual(code, 0)
                self.assertIn('iam put-user-policy', aws.operations())
                self.assertIn('MFA ありの許可は鍵側', out)
                self.assertIn('IAM の明示的な拒否が優先', out)

    def test_判定に使えない条件キーがあれば止めずに確かめられないと出し注意で終わる(self) -> None:
        def respond(params: Dict[str, Any]) -> Dict[str, Any]:
            response = simulate_with_deny('implicitDeny', 'implicitDeny')(params)
            for result in response['EvaluationResults']:
                result['MissingContextValues'] = ['kms:ResourceAliases']
            return response

        aws = FakeAws(require_responses({('iam', 'simulate-principal-policy'): respond}))
        code, out = self.run_require(aws, '--yes')
        self.assertEqual(code, 1)
        self.assertIn('iam put-user-policy', aws.operations())
        self.assertIn('確かめられません', out)

    def test_登録用ポリシーがあれば外してから拒否を付ける(self) -> None:
        registration = tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')
        aws = FakeAws(require_responses({('iam', 'get-user-policy'): inline_policies({'NsuiteMfaRegistration': registration})}))
        code, _ = self.run_require(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertEqual([op for op in aws.operations() if op in MUTATING], ['iam delete-user-policy', 'iam put-user-policy'])
        self.assertEqual(aws.params_of('iam', 'delete-user-policy'), {'UserName': USER, 'PolicyName': 'NsuiteMfaRegistration'})

    def test_既に同じ内容なら変更なし(self) -> None:
        current = tool.build_require_mfa_policy()
        aws = FakeAws(require_responses({('iam', 'get-user-policy'): inline_policies({'NsuiteRequireMfa': current})}))
        code, out = self.run_require(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('変更なし', out)

    def test_鍵を指定した前の形があれば固定の文面で更新する(self) -> None:
        current = tool.build_require_mfa_policy()
        current['Statement'] = [{**st, 'Resource': [self.OTHER_KEY_ARN]} for st in current['Statement']]
        aws = FakeAws(require_responses({('iam', 'get-user-policy'): inline_policies({'NsuiteRequireMfa': current})}))
        _, out = self.run_require(aws, '--yes')
        self.assertEqual(self.put_policy(aws), tool.build_require_mfa_policy())
        self.assertIn('更新する', out)

    def test_計画にすべての鍵で拒否すると出す(self) -> None:
        _, out = self.run_require(FakeAws(require_responses()), '--dry-run')
        self.assertIn('NsuiteRequireMfa（MFA が無い・1時間を超えた署名を、すべての鍵で拒否）を付ける', out)

    def test_手作業で付けた前の名前の登録用ポリシーも外す(self) -> None:
        registration = tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')
        aws = FakeAws(require_responses({('iam', 'get-user-policy'): inline_policies({'NWalletMfaRegistration': registration})}))
        code, _ = self.run_require(aws, '--yes')
        self.assertEqual(code, 0)
        self.assertEqual(aws.params_of('iam', 'delete-user-policy'), {'UserName': USER, 'PolicyName': 'NWalletMfaRegistration'})

    def test_確認のプロンプトでウォレットのMFA設定を念を押し断れば変更しない(self) -> None:
        aws = FakeAws(require_responses())
        asked: List[str] = []
        code, _ = self.run_require(aws, confirm=lambda message: asked.append(message) or False)
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn('MFA 設定済み', asked[0])
        self.assertIn(ACCOUNT, asked[0])
        # 拒否はすべての鍵に掛かるので、同じ IAM ユーザーのほかの署名（モバイルアプリなど）も止まることを伝える
        self.assertIn('どの KMS 鍵でも MFA なしでは署名できなくなります', asked[0])
        self.assertIn('N Suite モバイルアプリ', asked[0])

    def test_インラインポリシーの上限で失敗したら上限と対処を出す(self) -> None:
        aws = FakeAws(require_responses({('iam', 'put-user-policy'): tool.AwsError('LimitExceeded', 'Maximum policy size')}))
        code, out = self.run_require(aws, '--yes')
        self.assertEqual(code, 2)
        self.assertIn('2,048', out)
        self.assertIn(f'aws iam list-user-policies --user-name {USER}', out)
        self.assertNotIn('鍵を分けて', out)

    def test_ほかのAWSのエラーはそのまま失敗にする(self) -> None:
        aws = FakeAws(require_responses({('iam', 'put-user-policy'): tool.AwsError('AccessDenied', 'denied')}))
        code, _ = self.run_require(aws, '--yes')
        self.assertEqual(code, 2)

    def test_ユーザーが無ければ止める(self) -> None:
        aws = FakeAws(require_responses({('iam', 'get-user'): no_such_entity()}))
        code, _ = self.run_require(aws, '--yes')
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_署名用でない鍵なら止める(self) -> None:
        aws = FakeAws(require_responses(
            {('kms', 'describe-key'): {'KeyMetadata': {'KeyUsage': 'ENCRYPT_DECRYPT', 'KeySpec': 'SYMMETRIC_DEFAULT', 'KeyState': 'Enabled'}}}
        ))
        code, _ = self.run_require(aws, '--yes')
        self.assertEqual(code, 2)
        self.assertEqual(set(aws.operations()) & MUTATING, set())


def tagged_user(value: str = 'nsuite-kms-signer-terraform') -> Dict[str, Any]:
    """Terraform のモジュールで作った署名者（kms-signer/terraform/main.tf のタグ）。"""
    return {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/', 'Tags': [{'Key': 'ManagedBy', 'Value': value}]}}


class TerraformManagedTest(unittest.TestCase):
    """Terraform 管理の署名者の NsuiteKmsSign・NsuiteRequireMfa は、次の apply で戻されるので書き換えない。"""

    OTHER_KEY_ARN = f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:key/0000aaaa-12ab-34cd-56ef-1234567890ab'

    def run_main(self, aws: FakeAws, argv: List[str]) -> Tuple[int, str]:
        out = io.StringIO()
        if argv[0] == 'onboard':
            argv = argv + secret_file_args(self)
        with redirect_stdout(out):
            code = tool.main(argv, aws=aws, now=lambda: NOW, confirm=lambda _: True)
        return code, out.getvalue()

    def onboard_aws(self, user: Dict[str, Any]) -> FakeAws:
        return FakeAws(onboard_responses({
            ('iam', 'get-user'): user,
            ('iam', 'get-user-policy'): inline_policies({'NsuiteKmsSign': tool.build_kms_policy([KEY_ARN])}),
        }))

    def test_onboardで鍵を足す計画なら何も変えずに止めkey_arnsを案内する(self) -> None:
        for extra in (['--yes'], ['--dry-run']):
            with self.subTest(extra=extra):
                aws = self.onboard_aws(tagged_user())
                code, out = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', self.OTHER_KEY_ARN, *extra])
                self.assertEqual(code, 1)
                self.assertEqual(set(aws.operations()) & MUTATING, set())
                self.assertIn('Terraform', out)
                self.assertIn('key_arns', out)

    def test_onboardで鍵が同じならアクセスキーと登録用ポリシーは発行する(self) -> None:
        aws = self.onboard_aws(tagged_user())
        code, out = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', KEY_ARN, '--yes'])
        self.assertEqual(code, 0)
        self.assertEqual([op for op in aws.operations() if op in MUTATING], ['iam put-user-policy', 'iam create-access-key'])
        self.assertEqual(aws.params_of('iam', 'put-user-policy')['PolicyName'], 'NsuiteMfaRegistration')
        self.assertIn('変更なし: NsuiteKmsSign', out)

    def test_ManagedByの値が違えばTerraform管理とみなさない(self) -> None:
        aws = self.onboard_aws(tagged_user('someone-else'))
        code, _ = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', self.OTHER_KEY_ARN, '--yes'])
        self.assertEqual(code, 0)
        self.assertIn('NsuiteKmsSign', [p['PolicyName'] for s, o, p, _ in aws.calls if o == 'put-user-policy'])

    def test_require_mfaで拒否を付ける計画なら判定は見せて何も変えずに止めrequire_mfaを案内する(self) -> None:
        registration = tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')
        for extra in (['--yes'], ['--dry-run']):
            with self.subTest(extra=extra):
                aws = FakeAws(require_responses({
                    ('iam', 'get-user'): tagged_user(),
                    ('iam', 'get-user-policy'): inline_policies({'NsuiteMfaRegistration': registration}),
                }))
                code, out = self.run_main(aws, ['require-mfa', '--user', USER, '--key-arn', KEY_ARN, *extra])
                self.assertEqual(code, 1)
                self.assertEqual(set(aws.operations()) & MUTATING, set())
                self.assertIn('適用後', out)
                self.assertIn('require_mfa = true', out)

    def test_onboardで鍵は同じだが文面が古ければ版をそろえるよう案内する(self) -> None:
        # モジュールの ref と nsuite_kms_signer.py の版がずれていると起きる。key_arns を書き足しても抜けられない
        old = tool.build_kms_policy([KEY_ARN])
        old['Statement'][1]['Action'] = ['kms:GetPublicKey', 'kms:Sign']
        aws = FakeAws(onboard_responses({
            ('iam', 'get-user'): tagged_user(),
            ('iam', 'get-user-policy'): inline_policies({'NsuiteKmsSign': old}),
        }))
        code, out = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', KEY_ARN, '--yes'])
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn(f'ref=kms-signer-v{tool.VERSION}', out)
        self.assertNotIn('key_arns に書き足して', out)

    def test_require_mfaで拒否は付いているが文面が古ければ版をそろえるよう案内する(self) -> None:
        old = tool.build_require_mfa_policy()
        old['Statement'] = old['Statement'][:1]
        aws = FakeAws(require_responses({
            ('iam', 'get-user'): tagged_user(),
            ('iam', 'get-user-policy'): inline_policies({'NsuiteRequireMfa': old}),
        }))
        code, out = self.run_main(aws, ['require-mfa', '--user', USER, '--key-arn', KEY_ARN, '--yes'])
        self.assertEqual(code, 1)
        self.assertEqual(set(aws.operations()) & MUTATING, set())
        self.assertIn(f'ref=kms-signer-v{tool.VERSION}', out)
        self.assertNotIn('require_mfa = true にして', out)

    def test_require_mfaでTerraformが拒否を付け済みなら登録用ポリシーだけ外す(self) -> None:
        registration = tool.build_registration_policy(USER_ARN, '2099-01-01T00:00:00Z')
        aws = FakeAws(require_responses({
            ('iam', 'get-user'): tagged_user(),
            ('iam', 'get-user-policy'): inline_policies({
                'NsuiteRequireMfa': tool.build_require_mfa_policy(),
                'NsuiteMfaRegistration': registration,
            }),
        }))
        code, out = self.run_main(aws, ['require-mfa', '--user', USER, '--key-arn', KEY_ARN, '--yes'])
        self.assertEqual(code, 0)
        self.assertEqual([op for op in aws.operations() if op in MUTATING], ['iam delete-user-policy'])
        self.assertIn('変更なし', out)


def column_prefixes(line: str) -> List[Tuple[int, int]]:
    """2つ以上の空白で区切った各セルの手前にある（半角の数, 全角の数）。全角スペースは全角に数える。

    全角の描画幅は端末によって違う（CloudShell は2マスちょうどではない）ので、
    両方の数がそろっていれば、どの端末でも列の開始位置がそろう。
    """
    import re
    import unicodedata

    def counts(text: str) -> Tuple[int, int]:
        wide = sum(1 for c in text if unicodedata.east_asian_width(c) in 'WF')
        return (len(text) - wide, wide)

    return [counts(line[:m.start()]) for m in re.finditer(r'(?<=  )[^ ]', line)]


class DecisionTableTest(unittest.TestCase):
    KEY = 'arn:aws:kms:ap-northeast-1:123456789012:key/k'

    def table(self, columns: List[Tuple[str, Any]]) -> List[str]:
        out = io.StringIO()
        with redirect_stdout(out):
            tool.print_decision_table(self.KEY, columns)
        return out.getvalue().splitlines()

    def decisions(self, value: str) -> Any:
        return {state: {(self.KEY, a): value for a in tool.CHECK_ACTIONS} for state in tool.MFA_STATES}

    def test_全角の判定が混ざっても列の開始位置が端末上でそろう(self) -> None:
        lines = self.table([('いま', self.decisions('allowed')), ('適用後', self.decisions('explicitDeny'))])
        header = column_prefixes(lines[0])[-3:]
        for line in lines[1:]:
            # 判定の3列（長期キー・MFA なし・MFA あり）の手前の文字の構成が、見出しと同じことを確かめる
            self.assertEqual(column_prefixes(line)[-3:], header, line)

    def test_列が1つでも列の開始位置がそろう(self) -> None:
        lines = self.table([('', self.decisions('implicitDeny'))])
        header = column_prefixes(lines[0])[-3:]
        for line in lines[1:]:
            self.assertEqual(column_prefixes(line)[-3:], header, line)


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
        self.assertEqual(out.getvalue().strip(), f'nsuite_kms_signer.py {tool.VERSION}')

    def test_版はセマンティックバージョニングの形(self) -> None:
        self.assertRegex(tool.VERSION, r'^\d+\.\d+\.\d+$')


ADDRESS = '0x8385AE71BC9aA60EbFA288C2128b41743e160817'


def key_lookup(aliases: Optional[List[Dict[str, str]]] = None) -> Dict[Tuple[str, str], Response]:
    """アドレス・別名から鍵を引く応答。nsuite-kmscli は鍵の別名をアドレス（EIP-55 の大文字小文字）にする。"""
    listed = aliases if aliases is not None else [
        {'AliasName': 'alias/aws/s3', 'TargetKeyId': 'aws-managed'},
        {'AliasName': f'alias/{ADDRESS}', 'TargetKeyId': KEY_ID},
    ]

    def describe(params: Dict[str, Any]) -> Dict[str, Any]:
        key_id = params['KeyId']
        known = {KEY_ARN, KEY_ID} | {a['AliasName'] for a in listed if a['TargetKeyId'] == KEY_ID}
        if key_id not in known:
            raise tool.AwsError('NotFoundException', f'{key_id} not found')
        return {'KeyMetadata': {'Arn': KEY_ARN, 'KeyUsage': 'SIGN_VERIFY', 'KeySpec': 'ECC_SECG_P256K1', 'KeyState': 'Enabled'}}

    return {('kms', 'list-aliases'): {'Aliases': listed}, ('kms', 'describe-key'): describe}


class KeySelectorTest(unittest.TestCase):
    """鍵は ARN のほか、アドレス（nsuite-kmscli が表示する 0x…）や別名でも指定できる（ARN を探しに行かなくてよい）。"""

    def run_main(self, aws: FakeAws, argv: List[str]) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = tool.main(argv, aws=aws, now=lambda: NOW, confirm=lambda _: True)
        return code, out.getvalue()

    def check_aws(self, aliases: Optional[List[Dict[str, str]]] = None) -> FakeAws:
        return FakeAws({**check_responses('implicitDeny', 'allowed'), **key_lookup(aliases)})

    def simulated_keys(self, aws: FakeAws) -> List[str]:
        return aws.params_of('iam', 'simulate-principal-policy')['ResourceArns']

    def test_アドレスで指定すると別名から鍵を引いてARNで確かめる(self) -> None:
        aws = self.check_aws()
        code, out = self.run_main(aws, ['check', '--user', USER, '--key-address', ADDRESS])
        self.assertEqual(code, 0)
        self.assertEqual(self.simulated_keys(aws), [KEY_ARN])
        self.assertIn(f'{ADDRESS} → {KEY_ARN}', out)

    def test_アドレスの大文字小文字は問わない(self) -> None:
        for given in (ADDRESS.lower(), ADDRESS.upper().replace('0X', '0x')):
            with self.subTest(given=given):
                aws = self.check_aws()
                code, _ = self.run_main(aws, ['check', '--user', USER, '--key-address', given])
                self.assertEqual(code, 0)
                self.assertEqual(self.simulated_keys(aws), [KEY_ARN])

    def test_別名はalias接頭辞の有無を問わない(self) -> None:
        for given in (f'alias/{ADDRESS}', ADDRESS):
            with self.subTest(given=given):
                aws = self.check_aws()
                code, out = self.run_main(aws, ['check', '--user', USER, '--key-alias', given])
                self.assertEqual(code, 0)
                self.assertEqual(self.simulated_keys(aws), [KEY_ARN])
                self.assertIn(f'→ {KEY_ARN}', out)

    def test_ARNとアドレスで同じ鍵を指したら1つにまとめる(self) -> None:
        aws = self.check_aws()
        code, _ = self.run_main(aws, ['check', '--user', USER, '--key-arn', KEY_ARN, '--key-address', ADDRESS])
        self.assertEqual(code, 0)
        self.assertEqual(self.simulated_keys(aws), [KEY_ARN])

    def test_アドレスの形が違えばAWSを呼ばずに止める(self) -> None:
        aws = self.check_aws()
        code, out = self.run_main(aws, ['check', '--user', USER, '--key-address', '0x1234'])
        self.assertEqual(code, 2)
        self.assertEqual(aws.calls, [])
        self.assertIn('0x で始まる40桁', out)

    def test_アドレスの鍵が見つからなければリージョンも含めて知らせる(self) -> None:
        aws = self.check_aws([{'AliasName': 'alias/other', 'TargetKeyId': KEY_ID}])
        code, out = self.run_main(aws, ['check', '--user', USER, '--key-address', ADDRESS])
        self.assertEqual(code, 2)
        self.assertIn(f'alias/{ADDRESS}', out)
        self.assertIn('リージョン', out)

    def test_別名の鍵が見つからなければ止める(self) -> None:
        aws = self.check_aws()
        code, out = self.run_main(aws, ['check', '--user', USER, '--key-alias', 'missing'])
        self.assertEqual(code, 2)
        self.assertIn('alias/missing', out)

    def test_大文字小文字だけ違う別名が複数あれば決められないので止める(self) -> None:
        aws = self.check_aws([
            {'AliasName': f'alias/{ADDRESS}', 'TargetKeyId': KEY_ID},
            {'AliasName': f'alias/{ADDRESS.lower()}', 'TargetKeyId': 'other-key'},
        ])
        code, out = self.run_main(aws, ['check', '--user', USER, '--key-address', ADDRESS.lower()])
        self.assertEqual(code, 2)
        self.assertIn('複数', out)

    def test_onboardでもアドレスで指定できポリシーにはARNを書く(self) -> None:
        aws = FakeAws({**onboard_responses(), **key_lookup()})
        code, _ = self.run_main(aws, ['onboard', '--user', USER, '--key-address', ADDRESS, *secret_file_args(self), '--yes'])
        self.assertEqual(code, 0)
        policies = {p['PolicyName']: json.loads(p['PolicyDocument']) for s, o, p, _ in aws.calls if o == 'put-user-policy'}
        self.assertEqual(policies['NsuiteKmsSign'], tool.build_kms_policy([KEY_ARN]))

    def test_require_mfaでもアドレスで指定できる(self) -> None:
        aws = FakeAws({**require_responses(), **key_lookup()})
        code, out = self.run_main(aws, ['require-mfa', '--user', USER, '--key-address', ADDRESS, '--dry-run'])
        self.assertIn(code, (0, 1))
        self.assertIn(f'鍵: {KEY_ARN}', out)


OTHER_ADDRESS = '0x1111111111111111111111111111111111111111'
OTHER_KEY_ID = '0000aaaa-12ab-34cd-56ef-1234567890ab'
OTHER_KEY_ARN = f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:key/{OTHER_KEY_ID}'


def picker_lookup(extra_keys: Optional[Dict[str, Dict[str, str]]] = None) -> Dict[Tuple[str, str], Response]:
    """鍵の一覧。別名 → (鍵 ID, ARN, 用途, 鍵の種類, 状態)。既定は N Suite の鍵2本と、候補にしてはいけない鍵。"""
    keys: Dict[str, Dict[str, str]] = {
        f'alias/{ADDRESS}': {'id': KEY_ID, 'arn': KEY_ARN, 'description': 'A社テスト用', 'created': '2026-11-02T09:00:00+09:00'},
        f'alias/{OTHER_ADDRESS}': {'id': OTHER_KEY_ID, 'arn': OTHER_KEY_ARN},
        'alias/not-an-address': {'id': 'k-named', 'arn': 'arn:aws:kms:ap-northeast-1:1:key/k-named'},
        'alias/0x2222222222222222222222222222222222222222': {
            'id': 'k-encrypt', 'arn': 'arn:aws:kms:ap-northeast-1:1:key/k-encrypt', 'usage': 'ENCRYPT_DECRYPT',
        },
        'alias/0x3333333333333333333333333333333333333333': {
            'id': 'k-disabled', 'arn': 'arn:aws:kms:ap-northeast-1:1:key/k-disabled', 'state': 'Disabled',
        },
    }
    keys.update(extra_keys or {})

    def describe(params: Dict[str, Any]) -> Dict[str, Any]:
        for name, key in keys.items():
            if params['KeyId'] in (name, key['id'], key['arn']):
                return {'KeyMetadata': {
                    'Arn': key['arn'], 'KeyUsage': key.get('usage', 'SIGN_VERIFY'),
                    'KeySpec': 'ECC_SECG_P256K1', 'KeyState': key.get('state', 'Enabled'),
                    'Description': key.get('description', ''), 'CreationDate': key.get('created', '2026-01-05T00:00:00Z'),
                }}
        raise tool.AwsError('NotFoundException', 'not found')

    def tags(params: Dict[str, Any]) -> Dict[str, Any]:
        if params['KeyId'] == OTHER_KEY_ARN:
            raise tool.AwsError('AccessDeniedException', 'not authorized: kms:ListResourceTags')
        if params['KeyId'] == KEY_ARN:
            return {'Tags': [{'TagKey': 'Owner', 'TagValue': 'sales'}, {'TagKey': 'Env', 'TagValue': 'test'}]}
        return {'Tags': []}

    return {
        ('kms', 'list-aliases'): {'Aliases': [{'AliasName': n, 'TargetKeyId': k['id']} for n, k in keys.items()]},
        ('kms', 'describe-key'): describe,
        ('kms', 'list-resource-tags'): tags,
    }


class PickKeyTest(unittest.TestCase):
    """鍵を指定しなければ、このリージョンの N Suite の鍵を一覧にして番号で選ばせる（アドレスも探しに行かなくてよい）。"""

    def run_main(self, aws: FakeAws, argv: List[str], answers: Optional[List[str]] = None) -> Tuple[int, str]:
        replies = iter(answers) if answers is not None else None
        asked: List[str] = []

        def ask(prompt: str) -> Optional[str]:
            asked.append(prompt)
            return None if replies is None else next(replies)

        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = tool.main(argv, aws=aws, now=lambda: NOW, confirm=lambda _: True, ask=ask)
        self.asked = asked
        return code, out.getvalue()

    def check_aws(self, extra: Optional[Dict[str, Dict[str, str]]] = None) -> FakeAws:
        return FakeAws({**check_responses('implicitDeny', 'allowed'), **picker_lookup(extra)})

    def simulated_keys(self, aws: FakeAws) -> List[str]:
        return aws.params_of('iam', 'simulate-principal-policy')['ResourceArns']

    def test_番号で選んだ鍵を使う(self) -> None:
        aws = self.check_aws()
        code, out = self.run_main(aws, ['check', '--user', USER], ['2'])
        self.assertNotEqual(code, 2)  # 偽のシミュレーションは1本目の鍵にしか答えないので、止まらなかったことだけを見る
        self.assertEqual(self.simulated_keys(aws), [OTHER_KEY_ARN])
        self.assertIn(f'1) {ADDRESS}', out)
        self.assertIn(f'2) {OTHER_ADDRESS}', out)
        self.assertIn(f'鍵: {OTHER_ADDRESS} → {OTHER_KEY_ARN}', out)

    def test_候補には説明欄とタグと作成日を出す(self) -> None:
        _, out = self.run_main(self.check_aws(), ['check', '--user', USER], ['1'])
        self.assertIn('説明: A社テスト用', out)
        self.assertIn('タグ: Owner=sales, Env=test', out)
        self.assertIn('作成: 2026-11-02', out)

    def test_アドレス以外の別名も出す(self) -> None:
        extra = {'alias/sales-demo': {'id': KEY_ID, 'arn': KEY_ARN}}
        _, out = self.run_main(self.check_aws(extra), ['check', '--user', USER], ['1'])
        self.assertIn('別名: sales-demo', out)

    def test_新しく作った鍵から並べる(self) -> None:
        newest = '0x4444444444444444444444444444444444444444'
        extra = {f'alias/{newest}': {'id': 'k-new', 'arn': 'arn:aws:kms:ap-northeast-1:1:key/k-new', 'created': '2026-12-20T00:00:00Z'}}
        _, out = self.run_main(self.check_aws(extra), ['check', '--user', USER], ['1'])
        self.assertLess(out.index(f'1) {newest}'), out.index(f'2) {ADDRESS}'))
        self.assertIn(f'3) {OTHER_ADDRESS}', out)

    def test_空の説明欄は行ごと省く(self) -> None:
        _, out = self.run_main(self.check_aws(), ['check', '--user', USER], ['1'])
        self.assertNotIn('説明: （なし）', out)

    def test_説明欄やタグの制御文字はそのまま出さない(self) -> None:
        extra = {f'alias/{ADDRESS}': {'id': KEY_ID, 'arn': KEY_ARN, 'description': 'ok\x1b[2J\n  1) 0xfake\u202e', 'created': '2026-11-02T00:00:00Z'}}
        _, out = self.run_main(self.check_aws(extra), ['check', '--user', USER], ['1'])
        self.assertNotIn('\x1b', out)
        self.assertNotIn('\u202e', out)
        self.assertNotIn('\n  1) 0xfake', out)

    def test_長い説明欄は切り詰める(self) -> None:
        extra = {f'alias/{ADDRESS}': {'id': KEY_ID, 'arn': KEY_ARN, 'description': 'x' * 500, 'created': '2026-11-02T00:00:00Z'}}
        _, out = self.run_main(self.check_aws(extra), ['check', '--user', USER], ['1'])
        self.assertNotIn('x' * 200, out)
        self.assertIn('…', out)

    def test_同じアドレスの別名が別の鍵にもあれば注意を出す(self) -> None:
        extra = {f'alias/{ADDRESS.lower()}': {'id': 'k-twin', 'arn': 'arn:aws:kms:ap-northeast-1:1:key/k-twin'}}
        _, out = self.run_main(self.check_aws(extra), ['check', '--user', USER], ['1'])
        self.assertEqual(out.count('同じアドレスの別名が別の鍵にもあります'), 2)

    def test_別のアドレスの別名も隠さない(self) -> None:
        third = '0x5555555555555555555555555555555555555555'
        extra = {f'alias/{third}': {'id': KEY_ID, 'arn': KEY_ARN}}
        _, out = self.run_main(self.check_aws(extra), ['check', '--user', USER], ['1'])
        self.assertIn(f'別名: {third}', out)

    def test_タグを読む権限が無くても選べる(self) -> None:
        aws = self.check_aws()
        code, out = self.run_main(aws, ['check', '--user', USER], ['2'])
        self.assertNotEqual(code, 2)
        self.assertIn('タグ: （読む権限がありません）', out)

    def test_カンマ区切りで複数選べる(self) -> None:
        aws = self.check_aws()
        code, _ = self.run_main(aws, ['check', '--user', USER], ['1, 2'])
        self.assertNotEqual(code, 2)
        self.assertEqual(self.simulated_keys(aws), [KEY_ARN, OTHER_KEY_ARN])

    def test_署名用でない鍵と無効な鍵と別名がアドレスでない鍵は候補に出さない(self) -> None:
        _, out = self.run_main(self.check_aws(), ['check', '--user', USER], ['1'])
        for hidden in ['not-an-address', '0x2222', '0x3333']:
            self.assertNotIn(hidden, out)

    def test_範囲外や数字以外は聞き直す(self) -> None:
        aws = self.check_aws()
        code, out = self.run_main(aws, ['check', '--user', USER], ['3', 'abc', '1'])
        self.assertEqual(code, 0)
        self.assertEqual(self.simulated_keys(aws), [KEY_ARN])
        self.assertEqual(len(self.asked), 3)

    def test_3回続けて誤れば止める(self) -> None:
        aws = self.check_aws()
        code, _ = self.run_main(aws, ['check', '--user', USER], ['9', '9', '9'])
        self.assertEqual(code, 2)
        self.assertNotIn('iam simulate-principal-policy', aws.operations())

    def test_何も入力しなければ中止する(self) -> None:
        aws = FakeAws({**onboard_responses(), **picker_lookup()})
        code, out = self.run_main(aws, ['onboard', '--user', USER, *secret_file_args(self), '--dry-run'], [''])
        self.assertEqual(code, 2)
        self.assertIn('中止', out)
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_対話できなければ選ばずに候補をkey_address付きで出して止める(self) -> None:
        aws = FakeAws({**onboard_responses(), **picker_lookup()})
        code, out = self.run_main(aws, ['onboard', '--user', USER, *secret_file_args(self), '--dry-run'])
        self.assertEqual(code, 2)
        self.assertIn(f'--key-address {ADDRESS}', out)
        self.assertIn(f'--key-address {OTHER_ADDRESS}', out)
        self.assertNotIn('iam get-user', aws.operations())

    def test_yesを付けていても選ばせずに止める(self) -> None:
        aws = FakeAws({**onboard_responses(), **picker_lookup()})
        code, _ = self.run_main(aws, ['onboard', '--user', USER, *secret_file_args(self), '--yes'], ['1'])
        self.assertEqual(code, 2)
        self.assertEqual(self.asked, [])
        self.assertEqual(set(aws.operations()) & MUTATING, set())

    def test_候補が無ければ指定のしかたを案内して止める(self) -> None:
        aws = FakeAws({**check_responses('implicitDeny', 'allowed'), ('kms', 'list-aliases'): {'Aliases': []}})
        code, out = self.run_main(aws, ['check', '--user', USER], ['1'])
        self.assertEqual(code, 2)
        self.assertIn('--key-arn', out)
        self.assertIn('リージョン', out)

    def test_選んだ鍵は次に貼るコマンドにARNで入る(self) -> None:
        secret = secret_file_args(self)
        aws = FakeAws({**onboard_responses(), **picker_lookup()})
        _, out = self.run_main(aws, ['onboard', '--user', USER, *secret, '--dry-run'], ['1'])
        self.assertIn(
            f'python3 nsuite_kms_signer.py onboard --user {USER} --key-arn {KEY_ARN} --secret-file {secret[1]}', out,
        )

    def test_同じ鍵に別名が2つあっても候補は1つ(self) -> None:
        extra = {f'alias/{ADDRESS.lower()}': {'id': KEY_ID, 'arn': KEY_ARN}}
        _, out = self.run_main(self.check_aws(extra), ['check', '--user', USER], ['1'])
        self.assertNotIn('3)', out)


class NextCommandTest(unittest.TestCase):
    """「次はこれを貼ってください」: 次に流すコマンドを、ARN などを埋めた形でそのまま出す。"""

    MARK = '次はこれを貼って'

    def run_main(self, aws: FakeAws, argv: List[str]) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = tool.main(argv, aws=aws, now=lambda: NOW, confirm=lambda _: True)
        return code, out.getvalue()

    def next_command(self, out: str) -> str:
        """目印の次の行（貼るコマンド）。"""
        lines = out[out.index(self.MARK):].splitlines()
        return lines[1].strip()

    def test_onboardのdry_runの後に本実行のコマンドを出す(self) -> None:
        secret = secret_file_args(self)
        aws = FakeAws({**onboard_responses(), **key_lookup()})
        _, out = self.run_main(aws, ['onboard', '--user', USER, '--key-address', ADDRESS, *secret, '--dry-run'])
        self.assertEqual(
            self.next_command(out),
            f'python3 nsuite_kms_signer.py onboard --user {USER} --key-arn {KEY_ARN} --secret-file {secret[1]}',
        )

    def test_profileとpathと期限も引き継ぐ(self) -> None:
        secret = secret_file_args(self)
        aws = FakeAws(onboard_responses())
        _, out = self.run_main(aws, [
            '--profile', 'admin', 'onboard', '--user', USER, '--key-arn', KEY_ARN, '--path', '/sales/',
            '--registration-hours', '168', *secret, '--dry-run',
        ])
        self.assertEqual(
            self.next_command(out),
            f'python3 nsuite_kms_signer.py --profile admin onboard --user {USER} --key-arn {KEY_ARN} --path /sales/ '
            f'--registration-hours 168 --secret-file {secret[1]}',
        )

    def test_secret_fileが無ければ書き出し先を補って出す(self) -> None:
        aws = FakeAws(onboard_responses())
        code, out = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', KEY_ARN, '--dry-run'])
        self.assertEqual(code, 1)
        self.assertIn(f'--secret-file ~/nsuite-{USER}-access-key.txt', self.next_command(out))

    def test_空白を含む値はそのまま貼れるように引用する(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        secret = os.path.join(folder.name, 'my keys', 'access-key.txt')
        os.makedirs(os.path.dirname(secret))
        aws = FakeAws(onboard_responses())
        _, out = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', KEY_ARN, '--secret-file', secret, '--dry-run'])
        self.assertIn(f"--secret-file '{secret}'", self.next_command(out))

    def test_onboardの本実行の後に登録後のcheckのコマンドを出す(self) -> None:
        aws = FakeAws({**onboard_responses(), **key_lookup()})
        _, out = self.run_main(aws, ['onboard', '--user', USER, '--key-address', ADDRESS, *secret_file_args(self), '--yes'])
        self.assertEqual(self.next_command(out), f'python3 nsuite_kms_signer.py check --user {USER} --key-arn {KEY_ARN}')
        self.assertIn('MFA を登録したら', out)

    def test_変えるものが無ければ本実行のコマンドは出さない(self) -> None:
        existing = {
            'NsuiteKmsSign': tool.build_kms_policy([KEY_ARN]),
            'NsuiteMfaRegistration': tool.build_registration_policy(USER_ARN, '2026-10-27T07:00:00Z'),
        }
        aws = FakeAws(onboard_responses({
            ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
            ('iam', 'get-user-policy'): lambda p: {'PolicyDocument': existing[p['PolicyName']]},
            ('iam', 'list-access-keys'): {'AccessKeyMetadata': [{'AccessKeyId': 'AKIAX', 'Status': 'Active'}]},
        }))
        _, out = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', KEY_ARN, '--dry-run'])
        self.assertNotIn(self.MARK, out)

    def test_Terraform管理で止めたら本実行のコマンドは出さない(self) -> None:
        other = f'arn:aws:kms:ap-northeast-1:{ACCOUNT}:key/0000aaaa-12ab-34cd-56ef-1234567890ab'
        aws = FakeAws(onboard_responses({
            ('iam', 'get-user'): tagged_user(),
            ('iam', 'get-user-policy'): inline_policies({'NsuiteKmsSign': tool.build_kms_policy([KEY_ARN])}),
        }))
        _, out = self.run_main(aws, ['onboard', '--user', USER, '--key-arn', other, *secret_file_args(self), '--dry-run'])
        self.assertNotIn(self.MARK, out)

    def test_require_mfaのdry_runの後に本実行のコマンドを出す(self) -> None:
        aws = FakeAws({**require_responses(), **key_lookup()})
        _, out = self.run_main(aws, ['--profile', 'admin', 'require-mfa', '--user', USER, '--key-address', ADDRESS, '--dry-run'])
        self.assertEqual(
            self.next_command(out),
            f'python3 nsuite_kms_signer.py --profile admin require-mfa --user {USER} --key-arn {KEY_ARN}',
        )

    def test_allow_mfa_registrationのdry_runの後に本実行のコマンドを出す(self) -> None:
        aws = FakeAws({
            ('sts', 'get-caller-identity'): {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/admin'},
            ('iam', 'get-user'): {'User': {'UserName': USER, 'Arn': USER_ARN, 'Path': '/'}},
            ('iam', 'list-mfa-devices'): {'MFADevices': []},
        })
        _, out = self.run_main(aws, ['allow-mfa-registration', '--user', USER, '--hours', '168', '--dry-run'])
        self.assertEqual(
            self.next_command(out), f'python3 nsuite_kms_signer.py allow-mfa-registration --user {USER} --hours 168',
        )

    def test_既に表示している案内のコマンドにもprofileを付ける(self) -> None:
        aws = FakeAws(require_responses({('iam', 'list-mfa-devices'): {'MFADevices': []}}))
        _, out = self.run_main(aws, ['--profile', 'admin', 'require-mfa', '--user', USER, '--key-arn', KEY_ARN, '--dry-run'])
        self.assertIn(f'python3 nsuite_kms_signer.py --profile admin allow-mfa-registration --user {USER} --hours 1', out)


class LocalConnectionTest(unittest.TestCase):
    """手元の PC・AI のエージェントから使うための共通オプション（--profile・--region・--account-id）。"""

    MARK = NextCommandTest.MARK

    def run_main(self, aws: FakeAws, argv: List[str]) -> Tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = tool.main(argv, aws=aws, now=lambda: NOW, confirm=lambda _: True)
        return code, out.getvalue(), err.getvalue()

    def check_aws(self) -> FakeAws:
        return FakeAws({**check_responses('implicitDeny', 'allowed'), **key_lookup()})

    def test_接続先がaccount_idと違えば何も呼ばずに止める(self) -> None:
        aws = self.check_aws()
        code, _, err = self.run_main(aws, ['--account-id', '210987654321', 'check', '--user', USER, '--key-arn', KEY_ARN])
        self.assertEqual(code, tool.EXIT_ERROR)
        self.assertEqual(aws.operations(), ['sts get-caller-identity'])
        self.assertIn('210987654321', err)
        self.assertIn(ACCOUNT, err)

    def test_account_idが一致すれば続ける(self) -> None:
        aws = self.check_aws()
        code, _, _ = self.run_main(aws, ['--account-id', ACCOUNT, 'check', '--user', USER, '--key-arn', KEY_ARN])
        self.assertEqual(code, tool.EXIT_OK)
        self.assertIn('iam simulate-principal-policy', aws.operations())

    def test_account_idが12桁でなければ引数の誤り(self) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            tool.main(['--account-id', '1234', 'check', '--user', USER, '--key-arn', KEY_ARN], aws=self.check_aws())
        self.assertEqual(ctx.exception.code, 2)

    def test_regionのリージョンで鍵を探す(self) -> None:
        aws = self.check_aws()
        self.run_main(aws, ['--region', 'us-west-2', 'check', '--user', USER, '--key-address', ADDRESS])
        lookups = [r for s, o, _, r in aws.calls if (s, o) == ('kms', 'list-aliases')]
        self.assertEqual(lookups, ['us-west-2'])

    def test_regionが無ければ今までどおりaws_CLIの既定に任せる(self) -> None:
        aws = self.check_aws()
        self.run_main(aws, ['check', '--user', USER, '--key-address', ADDRESS])
        lookups = [r for s, o, _, r in aws.calls if (s, o) == ('kms', 'list-aliases')]
        self.assertEqual(lookups, [None])

    def test_鍵のARNのリージョンはregionより優先する(self) -> None:
        aws = self.check_aws()
        self.run_main(aws, ['--region', 'us-west-2', 'check', '--user', USER, '--key-arn', KEY_ARN])
        regions = {r for s, o, _, r in aws.calls if (s, o) in {('kms', 'get-key-policy'), ('kms', 'list-grants')}}
        self.assertEqual(regions, {tool.parse_key_arn(KEY_ARN)[0]})

    def test_共通のオプションはサブコマンドの後ろにも書ける(self) -> None:
        aws = self.check_aws()
        code, _, _ = self.run_main(aws, [
            'check', '--user', USER, '--key-address', ADDRESS,
            '--profile', 'admin', '--region', 'us-west-2', '--account-id', ACCOUNT,
        ])
        self.assertEqual(code, tool.EXIT_OK)
        self.assertEqual(aws.operations()[0], 'sts get-caller-identity')
        lookups = [r for s, o, _, r in aws.calls if (s, o) == ('kms', 'list-aliases')]
        self.assertEqual(lookups, ['us-west-2'])

    def test_次に貼るコマンドにregionとaccount_idも引き継ぐ(self) -> None:
        secret = secret_file_args(self)
        aws = FakeAws(onboard_responses())
        _, out, _ = self.run_main(aws, [
            'onboard', '--user', USER, '--key-arn', KEY_ARN, *secret, '--dry-run',
            '--profile', 'admin', '--region', 'us-west-2', '--account-id', ACCOUNT,
        ])
        command = out[out.index(self.MARK):].splitlines()[1].strip()
        self.assertEqual(
            command,
            f'python3 nsuite_kms_signer.py --profile admin --region us-west-2 --account-id {ACCOUNT} '
            f'onboard --user {USER} --key-arn {KEY_ARN} --secret-file {secret[1]}',
        )

    def test_対話できないときの中止の案内は標準エラーに出す(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(tool.sys, 'stdin') as stdin, redirect_stdout(out), redirect_stderr(err):
            stdin.isatty.return_value = False
            self.assertFalse(tool.default_confirm('よろしいですか'))
        self.assertEqual(out.getvalue(), '')
        self.assertIn('--yes', err.getvalue())


class HelpTest(unittest.TestCase):
    """--help だけで使えるようにする（顧客は1ファイルだけを置くので、AI のエージェントもコードでなくヘルプを読む）。"""

    def help_of(self, *argv: str) -> str:
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            tool.main([*argv, '--help'])
        self.assertEqual(ctx.exception.code, 0)
        return out.getvalue()

    def test_全体のヘルプに終了コードと手元のPCでの使い方を書く(self) -> None:
        out = self.help_of()
        for expected in [
            '0 = 問題なし', '1 = 注意あり', '2 = 引数の誤り',
            '--profile <プロファイル名> --account-id <12桁> --region ap-northeast-1 check',
        ]:
            self.assertIn(expected, out)

    def test_AIのエージェントに流させるときの注意を書く(self) -> None:
        out = self.help_of()
        for expected in ['AI', '--dry-run', '--yes', 'onboard', '人が流す']:
            self.assertIn(expected, out)

    def test_サブコマンドのヘルプに説明と例と終了コードを書く(self) -> None:
        for command in ['check', 'onboard', 'allow-mfa-registration', 'require-mfa']:
            with self.subTest(command=command):
                out = self.help_of(command)
                self.assertIn(f'python3 nsuite_kms_signer.py {command} ', out)
                self.assertIn('終了コード', out)

    def test_checkは読み取り専用と書く(self) -> None:
        self.assertIn('読み取り専用', self.help_of('check'))

    def test_変更を伴うコマンドはdry_runから始める例を書く(self) -> None:
        for command in ['onboard', 'allow-mfa-registration', 'require-mfa']:
            with self.subTest(command=command):
                out = self.help_of(command)
                self.assertLess(out.index('--dry-run'), out.index('--yes') if '--yes' in out else len(out))
                self.assertIn('まず --dry-run', out)

    def test_onboardはシークレットのファイルを画面に出さないと書く(self) -> None:
        out = self.help_of('onboard')
        self.assertIn('cat', out)
        self.assertIn('AI', out)

    def test_require_mfaは全環境でMFAを設定してから流すと書く(self) -> None:
        out = self.help_of('require-mfa')
        self.assertIn('すべての PC・ブラウザ', out)

    def test_ヘルプの改行を崩さない(self) -> None:
        # 例のコマンドが折り返されると、そのまま貼って実行できない
        out = self.help_of('onboard')
        self.assertIn('python3 nsuite_kms_signer.py onboard --user <ユーザー名> --key-address <鍵のアドレス 0x…>', out)


class AwsCliMissingTest(unittest.TestCase):
    def test_awsコマンドが無ければAwsErrorにする(self) -> None:
        def runner(args: List[str], **_: Any) -> Any:
            raise FileNotFoundError('aws')

        with self.assertRaises(tool.AwsError) as ctx:
            tool.AwsCli(runner=runner).call('sts', 'get-caller-identity')
        self.assertEqual(ctx.exception.code, 'AwsCliNotFound')


if __name__ == '__main__':
    unittest.main()
