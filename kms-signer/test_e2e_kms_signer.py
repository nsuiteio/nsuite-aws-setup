"""e2e_kms_signer.py の後片付けと補助関数を、AWS に接続せずに確かめる。

後片付けは検証用アカウントの資源を消すため、「渡された既存の鍵や、他の実行の資源を消さない」ことと
「途中で失敗しても残りを片付ける」ことを、アカウントの状態を真似る FakeAccount で確かめる。
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional, Tuple

import e2e_kms_signer as e2e
import nsuite_kms_signer as tool

ACCOUNT = '123456789012'
REGION = 'ap-northeast-1'
RUN = '20261211000000'
OTHER_RUN = '20261210000000'


def key_arn(key_id: str) -> str:
    return f'arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}'


def user_arn(name: str) -> str:
    return f'arn:aws:iam::{ACCOUNT}:user{e2e.IAM_PATH}{name}'


class FakeAccount:
    """後片付けが使う IAM / KMS の操作だけを、状態を持って真似る。"""

    profile = 'e2e'
    region = REGION

    def __init__(self) -> None:
        self.users: Dict[str, Dict[str, Any]] = {}
        self.devices: Dict[str, Optional[str]] = {}
        self.aliases: Dict[str, str] = {}
        self.keys: Dict[str, Dict[str, Any]] = {}
        self.failing: Dict[str, tool.AwsError] = {}
        self.calls: List[Tuple[str, Dict[str, Any]]] = []

    # ---- 準備
    def add_key(self, key_id: str, created_by: Optional[str] = None, state: str = 'Enabled',
                statements: Optional[Any] = None) -> None:
        self.keys[key_id] = {
            'state': state,
            'tags': {e2e.CREATED_TAG: created_by} if created_by else {},
            'policy': json.dumps({'Version': '2012-10-17', 'Statement': statements if statements is not None else [
                {'Sid': 'Root', 'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{ACCOUNT}:root'},
                 'Action': 'kms:*', 'Resource': '*'},
            ]}),
            'grants': [],
        }

    def add_user(self, name: str, path: str = e2e.IAM_PATH, mfa: bool = False) -> None:
        serial = f'arn:aws:iam::{ACCOUNT}:mfa{path}{name}'
        self.users[name] = {'Path': path, 'policies': {'E2EPolicy'}, 'keys': [f'AKIA{name}'],
                            'mfa': [serial] if mfa else []}
        if mfa:
            self.devices[serial] = name

    def fail(self, operation: str, code: str = 'AccessDeniedException') -> None:
        self.failing[operation] = tool.AwsError(code, f'{operation} に失敗')

    def operations(self) -> List[str]:
        return [operation for operation, _ in self.calls]

    def params_of(self, operation: str) -> List[Dict[str, Any]]:
        return [params for op, params in self.calls if op == operation]

    # ---- 呼び出し
    def call(self, service: str, operation: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        params = params or {}
        self.calls.append((operation, params))
        if operation in self.failing:
            raise self.failing[operation]
        return getattr(self, operation.replace('-', '_'))(params)

    def _key(self, params: Dict[str, Any]) -> Dict[str, Any]:
        key_id = params['KeyId'].rsplit('/', 1)[-1]
        if key_id not in self.keys:
            raise tool.AwsError('NotFoundException', key_id)
        return self.keys[key_id]

    def list_aliases(self, _: Dict[str, Any]) -> Dict[str, Any]:
        return {'Aliases': [{'AliasName': name, 'TargetKeyId': target} for name, target in self.aliases.items()]}

    def describe_key(self, params: Dict[str, Any]) -> Dict[str, Any]:
        key_id = params['KeyId'].rsplit('/', 1)[-1]
        key = self._key(params)
        return {'KeyMetadata': {'KeyId': key_id, 'Arn': key_arn(key_id), 'KeyState': key['state']}}

    def list_grants(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {'Grants': list(self._key(params)['grants'])}

    def revoke_grant(self, params: Dict[str, Any]) -> Dict[str, Any]:
        key = self._key(params)
        key['grants'] = [g for g in key['grants'] if g['GrantId'] != params['GrantId']]
        return {}

    def get_key_policy(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {'Policy': self._key(params)['policy']}

    def put_key_policy(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._key(params)['policy'] = params['Policy']
        return {}

    def list_resource_tags(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {'Tags': [{'TagKey': k, 'TagValue': v} for k, v in self._key(params)['tags'].items()]}

    def schedule_key_deletion(self, params: Dict[str, Any]) -> Dict[str, Any]:
        key = self._key(params)
        if key['state'] == 'PendingDeletion':
            raise tool.AwsError('KMSInvalidStateException', 'pending deletion')
        key['state'] = 'PendingDeletion'
        return {}

    def delete_alias(self, params: Dict[str, Any]) -> Dict[str, Any]:
        del self.aliases[params['AliasName']]
        return {}

    def list_users(self, params: Dict[str, Any]) -> Dict[str, Any]:
        prefix = params.get('PathPrefix', '/')
        return {'Users': [{'UserName': n, 'Path': u['Path']} for n, u in self.users.items() if u['Path'].startswith(prefix)]}

    def list_mfa_devices(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {'MFADevices': [{'SerialNumber': s} for s in self.users[params['UserName']]['mfa']]}

    def deactivate_mfa_device(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self.users[params['UserName']]['mfa'].remove(params['SerialNumber'])
        self.devices[params['SerialNumber']] = None
        return {}

    def list_user_policies(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {'PolicyNames': sorted(self.users[params['UserName']]['policies'])}

    def delete_user_policy(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self.users[params['UserName']]['policies'].discard(params['PolicyName'])
        return {}

    def list_access_keys(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {'AccessKeyMetadata': [{'AccessKeyId': k} for k in self.users[params['UserName']]['keys']]}

    def delete_access_key(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self.users[params['UserName']]['keys'].remove(params['AccessKeyId'])
        return {}

    def delete_user(self, params: Dict[str, Any]) -> Dict[str, Any]:
        del self.users[params['UserName']]
        return {}

    def list_virtual_mfa_devices(self, params: Dict[str, Any]) -> Dict[str, Any]:
        assert params.get('AssignmentStatus') == 'Unassigned'
        return {'VirtualMFADevices': [{'SerialNumber': s} for s, user in self.devices.items() if user is None]}

    def delete_virtual_mfa_device(self, params: Dict[str, Any]) -> Dict[str, Any]:
        del self.devices[params['SerialNumber']]
        return {}


def run_cleanup(account: FakeAccount, run_id: Optional[str], existing_key: Optional[str] = None) -> Tuple[List[str], str]:
    out = io.StringIO()
    with redirect_stdout(out):
        failures = e2e.cleanup(account, run_id, existing_key)  # type: ignore[arg-type]
    return failures, out.getvalue()


def statements_of(account: FakeAccount, key_id: str) -> List[Dict[str, Any]]:
    return tool._as_list(json.loads(account.keys[key_id]['policy'])['Statement'])


class CleanupKeyTest(unittest.TestCase):
    def test_このスクリプトが作った鍵は削除を予約し別名も外す(self) -> None:
        account = FakeAccount()
        account.add_key('k1', created_by=RUN)
        account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'k1'
        failures, _ = run_cleanup(account, RUN)
        self.assertEqual(failures, [])
        self.assertEqual(account.keys['k1']['state'], 'PendingDeletion')
        self.assertEqual(account.aliases, {})

    def test_渡された鍵は作成タグがあっても削除を予約しない(self) -> None:
        # 1回目を --keep で残した鍵を、2回目に --key-arn で渡した場合
        account = FakeAccount()
        account.add_key('k1', created_by=OTHER_RUN)
        account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'k1'
        failures, _ = run_cleanup(account, RUN, key_arn('k1'))
        self.assertEqual(failures, [])
        self.assertNotIn('schedule-key-deletion', account.operations())
        self.assertEqual(account.keys['k1']['state'], 'Enabled')
        self.assertEqual(account.aliases, {})

    def test_渡された鍵は自分の実行の作成タグがあっても削除を予約しない(self) -> None:
        account = FakeAccount()
        account.add_key('k1', created_by=RUN)
        account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'k1'
        failures, _ = run_cleanup(account, None, key_arn('k1'))
        self.assertEqual(failures, [])
        self.assertEqual(account.keys['k1']['state'], 'Enabled')

    def test_別の実行が作った鍵は渡されていなくても削除を予約しない(self) -> None:
        # 別の実行が作った鍵を、この実行が既存の鍵として使い、--key-arn なしで --cleanup した場合
        account = FakeAccount()
        account.add_key('k1', created_by=OTHER_RUN)
        account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'k1'
        failures, _ = run_cleanup(account, RUN)
        self.assertEqual(failures, [])
        self.assertEqual(account.keys['k1']['state'], 'Enabled')
        self.assertEqual(account.aliases, {})

    def test_タグの無い既存の鍵は削除を予約しない(self) -> None:
        account = FakeAccount()
        account.add_key('existing')
        account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'existing'
        failures, _ = run_cleanup(account, None)
        self.assertEqual(failures, [])
        self.assertEqual(account.keys['existing']['state'], 'Enabled')

    def test_削除予約済みの鍵は予約し直さず別名だけ外す(self) -> None:
        # 前回の後片付けが削除予約の直後で止まった場合
        account = FakeAccount()
        account.add_key('k1', created_by=RUN, state='PendingDeletion')
        account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'k1'
        failures, _ = run_cleanup(account, None)
        self.assertEqual(failures, [])
        self.assertNotIn('schedule-key-deletion', account.operations())
        self.assertNotIn('put-key-policy', account.operations())
        self.assertEqual(account.aliases, {})

    def test_削除予約に失敗したら別名を残して後から探せるようにする(self) -> None:
        account = FakeAccount()
        account.add_key('k1', created_by=RUN)
        account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'k1'
        account.fail('schedule-key-deletion')
        failures, _ = run_cleanup(account, RUN)
        self.assertEqual(len(failures), 1)
        self.assertIn(f'alias/{e2e.PREFIX}-{RUN}', account.aliases)

    def test_対象外の別名と鍵には触れない(self) -> None:
        account = FakeAccount()
        account.add_key('prod', created_by=OTHER_RUN)
        account.aliases['alias/production-signer'] = 'prod'
        account.aliases[f'alias/{e2e.PREFIX}-{OTHER_RUN}'] = 'prod'
        failures, _ = run_cleanup(account, RUN)
        self.assertEqual(failures, [])
        self.assertEqual(account.keys['prod']['state'], 'Enabled')
        self.assertEqual(set(account.aliases), {'alias/production-signer', f'alias/{e2e.PREFIX}-{OTHER_RUN}'})
        self.assertEqual(account.params_of('list-grants'), [])


class CleanupExistingKeyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.account = FakeAccount()
        self.account.add_key('existing')
        policy = json.loads(self.account.keys['existing']['policy'])
        policy['Statement'].append({'Sid': f'{e2e.DIRECT_USER_SID}{RUN}', 'Effect': 'Allow',
                                    'Principal': {'AWS': user_arn(f'{e2e.PREFIX}-{RUN}-d')},
                                    'Action': 'kms:Sign', 'Resource': '*'})
        policy['Statement'].append({'Sid': f'{e2e.DIRECT_USER_SID}{OTHER_RUN}', 'Effect': 'Allow',
                                    'Principal': {'AWS': user_arn(f'{e2e.PREFIX}-{OTHER_RUN}-d')},
                                    'Action': 'kms:Sign', 'Resource': '*'})
        self.account.keys['existing']['policy'] = json.dumps(policy)
        self.account.keys['existing']['grants'] = [
            {'GrantId': 'g-run', 'GranteePrincipal': user_arn(f'{e2e.PREFIX}-{RUN}-e')},
            # ユーザーを消した後は、宛先が ARN でなく一意の ID で返ることがある。名前で見つける
            {'GrantId': 'g-orphan', 'GranteePrincipal': 'AIDAEXAMPLE', 'Name': f'{e2e.PREFIX}-{RUN}-e'},
            {'GrantId': 'g-other-run', 'GranteePrincipal': user_arn(f'{e2e.PREFIX}-{OTHER_RUN}-e')},
            {'GrantId': 'g-app', 'GranteePrincipal': f'arn:aws:iam::{ACCOUNT}:role/app'},
        ]
        self.account.aliases[f'alias/{e2e.PREFIX}-{RUN}'] = 'existing'
        self.account.add_user(f'{e2e.PREFIX}-{RUN}-e')

    def remaining_grants(self) -> List[str]:
        return [g['GrantId'] for g in self.account.keys['existing']['grants']]

    def remaining_sids(self) -> List[str]:
        return [s.get('Sid') for s in statements_of(self.account, 'existing')]

    def test_key_arn_なしでも別名の指す鍵からテスト用のグラントと文を外す(self) -> None:
        failures, _ = run_cleanup(self.account, RUN)
        self.assertEqual(failures, [])
        self.assertEqual(self.remaining_grants(), ['g-other-run', 'g-app'])
        self.assertEqual(self.remaining_sids(), ['Root', f'{e2e.DIRECT_USER_SID}{OTHER_RUN}'])
        self.assertEqual(self.account.keys['existing']['state'], 'Enabled')

    def test_グラントはユーザーを消す前に外す(self) -> None:
        run_cleanup(self.account, RUN)
        operations = self.account.operations()
        self.assertLess(operations.index('revoke-grant'), operations.index('delete-user'))

    def test_run_id_を指定しなければすべての実行の分を外す(self) -> None:
        failures, _ = run_cleanup(self.account, None)
        self.assertEqual(failures, [])
        self.assertEqual(self.remaining_grants(), ['g-app'])
        self.assertEqual(self.remaining_sids(), ['Root'])

    def test_別名が無くても渡された鍵は片付ける(self) -> None:
        self.account.aliases.clear()
        failures, _ = run_cleanup(self.account, RUN, key_arn('existing'))
        self.assertEqual(failures, [])
        self.assertEqual(self.remaining_grants(), ['g-other-run', 'g-app'])

    def test_キーポリシーの文が配列でなくても扱える(self) -> None:
        self.account.keys['existing']['policy'] = json.dumps({'Version': '2012-10-17', 'Statement': {
            'Sid': f'{e2e.DIRECT_USER_SID}{RUN}', 'Effect': 'Allow', 'Principal': {'AWS': '*'},
            'Action': 'kms:Sign', 'Resource': '*'}})
        failures, _ = run_cleanup(self.account, RUN)
        self.assertEqual(failures, [])
        self.assertEqual(self.remaining_sids(), [])

    def test_鍵の片付けに失敗してもユーザーと別名は消し失敗を返す(self) -> None:
        self.account.fail('list-grants')
        failures, out = run_cleanup(self.account, RUN)
        self.assertEqual(self.account.users, {})
        self.assertEqual(self.account.aliases, {})
        self.assertEqual(len(failures), 1)
        self.assertIn('list-grants', failures[0])
        self.assertIn('✗', out)


class CleanupUserTest(unittest.TestCase):
    def test_run_id_のユーザーと未割り当ての仮想_MFA_だけを消す(self) -> None:
        account = FakeAccount()
        account.add_user(f'{e2e.PREFIX}-{RUN}-a', mfa=True)
        account.add_user(f'{e2e.PREFIX}-{RUN}-b')
        account.add_user(f'{e2e.PREFIX}-{OTHER_RUN}-a', mfa=True)
        account.add_user(f'{e2e.PREFIX}-{RUN}-x', path='/other/')
        account.devices[f'arn:aws:iam::{ACCOUNT}:mfa/someone'] = None
        failures, _ = run_cleanup(account, RUN)
        self.assertEqual(failures, [])
        self.assertEqual(set(account.users), {f'{e2e.PREFIX}-{OTHER_RUN}-a', f'{e2e.PREFIX}-{RUN}-x'})
        self.assertEqual(set(account.devices), {
            f'arn:aws:iam::{ACCOUNT}:mfa{e2e.IAM_PATH}{e2e.PREFIX}-{OTHER_RUN}-a',
            f'arn:aws:iam::{ACCOUNT}:mfa/someone',
        })

    def test_1人の削除に失敗しても他のユーザーは消す(self) -> None:
        account = FakeAccount()
        account.add_user(f'{e2e.PREFIX}-{RUN}-a')
        account.add_user(f'{e2e.PREFIX}-{RUN}-b')
        original = account.delete_user

        def flaky(params: Dict[str, Any]) -> Dict[str, Any]:
            if params['UserName'].endswith('-a'):
                raise tool.AwsError('ThrottlingException', 'slow down')
            return original(params)

        account.delete_user = flaky  # type: ignore[method-assign]
        failures, _ = run_cleanup(account, RUN)
        self.assertEqual(set(account.users), {f'{e2e.PREFIX}-{RUN}-a'})
        self.assertEqual(len(failures), 1)


class RestoreKeyPolicyTest(unittest.TestCase):
    SID = f'{e2e.DIRECT_USER_SID}{RUN}'

    def setUp(self) -> None:
        self.account = FakeAccount()
        self.account.add_key('k1')
        # 取得したときの書式（改行やキーの順）のまま戻せることを確かめるため、json.dumps と違う形にする
        self.original = '{\n  "Version": "2012-10-17",\n  "Statement": [{"Sid": "Root", "Effect": "Allow", ' \
                        '"Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "kms:*", "Resource": "*"}]\n}'
        added = json.loads(self.original)
        added['Statement'].append({'Sid': self.SID, 'Effect': 'Allow', 'Principal': {'AWS': '*'},
                                   'Action': 'kms:Sign', 'Resource': '*'})
        self.applied = json.dumps(added)
        self.account.keys['k1']['policy'] = self.applied

    def restore(self) -> str:
        with redirect_stdout(io.StringIO()):
            e2e.restore_key_policy(self.account, key_arn('k1'), self.original, self.applied, self.SID)  # type: ignore[arg-type]
        return self.account.keys['k1']['policy']

    def test_変わっていなければ取得したときの文字列のまま戻す(self) -> None:
        self.assertEqual(self.restore(), self.original)

    def test_テスト中に他で変わっていたら足した文だけ外す(self) -> None:
        changed = json.loads(self.applied)
        changed['Statement'].append({'Sid': 'AddedByOps', 'Effect': 'Allow', 'Principal': {'AWS': '*'},
                                     'Action': 'kms:DescribeKey', 'Resource': '*'})
        self.account.keys['k1']['policy'] = json.dumps(changed)
        restored = json.loads(self.restore())
        self.assertEqual([s['Sid'] for s in restored['Statement']], ['Root', 'AddedByOps'])


class HelperTest(unittest.TestCase):
    def test_run_tool_はエラー出力も受け取る(self) -> None:
        class Failing:
            def call(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
                raise tool.AwsError('AccessDenied', 'simulate-principal-policy は許可されていない')

        code, out = e2e.run_tool(['check', '--user', 'u', '--key-arn', key_arn('k1')], Failing())  # type: ignore[arg-type]
        self.assertEqual(code, tool.EXIT_ERROR)
        self.assertIn('simulate-principal-policy は許可されていない', out)

    def test_ユーザーの_ARN_は接続先のパーティションに合わせる(self) -> None:
        identity = {'Account': ACCOUNT, 'Arn': f'arn:aws-cn:iam::{ACCOUNT}:user/admin'}
        runner = e2e.E2E(FakeAccount(), identity, RUN)  # type: ignore[arg-type]
        self.assertEqual(runner.user_arn('u'), f'arn:aws-cn:iam::{ACCOUNT}:user{e2e.IAM_PATH}u')

    def test_wait_until_は条件が満たされるまで待つ(self) -> None:
        answers = iter([False, False, True])
        slept: List[float] = []
        self.assertTrue(e2e.wait_until(lambda: next(answers), timeout=60, sleep=slept.append))
        self.assertEqual(len(slept), 2)

    def test_wait_until_は時間切れで_False_を返す(self) -> None:
        self.assertFalse(e2e.wait_until(lambda: False, timeout=0, sleep=lambda _: None))

    def test_run_id_の形を確かめる(self) -> None:
        self.assertEqual(e2e.run_id_arg(RUN), RUN)
        for bad in ('2026', 'abc', f'{RUN}-a', ''):
            with self.assertRaises(Exception):
                e2e.run_id_arg(bad)


    def test_read_secret_file_はツールが書き出した形を読める(self) -> None:
        key = {'AccessKeyId': 'AKIAEXAMPLE0000000001', 'SecretAccessKey': 'abc/def+ghi: jk'}
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'access-key.txt')
            tool.write_secret_file(tool.reserve_secret_file(path), 'u', key)
            self.assertEqual(e2e.read_secret_file(path), key)

    def test_read_secret_file_は無いファイルや欠けた中身なら_None(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'access-key.txt')
            self.assertIsNone(e2e.read_secret_file(path))
            with open(path, 'w', encoding='utf-8') as target:
                target.write('アクセスキー ID: AKIA\n')
            self.assertIsNone(e2e.read_secret_file(path))


    def test_region_env_は抜けたら元に戻す(self) -> None:
        previous = os.environ.get('AWS_REGION')
        try:
            os.environ['AWS_REGION'] = 'us-east-1'
            with e2e.region_env('ap-northeast-1'):
                self.assertEqual(os.environ['AWS_REGION'], 'ap-northeast-1')
            self.assertEqual(os.environ['AWS_REGION'], 'us-east-1')
            os.environ.pop('AWS_REGION')
            with e2e.region_env('ap-northeast-1'):
                pass
            self.assertNotIn('AWS_REGION', os.environ)
        finally:
            if previous is None:
                os.environ.pop('AWS_REGION', None)
            else:
                os.environ['AWS_REGION'] = previous


if __name__ == '__main__':
    unittest.main()
