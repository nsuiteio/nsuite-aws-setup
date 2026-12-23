"""ツールが aws CLI に渡す引数の形を、本物の aws CLI で確かめる（AWS には接続しない）。

test_nsuite_kms_signer.py は aws CLI の応答を FakeAws に差し替えるため、送るパラメータ名や型が
本物の API と合っているかは確かめていない。ここでは、そのテストを全件流して FakeAws に届いた
呼び出しを集め、本物の aws CLI に渡す。aws CLI はネットワークに出る前にパラメータを検証するので、
接続できない宛先（--endpoint-url）に向けて呼び、
  - 検証で止まれば（Parameter validation failed / Invalid choice）引数の形が誤り
  - 接続エラーまで進めば引数の形は正しい
と判定する。値の意味（ポリシーの評価など）は確かめない。

aws CLI が無い環境では skip する。CI では KMS_SIGNER_REQUIRE_AWS_CLI=1 を付けて、skip ではなく失敗にする。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Dict, List, Optional, Tuple

import nsuite_kms_signer as tool
import test_nsuite_kms_signer as unit

# 何も待ち受けていないポート。接続はすぐに拒否される
UNREACHABLE_ENDPOINT = 'http://127.0.0.1:9'
VALIDATION_ERRORS = ('Parameter validation failed', 'Invalid choice', 'Unknown options')
CONNECTION_ERRORS = ('Could not connect to the endpoint URL', 'Connection was closed', 'Connect timeout')

Call = Tuple[str, str, Dict[str, Any]]


def _shape(value: Any) -> Any:
    """値を型だけにした形。形が同じ呼び出しは1回だけ aws CLI に通す。"""
    if isinstance(value, dict):
        return {k: _shape(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        shapes = {json.dumps(_shape(v), sort_keys=True) for v in value}
        return sorted(shapes)
    return type(value).__name__


def collect_calls() -> List[Call]:
    """ユニットテストを全件流し、FakeAws に届いた呼び出しを形ごとに1つずつ集める。"""
    seen: Dict[str, Call] = {}
    original = unit.FakeAws.call

    def recording(self: unit.FakeAws, service: str, operation: str,
                  params: Optional[Dict[str, Any]] = None, region: Optional[str] = None) -> Dict[str, Any]:
        signature = json.dumps([service, operation, _shape(params or {})], sort_keys=True)
        seen.setdefault(signature, (service, operation, dict(params or {})))
        return original(self, service, operation, params, region)

    unit.FakeAws.call = recording  # type: ignore[method-assign]
    try:
        # 結果は使わない（ユニットテストの成否は test_nsuite_kms_signer.py 自身が報告する）。
        # ツールが表示するメッセージは捨てる
        suite = unittest.defaultTestLoader.loadTestsFromModule(unit)
        with open(os.devnull, 'w') as sink, redirect_stdout(sink), redirect_stderr(sink):
            suite.run(unittest.TestResult())
    finally:
        unit.FakeAws.call = original  # type: ignore[method-assign]
    return list(seen.values())


def offline_env() -> Dict[str, str]:
    """手元の認証情報やプロファイルを使わず、再試行もしない環境変数。"""
    env = {k: v for k, v in os.environ.items() if not k.startswith('AWS_')}
    env.update({
        'AWS_ACCESS_KEY_ID': 'AKIAOFFLINECONTRACT00',
        'AWS_SECRET_ACCESS_KEY': 'offline-contract-test',
        'AWS_CONFIG_FILE': os.devnull,
        'AWS_SHARED_CREDENTIALS_FILE': os.devnull,
        'AWS_EC2_METADATA_DISABLED': 'true',
        'AWS_MAX_ATTEMPTS': '1',
        'AWS_RETRY_MODE': 'standard',
        'AWS_PAGER': '',
    })
    return env


def offline_runner(args: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
    """AwsCli が組み立てた引数に、接続できない宛先とリージョンを足して実行する。"""
    extra = ['--endpoint-url', UNREACHABLE_ENDPOINT, '--cli-connect-timeout', '2']
    if '--region' not in args:
        extra += ['--region', 'us-east-1']
    return subprocess.run(args + extra, env=offline_env(), timeout=60, **kwargs)


class AwsCliContractTest(unittest.TestCase):
    calls: List[Call] = []

    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which('aws') is None:
            if os.environ.get('KMS_SIGNER_REQUIRE_AWS_CLI') == '1':
                raise AssertionError('KMS_SIGNER_REQUIRE_AWS_CLI=1 なのに aws コマンドが無い')
            raise unittest.SkipTest('aws コマンドが無いので skip（CI では KMS_SIGNER_REQUIRE_AWS_CLI=1 で失敗にする）')
        cls.calls = collect_calls()

    def test_ツールが使う操作をすべて集めている(self) -> None:
        # 新しい操作を足したら、ユニットテストでも呼ばれるようにする（ここに出ない操作は形を確かめられない）
        operations = {f'{s} {o}' for s, o, _ in self.calls}
        self.assertEqual(operations, {
            'sts get-caller-identity',
            'iam get-user', 'iam create-user',
            'iam get-user-policy', 'iam put-user-policy', 'iam delete-user-policy',
            'iam list-mfa-devices', 'iam list-access-keys', 'iam create-access-key',
            'iam simulate-principal-policy',
            'kms describe-key', 'kms get-key-policy', 'kms list-grants', 'kms list-aliases', 'kms list-resource-tags',
        })

    def test_aws_CLIのパラメータ検証を通る(self) -> None:
        cli = tool.AwsCli(runner=offline_runner)
        for service, operation, params in self.calls:
            with self.subTest(f'{service} {operation}', params=params):
                with self.assertRaises(tool.AwsError) as ctx:
                    cli.call(service, operation, params)
                message = ctx.exception.message
                self.assertFalse(any(e in message for e in VALIDATION_ERRORS), message)
                # 検証を通って接続まで進んだこと（別の理由で止まっていないこと）も確かめる
                self.assertTrue(any(e in message for e in CONNECTION_ERRORS), message)


if __name__ == '__main__':
    unittest.main()
