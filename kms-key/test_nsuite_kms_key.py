"""nsuite_kms_key.py のテスト。AWS には接続せず、aws CLI の呼び出しを FakeAws に差し替える。

実行: python3 -m unittest discover -s kms-key
"""

from __future__ import annotations

import base64
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from unittest import mock

import nsuite_kms_key as tool

ACCOUNT = '123456789012'
REGION = 'ap-northeast-1'
KEY_ID = '1234abcd-12ab-34cd-56ef-1234567890ab'
KEY_ARN = f'arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}'
OTHER_KEY_ID = '9999abcd-12ab-34cd-56ef-1234567890ab'

# 期待値は別の実装（noble-curves・noble-hashes）で求めた
PUBKEY_1 = bytes.fromhex(
    '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
    '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'
)
ADDRESS_1 = '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf'
PUBKEY_2 = bytes.fromhex(
    'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
    '1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a'
)
ADDRESS_2 = '0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF'
PUBKEY_DEADBEEF = bytes.fromhex(
    '76d2fdf1302d1fa9556f4df94ec84cefba6d482e54f47c6c2a238c1baa560f0e'
    'b754ac7e7a3e09c44184cb451a4f5fb557f32053eb015dffebb655b5cfd54d8a'
)
ADDRESS_DEADBEEF = '0xe8a78b476AE1403b7fD39b662545AE608Aced7c7'

SECP256K1_SPKI_PREFIX = bytes.fromhex('3056301006072a8648ce3d020106052b8104000a034200')
P256_SPKI_PREFIX = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200')

MUTATING = {'kms create-key', 'kms create-alias', 'kms tag-resource'}

Response = Union[Dict[str, Any], tool.AwsError, Callable[[Dict[str, Any]], Dict[str, Any]], List[Any]]


def der(point: bytes, prefix: bytes = SECP256K1_SPKI_PREFIX, marker: int = 0x04) -> bytes:
    return prefix + bytes([marker]) + point


def public_key_response(point: bytes = PUBKEY_1, key_arn: str = KEY_ARN) -> Dict[str, Any]:
    return {'KeyId': key_arn, 'PublicKey': base64.b64encode(der(point)).decode()}


def alias(name: str, key_id: Optional[str] = KEY_ID, region: str = REGION) -> Dict[str, Any]:
    entry: Dict[str, Any] = {'AliasName': name, 'AliasArn': f'arn:aws:kms:{region}:{ACCOUNT}:{name}'}
    if key_id:
        entry['TargetKeyId'] = key_id
    return entry


def key_metadata(**overrides: Any) -> Dict[str, Any]:
    metadata = {
        'KeyId': KEY_ID,
        'Arn': KEY_ARN,
        'KeySpec': 'ECC_SECG_P256K1',
        'KeyUsage': 'SIGN_VERIFY',
        'KeyState': 'Enabled',
        'Origin': 'AWS_KMS',
        'MultiRegion': False,
    }
    metadata.update(overrides)
    return {'KeyMetadata': metadata}


def access_denied() -> tool.AwsError:
    return tool.AwsError('AccessDeniedException', 'not authorized')


class FakeAws:
    """(service, operation) ごとに応答を返し、呼び出しを記録する。応答をリストにすると、呼ぶたびに先頭から使う。"""

    def __init__(self, responses: Dict[Tuple[str, str], Response], configured_region: Optional[str] = None) -> None:
        self.responses = dict(responses)
        self.region_in_config = configured_region
        self.calls: List[Tuple[str, str, Dict[str, Any], Optional[str]]] = []
        self.attempts: Dict[Tuple[str, str], Optional[int]] = {}

    def configured_region(self) -> Optional[str]:
        return self.region_in_config

    def call(
        self,
        service: str,
        operation: str,
        params: Optional[Dict[str, Any]] = None,
        region: Optional[str] = None,
        max_attempts: Optional[int] = None,
    ) -> Dict[str, Any]:
        params = params or {}
        self.calls.append((service, operation, params, region))
        self.attempts[(service, operation)] = max_attempts
        key = (service, operation)
        if key not in self.responses:
            raise AssertionError(f'想定外の AWS 呼び出し: {service} {operation}')
        response = self.responses[key]
        if isinstance(response, list):
            response = response.pop(0) if len(response) > 1 else response[0]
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

    def regions(self) -> List[Optional[str]]:
        return [r for _, _, _, r in self.calls]


def create_responses(**overrides: Response) -> Dict[Tuple[str, str], Response]:
    responses: Dict[Tuple[str, str], Response] = {
        ('sts', 'get-caller-identity'): {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/admin'},
        ('kms', 'create-key'): key_metadata(),
        ('kms', 'get-public-key'): public_key_response(),
        ('kms', 'create-alias'): {},
    }
    for name, value in overrides.items():
        service, operation = name.split('__')
        responses[(service, operation.replace('_', '-'))] = value
    return responses


class Result:
    def __init__(self, code: int, stdout: str, stderr: str, aws: FakeAws, sleeps: List[float]) -> None:
        self.code = code
        self.stdout = stdout
        self.stderr = stderr
        self.aws = aws
        self.sleeps = sleeps

    def json(self) -> Dict[str, Any]:
        return json.loads(self.stdout)


def run(
    argv: Sequence[str],
    aws: FakeAws,
    confirm: Optional[Callable[[str], bool]] = None,
    environ: Optional[Dict[str, str]] = None,
) -> Result:
    stdout, stderr = io.StringIO(), io.StringIO()
    sleeps: List[float] = []
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = tool.main(
            list(argv),
            aws=aws,
            confirm=confirm or (lambda message: True),
            sleep=sleeps.append,
            environ={'AWS_REGION': REGION} if environ is None else environ,
        )
    return Result(code, stdout.getvalue(), stderr.getvalue(), aws, sleeps)


# ---------------------------------------------------------------- 純粋関数


class Keccak256Test(unittest.TestCase):
    def test_既知の値と一致する(self) -> None:
        cases = {
            b'': 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
            b'abc': '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
        }
        for data, expected in cases.items():
            with self.subTest(data=data):
                self.assertEqual(tool.keccak256(data).hex(), expected)

    def test_ブロック境界の前後で既知の値と一致する(self) -> None:
        # rate は 136 バイト。パディングが次のブロックにはみ出す長さと、2ブロックちょうどを含める
        cases = {
            135: '34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446',
            136: 'a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e',
            137: 'd869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39',
            272: 'cf7fcd4f705ee749930d19ca84561a9bf62516bd90a471545fa2f49fdc7e63c8',
        }
        for length, expected in cases.items():
            with self.subTest(length=length):
                self.assertEqual(tool.keccak256(b'a' * length).hex(), expected)

    def test_NISTのSHA3とは違う値になる(self) -> None:
        import hashlib

        self.assertNotEqual(tool.keccak256(b'').hex(), hashlib.sha3_256(b'').hexdigest())


class ChecksumAddressTest(unittest.TestCase):
    def test_EIP55の例と一致する(self) -> None:
        for expected in [
            '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
            '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
            '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
            '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
        ]:
            with self.subTest(expected=expected):
                self.assertEqual(tool.to_checksum_address(bytes.fromhex(expected[2:].lower())), expected)


class AddressFromPublicKeyTest(unittest.TestCase):
    def test_既知の鍵のアドレスと一致する(self) -> None:
        for point, expected in [
            (PUBKEY_1, ADDRESS_1),
            (PUBKEY_2, ADDRESS_2),
            (PUBKEY_DEADBEEF, ADDRESS_DEADBEEF),
        ]:
            with self.subTest(expected=expected):
                self.assertEqual(tool.address_from_public_key(der(point)), expected)

    def test_secp256k1の非圧縮の公開鍵でなければ拒否する(self) -> None:
        cases = {
            '短い': der(PUBKEY_1)[:-1],
            '長い': der(PUBKEY_1) + b'\x00',
            'P-256': der(PUBKEY_1, prefix=P256_SPKI_PREFIX),
            '圧縮形式': der(PUBKEY_1, marker=0x02),
            '空': b'',
        }
        for name, data in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    tool.address_from_public_key(data)


class ParseTagsTest(unittest.TestCase):
    def test_最初のコロンで分ける(self) -> None:
        self.assertEqual(
            tool.parse_tags(['用途:出金', 'url:https://example.com', '空:']),
            [
                {'TagKey': '用途', 'TagValue': '出金'},
                {'TagKey': 'url', 'TagValue': 'https://example.com'},
                {'TagKey': '空', 'TagValue': ''},
            ],
        )

    def test_形が違えば拒否する(self) -> None:
        for value in ['コロン無し', ':値だけ']:
            with self.subTest(value=value):
                with self.assertRaises(tool.UsageError):
                    tool.parse_tags([value])


class AwsCliTest(unittest.TestCase):
    def test_パラメータをcli_input_jsonで渡す(self) -> None:
        seen: List[List[str]] = []

        def runner(args: List[str], **kwargs: Any) -> Any:
            seen.append(args)
            return mock.Mock(returncode=0, stdout='{"Aliases": []}', stderr='')

        result = tool.AwsCli(profile='admin', runner=runner).call('kms', 'list-aliases', {'Limit': 10}, region=REGION)
        self.assertEqual(result, {'Aliases': []})
        self.assertEqual(seen[0][:4], ['aws', 'kms', 'list-aliases', '--output'])
        self.assertIn('--profile', seen[0])
        self.assertEqual(seen[0][seen[0].index('--region') + 1], REGION)
        self.assertEqual(json.loads(seen[0][seen[0].index('--cli-input-json') + 1]), {'Limit': 10})

    def test_再試行の回数を環境変数で渡す(self) -> None:
        seen: List[Dict[str, Any]] = []

        def runner(args: List[str], **kwargs: Any) -> Any:
            seen.append(kwargs)
            return mock.Mock(returncode=0, stdout='{}', stderr='')

        cli = tool.AwsCli(runner=runner)
        cli.call('kms', 'create-key', max_attempts=1)
        cli.call('kms', 'list-aliases')
        self.assertEqual(seen[0]['env']['AWS_MAX_ATTEMPTS'], '1')
        self.assertNotIn('env', seen[1])

    def test_失敗はエラーコードを取り出す(self) -> None:
        def runner(args: List[str], **kwargs: Any) -> Any:
            return mock.Mock(
                returncode=254,
                stdout='',
                stderr='An error occurred (AccessDeniedException) when calling the CreateKey operation: no',
            )

        with self.assertRaises(tool.AwsError) as ctx:
            tool.AwsCli(runner=runner).call('kms', 'create-key')
        self.assertEqual(ctx.exception.code, 'AccessDeniedException')

    def test_aws_CLIが無ければ分かるエラーにする(self) -> None:
        def runner(args: List[str], **kwargs: Any) -> Any:
            raise FileNotFoundError('aws')

        with self.assertRaises(tool.AwsError) as ctx:
            tool.AwsCli(runner=runner).call('kms', 'list-aliases')
        self.assertEqual(ctx.exception.code, 'AwsCliNotFound')

    def test_設定のリージョンを読む(self) -> None:
        def runner(args: List[str], **kwargs: Any) -> Any:
            self.assertEqual(args, ['aws', 'configure', 'get', 'region', '--profile', 'admin'])
            return mock.Mock(returncode=0, stdout='us-west-2\n', stderr='')

        self.assertEqual(tool.AwsCli(profile='admin', runner=runner).configured_region(), 'us-west-2')

    def test_設定にリージョンが無ければNone(self) -> None:
        def unset(args: List[str], **kwargs: Any) -> Any:
            return mock.Mock(returncode=1, stdout='', stderr='')

        def missing(args: List[str], **kwargs: Any) -> Any:
            raise FileNotFoundError('aws')

        self.assertIsNone(tool.AwsCli(runner=unset).configured_region())
        self.assertIsNone(tool.AwsCli(runner=missing).configured_region())


class DefaultConfirmTest(unittest.TestCase):
    def test_対話できなければ中止し標準出力には何も出さない(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(tool.sys, 'stdin') as stdin, redirect_stdout(stdout), redirect_stderr(stderr):
            stdin.isatty.return_value = False
            self.assertFalse(tool.default_confirm('作りますか'))
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('--yes', stderr.getvalue())

    def test_yで続け問いは標準エラーに出す(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(tool.sys, 'stdin') as stdin, redirect_stdout(stdout), redirect_stderr(stderr):
            stdin.isatty.return_value = True
            stdin.readline.return_value = 'y\n'
            self.assertTrue(tool.default_confirm('作りますか'))
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('作りますか', stderr.getvalue())

    def test_y以外は中止(self) -> None:
        with mock.patch.object(tool.sys, 'stdin') as stdin, redirect_stderr(io.StringIO()):
            stdin.isatty.return_value = True
            stdin.readline.return_value = '\n'
            self.assertFalse(tool.default_confirm('作りますか'))


# ---------------------------------------------------------------- 共通の前提


class RegionAndAccountTest(unittest.TestCase):
    def test_リージョンが決まらなければ何も呼ばずに止める(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['create', '--yes'], aws, environ={})
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertEqual(aws.calls, [])
        self.assertIn('リージョン', result.stderr)

    def test_設定のリージョンを使う(self) -> None:
        aws = FakeAws(create_responses(), configured_region='eu-west-1')
        result = run(['create', '--yes'], aws, environ={})
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(set(aws.regions()), {'eu-west-1'})

    def test_環境変数の順に使う(self) -> None:
        aws = FakeAws(create_responses(), configured_region='eu-west-1')
        run(['create', '--yes'], aws, environ={'AWS_DEFAULT_REGION': 'us-east-2'})
        self.assertEqual(set(aws.regions()), {'us-east-2'})

    def test_regionの指定を優先する(self) -> None:
        aws = FakeAws(create_responses())
        run(['--region', 'us-west-2', 'create', '--yes'], aws)
        self.assertEqual(set(aws.regions()), {'us-west-2'})

    def test_サブコマンドの後ろに書いた共通のオプションも効く(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['create', '--yes', '--region', 'us-west-2', '--json'], aws)
        self.assertEqual(set(aws.regions()), {'us-west-2'})
        self.assertEqual(result.json()['region'], 'us-west-2')

    def test_接続先がaccount_idと違えば何も変えずに止める(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['--account-id', '210987654321', 'create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertEqual(aws.operations(), ['sts get-caller-identity'])
        self.assertIn('210987654321', result.stderr)
        self.assertIn(ACCOUNT, result.stderr)

    def test_account_idが一致すれば続ける(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['--account-id', ACCOUNT, 'create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(aws.operations().count('sts get-caller-identity'), 1)

    def test_account_idが12桁でなければ引数の誤り(self) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            tool.build_parser().parse_args(['--account-id', '1234', 'list'])
        self.assertEqual(ctx.exception.code, 2)


# ---------------------------------------------------------------- create


class CreateTest(unittest.TestCase):
    def test_鍵を作って別名を付ける(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(
            aws.operations(),
            ['sts get-caller-identity', 'kms create-key', 'kms get-public-key', 'kms create-alias'],
        )
        self.assertEqual(
            aws.params_of('kms', 'create-key'),
            {
                'KeySpec': 'ECC_SECG_P256K1',
                'KeyUsage': 'SIGN_VERIFY',
                'Origin': 'AWS_KMS',
                'Description': 'N Suite signing key',
            },
        )
        self.assertEqual(aws.params_of('kms', 'get-public-key'), {'KeyId': KEY_ID})
        self.assertEqual(
            aws.params_of('kms', 'create-alias'), {'AliasName': f'alias/{ADDRESS_1}', 'TargetKeyId': KEY_ID}
        )
        self.assertEqual(set(aws.regions()), {REGION})
        for text in [ADDRESS_1, KEY_ID, KEY_ARN, 'nsuite_kms_signer.py onboard']:
            self.assertIn(text, result.stdout)

    def test_タグを付けて作る(self) -> None:
        aws = FakeAws(create_responses())
        run(['create', '--yes', '--tag', '用途:出金', '--tag', '部署:経理'], aws)
        self.assertEqual(
            aws.params_of('kms', 'create-key')['Tags'],
            [{'TagKey': '用途', 'TagValue': '出金'}, {'TagKey': '部署', 'TagValue': '経理'}],
        )

    def test_タグの形が違えばAWSを呼ばない(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['--account-id', ACCOUNT, 'create', '--yes', '--tag', 'コロン無し'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertEqual(aws.calls, [])

    def test_dry_runでは何も作らない(self) -> None:
        aws = FakeAws(create_responses())
        asked: List[str] = []
        result = run(['create', '--dry-run'], aws, confirm=lambda m: asked.append(m) or True)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(aws.operations(), ['sts get-caller-identity'])
        self.assertEqual(asked, [])
        self.assertIn(REGION, result.stdout)
        self.assertIn(ACCOUNT, result.stdout)
        self.assertIn('料金', result.stdout)

    def test_確認で断ると何も作らない(self) -> None:
        aws = FakeAws(create_responses())
        asked: List[str] = []
        result = run(['create'], aws, confirm=lambda m: asked.append(m) or False)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        self.assertFalse(MUTATING & set(aws.operations()))
        self.assertIn(ACCOUNT, asked[0])
        self.assertIn(REGION, asked[0])

    def test_対話できずyesも無ければ何も作らない(self) -> None:
        aws = FakeAws(create_responses())
        stdout = io.StringIO()
        with mock.patch.object(tool.sys, 'stdin') as stdin, redirect_stdout(stdout):
            stdin.isatty.return_value = False
            code = tool.main(['create'], aws=aws, environ={'AWS_REGION': REGION})
        self.assertEqual(code, tool.EXIT_ATTENTION)
        self.assertFalse(MUTATING & set(aws.operations()))
        self.assertIn('中止', stdout.getvalue())

    def test_jsonで対話できなければ標準出力はJSON1つ(self) -> None:
        aws = FakeAws(create_responses())
        stdout = io.StringIO()
        with mock.patch.object(tool.sys, 'stdin') as stdin, redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            stdin.isatty.return_value = False
            code = tool.main(['--json', 'create'], aws=aws, environ={'AWS_REGION': REGION})
        self.assertEqual(code, tool.EXIT_ATTENTION)
        self.assertEqual(json.loads(stdout.getvalue()), {'aborted': True})

    def test_公開鍵を読めなければ鍵IDと直し方を出す(self) -> None:
        aws = FakeAws(create_responses(kms__get_public_key=access_denied()))
        result = run(['--profile', 'admin', '--account-id', ACCOUNT, 'create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        self.assertNotIn('kms create-alias', aws.operations())
        for text in [
            KEY_ID, KEY_ARN, 'kms:GetPublicKey', 'set-alias --key-id', '--profile admin', f'--account-id {ACCOUNT}', 'やり直さ',
        ]:
            self.assertIn(text, result.stdout)

    def test_別名を付けられなければ鍵IDと直し方を出す(self) -> None:
        aws = FakeAws(create_responses(kms__create_alias=access_denied()))
        result = run(['create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        for text in [KEY_ID, 'kms:CreateAlias', f'--region {REGION} set-alias --key-id {KEY_ID}']:
            self.assertIn(text, result.stdout)

    def test_鍵を作れなければ何も残らない(self) -> None:
        aws = FakeAws(create_responses(kms__create_key=access_denied()))
        result = run(['create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertIn('kms:CreateKey', result.stderr)

    def test_create_keyは再試行しない(self) -> None:
        # CreateKey は冪等でないので、aws CLI の自動の再試行で鍵が2本できないようにする
        aws = FakeAws(create_responses())
        run(['create', '--yes'], aws)
        self.assertEqual(aws.attempts[('kms', 'create-key')], 1)
        self.assertIsNone(aws.attempts[('kms', 'create-alias')])

    def test_鍵ができたか分からない失敗では確かめ方を出す(self) -> None:
        for code in ['AwsCliError', 'KMSInternalException', 'DependencyTimeoutException']:
            with self.subTest(code):
                aws = FakeAws(create_responses(kms__create_key=tool.AwsError(code, 'timeout')))
                result = run(['--json', 'create', '--yes'], aws)
                self.assertEqual(result.code, tool.EXIT_ATTENTION)
                self.assertEqual(result.json()['keyCreated'], 'unknown')
                self.assertIn('N Suite signing key', result.stderr)

    def test_想定外の例外でも鍵IDを出す(self) -> None:
        aws = FakeAws(create_responses(kms__get_public_key=lambda p: {}['PublicKey']))
        result = run(['create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        self.assertIn(KEY_ID, result.stdout)

    def test_中断されても鍵IDを出してから止まる(self) -> None:
        def interrupt(params: Dict[str, Any]) -> Dict[str, Any]:
            raise KeyboardInterrupt

        aws = FakeAws(create_responses(kms__create_alias=interrupt))
        stdout = io.StringIO()
        with redirect_stdout(stdout), self.assertRaises(KeyboardInterrupt):
            tool.main(['create', '--yes'], aws=aws, environ={'AWS_REGION': REGION})
        self.assertIn(KEY_ID, stdout.getvalue())

    def test_jsonで結果を出す(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['--json', 'create', '--yes'], aws)
        self.assertEqual(
            result.json(),
            {
                'address': ADDRESS_1,
                'keyId': KEY_ID,
                'keyArn': KEY_ARN,
                'region': REGION,
                'accountId': ACCOUNT,
                'aliasName': f'alias/{ADDRESS_1}',
                'changed': True,
            },
        )

    def test_jsonでdry_runの内容を出す(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['--json', 'create', '--dry-run', '--tag', '用途:出金'], aws)
        self.assertEqual(
            result.json(),
            {
                'dryRun': True,
                'accountId': ACCOUNT,
                'region': REGION,
                'keySpec': 'ECC_SECG_P256K1',
                'keyUsage': 'SIGN_VERIFY',
                'tags': {'用途': '出金'},
            },
        )

    def test_jsonで途中の失敗に鍵IDと直し方を入れる(self) -> None:
        aws = FakeAws(create_responses(kms__create_alias=access_denied()))
        result = run(['--json', 'create', '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        data = result.json()
        self.assertEqual(set(data), {'keyId', 'keyArn', 'error', 'recoverCommand'})
        self.assertEqual(data['keyId'], KEY_ID)
        self.assertEqual(data['keyArn'], KEY_ARN)
        self.assertIn('AccessDeniedException', data['error'])
        self.assertTrue(data['recoverCommand'].endswith(f'set-alias --key-id {KEY_ID}'))

    def test_jsonで中止を出す(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['--json', 'create'], aws, confirm=lambda m: False)
        self.assertEqual(result.json(), {'aborted': True})

    def test_jsonでエラーも標準出力のJSONにする(self) -> None:
        aws = FakeAws(create_responses())
        result = run(['--json', 'create', '--yes'], aws, environ={})
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertIn('リージョン', result.json()['error'])


# ---------------------------------------------------------------- set-alias


def set_alias_responses(aliases: List[Dict[str, Any]], **overrides: Response) -> Dict[Tuple[str, str], Response]:
    responses: Dict[Tuple[str, str], Response] = {
        ('kms', 'describe-key'): key_metadata(),
        ('kms', 'get-public-key'): public_key_response(),
        ('kms', 'list-aliases'): {'Aliases': aliases},
        ('kms', 'create-alias'): {},
    }
    for name, value in overrides.items():
        service, operation = name.split('__')
        responses[(service, operation.replace('_', '-'))] = value
    return responses


class SetAliasTest(unittest.TestCase):
    def test_別名が無ければ付ける(self) -> None:
        aws = FakeAws(set_alias_responses([alias('alias/aws/ebs', key_id=OTHER_KEY_ID)]))
        result = run(['set-alias', '--key-id', KEY_ID, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(
            aws.params_of('kms', 'create-alias'), {'AliasName': f'alias/{ADDRESS_1}', 'TargetKeyId': KEY_ID}
        )
        self.assertIn(ADDRESS_1, result.stdout)

    def test_同じ鍵に付いていれば変更なし(self) -> None:
        aws = FakeAws(set_alias_responses([alias(f'alias/{ADDRESS_1}')]))
        result = run(['--json', 'set-alias', '--key-id', KEY_ID], aws, confirm=lambda m: self.fail('確認は要らない'))
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertNotIn('kms create-alias', aws.operations())
        self.assertEqual(result.json()['changed'], False)
        self.assertEqual(result.json()['aliasName'], f'alias/{ADDRESS_1}')

    def test_小文字の別名しか無くても足さない(self) -> None:
        aws = FakeAws(set_alias_responses([alias(f'alias/{ADDRESS_1.lower()}')]))
        result = run(['set-alias', '--key-id', KEY_ID, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertNotIn('kms create-alias', aws.operations())
        self.assertIn('EIP-55', result.stdout)

    def test_別の鍵を指していれば何も変えずに止める(self) -> None:
        aws = FakeAws(set_alias_responses([alias(f'alias/{ADDRESS_1.lower()}', key_id=OTHER_KEY_ID)]))
        result = run(['set-alias', '--key-id', KEY_ID, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertNotIn('kms create-alias', aws.operations())
        self.assertIn(OTHER_KEY_ID, result.stderr)

    def test_N_Suiteで使えない鍵では止める(self) -> None:
        cases = {
            'KeySpec': key_metadata(KeySpec='ECC_NIST_P256'),
            'KeyUsage': key_metadata(KeyUsage='ENCRYPT_DECRYPT'),
            '無効': key_metadata(KeyState='Disabled'),
            '削除予約中': key_metadata(KeyState='PendingDeletion'),
        }
        for name, metadata in cases.items():
            with self.subTest(name):
                aws = FakeAws(set_alias_responses([], kms__describe_key=metadata))
                result = run(['set-alias', '--key-id', KEY_ID, '--yes'], aws)
                self.assertEqual(result.code, tool.EXIT_ERROR)
                self.assertEqual(aws.operations(), ['kms describe-key'])

    def test_外部の鍵素材やマルチリージョンは注意して続ける(self) -> None:
        aws = FakeAws(set_alias_responses([], kms__describe_key=key_metadata(Origin='EXTERNAL', MultiRegion=True)))
        result = run(['set-alias', '--key-id', KEY_ID, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertIn('kms create-alias', aws.operations())
        self.assertIn('EXTERNAL', result.stdout)
        self.assertIn('マルチリージョン', result.stdout)

    def test_ARNを渡すとARNのリージョンを使う(self) -> None:
        arn = f'arn:aws:kms:us-west-2:{ACCOUNT}:key/{KEY_ID}'
        aws = FakeAws(set_alias_responses([], kms__describe_key=key_metadata(Arn=arn)))
        result = run(['set-alias', '--key-id', arn, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(set(aws.regions()), {'us-west-2'})

    def test_ARNとregionの指定が食い違えば止める(self) -> None:
        arn = f'arn:aws:kms:us-west-2:{ACCOUNT}:key/{KEY_ID}'
        aws = FakeAws(set_alias_responses([]))
        result = run(['--region', REGION, 'set-alias', '--key-id', arn, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertEqual(aws.calls, [])

    def test_ARNのアカウントとaccount_idが食い違えば止める(self) -> None:
        arn = f'arn:aws:kms:{REGION}:210987654321:key/{KEY_ID}'
        aws = FakeAws(set_alias_responses([]))
        result = run(['--account-id', ACCOUNT, 'set-alias', '--key-id', arn, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertEqual(aws.calls, [])

    def test_作る直前に別名ができていたら読み直す(self) -> None:
        aws = FakeAws(set_alias_responses(
            [],
            kms__list_aliases=[{'Aliases': []}, {'Aliases': [alias(f'alias/{ADDRESS_1}')]}],
            kms__create_alias=tool.AwsError('AlreadyExistsException', 'exists'),
        ))
        result = run(['--json', 'set-alias', '--key-id', KEY_ID, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(result.json()['changed'], False)
        self.assertEqual(len(result.sleeps), 1)

    def test_読み直しても無ければエラーにする(self) -> None:
        aws = FakeAws(set_alias_responses(
            [], kms__create_alias=tool.AwsError('AlreadyExistsException', 'exists'),
        ))
        result = run(['set-alias', '--key-id', KEY_ID, '--yes'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertIn('AlreadyExistsException', result.stderr)

    def test_dry_runでは付けない(self) -> None:
        aws = FakeAws(set_alias_responses([]))
        result = run(['--json', 'set-alias', '--key-id', KEY_ID, '--dry-run'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertNotIn('kms create-alias', aws.operations())
        self.assertEqual(result.json()['dryRun'], True)
        self.assertEqual(result.json()['aliasName'], f'alias/{ADDRESS_1}')

    def test_確認で断ると付けない(self) -> None:
        aws = FakeAws(set_alias_responses([]))
        result = run(['set-alias', '--key-id', KEY_ID], aws, confirm=lambda m: False)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        self.assertNotIn('kms create-alias', aws.operations())


# ---------------------------------------------------------------- list


def list_responses(aliases: List[Dict[str, Any]], **overrides: Response) -> Dict[Tuple[str, str], Response]:
    responses: Dict[Tuple[str, str], Response] = {('kms', 'list-aliases'): {'Aliases': aliases}}
    for name, value in overrides.items():
        service, operation = name.split('__')
        responses[(service, operation.replace('_', '-'))] = value
    return responses


class ListTest(unittest.TestCase):
    def test_アドレスの別名の鍵だけ出す(self) -> None:
        aws = FakeAws(list_responses([
            alias('alias/aws/ebs', key_id=OTHER_KEY_ID),
            alias('alias/my-app', key_id=OTHER_KEY_ID),
            alias(f'alias/{ADDRESS_1}'),
        ]))
        result = run(['--json', 'list'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(result.json(), {'keys': [
            {'address': ADDRESS_1, 'aliasName': f'alias/{ADDRESS_1}', 'keyId': KEY_ID, 'keyArn': KEY_ARN},
        ]})
        self.assertEqual(aws.operations(), ['kms list-aliases'])

    def test_人向けには1行に1鍵(self) -> None:
        aws = FakeAws(list_responses([alias(f'alias/{ADDRESS_1}')]))
        result = run(['list'], aws)
        line = result.stdout.strip().splitlines()[0]
        self.assertEqual(line.split(), [ADDRESS_1, KEY_ID, KEY_ARN])

    def test_1本も無ければリージョンを確かめるよう案内する(self) -> None:
        aws = FakeAws(list_responses([alias('alias/aws/ebs', key_id=OTHER_KEY_ID)]))
        result = run(['list'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertIn(REGION, result.stdout)
        self.assertIn('--region', result.stdout)

    def test_EIP55の形でない別名は注意にする(self) -> None:
        aws = FakeAws(list_responses([alias(f'alias/{ADDRESS_1.lower()}')]))
        result = run(['--json', 'list'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        self.assertIn('EIP-55', result.json()['keys'][0]['problem'])

    def test_鍵を指していない別名は注意にする(self) -> None:
        aws = FakeAws(list_responses([alias(f'alias/{ADDRESS_1}', key_id=None)]))
        result = run(['list', '--verify'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        self.assertIn('!', result.stdout)
        self.assertEqual(aws.operations(), ['kms list-aliases'])

    def test_verifyで一致すればOK(self) -> None:
        aws = FakeAws(list_responses([alias(f'alias/{ADDRESS_1}')], kms__get_public_key=public_key_response()))
        result = run(['--json', 'list', '--verify'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(result.json()['keys'][0]['verified'], True)
        self.assertNotIn('problem', result.json()['keys'][0])

    def test_verifyで食い違えば注意にする(self) -> None:
        aws = FakeAws(list_responses(
            [alias(f'alias/{ADDRESS_2}')], kms__get_public_key=public_key_response(PUBKEY_1),
        ))
        result = run(['list', '--verify'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        self.assertIn(ADDRESS_1, result.stdout)
        self.assertIn('!', result.stdout)

    def test_verifyで読めない鍵があっても最後まで出す(self) -> None:
        aws = FakeAws(list_responses(
            [alias(f'alias/{ADDRESS_2}', key_id=OTHER_KEY_ID), alias(f'alias/{ADDRESS_1}')],
            kms__get_public_key=lambda p: (_ for _ in ()).throw(access_denied())
            if p['KeyId'] == OTHER_KEY_ID else public_key_response(),
        ))
        result = run(['--json', 'list', '--verify'], aws)
        self.assertEqual(result.code, tool.EXIT_ATTENTION)
        first, second = result.json()['keys']
        self.assertEqual(first['verified'], False)
        self.assertIn('AccessDeniedException', first['problem'])
        self.assertEqual(second['verified'], True)

    def test_tagsで読めない鍵があっても終了コードは0(self) -> None:
        aws = FakeAws(list_responses(
            [alias(f'alias/{ADDRESS_2}', key_id=OTHER_KEY_ID), alias(f'alias/{ADDRESS_1}')],
            kms__list_resource_tags=lambda p: (_ for _ in ()).throw(access_denied())
            if p['KeyId'] == OTHER_KEY_ID else {'Tags': [{'TagKey': '用途', 'TagValue': '出金'}]},
        ))
        result = run(['--json', 'list', '--tags'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        first, second = result.json()['keys']
        self.assertIsNone(first['tags'])
        self.assertEqual(second['tags'], {'用途': '出金'})
        self.assertIn('1', result.stderr)

    def test_人向けのタグの表示(self) -> None:
        aws = FakeAws(list_responses(
            [alias(f'alias/{ADDRESS_1}')], kms__list_resource_tags={'Tags': [{'TagKey': '用途', 'TagValue': '出金'}]},
        ))
        result = run(['list', '--tags'], aws)
        self.assertIn('用途:出金', result.stdout)


# ---------------------------------------------------------------- show-address・add-tags


class ShowAddressTest(unittest.TestCase):
    def test_アドレスだけを出す(self) -> None:
        aws = FakeAws({('kms', 'get-public-key'): public_key_response()})
        result = run(['show-address', '--key-id', KEY_ID], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(result.stdout, ADDRESS_1 + '\n')

    def test_json(self) -> None:
        aws = FakeAws({('kms', 'get-public-key'): public_key_response()})
        result = run(['--json', 'show-address', '--key-id', KEY_ARN], aws)
        self.assertEqual(result.json(), {'address': ADDRESS_1, 'keyId': KEY_ID})

    def test_secp256k1でない鍵はエラー(self) -> None:
        aws = FakeAws({('kms', 'get-public-key'): {
            'KeyId': KEY_ARN, 'PublicKey': base64.b64encode(der(PUBKEY_1, prefix=P256_SPKI_PREFIX)).decode(),
        }})
        result = run(['show-address', '--key-id', KEY_ID], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertEqual(result.stdout, '')


class AddTagsTest(unittest.TestCase):
    def test_まとめて1回で付ける(self) -> None:
        aws = FakeAws({('kms', 'tag-resource'): {}})
        result = run(['--json', 'add-tags', '--key-id', KEY_ID, '用途:出金', '部署:経理'], aws)
        self.assertEqual(result.code, tool.EXIT_OK)
        self.assertEqual(aws.operations(), ['kms tag-resource'])
        self.assertEqual(aws.params_of('kms', 'tag-resource'), {
            'KeyId': KEY_ID,
            'Tags': [{'TagKey': '用途', 'TagValue': '出金'}, {'TagKey': '部署', 'TagValue': '経理'}],
        })
        self.assertEqual(result.json(), {'keyId': KEY_ID, 'tags': {'用途': '出金', '部署': '経理'}})

    def test_形が違うタグがあればAWSを呼ばない(self) -> None:
        aws = FakeAws({('kms', 'tag-resource'): {}})
        result = run(['add-tags', '--key-id', KEY_ID, '用途:出金', 'コロン無し'], aws)
        self.assertEqual(result.code, tool.EXIT_ERROR)
        self.assertEqual(aws.calls, [])


class HelpTest(unittest.TestCase):
    """--help だけで使えるようにする（顧客は1ファイルだけを置くので、AI のエージェントもコードでなくヘルプを読む）。"""

    def help_of(self, *argv: str) -> str:
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            tool.main([*argv, '--help'])
        self.assertEqual(ctx.exception.code, 0)
        return out.getvalue()

    def test_全体のヘルプに使う順番と終了コードと手元での使い方を書く(self) -> None:
        out = self.help_of()
        for expected in [
            '0 = 問題なし', '1 = 注意あり', '2 = 引数の誤り',
            'create', 'nsuite_kms_signer.py onboard',
            '--profile <プロファイル名> --account-id <12桁>',
        ]:
            self.assertIn(expected, out)

    def test_AIのエージェント向けの流れを書く(self) -> None:
        out = self.help_of()
        for expected in ['AI', '--json', '--dry-run', '--yes', 'やり直さない']:
            self.assertIn(expected, out)

    def test_サブコマンドのヘルプに説明と例と終了コードを書く(self) -> None:
        for command in ['create', 'set-alias', 'list', 'show-address', 'add-tags']:
            with self.subTest(command=command):
                out = self.help_of(command)
                self.assertIn(f'python3 nsuite_kms_key.py {command}', out)
                self.assertIn('終了コード', out)

    def test_読み取り専用のコマンドはそう書く(self) -> None:
        for command in ['list', 'show-address']:
            with self.subTest(command=command):
                self.assertIn('読み取り専用', self.help_of(command))

    def test_変更を伴うコマンドはdry_runから始める例を書く(self) -> None:
        for command in ['create', 'set-alias']:
            with self.subTest(command=command):
                out = self.help_of(command)
                self.assertIn('まず --dry-run', out)

    def test_createは料金とやり直さないことを書く(self) -> None:
        out = self.help_of('create')
        self.assertIn('料金', out)
        self.assertIn('set-alias', out)
        self.assertIn('やり直さない', out)

    def test_ヘルプの改行を崩さない(self) -> None:
        # 例のコマンドが折り返されると、そのまま貼って実行できない
        out = self.help_of('set-alias')
        self.assertIn('python3 nsuite_kms_key.py set-alias --key-id <鍵 ID または鍵 ARN> --dry-run', out)


class VersionTest(unittest.TestCase):
    def test_版を表示する(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout), self.assertRaises(SystemExit):
            tool.build_parser().parse_args(['--version'])
        self.assertEqual(stdout.getvalue().strip(), f'nsuite_kms_key.py {tool.VERSION}')


if __name__ == '__main__':
    unittest.main()
