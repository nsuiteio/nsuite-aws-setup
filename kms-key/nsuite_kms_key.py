#!/usr/bin/env python3
"""N Suite の AWS KMS 署名鍵（secp256k1）を作成・管理する。

AWS CloudShell でも手元の PC でも動く。Python 3.9 以上と AWS CLI v2 だけを使い、インストールは要らない。

  python3 nsuite_kms_key.py create --dry-run
  python3 nsuite_kms_key.py create
  python3 nsuite_kms_key.py list --verify

使い方は README.md を参照。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

VERSION = '1.0.1'
TOOL_NAME = 'nsuite_kms_key.py'

KEY_SPEC = 'ECC_SECG_P256K1'
KEY_USAGE = 'SIGN_VERIFY'
KEY_ORIGIN = 'AWS_KMS'
KEY_DESCRIPTION = 'N Suite signing key'
PRICING_URL = 'https://aws.amazon.com/kms/pricing/'

# secp256k1 の非圧縮の公開鍵の SubjectPublicKeyInfo（DER）の先頭。id-ecPublicKey と secp256k1 の OID を含む。
# この後に 0x04 と X・Y（各32バイト）が続く
SPKI_PREFIX = bytes.fromhex('3056301006072a8648ce3d020106052b8104000a034200')
SPKI_LENGTH = len(SPKI_PREFIX) + 65

ADDRESS_ALIAS_PATTERN = re.compile(r'^alias/0x[0-9a-fA-F]{40}$')
KEY_ARN_PATTERN = re.compile(r'^arn:aws[a-z-]*:kms:([a-z0-9-]+):(\d{12}):key/([A-Za-z0-9-]+)$')
ACCOUNT_ID_PATTERN = re.compile(r'^\d{12}$')
AWS_ERROR_PATTERN = re.compile(r'An error occurred \(([^)]+)\)')

# CreateKey がこのエラーで失敗したときは、鍵はできていない（要求が受け付けられていない）。
# それ以外（通信の失敗・KMS 側の内部エラーなど）では、鍵ができたかどうか分からない
CREATE_KEY_REJECTED_CODES = {
    'AccessDeniedException', 'ValidationException', 'LimitExceededException', 'ThrottlingException',
    'TagException', 'UnsupportedOperationException', 'InvalidArnException', 'MalformedPolicyDocumentException',
    'AwsCliNotFound',
}

# 別名の作成・削除は反映に数秒かかることがある。作る直前に見えなかった別名が「既にある」と言われたら、待って読み直す
ALIAS_RETRY_SECONDS = 5

EXIT_OK = 0
EXIT_ATTENTION = 1
EXIT_ERROR = 2


class UsageError(Exception):
    """引数や前提が誤っていて、何も変更せずに止める。"""


class AwsError(Exception):
    def __init__(self, code: str, message: str, permission: Optional[str] = None) -> None:
        super().__init__(f'{code}: {message}')
        self.code = code
        self.message = message
        self.permission = permission

    def describe(self) -> str:
        if self.permission and 'AccessDenied' in self.code:
            return f'{self} （必要な権限: {self.permission}）'
        return str(self)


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
        max_attempts: Optional[int] = None,
    ) -> Dict[str, Any]:
        """max_attempts を渡すと、aws CLI の自動の再試行の回数をそれに絞る（冪等でない操作に使う）。"""
        args = ['aws', service, operation, '--output', 'json']
        if self.profile:
            args += ['--profile', self.profile]
        if region:
            args += ['--region', region]
        if params:
            args += ['--cli-input-json', json.dumps(params, ensure_ascii=False)]
        extra: Dict[str, Any] = {}
        if max_attempts is not None:
            extra['env'] = dict(os.environ, AWS_MAX_ATTEMPTS=str(max_attempts))
        try:
            completed = self.runner(args, capture_output=True, text=True, **extra)
        except FileNotFoundError:
            raise AwsError('AwsCliNotFound', 'aws コマンドが見つかりません（AWS CLI v2 が必要です）') from None
        if completed.returncode != 0:
            stderr = completed.stderr.strip()
            match = AWS_ERROR_PATTERN.search(stderr)
            raise AwsError(match.group(1) if match else 'AwsCliError', stderr)
        return json.loads(completed.stdout) if completed.stdout.strip() else {}

    def configured_region(self) -> Optional[str]:
        """aws CLI の設定（profile）のリージョン。無ければ None。"""
        args = ['aws', 'configure', 'get', 'region']
        if self.profile:
            args += ['--profile', self.profile]
        try:
            completed = self.runner(args, capture_output=True, text=True)
        except FileNotFoundError:
            return None
        value = completed.stdout.strip() if completed.returncode == 0 else ''
        return value or None


# ---------------------------------------------------------------- 純粋関数: アドレスの導出

_MASK64 = (1 << 64) - 1
_KECCAK_RATE = 136  # keccak256 の rate（バイト）
_KECCAK_ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
# レーン (x, y) の回転量。添字は x + 5y
_KECCAK_ROTATIONS = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
]


def _rotate_left(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64 if shift else value


def _keccak_f1600(lanes: List[int]) -> List[int]:
    state = list(lanes)
    for round_constant in _KECCAK_ROUND_CONSTANTS:
        # θ
        parity = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        mix = [parity[(x - 1) % 5] ^ _rotate_left(parity[(x + 1) % 5], 1) for x in range(5)]
        state = [lane ^ mix[i % 5] for i, lane in enumerate(state)]
        # ρ と π
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = _rotate_left(state[x + 5 * y], _KECCAK_ROTATIONS[x + 5 * y])
        # χ と ι
        state = [
            moved[i] ^ (~moved[(i % 5 + 1) % 5 + 5 * (i // 5)] & moved[(i % 5 + 2) % 5 + 5 * (i // 5)])
            for i in range(25)
        ]
        state[0] ^= round_constant
    return state


def keccak256(data: bytes) -> bytes:
    """Ethereum の keccak256。hashlib.sha3_256（NIST の SHA-3）とはパディングが違い、別の値になる。"""
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(b'\x00' * (-len(padded) % _KECCAK_RATE))
    padded[-1] |= 0x80
    lanes = [0] * 25
    for offset in range(0, len(padded), _KECCAK_RATE):
        block = padded[offset:offset + _KECCAK_RATE]
        for i in range(_KECCAK_RATE // 8):
            lanes[i] ^= int.from_bytes(block[8 * i:8 * i + 8], 'little')
        lanes = _keccak_f1600(lanes)
    return b''.join(lane.to_bytes(8, 'little') for lane in lanes[:4])


def to_checksum_address(address: bytes) -> str:
    """20バイトのアドレスを EIP-55 のチェックサム付きの表記（大文字小文字が混ざる）にする。"""
    lower = address.hex()
    digest = keccak256(lower.encode('ascii')).hex()
    return '0x' + ''.join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(lower))


def public_key_point(der: bytes) -> bytes:
    """KMS の GetPublicKey の DER から、secp256k1 の公開鍵の X || Y（64バイト）を取り出す。"""
    if len(der) != SPKI_LENGTH or not der.startswith(SPKI_PREFIX) or der[len(SPKI_PREFIX)] != 0x04:
        raise ValueError('secp256k1 の非圧縮の公開鍵ではありません')
    return der[len(SPKI_PREFIX) + 1:]


def address_from_public_key(der: bytes) -> str:
    return to_checksum_address(keccak256(public_key_point(der))[12:])


def is_checksum_alias(alias_name: str) -> bool:
    address = alias_name[len('alias/'):]
    return to_checksum_address(bytes.fromhex(address[2:])) == address


# ---------------------------------------------------------------- 純粋関数: 引数


def parse_tags(values: Sequence[str]) -> List[Dict[str, str]]:
    """'名前:値' を KMS のタグにする。最初のコロンで分けるので、値にはコロンを含められる。"""
    tags = []
    for value in values:
        name, separator, tag_value = value.partition(':')
        if not separator or not name:
            raise UsageError(f'タグ {value!r} は「名前:値」の形で書いてください')
        tags.append({'TagKey': name, 'TagValue': tag_value})
    return tags


def tags_dict(tags: Sequence[Dict[str, str]]) -> Dict[str, str]:
    return {tag['TagKey']: tag['TagValue'] for tag in tags}


def account_id(value: str) -> str:
    if not ACCOUNT_ID_PATTERN.match(value):
        raise argparse.ArgumentTypeError('12桁の数字で指定してください')
    return value


def key_id_of(key: str) -> str:
    """鍵 ID か鍵 ARN から鍵 ID を取り出す。"""
    match = KEY_ARN_PATTERN.match(key)
    return match.group(3) if match else key


def key_arn_from_alias(alias_entry: Dict[str, Any]) -> Optional[str]:
    """別名の ARN（arn:...:alias/...）と、指す鍵の ID から鍵 ARN を組み立てる。"""
    alias_arn = alias_entry.get('AliasArn', '')
    key_id = alias_entry.get('TargetKeyId')
    if not key_id or ':alias/' not in alias_arn:
        return None
    return alias_arn.split(':alias/')[0] + ':key/' + key_id


# ---------------------------------------------------------------- 出力と実行の文脈


class Output:
    """--json のときは結果だけを標準出力に JSON 1つで出し、注意とエラーは標準エラーに出す。"""

    def __init__(self, as_json: bool) -> None:
        self.as_json = as_json

    def say(self, text: str = '') -> None:
        if not self.as_json:
            print(text)

    def warn(self, text: str) -> None:
        print(text, file=sys.stderr if self.as_json else sys.stdout)

    def result(self, data: Dict[str, Any]) -> None:
        if self.as_json:
            print(json.dumps(data, ensure_ascii=False))

    def fail(self, message: str) -> int:
        print(message, file=sys.stderr)
        self.result({'error': message})
        return EXIT_ERROR


class Context(NamedTuple):
    aws: Any
    out: Output
    args: argparse.Namespace
    region: str
    account: Optional[str]
    confirm: Callable[[str], bool]
    sleep: Callable[[float], Any]


def default_confirm(message: str) -> bool:
    """問いと答えは標準エラーと標準入力でやりとりする（--json の標準出力を JSON 1つに保つ）。"""
    if not sys.stdin.isatty():
        print('対話できないため中止しました。内容を確かめたうえで --yes を付けて実行してください。', file=sys.stderr)
        return False
    print(f'{message} [y/N]: ', end='', file=sys.stderr, flush=True)
    return sys.stdin.readline().strip().lower() in ('y', 'yes')


def kms(
    ctx: Context, operation: str, params: Optional[Dict[str, Any]] = None, max_attempts: Optional[int] = None,
) -> Dict[str, Any]:
    """KMS を呼ぶ。失敗したら、必要な権限の名前（kms:CreateKey など）をエラーに添える。"""
    try:
        return ctx.aws.call('kms', operation, params, region=ctx.region, max_attempts=max_attempts)
    except AwsError as error:
        permission = 'kms:' + ''.join(part.capitalize() for part in operation.split('-'))
        raise AwsError(error.code, error.message, permission) from None


def caller_account(aws: Any, region: str) -> str:
    return aws.call('sts', 'get-caller-identity', region=region)['Account']


def resolve_region(args: argparse.Namespace, aws: Any, environ: Mapping[str, str]) -> str:
    match = KEY_ARN_PATTERN.match(getattr(args, 'key_id', None) or '')
    if match:
        if args.account_id and args.account_id != match.group(2):
            raise UsageError(f'--key-id の ARN のアカウント {match.group(2)} が、--account-id {args.account_id} と違います')
        if args.region and args.region != match.group(1):
            raise UsageError(f'--key-id の ARN のリージョン {match.group(1)} が、--region {args.region} と違います')
        return match.group(1)
    region = args.region or environ.get('AWS_REGION') or environ.get('AWS_DEFAULT_REGION') or aws.configured_region()
    if not region:
        raise UsageError('リージョンが決まりません。--region <リージョン>（例: ap-northeast-1）を付けてください')
    return region


def verify_account(aws: Any, expected: str, region: str) -> str:
    actual = caller_account(aws, region)
    if actual != expected:
        raise UsageError(
            f'接続先のアカウントは {actual} で、--account-id {expected} と違います。--profile を確かめてください（何も変えていません）'
        )
    return actual


def fetch_address(ctx: Context, key_id: str) -> str:
    response = kms(ctx, 'get-public-key', {'KeyId': key_id})
    try:
        return address_from_public_key(base64.b64decode(response.get('PublicKey', '')))
    except (ValueError, binascii.Error) as error:
        raise UsageError(f'鍵 {key_id} のアドレスを求められません: {error}') from None


def list_aliases(ctx: Context) -> List[Dict[str, Any]]:
    # aws CLI がページを最後まで追う
    return kms(ctx, 'list-aliases').get('Aliases', [])


def recover_command(ctx: Context, key_id: str) -> str:
    parts = ['python3', TOOL_NAME]
    if ctx.args.profile:
        parts += ['--profile', ctx.args.profile]
    parts += ['--region', ctx.region]
    if ctx.args.account_id:
        parts += ['--account-id', ctx.args.account_id]
    parts += ['set-alias', '--key-id', key_id]
    return shlex.join(parts)


def key_result(address: str, key_id: str, key_arn: str, region: str, account: str, changed: bool) -> Dict[str, Any]:
    return {
        'address': address,
        'keyId': key_id,
        'keyArn': key_arn,
        'region': region,
        'accountId': account,
        'aliasName': f'alias/{address}',
        'changed': changed,
    }


def print_key(ctx: Context, title: str, result: Dict[str, Any]) -> None:
    ctx.out.say(title)
    ctx.out.say(f'  アドレス: {result["address"]}')
    ctx.out.say(f'  鍵 ID:   {result["keyId"]}')
    ctx.out.say(f'  鍵 ARN:  {result["keyArn"]}')
    ctx.out.result(result)


# ---------------------------------------------------------------- create


def print_create_plan(ctx: Context, account: str, tags: Sequence[Dict[str, str]]) -> None:
    tag_text = '、'.join(f'{t["TagKey"]}:{t["TagValue"]}' for t in tags) or '（なし）'
    ctx.out.say('作る鍵:')
    ctx.out.say(f'  アカウント: {account}')
    ctx.out.say(f'  リージョン: {ctx.region}')
    ctx.out.say(f'  鍵の仕様:   {KEY_SPEC}（{KEY_USAGE}）')
    ctx.out.say(f'  タグ:       {tag_text}')
    ctx.out.say(f'  ※ KMS の鍵は1本ごとに月額の料金がかかります（{PRICING_URL}）')


def report_unknown_create(ctx: Context, error: AwsError) -> int:
    message = error.describe()
    ctx.out.warn(f'! 鍵を作る要求が失敗しましたが、鍵ができたかどうか分かりません: {message}')
    ctx.out.warn(
        f'  create をやり直す前に、KMS のコンソール（{ctx.region}）で、説明が「{KEY_DESCRIPTION}」で'
        '別名の無い鍵ができていないか確かめてください。できていれば、その鍵 ID で set-alias を流してください'
    )
    ctx.out.result({'keyCreated': 'unknown', 'error': message})
    return EXIT_ATTENTION


def report_partial_create(ctx: Context, key_id: str, key_arn: str, error: BaseException) -> int:
    message = error.describe() if isinstance(error, AwsError) else f'{type(error).__name__}: {error}'
    command = recover_command(ctx, key_id)
    ctx.out.warn(f'! 鍵は作りましたが、別名を付けられませんでした: {message}')
    ctx.out.warn(f'  鍵 ID:  {key_id}')
    ctx.out.warn(f'  鍵 ARN: {key_arn}')
    ctx.out.warn('  create をやり直すと鍵がもう1本増えます。やり直さずに、原因を直してから次のコマンドで別名を付けてください:')
    ctx.out.warn(f'    {command}')
    ctx.out.result({'keyId': key_id, 'keyArn': key_arn, 'error': message, 'recoverCommand': command})
    return EXIT_ATTENTION


def print_next_steps(ctx: Context, key_arn: str) -> None:
    ctx.out.say()
    ctx.out.say('次にやること:')
    ctx.out.say(
        f'  - 署名者を発行する（kms-signer）: python3 nsuite_kms_signer.py onboard --user <ユーザー名> '
        f'--key-arn {key_arn} --secret-file <書き出し先>'
    )
    ctx.out.say('  - N Suite のウォレットに、上のアドレスを登録する')


def run_create(ctx: Context) -> int:
    tags = parse_tags(ctx.args.tag or [])
    account = ctx.account or caller_account(ctx.aws, ctx.region)
    print_create_plan(ctx, account, tags)
    if ctx.args.dry_run:
        ctx.out.say('（--dry-run のため作りません）')
        ctx.out.result({
            'dryRun': True, 'accountId': account, 'region': ctx.region,
            'keySpec': KEY_SPEC, 'keyUsage': KEY_USAGE, 'tags': tags_dict(tags),
        })
        return EXIT_OK
    if not ctx.args.yes and not ctx.confirm(f'アカウント {account} の {ctx.region} に鍵を1本作ります。よろしいですか'):
        return abort(ctx)

    params: Dict[str, Any] = {
        'KeySpec': KEY_SPEC, 'KeyUsage': KEY_USAGE, 'Origin': KEY_ORIGIN, 'Description': KEY_DESCRIPTION,
    }
    if tags:
        params['Tags'] = tags
    try:
        # CreateKey は冪等でない。aws CLI が自動で再試行すると、1回目が成功していたときに鍵が2本できる
        metadata = kms(ctx, 'create-key', params, max_attempts=1)['KeyMetadata']
    except AwsError as error:
        if error.code in CREATE_KEY_REJECTED_CODES:
            raise
        return report_unknown_create(ctx, error)
    key_id, key_arn = metadata['KeyId'], metadata['Arn']
    # 鍵は作成済み。ここから先は、中断を含むどんな失敗でも鍵 ID と直し方を出す（ID の分からない鍵を残さない）
    try:
        address = fetch_address(ctx, key_id)
        kms(ctx, 'create-alias', {'AliasName': f'alias/{address}', 'TargetKeyId': key_id})
    except BaseException as error:  # noqa: B036
        code = report_partial_create(ctx, key_id, key_arn, error)
        if not isinstance(error, Exception):
            raise
        return code

    ctx.out.say()
    print_key(ctx, '鍵を作りました', key_result(address, key_id, key_arn, ctx.region, account, True))
    print_next_steps(ctx, key_arn)
    return EXIT_OK


def abort(ctx: Context) -> int:
    ctx.out.say('中止しました（何も変えていません）')
    ctx.out.result({'aborted': True})
    return EXIT_ATTENTION


# ---------------------------------------------------------------- set-alias


class AliasMatch(NamedTuple):
    state: str  # missing（無い）・same（同じ鍵に同じ表記）・case（同じ鍵に大文字小文字違い）・conflict（別の鍵）
    alias: Optional[Dict[str, Any]]


def match_alias(aliases: Sequence[Dict[str, Any]], alias_name: str, key_id: str) -> AliasMatch:
    """アドレスの別名を大文字小文字を無視して探す（別名を大文字小文字を無視して照合する利用側があるため）。"""
    found = [a for a in aliases if a.get('AliasName', '').lower() == alias_name.lower()]
    for entry in found:
        if entry.get('TargetKeyId') != key_id:
            return AliasMatch('conflict', entry)
    for entry in found:
        if entry['AliasName'] == alias_name:
            return AliasMatch('same', entry)
    return AliasMatch('case', found[0]) if found else AliasMatch('missing', None)


def check_signing_key(ctx: Context, metadata: Dict[str, Any]) -> None:
    key_id = metadata.get('KeyId')
    spec, usage, state = metadata.get('KeySpec'), metadata.get('KeyUsage'), metadata.get('KeyState')
    if spec != KEY_SPEC or usage != KEY_USAGE:
        raise UsageError(
            f'鍵 {key_id} は N Suite の署名に使えません（KeySpec {spec}・KeyUsage {usage}。{KEY_SPEC}・{KEY_USAGE} が必要です）'
        )
    if state != 'Enabled':
        raise UsageError(f'鍵 {key_id} は使える状態ではありません（KeyState {state}）')
    if metadata.get('Origin', KEY_ORIGIN) != KEY_ORIGIN:
        ctx.out.warn(f'! 鍵の素材は KMS で作られたものではありません（Origin {metadata["Origin"]}）。続けます')
    if metadata.get('MultiRegion'):
        ctx.out.warn('! マルチリージョンの鍵です。別名はこのリージョンにだけ付きます。続けます')


def finish_set_alias(ctx: Context, match: AliasMatch, result: Dict[str, Any]) -> int:
    existing = match.alias or {}
    if match.state == 'conflict':
        raise UsageError(
            f'別名 {existing.get("AliasName")} は別の鍵 {existing.get("TargetKeyId")} を指しています。'
            '鍵の取り違えになるので、何も変えずに止めます'
        )
    if match.state == 'case':
        ctx.out.warn(
            f'! 別名 {existing["AliasName"]} は EIP-55 の形（大文字小文字の混ざった表記）ではありません。'
            '同じアドレスの別名を2つにしないため、足しません'
        )
    shown = dict(result, aliasName=existing.get('AliasName', result['aliasName']), changed=False)
    print_key(ctx, '変更なし（この鍵には既にアドレスの別名があります）', shown)
    return EXIT_OK


def run_set_alias(ctx: Context) -> int:
    metadata = kms(ctx, 'describe-key', {'KeyId': ctx.args.key_id})['KeyMetadata']
    check_signing_key(ctx, metadata)
    key_id, key_arn = metadata['KeyId'], metadata['Arn']
    account = KEY_ARN_PATTERN.match(key_arn).group(2) if KEY_ARN_PATTERN.match(key_arn) else (ctx.account or '')
    address = fetch_address(ctx, key_id)
    alias_name = f'alias/{address}'
    result = key_result(address, key_id, key_arn, ctx.region, account, True)

    match = match_alias(list_aliases(ctx), alias_name, key_id)
    if match.state != 'missing':
        return finish_set_alias(ctx, match, result)

    ctx.out.say(f'鍵 {key_id} に別名 {alias_name} を付けます')
    if ctx.args.dry_run:
        ctx.out.say('（--dry-run のため付けません）')
        ctx.out.result(dict(result, dryRun=True))
        return EXIT_OK
    if not ctx.args.yes and not ctx.confirm('よろしいですか'):
        return abort(ctx)
    try:
        kms(ctx, 'create-alias', {'AliasName': alias_name, 'TargetKeyId': key_id})
    except AwsError as error:
        if error.code != 'AlreadyExistsException':
            raise
        ctx.sleep(ALIAS_RETRY_SECONDS)
        match = match_alias(list_aliases(ctx), alias_name, key_id)
        if match.state == 'missing':
            raise
        return finish_set_alias(ctx, match, result)
    print_key(ctx, '別名を付けました', result)
    return EXIT_OK


# ---------------------------------------------------------------- list


def list_entry(alias_entry: Dict[str, Any]) -> Dict[str, Any]:
    alias_name = alias_entry['AliasName']
    entry: Dict[str, Any] = {
        'address': alias_name[len('alias/'):],
        'aliasName': alias_name,
        'keyId': alias_entry.get('TargetKeyId'),
        'keyArn': key_arn_from_alias(alias_entry),
    }
    if not entry['keyId']:
        entry['problem'] = '鍵を指していない別名です'
    elif not is_checksum_alias(alias_name):
        entry['problem'] = '別名が EIP-55 の形（大文字小文字の混ざった表記）ではありません'
    return entry


def with_tags(ctx: Context, entry: Dict[str, Any]) -> Dict[str, Any]:
    if not entry['keyId']:
        return entry
    try:
        tags = kms(ctx, 'list-resource-tags', {'KeyId': entry['keyId']}).get('Tags', [])
    except AwsError as error:
        return dict(entry, tags=None, tagsError=error.code)
    return dict(entry, tags=tags_dict(tags))


def with_verification(ctx: Context, entry: Dict[str, Any]) -> Dict[str, Any]:
    if not entry['keyId']:
        return entry
    try:
        derived = fetch_address(ctx, entry['keyId'])
    except (AwsError, UsageError) as error:
        reason = error.describe() if isinstance(error, AwsError) else str(error)
        return dict(entry, verified=False, problem=f'公開鍵からアドレスを確かめられませんでした（{reason}）')
    if derived.lower() != entry['address'].lower():
        return dict(entry, verified=False, problem=f'別名と、公開鍵から求めたアドレス {derived} が違います')
    return dict(entry, verified='problem' not in entry)


def print_entry(ctx: Context, entry: Dict[str, Any]) -> None:
    columns = [entry['address'], entry['keyId'] or '-', entry['keyArn'] or '-']
    if 'tags' in entry:
        tags = entry['tags']
        columns.append('(タグを読めません)' if tags is None else ' '.join(f'{k}:{v}' for k, v in tags.items()))
    ctx.out.say('  '.join(c for c in columns if c))
    if 'problem' in entry:
        ctx.out.warn(f'  ! {entry["address"]}: {entry["problem"]}')


def run_list(ctx: Context) -> int:
    entries = [list_entry(a) for a in list_aliases(ctx) if ADDRESS_ALIAS_PATTERN.match(a.get('AliasName', ''))]
    if ctx.args.tags:
        entries = [with_tags(ctx, e) for e in entries]
    if ctx.args.verify:
        entries = [with_verification(ctx, e) for e in entries]
    if not entries:
        ctx.out.say(
            f'{ctx.region} には、N Suite の鍵（別名がアドレスの鍵）がありません。'
            'リージョンが合っているか確かめてください（--region で変えられます）'
        )
    for entry in entries:
        print_entry(ctx, entry)
    unreadable = sum(1 for e in entries if e.get('tagsError'))
    if unreadable:
        ctx.out.warn(f'注意: タグを読めなかった鍵が {unreadable} 本あります（権限 kms:ListResourceTags）')
    ctx.out.result({'keys': entries})
    return EXIT_ATTENTION if any('problem' in e for e in entries) else EXIT_OK


# ---------------------------------------------------------------- show-address・add-tags


def run_show_address(ctx: Context) -> int:
    key_id = key_id_of(ctx.args.key_id)
    address = fetch_address(ctx, ctx.args.key_id)
    if ctx.out.as_json:
        ctx.out.result({'address': address, 'keyId': key_id})
    else:
        print(address)
    return EXIT_OK


def run_add_tags(ctx: Context) -> int:
    tags = parse_tags(ctx.args.tags)
    kms(ctx, 'tag-resource', {'KeyId': ctx.args.key_id, 'Tags': tags})
    ctx.out.say(f'タグを {len(tags)} 個付けました（同じ名前のタグがあれば、値を上書きしました）')
    ctx.out.result({'keyId': ctx.args.key_id, 'tags': tags_dict(tags)})
    return EXIT_OK


COMMANDS: Dict[str, Callable[[Context], int]] = {
    'create': run_create,
    'set-alias': run_set_alias,
    'list': run_list,
    'show-address': run_show_address,
    'add-tags': run_add_tags,
}


# ---------------------------------------------------------------- 引数と入口

# --help だけで使えるようにする。顧客は Release のファイル1つだけを置くので、人も AI のエージェントもコードでなくヘルプを読む
EXIT_CODES_HELP = (
    '終了コード: 0 = 問題なし / 1 = 注意あり・中止した / 2 = 引数の誤り・AWS の呼び出しの失敗（何も変えていない）。'
    '1 と 2 のときは、表示された ! やエラーの内容を読んで対処する'
)
TOOL = f'python3 {TOOL_NAME}'
KEY_ID_ARG = '--key-id <鍵 ID または鍵 ARN>'

MAIN_EPILOG = f'''\
使う順番: create で鍵を作る → 表示された鍵 ARN で署名者を発行する（python3 nsuite_kms_signer.py onboard）
          → 表示されたアドレスを N Suite のウォレットに登録する
各コマンドの使い方: {TOOL} <コマンド> --help

AWS CloudShell では、コンソールのリージョンでそのまま動く。
手元の PC では、プロファイルと接続先のアカウントを付ける（違うアカウントなら何も変えずに止まる）:
  {TOOL} --profile <プロファイル名> --account-id <12桁> --region ap-northeast-1 create --dry-run

AI のエージェントに流させるとき:
  1. --json create --dry-run で、アカウント・リージョン・タグを人に見せる
  2. 人が確かめたら --json create --yes を流す（対話できないときは --yes が無いと中止する）
  3. create は失敗しても自動でやり直さない（やり直すたびに鍵が1本増える）。JSON の recoverCommand を流す
  このツールが出すのは公開鍵・アドレス・鍵 ID だけで、秘密の情報は出ない

{EXIT_CODES_HELP}
'''

CREATE_HELP = (
    '鍵（ECC_SECG_P256K1・SIGN_VERIFY）を作り、アドレスの別名を付ける',
    f'''\
例（まず --dry-run で作る鍵のアカウントとリージョンを確かめてから、外して実行する）:
  {TOOL} create --dry-run
  {TOOL} create
  {TOOL} create --tag 用途:出金 --tag 部署:経理

注意:
  - KMS の鍵は1本ごとに月額の料金がかかる。create は流すたびに鍵を1本作る
  - 鍵を作った後で止まったときは、create をやり直さない。表示された set-alias のコマンドを流す

{EXIT_CODES_HELP}
''',
)

SET_ALIAS_HELP = (
    '既にある鍵に、アドレスの別名を付ける（create が途中で止まった鍵、コンソールで作った鍵）',
    f'''\
例（まず --dry-run で付ける別名を確かめてから、外して実行する）:
  {TOOL} set-alias {KEY_ID_ARG} --dry-run
  {TOOL} set-alias {KEY_ID_ARG}

既に同じ鍵に別名があれば「変更なし」。同じアドレスの別名が別の鍵を指していれば、何も変えずに止まる。

{EXIT_CODES_HELP}
''',
)

LIST_HELP = (
    'N Suite の鍵（別名がアドレスの鍵）を一覧する（読み取り専用。何も変更しない）',
    f'''\
例:
  {TOOL} list
  {TOOL} list --verify --tags

1行に1本、アドレス・鍵 ID・鍵 ARN の順で出す。--verify は、公開鍵から求めたアドレスと別名を照合する。

{EXIT_CODES_HELP}
''',
)

SHOW_ADDRESS_HELP = (
    '鍵のアドレスを、公開鍵から求めて表示する（読み取り専用。何も変更しない）',
    f'''\
例:
  {TOOL} show-address {KEY_ID_ARG}

{EXIT_CODES_HELP}
''',
)

ADD_TAGS_HELP = (
    '鍵にタグを付ける（同じ名前のタグは値を上書きする）',
    f'''\
例:
  {TOOL} add-tags {KEY_ID_ARG} 用途:出金 部署:経理

すべてのタグの形を確かめてから、1回でまとめて付ける。

{EXIT_CODES_HELP}
''',
)


def add_command(sub: Any, name: str, texts: Tuple[str, str], common: argparse.ArgumentParser) -> argparse.ArgumentParser:
    summary, epilog = texts
    return sub.add_parser(
        name, parents=[common], help=summary, description=summary, epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )


def add_common_options(parser: argparse.ArgumentParser, suppress: bool) -> None:
    """共通のオプション。サブコマンドの前にも後にも書けるよう、サブコマンド側は既定値を持たない。"""

    def default(value: Any) -> Any:
        return argparse.SUPPRESS if suppress else value

    parser.add_argument('--profile', default=default(None), help='aws CLI のプロファイル（CloudShell では不要）')
    parser.add_argument('--region', default=default(None), help='リージョン（省略時は AWS_REGION・プロファイルの設定）')
    parser.add_argument(
        '--account-id', type=account_id, default=default(None),
        help='接続先のアカウント ID（12桁）。違えば何も変えずに止める',
    )
    parser.add_argument('--json', action='store_true', default=default(False), help='結果を JSON で出す')


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    add_common_options(common, suppress=True)
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description='N Suite の AWS KMS 署名鍵（secp256k1）を作成・管理する',
        epilog=MAIN_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--version', action='version', version=f'{TOOL_NAME} {VERSION}')
    add_common_options(parser, suppress=False)
    sub = parser.add_subparsers(dest='command', required=True)

    create = add_command(sub, 'create', CREATE_HELP, common)
    create.add_argument('--tag', action='append', help='鍵に付けるタグ（名前:値。複数指定できる）')
    create.add_argument('--dry-run', action='store_true', help='作るものを表示するだけ')
    create.add_argument('--yes', action='store_true', help='確認を省略する')

    set_alias = add_command(sub, 'set-alias', SET_ALIAS_HELP, common)
    set_alias.add_argument('--key-id', required=True, help='鍵 ID または鍵 ARN')
    set_alias.add_argument('--dry-run', action='store_true', help='付ける別名を表示するだけ')
    set_alias.add_argument('--yes', action='store_true', help='確認を省略する')

    listing = add_command(sub, 'list', LIST_HELP, common)
    listing.add_argument('--tags', action='store_true', help='タグも表示する')
    listing.add_argument('--verify', action='store_true', help='公開鍵から求めたアドレスと別名を照合する')

    show = add_command(sub, 'show-address', SHOW_ADDRESS_HELP, common)
    show.add_argument('--key-id', required=True, help='鍵 ID または鍵 ARN')

    add_tags = add_command(sub, 'add-tags', ADD_TAGS_HELP, common)
    add_tags.add_argument('--key-id', required=True, help='鍵 ID または鍵 ARN')
    add_tags.add_argument('tags', nargs='+', metavar='名前:値', help='付けるタグ')
    return parser


def validate_before_aws(args: argparse.Namespace) -> None:
    """AWS を1つも呼ばないうちに、引数の誤りを見つける。"""
    if args.command == 'create':
        parse_tags(args.tag or [])
    if args.command == 'add-tags':
        parse_tags(args.tags)


def main(
    argv: Optional[Sequence[str]] = None,
    aws: Any = None,
    confirm: Callable[[str], bool] = default_confirm,
    sleep: Callable[[float], Any] = time.sleep,
    environ: Optional[Mapping[str, str]] = None,
) -> int:
    args = build_parser().parse_args(argv)
    out = Output(args.json)
    client = aws or AwsCli(profile=args.profile)
    try:
        validate_before_aws(args)
        region = resolve_region(args, client, os.environ if environ is None else environ)
        account = verify_account(client, args.account_id, region) if args.account_id else None
        ctx = Context(client, out, args, region, account, confirm, sleep)
        return COMMANDS[args.command](ctx)
    except UsageError as error:
        return out.fail(f'エラー: {error}')
    except AwsError as error:
        return out.fail(f'AWS の呼び出しに失敗しました: {error.describe()}')


if __name__ == '__main__':
    sys.exit(main())
