#!/usr/bin/env python3
"""nsuite_kms_key.py を検証用の AWS アカウントで一通り流して確かめる（手元で実行する）。

  python3 kms-key/e2e_kms_key.py --profile <profile> --account-id <12桁> [--region ap-northeast-1] [--kmscli <nsuite-kmscli のパス>]

- 鍵を1本作り、list --verify・show-address・add-tags・set-alias を流す。別名を外してから set-alias で付け直すことも確かめる
- --kmscli を渡すと、同じ鍵に nsuite-kmscli show-address を流し、アドレスが一致することを確かめる
- 終わったら、この実行がタグを付けて作った鍵だけ、別名を外して削除を予約する（7日後）
- 途中で止まって残った鍵は --cleanup で消す（このスクリプトのタグが付いた鍵だけ）
- 本番や顧客のアカウントでは実行しない
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import nsuite_kms_key as tool  # noqa: E402

TOOL = HERE / 'nsuite_kms_key.py'
E2E_TAG = 'nsuite-kms-key-e2e'
ALIAS_WAIT_SECONDS = 60


class Failure(Exception):
    pass


class Runner:
    def __init__(self, profile: str, region: str, account_id: str) -> None:
        self.profile = profile
        self.region = region
        self.account_id = account_id
        self.aws = tool.AwsCli(profile=profile)
        self.results: List[str] = []

    def tool(self, *args: str, expect: Optional[int] = 0) -> Dict[str, Any]:
        """ツールを --json で流す。expect が None なら終了コードは問わない。"""
        command = [
            sys.executable, str(TOOL), '--profile', self.profile, '--region', self.region,
            '--account-id', self.account_id, '--json', *args,
        ]
        completed = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if expect is not None and completed.returncode != expect:
            raise Failure(
                f'{" ".join(args)}: 終了コード {completed.returncode}（期待 {expect}）\n'
                f'stdout: {completed.stdout}\nstderr: {completed.stderr}'
            )
        return json.loads(completed.stdout)

    def kms(self, operation: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.aws.call('kms', operation, params, region=self.region)

    def check(self, name: str, condition: bool, detail: str = '') -> None:
        if not condition:
            raise Failure(f'{name}: {detail}')
        self.results.append(name)
        print(f'  ✓ {name}')

    def wait_alias(self, alias_name: str, present: bool) -> None:
        deadline = time.monotonic() + ALIAS_WAIT_SECONDS
        while time.monotonic() < deadline:
            names = {a['AliasName'] for a in self.kms('list-aliases').get('Aliases', [])}
            if (alias_name in names) == present:
                return
            time.sleep(3)
        raise Failure(f'別名 {alias_name} が{"現れません" if present else "消えません"}でした')


def scenario(runner: Runner, run_id: str, kmscli: Optional[str], created: List[str]) -> None:
    dry = runner.tool('create', '--dry-run', '--tag', f'{E2E_TAG}:{run_id}')
    runner.check('create --dry-run は何も作らない', dry.get('dryRun') is True and dry['accountId'] == runner.account_id)

    # 対話できないときは作らない（stdin は DEVNULL）
    aborted = runner.tool('create', '--tag', f'{E2E_TAG}:{run_id}', expect=1)
    runner.check('対話できず --yes も無ければ作らない', aborted == {'aborted': True})

    # 途中で止まっても鍵 ID が JSON に入るので、終了コードを確かめる前に後片付けの対象に入れる
    key = runner.tool('create', '--yes', '--tag', f'{E2E_TAG}:{run_id}', expect=None)
    if key.get('keyId'):
        created.append(key['keyId'])
    runner.check(
        'create で鍵と別名ができる',
        key.get('changed') is True and key['aliasName'] == f'alias/{key["address"]}', str(key),
    )

    metadata = runner.kms('describe-key', {'KeyId': key['keyId']})['KeyMetadata']
    runner.check(
        '鍵の仕様が N Suite の鍵と同じ',
        (metadata['KeySpec'], metadata['KeyUsage'], metadata['Origin']) == ('ECC_SECG_P256K1', 'SIGN_VERIFY', 'AWS_KMS'),
        str(metadata),
    )

    runner.wait_alias(key['aliasName'], present=True)
    # list は、検証用アカウントにもともとある別の鍵の注意で 1 になることがある。終了コードは問わず中身で確かめる
    listed = [e for e in runner.tool('list', '--verify', '--tags', expect=None)['keys'] if e['keyId'] == key['keyId']]
    runner.check('list --verify で照合が通る', len(listed) == 1 and listed[0].get('verified') is True, str(listed))
    runner.check('list --tags でタグが見える', (listed[0].get('tags') or {}).get(E2E_TAG) == run_id, str(listed))

    shown = runner.tool('show-address', '--key-id', key['keyArn'])
    runner.check('show-address が create と同じアドレス', shown['address'] == key['address'], str(shown))

    runner.tool('add-tags', '--key-id', key['keyId'], 'e2e-note:a:b')
    tags = {t['TagKey']: t['TagValue'] for t in runner.kms('list-resource-tags', {'KeyId': key['keyId']})['Tags']}
    runner.check('add-tags で値にコロンを含むタグが付く', tags.get('e2e-note') == 'a:b', str(tags))

    unchanged = runner.tool('set-alias', '--key-id', key['keyId'], '--yes')
    runner.check('set-alias は既にあれば変更なし', unchanged['changed'] is False, str(unchanged))

    runner.kms('delete-alias', {'AliasName': key['aliasName']})
    runner.wait_alias(key['aliasName'], present=False)
    restored = runner.tool('set-alias', '--key-id', key['keyId'], '--yes')
    runner.check('別名を外した鍵に set-alias で付け直せる', restored['changed'] is True, str(restored))

    if kmscli:
        compare_with_kmscli(runner, kmscli, key)


def compare_with_kmscli(runner: Runner, kmscli: str, key: Dict[str, Any]) -> None:
    env = dict(os.environ, AWS_PROFILE=runner.profile, AWS_REGION=runner.region)
    completed = subprocess.run([kmscli, 'show-address', key['keyId']], capture_output=True, text=True, env=env)
    address = completed.stdout.strip()
    runner.check(
        'nsuite-kmscli show-address と同じアドレス', completed.returncode == 0 and address == key['address'],
        f'nsuite-kmscli: {address!r}（終了コード {completed.returncode}, {completed.stderr.strip()}）, kms-key: {key["address"]}',
    )


def cleanup_key(runner: Runner, key_id: str) -> List[str]:
    """鍵の別名を外して削除を予約する。このスクリプトのタグが無い鍵には触らない。消せなかったものを返す。"""
    leftovers: List[str] = []
    tags = {t['TagKey'] for t in runner.kms('list-resource-tags', {'KeyId': key_id}).get('Tags', [])}
    if E2E_TAG not in tags:
        return [f'{key_id}: タグ {E2E_TAG} が無いので消しません']
    for entry in runner.kms('list-aliases', {'KeyId': key_id}).get('Aliases', []):
        attempt(leftovers, f'別名 {entry["AliasName"]}', lambda n=entry['AliasName']: runner.kms('delete-alias', {'AliasName': n}))
    state = runner.kms('describe-key', {'KeyId': key_id})['KeyMetadata']['KeyState']
    if state != 'PendingDeletion':
        attempt(leftovers, f'鍵 {key_id}', lambda: runner.kms('schedule-key-deletion', {'KeyId': key_id, 'PendingWindowInDays': 7}))
    print(f'  後片付け: {key_id}（7日後に削除）')
    return leftovers


def attempt(leftovers: List[str], name: str, action: Callable[[], Any]) -> None:
    try:
        action()
    except tool.AwsError as error:
        leftovers.append(f'{name}: {error}')


def find_e2e_keys(runner: Runner) -> List[str]:
    """このスクリプトのタグが付いた鍵を探す。別名の付かないまま残った鍵も見つけるため、別名でなく鍵の一覧から探す。"""
    keys = []
    for entry in runner.kms('list-keys').get('Keys', []):
        try:
            metadata = runner.kms('describe-key', {'KeyId': entry['KeyId']})['KeyMetadata']
            if metadata['KeyManager'] != 'CUSTOMER' or metadata['KeyState'] == 'PendingDeletion':
                continue
            tags = {t['TagKey'] for t in runner.kms('list-resource-tags', {'KeyId': entry['KeyId']}).get('Tags', [])}
        except tool.AwsError:
            continue  # 読めない鍵はこのスクリプトが作ったものではない
        if E2E_TAG in tags:
            keys.append(entry['KeyId'])
    return keys


def main() -> int:
    parser = argparse.ArgumentParser(description='nsuite_kms_key.py を検証用の AWS アカウントで確かめる')
    parser.add_argument('--profile', required=True)
    parser.add_argument('--account-id', required=True, type=tool.account_id, help='検証用アカウントの ID。profile の接続先と違えば中止する')
    parser.add_argument('--region', default='ap-northeast-1')
    parser.add_argument('--kmscli', help='nsuite-kmscli の実行ファイル。渡すとアドレスを突き合わせる')
    parser.add_argument('--cleanup', action='store_true', help='このスクリプトが作って残った鍵を消すだけ')
    args = parser.parse_args()

    runner = Runner(args.profile, args.region, args.account_id)
    actual = runner.aws.call('sts', 'get-caller-identity', region=args.region)['Account']
    if actual != args.account_id:
        print(f'中止: profile {args.profile} の接続先は {actual}（指定は {args.account_id}）', file=sys.stderr)
        return 2

    if args.cleanup:
        leftovers = [item for key_id in find_e2e_keys(runner) for item in cleanup_key(runner, key_id)]
        return report_leftovers(leftovers)

    run_id = datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')
    created: List[str] = []
    print(f'kms-key の E2E（run {run_id}、{args.account_id} / {args.region}）')
    started = time.monotonic()
    code = 0
    try:
        scenario(runner, run_id, args.kmscli, created)
    except (Failure, tool.AwsError) as error:
        print(f'  ✗ {error}', file=sys.stderr)
        code = 1
    finally:
        leftovers = [item for key_id in created for item in cleanup_key(runner, key_id)]
    print(f'{len(runner.results)} 件を確かめました（{time.monotonic() - started:.0f} 秒）')
    return report_leftovers(leftovers) or code


def report_leftovers(leftovers: List[str]) -> int:
    if not leftovers:
        return 0
    print('消せなかったもの:', file=sys.stderr)
    for item in leftovers:
        print(f'  - {item}', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
