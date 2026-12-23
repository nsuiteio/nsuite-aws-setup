"""Terraform のモジュールが書くポリシーの文面が、Python 版と同じかを確かめる（AWS には接続しない）。

terraform/modules/policies はプロバイダーを使わないので、一時ディレクトリから呼んで apply すれば
（リソースは無く、出力だけが state に入る）、文面を取り出せる。Python 版の onboard は鍵を並べ替えて
NsuiteKmsSign を書き、いまの文面と dict で比べて「変更なし」を決めるので、Terraform が書いた文面が
これと一致しないと、Terraform 管理の署名者に onboard を流したときに止まってしまう。

terraform が無い環境では skip する。CI では KMS_SIGNER_REQUIRE_TERRAFORM=1 を付けて、skip ではなく失敗にする。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from typing import Dict, List

import nsuite_kms_signer as tool

POLICIES_MODULE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'terraform', 'modules', 'policies')
KEY_A = 'arn:aws:kms:ap-northeast-1:123456789012:key/aaaaaaaa-0000-0000-0000-000000000000'
KEY_B = 'arn:aws:kms:ap-northeast-1:123456789012:key/bbbbbbbb-0000-0000-0000-000000000000'


def render_policies(key_arns: List[str]) -> Dict[str, object]:
    """modules/policies に key_arns を渡して apply し、2つの文面を dict で返す。"""
    with tempfile.TemporaryDirectory() as work:
        # ローカルのモジュールは ./ か ../ で始まるパスでしか参照できないので、作業ディレクトリに写す
        shutil.copytree(POLICIES_MODULE, os.path.join(work, 'policies'))
        with open(os.path.join(work, 'main.tf'), 'w', encoding='utf-8') as f:
            f.write(
                'module "p" {\n'
                '  source   = "./policies"\n'
                f'  key_arns = {json.dumps(key_arns)}\n'
                '}\n'
                'output "kms" { value = module.p.kms_sign_policy }\n'
                'output "require" { value = module.p.require_mfa_policy }\n'
            )
        env = {**os.environ, 'TF_IN_AUTOMATION': '1', 'CHECKPOINT_DISABLE': '1'}
        for args in (['init', '-input=false'], ['apply', '-input=false', '-auto-approve']):
            subprocess.run(['terraform', *args], cwd=work, env=env, check=True, capture_output=True, timeout=120)
        out = subprocess.run(
            ['terraform', 'output', '-json'], cwd=work, env=env, check=True, capture_output=True, timeout=60
        )
        values = json.loads(out.stdout)
        return {name: json.loads(values[name]['value']) for name in ('kms', 'require')}


class TerraformContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which('terraform') is None:
            if os.environ.get('KMS_SIGNER_REQUIRE_TERRAFORM') == '1':
                raise AssertionError('KMS_SIGNER_REQUIRE_TERRAFORM=1 なのに terraform コマンドが無い')
            raise unittest.SkipTest('terraform コマンドが無いので skip（CI では KMS_SIGNER_REQUIRE_TERRAFORM=1 で失敗にする）')

    def test_鍵が1つでもPython版と同じ文面になる(self) -> None:
        # 鍵が1つでも Resource は配列のまま（Python 版も配列で書く）
        rendered = render_policies([KEY_A])
        self.assertEqual(rendered['kms'], tool.build_kms_policy([KEY_A]))
        self.assertEqual(rendered['require'], tool.build_require_mfa_policy())

    def test_鍵の順番違いと重複は並べ替えてPython版と同じ文面になる(self) -> None:
        rendered = render_policies([KEY_B, KEY_A, KEY_B])
        self.assertEqual(rendered['kms'], tool.build_kms_policy(sorted({KEY_A, KEY_B})))


if __name__ == '__main__':
    unittest.main()
