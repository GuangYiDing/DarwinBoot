#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compile and run Test/test_identity.c under ASan+UBSan against DarwinIdentity.h."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DRIVER_DIR = ROOT / 'DarwinBootPkg' / 'Driver'
TEST_C = ROOT / 'Test' / 'test_identity.c'

with tempfile.TemporaryDirectory(prefix='darwinboot-identity-') as tmp:
    exe = Path(tmp) / 'test_identity'
    subprocess.run(
        [
            'clang', '-std=c11', '-O1', '-g',
            '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined',
            '-I', str(DRIVER_DIR),
            str(TEST_C), '-o', str(exe),
        ],
        check=True,
    )
    res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
    print(res.stdout.strip())
