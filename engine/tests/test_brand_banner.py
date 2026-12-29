# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The RAT Flea Cyber install/CLI banner and product identity."""
import os
import subprocess
import sys

import ratflea_engine
from ratflea_engine import __version__, brand


def test_ascii_banner_carries_the_brand_and_product():
    out = brand.ascii_banner(__version__)
    assert "RAT FLEA CYBER" in out
    assert brand.PRODUCT == "RAT Flea DevSec" and brand.COMPANY == "RAT Flea Cyber"
    assert __version__ in out
    assert out.isascii()                      # prints cleanly in any shell/encoding


def test_version_command_prints_banner():
    engine_root = os.path.dirname(os.path.dirname(os.path.abspath(ratflea_engine.__file__)))
    env = {**os.environ, "PYTHONPATH": engine_root}
    r = subprocess.run([sys.executable, "-m", "ratflea_engine.cli", "version"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert "RAT FLEA CYBER" in r.stdout and __version__ in r.stdout
