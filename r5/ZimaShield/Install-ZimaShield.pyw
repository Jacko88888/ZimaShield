#!/usr/bin/env python3
"""Launch the local desktop installation wizard without opening a terminal."""
from pathlib import Path
import runpy
runpy.run_path(str(Path(__file__).resolve().with_name('installer_gui.py')),run_name='__main__')
