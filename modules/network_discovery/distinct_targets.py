"""
DistinctTargets now lives in slips_files/common/scan_progress.py so other
modules can use it too. It's imported here so the old import path still works.
"""

from slips_files.common.scan_progress import DistinctTargets

__all__ = ["DistinctTargets"]
