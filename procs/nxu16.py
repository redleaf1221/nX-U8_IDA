# -*- coding: utf-8 -*-
"""nX-U16/100 processor module for IDA (thin wrapper around nxu8_ida)."""
import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
for p in (_here, os.path.join(_here, "..")):
    if p not in sys.path:
        sys.path.append(p)

import nxu8_ida


def PROCESSOR_ENTRY():
    return nxu8_ida.nxu16_processor_t()
