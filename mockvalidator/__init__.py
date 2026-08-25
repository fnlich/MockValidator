"""MockValidator: a standalone probe that speaks the Hone/RLVR validator wire.

It reads problems from disk, sends each one to every miner in a list as a
signed ``POST /solve``, and writes down exactly what came back.
"""

__version__ = "1.0.0"
