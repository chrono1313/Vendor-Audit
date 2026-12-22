"""Vendor Audit — passive domain security and maturity audit.

Package entry point. The heavy imports (dnspython, requests, httpx, etc.)
live inside the submodules and are only loaded when the CLI actually runs,
so `import vendor_audit` stays cheap.
"""

# The one place the version is written (4.1.20). Every module takes it from
# here, pyproject.toml reads it from this file, and tools/build_rubric.py
# copies it into rubric.json.
__version__ = "4.1.32"


def main():
    """Console-script entry point.

    Imported lazily so that `import vendor_audit` doesn't pay the cost of
    pulling in dnspython / requests / httpx / tldextract.
    """
    from .cli import main as _main
    return _main()
