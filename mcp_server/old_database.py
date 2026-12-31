"""Say where findings went when an earlier version's database is still in the start directory."""

from __future__ import annotations

import logging
import os

# engine.findings_db reads these, in this order.
_DB_VARIABLES = ("PTAI_DB_PATH", "PENTEST_DB_PATH", "PENTEST_AI_DB_PATH")
_OLD_DEFAULT = "pentest_findings.db"


def warn_about_old_database(db_path: str, logger: logging.Logger) -> None:
    """Warn once per start that `./pentest_findings.db`, the servers' old default, is not read.

    The file is neither opened nor moved. Logging goes to stderr; stdout is the MCP protocol.
    """
    if any(os.environ.get(name, "").strip() for name in _DB_VARIABLES):
        return
    old = os.path.abspath(_OLD_DEFAULT)
    if os.path.isfile(old):
        logger.warning(
            "Findings are now stored in %s. Those an earlier version saved in %s are still there but are not shown; "
            "to use that file instead, set PTAI_DB_PATH to its path and restart.",
            db_path,
            old,
        )
