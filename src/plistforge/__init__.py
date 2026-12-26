"""PlistForge — strict binary/XML property-list codec, auditor and CLI."""
from .core import (UID, Issue, PlistError, audit, binary_info, detect_format,
                   dumps_binary, dumps_xml, get_path, loads, loads_binary,
                   loads_xml, to_jsonable, type_summary)

__version__ = "1.0.0"
__all__ = ["UID", "Issue", "PlistError", "audit", "binary_info", "detect_format",
           "dumps_binary", "dumps_xml", "get_path", "loads", "loads_binary",
           "loads_xml", "to_jsonable", "type_summary", "__version__"]
