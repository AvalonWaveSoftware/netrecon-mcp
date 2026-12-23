"""Public tool schemas and strict input validation."""
from typing import Any

ERROR_CODES = ("INVALID_INPUT", "TARGET_DENIED", "RESOLUTION_FAILED", "CAPABILITY_UNAVAILABLE",
               "BUSY", "TIMEOUT", "TOOL_FAILED", "INTERNAL_ERROR")
TOOL_NAMES = ("ping", "nmap_scan", "dig_lookup", "whois_lookup", "tracepath")
DIG_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "TXT", "CAA", "SRV")
_TEXT = {"type": "string", "minLength": 1, "maxLength": 253}
TOOL_INPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    "ping": {"type": "object", "properties": {"target": dict(_TEXT)}, "required": ["target"], "additionalProperties": False},
    "nmap_scan": {"type": "object", "properties": {"target": dict(_TEXT), "ports": {"type": "array", "minItems": 1, "maxItems": 20, "uniqueItems": True, "items": {"type": "integer", "minimum": 1, "maximum": 65535}}}, "required": ["target", "ports"], "additionalProperties": False},
    "dig_lookup": {"type": "object", "properties": {"name": dict(_TEXT), "type": {"type": "string", "enum": list(DIG_RECORD_TYPES)}}, "required": ["name", "type"], "additionalProperties": False},
    "whois_lookup": {"type": "object", "properties": {"domain": dict(_TEXT)}, "required": ["domain"], "additionalProperties": False},
    "tracepath": {"type": "object", "properties": {"target": dict(_TEXT)}, "required": ["target"], "additionalProperties": False},
}
TOOL_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object", "properties": {
        "ok": {"type": "boolean"}, "tool": {"type": "string", "enum": [*TOOL_NAMES, "unknown"]},
        "exit_code": {"type": ["integer", "null"]}, "stdout": {"type": "string"},
        "stderr": {"type": "string"}, "truncated": {"type": "boolean"},
        "untrusted_output": {"type": "boolean"},
        "error": {"anyOf": [{"type": "null"}, {"type": "object", "properties": {
            "code": {"type": "string", "enum": list(ERROR_CODES)}, "message": {"type": "string"}},
            "required": ["code", "message"], "additionalProperties": False}]},
    }, "required": ["ok", "tool", "exit_code", "stdout", "stderr", "truncated", "untrusted_output", "error"],
    "additionalProperties": False,
}


class InputValidationError(ValueError):
    pass


def validate_tool_input(tool_name: str, arguments: Any) -> dict[str, Any]:
    if tool_name not in TOOL_INPUT_SCHEMAS or not isinstance(arguments, dict):
        raise InputValidationError("Invalid tool input")
    schema = TOOL_INPUT_SCHEMAS[tool_name]
    if set(arguments) != set(schema["required"]):
        raise InputValidationError("Invalid tool input")
    for key, value in arguments.items():
        prop = schema["properties"][key]
        if prop["type"] == "string":
            if not isinstance(value, str) or not 1 <= len(value) <= 253:
                raise InputValidationError("Invalid tool input")
            if "enum" in prop and value not in prop["enum"]:
                raise InputValidationError("Invalid tool input")
        else:
            if (not isinstance(value, list) or not 1 <= len(value) <= 20
                    or any(type(x) is not int or not 1 <= x <= 65535 for x in value)
                    or len(set(value)) != len(value)):
                raise InputValidationError("Invalid tool input")
    return dict(arguments)
