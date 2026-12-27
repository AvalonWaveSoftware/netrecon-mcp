"""Public tool schemas and strict input validation."""
from typing import Any

ERROR_CODES = ("INVALID_INPUT", "TARGET_DENIED", "RESOLUTION_FAILED", "CAPABILITY_UNAVAILABLE",
               "BUSY", "TIMEOUT", "TOOL_FAILED", "INTERNAL_ERROR")
TOOL_NAMES = ("ping", "nmap_scan", "dig_lookup", "whois_lookup", "tracepath", "http_check")
DIG_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "TXT", "CAA", "SRV")
_TEXT = {"type": "string", "minLength": 1, "maxLength": 253}
TOOL_INPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    "ping": {"type": "object", "properties": {"target": dict(_TEXT)}, "required": ["target"], "additionalProperties": False},
    "nmap_scan": {"type": "object", "properties": {
        "target": dict(_TEXT),
        "ports": {"type": "array", "minItems": 1, "maxItems": 20, "uniqueItems": True,
                  "items": {"type": "integer", "minimum": 1, "maximum": 65535}},
        "scan_type": {"type": "string", "enum": ["connect", "syn", "udp", "ping"],
                      "default": "connect"},
        "service_detection": {"type": "boolean", "default": False},
        "os_detection": {"type": "boolean", "default": False},
        "timing": {"type": "string", "enum": ["T2", "T3", "T4"], "default": "T3"},
        "reason": {"type": "boolean", "default": False},
        "skip_discovery": {"type": "boolean", "default": True},
        "top_ports": {"type": "integer", "minimum": 1, "maximum": 100},
    }, "required": ["target"], "additionalProperties": False},
    "dig_lookup": {"type": "object", "properties": {
        "name": dict(_TEXT), "type": {"type": "string", "enum": list(DIG_RECORD_TYPES)},
        "server": dict(_TEXT),
    }, "required": ["name", "type"], "additionalProperties": False},
    "whois_lookup": {"type": "object", "properties": {"domain": dict(_TEXT)}, "required": ["domain"], "additionalProperties": False},
    "tracepath": {"type": "object", "properties": {"target": dict(_TEXT)}, "required": ["target"], "additionalProperties": False},
    "http_check": {"type": "object", "properties": {
        "url": {"type": "string", "minLength": 1, "maxLength": 2048},
        "method": {"type": "string", "enum": ["GET", "HEAD"]},
        "timeout_s": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10},
        "max_redirects": {"type": "integer", "minimum": 0, "maximum": 3, "default": 0}},
        "required": ["url", "method"], "additionalProperties": False},
}
TOOL_SCHEMAS = TOOL_INPUT_SCHEMAS
TOOL_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object", "properties": {
        "ok": {"type": "boolean"}, "tool": {"type": "string", "enum": [*TOOL_NAMES[:-1], "unknown"]},
        "exit_code": {"type": ["integer", "null"]}, "stdout": {"type": "string"},
        "stderr": {"type": "string"}, "truncated": {"type": "boolean"},
        "untrusted_output": {"type": "boolean"},
        "error": {"anyOf": [{"type": "null"}, {"type": "object", "properties": {
            "code": {"type": "string", "enum": list(ERROR_CODES)}, "message": {"type": "string"}},
            "required": ["code", "message"], "additionalProperties": False}]},
    }, "required": ["ok", "tool", "exit_code", "stdout", "stderr", "truncated", "untrusted_output", "error"],
    "additionalProperties": False,
}


HTTP_CHECK_OUTPUT_SCHEMA = {
    "type": "object", "properties": {**TOOL_OUTPUT_SCHEMA["properties"],
        "tool": {"type": "string", "enum": ["http_check"]},
        "exit_code": {"type": "null"}, "stdout": {"type": "string", "enum": [""]},
        "stderr": {"type": "string", "enum": [""]},
        "untrusted_output": {"type": "boolean", "enum": [True]},
        "data": {"type": "object", "properties": {
            "status_code": {"type": ["integer", "null"]},
            "headers": {"type": "array", "items": {"type": "object", "properties": {
                "name": {"type": "string"}, "value": {"type": "string"}},
                "required": ["name", "value"], "additionalProperties": False}},
            "final_url": {"type": ["string", "null"]},
            "elapsed_ms": {"type": "integer"}, "redirects_followed": {"type": "integer"},
            "tls": {"type": ["object", "null"]}},
            "required": ["status_code", "headers", "final_url", "elapsed_ms", "redirects_followed", "tls"],
            "additionalProperties": False}},
    "required": [*TOOL_OUTPUT_SCHEMA["required"], "data"], "additionalProperties": False}


class InputValidationError(ValueError):
    pass


def validate_tool_input(tool_name: str, arguments: Any) -> dict[str, Any]:
    if tool_name not in TOOL_INPUT_SCHEMAS or not isinstance(arguments, dict):
        raise InputValidationError("Invalid tool input")
    schema = TOOL_INPUT_SCHEMAS[tool_name]
    if not set(schema["required"]) <= set(arguments) or not set(arguments) <= set(schema["properties"]):
        raise InputValidationError("Invalid tool input")
    for key, value in arguments.items():
        prop = schema["properties"][key]
        if prop["type"] == "string":
            if not isinstance(value, str) or not prop.get("minLength", 1) <= len(value) <= prop.get("maxLength", 253):
                raise InputValidationError("Invalid tool input")
            if "enum" in prop and value not in prop["enum"]:
                raise InputValidationError("Invalid tool input")
        elif prop["type"] == "integer":
            if type(value) is not int or not prop["minimum"] <= value <= prop["maximum"]:
                raise InputValidationError("Invalid tool input")
        elif prop["type"] == "boolean":
            if type(value) is not bool:
                raise InputValidationError("Invalid tool input")
        else:
            if (not isinstance(value, list) or not 1 <= len(value) <= 20
                    or any(type(x) is not int or not 1 <= x <= 65535 for x in value)
                    or len(set(value)) != len(value)):
                raise InputValidationError("Invalid tool input")
    result = {**{k: v["default"] for k, v in schema["properties"].items() if "default" in v},
              **arguments}
    if tool_name == "nmap_scan":
        has_ports = "ports" in arguments
        has_top_ports = "top_ports" in arguments
        if has_ports and has_top_ports:
            raise InputValidationError("Invalid tool input")
        if result["scan_type"] == "ping":
            if (has_ports or has_top_ports or result["service_detection"] or result["os_detection"]
                    or arguments.get("skip_discovery") is True):
                raise InputValidationError("Invalid tool input")
            if "skip_discovery" not in arguments:
                result["skip_discovery"] = False
        elif not (has_ports or has_top_ports):
            raise InputValidationError("Invalid tool input")
    return result
