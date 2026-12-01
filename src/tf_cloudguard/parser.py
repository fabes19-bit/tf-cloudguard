from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from tf_cloudguard.models import ParsedTerraformProject, TerraformResource


@dataclass
class _Token:
    kind: str  # IDENT, STRING, NUMBER, LBRACE, RBRACE, LBRACK, RBRACK, LPAREN, RPAREN, EQ, COMMA, NEWLINE, EOF
    value: Any
    line: int
    pos: int


def _tokenize_hcl(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    n = len(text)
    i = 0
    line = 1

    while i < n:
        ch = text[i]

        # Whitespace
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "\n":
            tokens.append(_Token("NEWLINE", "\n", line, i))
            line += 1
            i += 1
            continue

        # Line comments (# or //)
        if ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    line += 1
                i += 1
            i += 2
            continue

        # Heredoc <<EOF or <<-EOF
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            j = i + 2
            strip_indent = False
            if j < n and text[j] == "-":
                strip_indent = True
                j += 1
            delim_start = j
            while j < n and (text[j].isalnum() or text[j] in ("_", "-")):
                j += 1
            delim = text[delim_start:j]
            if delim:
                while j < n and text[j] != "\n":
                    j += 1
                if j < n and text[j] == "\n":
                    line += 1
                    j += 1
                body_lines: list[str] = []
                start_line = line
                while j < n:
                    next_nl = text.find("\n", j)
                    if next_nl == -1:
                        raw_line = text[j:]
                        j = n
                    else:
                        raw_line = text[j:next_nl]
                        j = next_nl + 1
                        line += 1
                    candidate = raw_line.strip() if strip_indent else raw_line.rstrip("\r")
                    if candidate == delim:
                        break
                    body_lines.append(raw_line.rstrip("\r"))
                tokens.append(_Token("STRING", "\n".join(body_lines), start_line, i))
                i = j
                continue

        # Double-quoted string
        if ch == '"':
            start_pos = i
            start_line = line
            i += 1
            buf: list[str] = []
            interp_depth = 0
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    escape_map = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
                    buf.append(escape_map.get(nxt, nxt))
                    i += 2
                    continue
                if c == "$" and i + 1 < n and text[i + 1] == "{":
                    interp_depth += 1
                    buf.append("${")
                    i += 2
                    continue
                if c == "}" and interp_depth > 0:
                    interp_depth -= 1
                    buf.append("}")
                    i += 1
                    continue
                if c == '"' and interp_depth == 0:
                    i += 1
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
            tokens.append(_Token("STRING", "".join(buf), start_line, start_pos))
            continue

        # Single punctuation
        punct_map = {
            "{": "LBRACE",
            "}": "RBRACE",
            "[": "LBRACK",
            "]": "RBRACK",
            "(": "LPAREN",
            ")": "RPAREN",
            "=": "EQ",
            ",": "COMMA",
            ":": "COLON",
        }
        if ch in punct_map:
            tokens.append(_Token(punct_map[ch], ch, line, i))
            i += 1
            continue

        # Numbers (including negative numbers)
        if ch.isdigit() or (ch == "-" and i + 1 < n and text[i + 1].isdigit()):
            start_pos = i
            start_line = line
            if ch == "-":
                i += 1
            is_float = False
            while i < n and (text[i].isdigit() or text[i] == "."):
                if text[i] == ".":
                    if is_float:
                        break
                    is_float = True
                i += 1
            raw_num = text[start_pos:i]
            val: int | float = float(raw_num) if is_float else int(raw_num)
            tokens.append(_Token("NUMBER", val, start_line, start_pos))
            continue

        # Identifiers / dotted attribute paths (aws_vpc.main.id, true, false, null)
        if ch.isalpha() or ch in ("_", "$"):
            start_pos = i
            start_line = line
            while i < n and (text[i].isalnum() or text[i] in ("_", "-", ".", "*")):
                i += 1
            ident = text[start_pos:i]
            tokens.append(_Token("IDENT", ident, start_line, start_pos))
            continue

        # Other operator / character
        tokens.append(_Token("OP", ch, line, i))
        i += 1

    tokens.append(_Token("EOF", None, line, n))
    return tokens


class _HCLParser:
    def __init__(self, tokens: list[_Token], source_text: str) -> None:
        self.tokens = tokens
        self.source_text = source_text
        self.idx = 0

    def _peek(self, offset: int = 0) -> _Token:
        pos = self.idx + offset
        if pos >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[pos]

    def _skip_newlines(self) -> None:
        while self._peek().kind in ("NEWLINE", "COMMA"):
            self.idx += 1

    def _skip_nl_only(self) -> None:
        while self._peek().kind == "NEWLINE":
            self.idx += 1

    def _consume(self, expected_kind: Optional[str] = None) -> _Token:
        tok = self._peek()
        if expected_kind and tok.kind != expected_kind:
            raise ValueError(
                f"Expected {expected_kind}, got {tok.kind} ({tok.value!r}) at line {tok.line}"
            )
        self.idx += 1
        return tok

    def parse_top_level(self) -> dict[str, Any]:
        resources: list[dict[str, Any]] = []
        variables: dict[str, Any] = {}
        locals_dict: dict[str, Any] = {}

        while self._peek().kind != "EOF":
            self._skip_newlines()
            tok = self._peek()
            if tok.kind == "EOF":
                break
            if tok.kind != "IDENT":
                self.idx += 1
                continue

            block_type = self._consume("IDENT").value
            labels: list[str] = []
            while self._peek().kind in ("STRING", "IDENT"):
                labels.append(str(self._consume().value))

            if self._peek().kind == "EQ":
                # Unexpected top-level assignment; skip value
                self._consume("EQ")
                _ = self._parse_value()
                continue

            if self._peek().kind != "LBRACE":
                # Skip unknown line
                while self._peek().kind not in ("NEWLINE", "EOF"):
                    self.idx += 1
                continue

            start_line = tok.line
            start_pos = tok.pos
            attrs, end_line, end_pos = self._parse_block_with_bounds()

            if block_type == "resource" and len(labels) >= 2:
                resources.append(
                    {
                        "resource_type": labels[0],
                        "name": labels[1],
                        "address": f"{labels[0]}.{labels[1]}",
                        "start_line": start_line,
                        "end_line": end_line,
                        "attributes": attrs,
                        "raw_hcl": self.source_text[start_pos : end_pos + 1],
                    }
                )
            elif block_type == "variable" and len(labels) >= 1:
                variables[labels[0]] = attrs.get("default")
            elif block_type == "locals":
                locals_dict.update(attrs)

        return {
            "resources": resources,
            "variables": variables,
            "locals": locals_dict,
        }

    def _parse_block_with_bounds(self) -> tuple[dict[str, Any], int, int]:
        self._consume("LBRACE")
        result: dict[str, Any] = {}

        while True:
            self._skip_newlines()
            tok = self._peek()
            if tok.kind == "EOF":
                return result, tok.line, tok.pos
            if tok.kind == "RBRACE":
                end_tok = self._consume("RBRACE")
                return result, end_tok.line, end_tok.pos

            if tok.kind not in ("IDENT", "STRING"):
                self.idx += 1
                continue

            key = str(self._consume().value)

            # Determine if attribute assignment (key = value) or nested block (key [labels...] { ... })
            if self._peek().kind == "EQ":
                self._consume("EQ")
                val = self._parse_value()
                result[key] = val
            else:
                nested_labels: list[str] = []
                while self._peek().kind in ("STRING", "IDENT"):
                    nested_labels.append(str(self._consume().value))
                if self._peek().kind == "LBRACE":
                    nested_body, _, _ = self._parse_block_with_bounds()
                    if nested_labels:
                        # Store labeled sub-block under key -> label
                        container = result.setdefault(key, {})
                        if isinstance(container, dict):
                            container[nested_labels[0]] = nested_body
                    else:
                        # Repeated unlabeled blocks (e.g., ingress { ... }, egress { ... }, rule { ... })
                        if key in result:
                            if isinstance(result[key], list):
                                result[key].append(nested_body)
                            else:
                                result[key] = [result[key], nested_body]
                        else:
                            result[key] = [nested_body] if key in {
                                "ingress",
                                "egress",
                                "rule",
                                "grant",
                                "cors_rule",
                                "subnet_mapping",
                                "ebs_block_device",
                                "root_block_device",
                            } else nested_body
                else:
                    # Fallback: skip to newline
                    while self._peek().kind not in ("NEWLINE", "RBRACE", "EOF"):
                        self.idx += 1

    def _parse_value(self) -> Any:
        self._skip_nl_only()
        tok = self._peek()

        if tok.kind == "LBRACK":
            return self._parse_list()
        if tok.kind == "LBRACE":
            return self._parse_map()
        if tok.kind == "STRING":
            val = self._consume("STRING").value
            return _normalize_string_ref(val)
        if tok.kind == "NUMBER":
            return self._consume("NUMBER").value
        if tok.kind == "IDENT":
            ident = self._consume("IDENT").value
            # Function call like cidrsubnet(...), jsonencode(...)
            if self._peek().kind == "LPAREN":
                args_str = self._consume_balanced_parens()
                return f"{ident}{args_str}"
            if ident == "true":
                return True
            if ident == "false":
                return False
            if ident == "null":
                return None
            # Handle optional index like aws_subnet.public[0].id
            suffix = ""
            while self._peek().kind == "LBRACK":
                idx_val = self._parse_list()
                suffix += f"[{idx_val[0] if idx_val else ''}]"
                if self._peek().kind == "IDENT" and str(self._peek().value).startswith("."):
                    suffix += str(self._consume("IDENT").value)
            return f"{ident}{suffix}"

        # Fallback: consume single token
        self.idx += 1
        return tok.value

    def _consume_balanced_parens(self) -> str:
        parts: list[str] = []
        depth = 0
        while self._peek().kind != "EOF":
            tok = self._consume()
            if tok.kind == "LPAREN":
                depth += 1
                parts.append("(")
            elif tok.kind == "RPAREN":
                depth -= 1
                parts.append(")")
                if depth <= 0:
                    break
            elif tok.kind == "STRING":
                parts.append(f'"{tok.value}"')
            elif tok.value is not None:
                parts.append(str(tok.value))
        return "".join(parts)

    def _parse_list(self) -> list[Any]:
        self._consume("LBRACK")
        items: list[Any] = []
        while True:
            self._skip_newlines()
            tok = self._peek()
            if tok.kind in ("RBRACK", "EOF"):
                if tok.kind == "RBRACK":
                    self._consume("RBRACK")
                break
            items.append(self._parse_value())
            self._skip_newlines()
        return items

    def _parse_map(self) -> dict[str, Any]:
        self._consume("LBRACE")
        mapping: dict[str, Any] = {}
        while True:
            self._skip_newlines()
            tok = self._peek()
            if tok.kind in ("RBRACE", "EOF"):
                if tok.kind == "RBRACE":
                    self._consume("RBRACE")
                break
            if tok.kind not in ("IDENT", "STRING"):
                self.idx += 1
                continue
            k = str(self._consume().value)
            if self._peek().kind in ("EQ", "COLON"):
                self._consume()
                mapping[k] = self._parse_value()
            elif self._peek().kind == "LBRACE":
                nested, _, _ = self._parse_block_with_bounds()
                mapping[k] = nested
        return mapping


def _normalize_string_ref(val: str) -> str:
    """Normalize exact Terraform interpolation strings like '${aws_vpc.main.id}' to 'aws_vpc.main.id'."""
    stripped = val.strip()
    if stripped.startswith("${") and stripped.endswith("}") and stripped.count("${") == 1:
        inner = stripped[2:-1].strip()
        if all(c.isalnum() or c in "._-[]" for c in inner):
            return inner
    return val


def parse_hcl_text(text: str, file_path: str = "<memory>") -> ParsedTerraformProject:
    """Parse Terraform HCL text into a structured ParsedTerraformProject."""
    tokens = _tokenize_hcl(text)
    parser = _HCLParser(tokens, text)
    parsed = parser.parse_top_level()

    resources = [
        TerraformResource(
            resource_type=item["resource_type"],
            name=item["name"],
            address=item["address"],
            file_path=file_path,
            start_line=item["start_line"],
            end_line=item["end_line"],
            attributes=item["attributes"],
            raw_hcl=item["raw_hcl"],
        )
        for item in parsed["resources"]
    ]
    return ParsedTerraformProject(
        root_path=file_path,
        files=[file_path],
        resources=resources,
        variables=parsed["variables"],
        locals=parsed["locals"],
    )


def parse_terraform_path(target: str | Path) -> ParsedTerraformProject:
    """Parse a single .tf file or recursively parse all .tf files in a directory."""
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Terraform path does not exist: {path}")

    if path.is_file():
        tf_files = [path]
    else:
        tf_files = sorted(
            p
            for p in path.rglob("*.tf")
            if ".terraform" not in p.parts and ".venv" not in p.parts
        )

    all_resources: list[TerraformResource] = []
    all_vars: dict[str, Any] = {}
    all_locals: dict[str, Any] = {}
    scanned_files: list[str] = []

    for tf_file in tf_files:
        text = tf_file.read_text(encoding="utf-8")
        sub = parse_hcl_text(text, str(tf_file))
        scanned_files.append(str(tf_file))
        all_resources.extend(sub.resources)
        all_vars.update(sub.variables)
        all_locals.update(sub.locals)

    return ParsedTerraformProject(
        root_path=str(path),
        files=scanned_files,
        resources=all_resources,
        variables=all_vars,
        locals=all_locals,
    )
