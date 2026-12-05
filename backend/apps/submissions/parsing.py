"""Language detection + syntax parsing + symbol extraction (guide FR-1/FR-2).

Primary engine: Tree-sitter (deterministic AST across Python/JS/TS/Java).
Fallback: stdlib `ast` for Python, regex heuristic scanners for JS/TS/Java —
used when tree-sitter-languages native wheels are unavailable (e.g. Windows).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

logger = logging.getLogger(__name__)

try:  # pragma: no cover - availability depends on platform wheels
    from tree_sitter_languages import get_parser  # type: ignore

    TREE_SITTER_AVAILABLE = get_parser("python") is not None
except Exception:  # pragma: no cover
    get_parser = None  # type: ignore
    TREE_SITTER_AVAILABLE = False
    logger.warning(
        "tree-sitter unavailable; falling back to regex/stdlib symbol extraction"
    )


EXTENSION_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".cs": "csharp",
}

IGNORED_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "dist", "build",
    "__pycache__", ".idea", ".pytest_cache", "coverage", "target",
}


@dataclass
class SymbolInfo:
    name: str
    kind: str  # function | class | method
    start_line: int
    end_line: int


@dataclass
class ParseResult:
    language: str
    parse_ok: bool
    symbols: list[SymbolInfo] = field(default_factory=list)


def detect_language(file_path: str, fallback: str = "unknown") -> str:
    ext = PurePosixPath(file_path.replace("\\", "/")).suffix.lower()
    return EXTENSION_LANGUAGE.get(ext, fallback)


def _parse_with_tree_sitter(language: str, source: str) -> ParseResult:
    parser = get_parser(language)
    tree = parser.parse(source.encode("utf-8"))
    symbols: list[SymbolInfo] = []

    # node-type → (kind) per language
    wanted = {
        "python": {"function_definition": "function", "class_definition": "class"},
        "javascript": {"function_declaration": "function", "class_declaration": "class"},
        "typescript": {
            "function_declaration": "function",
            "class_declaration": "class",
            "method_definition": "method",
        },
        "java": {"class_declaration": "class", "method_declaration": "method"},
    }.get(language, {})

    def name_of(node) -> str:
        for child in node.children:
            if child.type == "identifier":
                return child.text.decode("utf-8", errors="replace")
            if child.type == "name":  # java class
                return child.text.decode("utf-8", errors="replace")
        return "<anonymous>"

    def walk(node):
        kind = wanted.get(node.type)
        if kind:
            symbols.append(
                SymbolInfo(
                    name=name_of(node),
                    kind=kind,
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                )
            )
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return ParseResult(language=language, parse_ok=True, symbols=symbols)


def _symbols_regex_python(source: str) -> list[SymbolInfo]:
    symbols: list[SymbolInfo] = []
    lines = source.splitlines()
    pattern = re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)|^(\s*)class\s+([A-Za-z_]\w*)")
    decls: list[tuple[int, int, str, str]] = []  # (line, indent, name, kind)
    for i, line in enumerate(lines, start=1):
        m = pattern.match(line)
        if not m:
            continue
        indent = len(m.group(1) or m.group(3) or "")
        if m.group(2):
            decls.append((i, indent, m.group(2), "function"))
        else:
            decls.append((i, indent, m.group(4), "class"))
    for idx, (line, indent, name, kind) in enumerate(decls):
        end = len(lines)
        for next_line, next_indent, *_ in decls[idx + 1 :]:
            if next_indent < indent:
                end = next_line - 1
                break
            if next_indent == indent and next_line > line:
                end = next_line - 1
                break
        symbols.append(SymbolInfo(name=name, kind=kind, start_line=line, end_line=end))
    return symbols


_JS_DECL = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?"
    r"(?:(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)"
    r"|class\s+([A-Za-z_$][\w$]*)"
    r"|const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function|[^\w$]))"
)
_JAVA_DECL = re.compile(
    r"^\s*(?:public|protected|private|static|final|\s)*"
    r"(?:class|interface|enum)\s+([A-Za-z_]\w*)"
    r"|^\s*(?:public|protected|private)\s+(?:static\s+)?[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\("
)
_GO_DECL = re.compile(r"^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)")


def _symbols_regex(source: str, language: str) -> list[SymbolInfo]:
    symbols: list[SymbolInfo] = []
    lines = source.splitlines()
    if language in {"javascript", "typescript"}:
        pattern = _JS_DECL
    elif language == "go":
        pattern = _GO_DECL
    else:
        pattern = _JAVA_DECL

    for i, line in enumerate(lines, start=1):
        m = pattern.match(line)
        if not m:
            continue
        name = next((g for g in m.groups() if g), None)
        if not name:
            continue
        kind = "class" if re.search(r"\bclass\b|\binterface\b|\benum\b", line) else "function"
        symbols.append(SymbolInfo(name=name, kind=kind, start_line=i, end_line=i))
    return symbols


def _syntax_ok(language: str, source: str) -> bool:
    if language == "python":
        import ast

        try:
            ast.parse(source)
            return True
        except SyntaxError:
            return False
    if language in {"javascript", "typescript", "java", "go", "c", "cpp", "rust", "csharp"}:
        stripped = re.sub(r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"",
                          "", source, flags=re.S)
        return stripped.count("{") == stripped.count("}") and stripped.count("(") == stripped.count(")")
    return True


def parse_file(language: str, source: str) -> ParseResult:
    """Parse one source file; returns syntax status + extracted symbols."""
    if language not in {"python", "javascript", "typescript", "java", "go", "c", "cpp", "rust", "csharp"}:
        return ParseResult(language=language, parse_ok=True, symbols=[])

    if TREE_SITTER_AVAILABLE and language != "python":
        # Tree-sitter for JS/TS/Java; for Python prefer stdlib ast (always present,
        # exact semantics for indentation-sensitive symbol scopes).
        try:
            return _parse_with_tree_sitter(language, source)
        except Exception as exc:  # pragma: no cover
            logger.warning("tree-sitter parse failed for %s: %s", language, exc)

    if language == "python":
        ok = _syntax_ok(language, source)
        symbols = _symbols_regex_python(source) if ok else []
        return ParseResult(language=language, parse_ok=ok, symbols=symbols)

    return ParseResult(
        language=language,
        parse_ok=_syntax_ok(language, source),
        symbols=_symbols_regex(source, language),
    )


def enclosing_symbol(symbols: list[SymbolInfo], line: int) -> str:
    """Smallest symbol whose [start, end] span contains `line` (guide §2.1)."""
    best: SymbolInfo | None = None
    for sym in symbols:
        if sym.start_line <= line <= sym.end_line:
            if best is None or (sym.end_line - sym.start_line) <= (best.end_line - best.start_line):
                best = sym
    return best.name if best else ""
