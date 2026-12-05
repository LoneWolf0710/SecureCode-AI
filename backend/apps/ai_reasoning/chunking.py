"""Symbol-anchored context windows for the AI reasoning pass (guide FR-2).

The LLM never sees a whole repository at once. Each artifact is split into
windows anchored on the symbols extracted during ingestion, padded with a few
lines of surrounding context, and emitted with a line-number gutter so every
finding it returns can be resolved to an exact file/line. Code that sits
outside any symbol (module-level statements, imports, top-level scripts) is
covered by `<module>` windows rather than being silently skipped.

Everything here is a pure function over plain data: the Celery task builds
`FileContext`s on its own thread (where the ORM is safe) and hands the chunks
to the worker thread. No database access happens during an LLM call.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# Context lines kept above and below each symbol span.
CHUNK_PADDING_LINES = 2
# Hard cap per window — bounds both prompt size and token spend.
MAX_CHUNK_LINES = 200
# Module-level runs shorter than this (blank lines, a lone import) are not
# worth a separate LLM call.
MIN_MODULE_GAP_LINES = 3
# Total windows per submission; the rest are logged and skipped.
MAX_CHUNKS = 40

MODULE_SYMBOL = "<module>"


@dataclass(frozen=True)
class FileContext:
    """One artifact's source and symbol table, detached from the ORM."""

    file_path: str
    language: str
    lines: tuple[str, ...]
    symbols: tuple[tuple[str, int, int], ...] = ()  # (name, start_line, end_line)

    @property
    def line_count(self) -> int:
        return len(self.lines)

    def enclosing_symbol(self, line: int) -> str:
        """Innermost symbol whose scope contains `line` ('' when none)."""
        best_name, best_span = "", None
        for name, start, end in self.symbols:
            if start <= line <= end:
                span = end - start
                if best_span is None or span <= best_span:
                    best_name, best_span = name, span
        return best_name

    def has_symbol(self, name: str) -> bool:
        return any(sym[0] == name for sym in self.symbols)


@dataclass(frozen=True)
class CodeChunk:
    """A contiguous, line-numbered window of one file."""

    context: FileContext
    symbol: str
    start_line: int
    end_line: int

    @property
    def file_path(self) -> str:
        return self.context.file_path

    @property
    def language(self) -> str:
        return self.context.language

    @property
    def numbered(self) -> str:
        """Source with absolute file line numbers prefixed to each line."""
        width = len(str(self.end_line))
        return "\n".join(
            f"{number:>{width}} | {text}"
            for number, text in zip(
                range(self.start_line, self.end_line + 1),
                self.context.lines[self.start_line - 1 : self.end_line],
            )
        )


def build_contexts(artifacts) -> dict[str, FileContext]:
    """Snapshot artifacts (+ their prefetched symbols) into plain contexts."""
    contexts: dict[str, FileContext] = {}
    for artifact in artifacts:
        lines = tuple(artifact.content.splitlines())
        symbols = tuple(
            sorted(
                (
                    (symbol.name, int(symbol.start_line), int(symbol.end_line))
                    for symbol in artifact.symbols.all()
                ),
                key=lambda item: (item[1], item[2]),
            )
        )
        contexts[artifact.file_path] = FileContext(
            file_path=artifact.file_path,
            language=artifact.language,
            lines=lines,
            symbols=symbols,
        )
    return contexts


def build_chunks(
    contexts: dict[str, FileContext], max_chunks: int = MAX_CHUNKS
) -> list[CodeChunk]:
    """Windows for every file, symbol-first, capped at `max_chunks`."""
    chunks: list[CodeChunk] = []
    for path in sorted(contexts):
        chunks.extend(_chunks_for(contexts[path]))
    if len(chunks) > max_chunks:
        logger.info(
            "AI reasoning capped at %d chunks (%d available); "
            "increase MAX_CHUNKS or reduce submission size to cover the rest",
            max_chunks,
            len(chunks),
        )
        chunks = chunks[:max_chunks]
    return chunks


def _chunks_for(context: FileContext) -> list[CodeChunk]:
    if context.line_count == 0:
        return []

    spans = _merged_symbol_spans(context)

    windows: list[tuple[int, int, str]] = []
    cursor = 1
    for start, end, name in spans:
        if start - cursor >= MIN_MODULE_GAP_LINES:
            windows.append((cursor, start - 1, MODULE_SYMBOL))
        windows.append((start, end, name))
        cursor = end + 1
    if context.line_count - cursor + 1 >= MIN_MODULE_GAP_LINES:
        windows.append((cursor, context.line_count, MODULE_SYMBOL))
    if not windows:
        windows = [(1, context.line_count, MODULE_SYMBOL)]

    windows.sort(key=lambda window: window[0])
    return [chunk for window in windows for chunk in _split(context, *window)]


def _merged_symbol_spans(context: FileContext) -> list[tuple[int, int, str]]:
    """Symbol spans padded by the context margin and merged where they overlap.

    Nested symbols (a class containing methods) would otherwise produce
    near-identical overlapping windows; merging keeps the outermost name.
    """
    spans: list[tuple[int, int, str]] = []
    for name, symbol_start, symbol_end in context.symbols:
        start = max(1, symbol_start - CHUNK_PADDING_LINES)
        end = min(context.line_count, max(symbol_end, symbol_start) + CHUNK_PADDING_LINES)
        if spans and start <= spans[-1][1] + 1:
            previous_start, previous_end, previous_name = spans[-1]
            spans[-1] = (previous_start, max(previous_end, end), previous_name)
        else:
            spans.append((start, end, name))
    return spans


def _split(context: FileContext, start: int, end: int, symbol: str) -> list[CodeChunk]:
    """Split an oversized window so no single prompt exceeds MAX_CHUNK_LINES."""
    chunks: list[CodeChunk] = []
    cursor = start
    while cursor <= end:
        window_end = min(end, cursor + MAX_CHUNK_LINES - 1)
        chunks.append(
            CodeChunk(
                context=context, symbol=symbol, start_line=cursor, end_line=window_end
            )
        )
        cursor = window_end + 1
    return chunks
