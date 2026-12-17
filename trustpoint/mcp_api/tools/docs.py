# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only Trustpoint documentation tools."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from django.conf import settings
from django.utils.translation import gettext as _

from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import PAGING_PROPERTIES, page_args, page_result
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from users.models import TrustpointUser

DEFAULT_SEARCH_LIMIT = 10
MAX_SEARCH_LIMIT = 20
DEFAULT_READ_CHARS = 50_000
MAX_READ_CHARS = 50_000
MAX_EXCERPT_CHARS = 300
READTHEDOCS_BASE_URL = 'https://trustpoint.readthedocs.io/en/latest/'
_HEADING = re.compile(r'^(#{1,6})\s+(.+?)\s*#*\s*$')
_FENCE = re.compile(r'^\s*(`{3,}|~{3,})(.*)$')
_TOKEN = re.compile(r'[a-z0-9]+')
_WHITESPACE = re.compile(r'\s+')


class _Section(NamedTuple):
    path: str
    title: str
    heading: str
    body: str


def _docs_root() -> Path:
    """Return the resolved documentation source directory."""
    return (settings.BASE_DIR.parent / 'docs' / 'source').resolve()


def _headings(text: str) -> list[tuple[int, int, int, str]]:
    """Return (line start, line end, level, heading) tuples outside fenced code blocks."""
    headings: list[tuple[int, int, int, str]] = []
    fence_char = ''
    fence_length = 0
    offset = 0
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip('\r\n')
        fence = _FENCE.match(stripped)
        if fence_char:
            if (
                fence is not None
                and fence.group(1)[0] == fence_char
                and len(fence.group(1)) >= fence_length
                and not fence.group(2).strip()
            ):
                fence_char = ''
                fence_length = 0
        elif fence is not None:
            fence_char = fence.group(1)[0]
            fence_length = len(fence.group(1))
        else:
            match = _HEADING.match(stripped)
            if match is not None:
                headings.append((offset, offset + len(line), len(match.group(1)), match.group(2).strip()))
        offset += len(line)
    return headings


def _title_for(text: str, fallback: str) -> str:
    for _start, _end, level, heading in _headings(text):
        if level == 1:
            return heading
    return fallback


def _parse_sections(relative_path: str, text: str) -> list[_Section]:
    title = _title_for(text, Path(relative_path).stem)
    headings = _headings(text)
    if not headings:
        return [_Section(relative_path, title, title, text.strip())]
    sections = []
    for index, (_start, line_end, _level, heading) in enumerate(headings):
        end = headings[index + 1][0] if index + 1 < len(headings) else len(text)
        sections.append(_Section(relative_path, title, heading, text[line_end:end].strip()))
    return sections


def _signature(root: Path) -> tuple[tuple[str, int, int], ...]:
    entries = []
    for path in root.rglob('*.md'):
        try:
            stat = path.stat()
        except OSError:
            continue
        entries.append((path.relative_to(root).as_posix(), stat.st_mtime_ns, stat.st_size))
    return tuple(sorted(entries))


@lru_cache(maxsize=2)
def _load_sections(root_key: str, _signature_key: tuple[tuple[str, int, int], ...]) -> tuple[_Section, ...]:
    root = Path(root_key)
    sections: list[_Section] = []
    for relative_path, _mtime_ns, _size in _signature_key:
        try:
            text = (root / relative_path).read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        sections.extend(_parse_sections(relative_path, text))
    return tuple(sections)


def _all_sections() -> tuple[_Section, ...]:
    root = _docs_root()
    return _load_sections(str(root), _signature(root))


def _page_url(relative_path: str) -> str:
    html_path = Path(relative_path).with_suffix('.html').as_posix()
    return f'{READTHEDOCS_BASE_URL}{html_path}'


def _path_prefix(arguments: dict[str, Any]) -> str:
    raw = arguments.get('path_prefix')
    if raw is None:
        return ''
    prefix = str(raw).strip().removeprefix('./')
    parts = prefix.split('/')
    if not prefix or prefix.startswith('/') or '..' in parts:
        message = _('Documentation path prefix must be a relative docs/source path.')
        raise ToolError(message)
    return prefix


def _matches_prefix(path: str, prefix: str) -> bool:
    if not prefix:
        return True
    if prefix.endswith('.md'):
        return path == prefix
    return path == prefix.rstrip('/') or path.startswith(f'{prefix.rstrip("/")}/')


def _excerpt(body: str, tokens: list[str]) -> str:
    text = _WHITESPACE.sub(' ', body).strip()
    if not text:
        return ''
    lower = text.lower()
    positions = [lower.find(token) for token in tokens]
    index = min((position for position in positions if position >= 0), default=0)
    start = max(0, index - 100)
    excerpt = text[start : start + MAX_EXCERPT_CHARS]
    if start > 0:
        excerpt = f'...{excerpt}'
    if start + MAX_EXCERPT_CHARS < len(text):
        excerpt = f'{excerpt}...'
    return excerpt


def search_documentation(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Search Markdown documentation sections and return bounded excerpts."""
    query = str(arguments['query']).strip()
    tokens = sorted(set(_TOKEN.findall(query.lower())))
    if not tokens:
        message = _('Documentation search query needs at least one word.')
        raise ToolError(message)
    limit, offset = page_args(arguments)
    limit = min(limit, MAX_SEARCH_LIMIT)
    prefix = _path_prefix(arguments)
    match_any = arguments.get('match', 'all') == 'any'
    matches: list[tuple[int, _Section, str]] = []
    for section in _all_sections():
        if not _matches_prefix(section.path, prefix):
            continue
        heading_text = f'{section.title} {section.heading}'.lower()
        body_text = section.body.lower()
        haystack = f'{heading_text} {body_text}'
        present = [token in haystack for token in tokens]
        if (not any(present)) if match_any else not all(present):
            continue
        score = sum(heading_text.count(token) * 10 + body_text.count(token) for token in tokens)
        excerpt = _excerpt(section.body, tokens) or section.heading
        matches.append(
            (
                -score,
                section,
                excerpt,
            )
        )
    matches.sort(key=lambda item: (item[0], item[1].path, item[1].heading))
    total = len(matches)
    items = [
        {
            'path': section.path,
            'title': section.title,
            'heading': section.heading,
            'excerpt': excerpt,
            'url': _page_url(section.path),
        }
        for _score, section, excerpt in matches[offset : offset + limit]
    ]
    return page_result(items, total, limit, offset)


def read_documentation(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Read a bounded chunk of one documentation Markdown file."""
    root = _docs_root()
    requested = str(arguments['path']).strip()
    candidate = (root / requested).resolve()
    if root not in candidate.parents or candidate.suffix.lower() != '.md' or not candidate.is_file():
        message = _('No documentation page exists at this path.')
        raise ToolError(message)
    try:
        text = candidate.read_text(encoding='utf-8', errors='replace')
    except OSError as exception:
        message = _('The documentation page could not be read.')
        raise ToolError(message) from exception
    relative_path = candidate.relative_to(root).as_posix()
    heading = None
    selected_text = text
    requested_heading = arguments.get('heading')
    if isinstance(requested_heading, str) and requested_heading.strip():
        wanted = requested_heading.strip().casefold()
        section = next(
            (item for item in _parse_sections(relative_path, text) if item.heading.casefold() == wanted),
            None,
        )
        if section is None:
            message = _('No documentation section exists with this heading.')
            raise ToolError(message)
        heading = section.heading
        selected_text = section.body
    offset = max(0, int(arguments.get('offset', 0)))
    limit = max(1, min(int(arguments.get('limit', DEFAULT_READ_CHARS)), MAX_READ_CHARS))
    content = selected_text[offset : offset + limit]
    next_offset = offset + len(content)
    return {
        'path': relative_path,
        'title': _title_for(text, candidate.stem),
        'heading': heading,
        'url': _page_url(relative_path),
        'content': content,
        'offset': offset,
        'total_chars': len(selected_text),
        'next_offset': next_offset if next_offset < len(selected_text) else None,
    }


register_tool(
    Tool(
        name='search_documentation',
        description=(
            'Search the Trustpoint documentation by keywords. Optional path_prefix limits to a docs/source '
            'directory and match (all/any) controls token matching. Returns matching Markdown page paths, '
            'titles, section headings, bounded excerpts, and documentation URLs. Read-only.'
        ),
        category='system',
        permission=AppPermissions.VIEW_HELP_PAGES,
        input_schema={
            'type': 'object',
            'properties': {
                **PAGING_PROPERTIES,
                'limit': {
                    'type': 'integer',
                    'minimum': 1,
                    'maximum': MAX_SEARCH_LIMIT,
                    'default': DEFAULT_SEARCH_LIMIT,
                },
                'query': {'type': 'string', 'minLength': 1, 'maxLength': 200},
                'path_prefix': {'type': 'string', 'minLength': 1, 'maxLength': 255},
                'match': {'type': 'string', 'enum': ['all', 'any'], 'default': 'all'},
            },
            'required': ['query'],
            'additionalProperties': False,
        },
        handler=search_documentation,
    )
)
register_tool(
    Tool(
        name='read_documentation',
        description=(
            'Read one Trustpoint documentation Markdown page by its path from search_documentation, or only '
            'one section by its heading. Returns bounded text with URL, offset/total_chars/next_offset for '
            'continuation. Read-only.'
        ),
        category='system',
        permission=AppPermissions.VIEW_HELP_PAGES,
        input_schema={
            'type': 'object',
            'properties': {
                'path': {'type': 'string', 'minLength': 1, 'maxLength': 255},
                'heading': {'type': 'string', 'minLength': 1, 'maxLength': 200},
                'offset': {'type': 'integer', 'minimum': 0},
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_READ_CHARS, 'default': DEFAULT_READ_CHARS},
            },
            'required': ['path'],
            'additionalProperties': False,
        },
        handler=read_documentation,
    )
)
