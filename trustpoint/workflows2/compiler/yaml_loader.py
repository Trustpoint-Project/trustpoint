# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""YAML loading helpers with Trustpoint-specific parsing behavior."""

from __future__ import annotations

import copy
import re
from typing import Any

import yaml

from .errors import CompileError


class TrustpointYamlLoader(yaml.SafeLoader):
    """Workflow YAML parser with YAML 1.2-ish boolean behavior.

    PyYAML defaults to YAML 1.1 bool parsing (on/off/yes/no).
    We want only true/false to be booleans, so "on" stays a string.
    """


# IMPORTANT:
# yaml_implicit_resolvers is a shared class-level structure in PyYAML.
# Never mutate it in place, or you may affect other loaders/dumpers.
TrustpointYamlLoader.yaml_implicit_resolvers = copy.deepcopy(yaml.SafeLoader.yaml_implicit_resolvers)

# Remove YAML 1.1 bool resolver
for ch, resolvers in list(TrustpointYamlLoader.yaml_implicit_resolvers.items()):
    TrustpointYamlLoader.yaml_implicit_resolvers[ch] = [
        (tag, regexp) for (tag, regexp) in resolvers if tag != 'tag:yaml.org,2002:bool'
    ]

# Add strict YAML 1.2-ish bool resolver: true/false only
_bool_12 = re.compile(r'^(?:true|false)$', re.IGNORECASE)


def _add_bool_resolver(loader_cls: Any) -> None:
    """Register the strict boolean resolver on a PyYAML loader class."""
    loader_cls.add_implicit_resolver('tag:yaml.org,2002:bool', _bool_12, list('tTfF'))


_add_bool_resolver(TrustpointYamlLoader)


_MAX_YAML_DEPTH = 64
_MAX_YAML_NODES = 10_000


def _validate_yaml_structure(data: Any) -> None:
    """Reject cyclic aliases and structures too deep or too large to compile safely."""
    stack: list[tuple[Any, int, bool]] = [(data, 1, False)]
    active: set[int] = set()
    nodes = 0
    while stack:
        node, depth, leaving = stack.pop()
        if leaving:
            active.discard(id(node))
            continue
        if not isinstance(node, (dict, list)):
            continue
        if depth > _MAX_YAML_DEPTH:
            msg = 'Workflow YAML is nested too deeply.'
            raise CompileError(msg)
        if id(node) in active:
            msg = 'Workflow YAML contains a cyclic alias.'
            raise CompileError(msg)
        active.add(id(node))
        nodes += 1
        if nodes > _MAX_YAML_NODES:
            msg = 'Workflow YAML expands to too many nodes.'
            raise CompileError(msg)
        stack.append((node, depth, True))
        children = node.values() if isinstance(node, dict) else node
        stack.extend((child, depth + 1, False) for child in children if isinstance(child, (dict, list)))


def safe_load_yaml(yaml_text: str) -> Any:
    """Construct basic YAML values with the fixed SafeLoader subclass.

    Use the loader directly to retain our boolean resolvers without passing a
    custom loader through the generic ``yaml.load`` deserialization API.
    """
    loader = TrustpointYamlLoader(yaml_text)
    try:
        data = loader.get_single_data()
    except RecursionError as exc:
        msg = 'Workflow YAML is nested too deeply or contains a cycle.'
        raise CompileError(msg) from exc
    finally:
        loader.dispose()
    _validate_yaml_structure(data)
    return data


def load_yaml_any(yaml_text: str) -> Any:
    """Parse YAML text into native Python values."""
    try:
        return safe_load_yaml(yaml_text)
    except yaml.YAMLError as e:
        msg = 'Invalid YAML'
        raise CompileError(msg, details=str(e)) from e


def load_yaml_text(yaml_text: str) -> dict[str, Any]:
    """Parse YAML text and require a mapping at the top level."""
    data = load_yaml_any(yaml_text)
    if not isinstance(data, dict):
        msg = 'Top-level YAML must be a mapping/object.'
        raise CompileError(msg)
    return data
