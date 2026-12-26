# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Create, update, and compile stored Workflow 2 definitions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from django.core.exceptions import ValidationError
from django.db import models, transaction

from management.security_change_audit import audit_security_change, security_change
from workflows2.compiler.compiler import compile_workflow_yaml
from workflows2.compiler.errors import CompileError
from workflows2.compiler.yaml_format import dump_yaml_text, parse_yaml_text
from workflows2.models import Workflow2Definition

if TYPE_CHECKING:
    from django.contrib.auth.models import AnonymousUser


@dataclass(frozen=True)
class CompileResult:
    """Return object for definition compilation attempts."""

    ok: bool
    ir: dict[str, Any] | None
    error: str | None
    formatted_yaml: str | None


class WorkflowDefinitionService:
    """Format YAML + compile + persist Workflow2Definition.

    Design:
      - UI YAML is canonicalized before compile and before saving to DB.
      - The DB YAML is the single source of truth (stable formatting).
    """

    def __init__(self, *, compiler_version: str = 'workflows2-ui') -> None:
        """Initialize the service with the compiler version label to record."""
        self.compiler_version = compiler_version

    @staticmethod
    def _prepare_source_yaml(
        yaml_text: str,
        *,
        enabled: bool | None = None,
    ) -> str:
        src = parse_yaml_text(yaml_text)
        if src is None:
            src = {}
        if not isinstance(src, dict):
            msg = 'Top-level YAML must be a mapping/object.'
            raise CompileError(msg)

        if enabled is not None:
            src['enabled'] = bool(enabled)

        return dump_yaml_text(src)

    def compile_yaml(
        self,
        yaml_text: str,
        *,
        enabled: bool | None = None,
    ) -> CompileResult:
        """Format and compile YAML without saving a definition."""
        try:
            formatted = self._prepare_source_yaml(
                yaml_text,
                enabled=enabled,
            )
        except Exception as e:  # noqa: BLE001
            return CompileResult(ok=False, ir=None, error=f'YAML format failed: {e!s}', formatted_yaml=None)

        try:
            ir = compile_workflow_yaml(formatted, compiler_version=self.compiler_version)
            return CompileResult(ok=True, ir=ir, error=None, formatted_yaml=formatted)
        except CompileError as e:
            return CompileResult(ok=False, ir=None, error=str(e), formatted_yaml=formatted)
        except Exception as e:  # noqa: BLE001
            return CompileResult(ok=False, ir=None, error=f'Unexpected error: {e!s}', formatted_yaml=formatted)

    @staticmethod
    def _extract_trigger_on(ir: dict[str, Any]) -> str:
        trig = ir.get('trigger')
        if isinstance(trig, dict):
            on = trig.get('on')
            if isinstance(on, str):
                return on
        return ''

    @staticmethod
    def _extract_name(ir: dict[str, Any]) -> str:
        name = ir.get('name')
        if isinstance(name, str):
            return name.strip()
        return ''

    @staticmethod
    def _extract_enabled(ir: dict[str, Any]) -> bool:
        return bool(ir.get('enabled', True))

    @staticmethod
    def _extract_ir_hash(ir: dict[str, Any]) -> str:
        meta = ir.get('meta')
        if isinstance(meta, dict):
            h = meta.get('ir_hash')
            if isinstance(h, str) and h:
                return h
        return 'missing-ir-hash'

    def create_definition(
        self,
        *,
        enabled: bool | None,
        yaml_text: str,
        actor: models.Model | AnonymousUser | None = None,
        shortcut_key: str | None = None,
    ) -> tuple[Workflow2Definition | None, CompileResult]:
        """Create a new definition from validated YAML text."""
        res = self.compile_yaml(
            yaml_text,
            enabled=enabled,
        )
        if not res.ok or res.ir is None or res.formatted_yaml is None:
            return None, res

        with transaction.atomic():
            obj = Workflow2Definition.objects.create(
                name=self._extract_name(res.ir),
                shortcut_key=shortcut_key,
                enabled=self._extract_enabled(res.ir),
                trigger_on=self._extract_trigger_on(res.ir),
                yaml_text=res.formatted_yaml,
                ir_json=res.ir,
                ir_hash=self._extract_ir_hash(res.ir),
            )
            audit_security_change(target=obj, actor=actor, before=None, action='created')
        return obj, res

    def update_definition(
        self,
        *,
        definition: Workflow2Definition,
        enabled: bool | None,
        yaml_text: str,
        actor: models.Model | AnonymousUser | None = None,
    ) -> tuple[Workflow2Definition | None, CompileResult]:
        """Update an existing definition from validated YAML text."""
        res = self.compile_yaml(
            yaml_text,
            enabled=enabled,
        )
        if not res.ok or res.ir is None or res.formatted_yaml is None:
            return None, res

        definition.name = self._extract_name(res.ir)
        definition.enabled = self._extract_enabled(res.ir)
        definition.trigger_on = self._extract_trigger_on(res.ir)
        definition.yaml_text = res.formatted_yaml
        definition.ir_json = res.ir
        definition.ir_hash = self._extract_ir_hash(res.ir)
        try:
            with security_change(target=definition, actor=actor):
                definition.save(update_fields=['name', 'enabled', 'trigger_on', 'yaml_text', 'ir_json', 'ir_hash'])
        except ValidationError as exc:
            return None, CompileResult(
                ok=False, ir=res.ir, error=' '.join(exc.messages), formatted_yaml=res.formatted_yaml
            )
        return definition, res
