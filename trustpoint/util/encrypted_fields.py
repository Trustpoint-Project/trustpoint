# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Thin Django field wrappers over the application-secret encryption subsystem."""

from __future__ import annotations

import base64
import json
import math
from typing import Any, Never

from django import forms
from django.core.exceptions import ValidationError
from django.db import models
from django.utils.translation import gettext_lazy as _

from appsecrets.service import CIPHERTEXT_PREFIX, decrypt_app_secret, encrypt_app_secret


class _EncryptedFieldMixin:
    """Shared encryption/decryption helpers for encrypted Django model fields."""

    def raise_validation_error(self, msg: str) -> Never:
        """Raise a ValidationError with the given message."""
        raise ValidationError(msg)

    def should_encrypt(self) -> bool:
        """Return whether values should be routed through the app-secret subsystem."""
        return True

    def encrypt_value(self, value: str | None) -> str | None:
        """Encrypt a string value for database storage."""
        if value is None or value == '':
            return value
        if not self.should_encrypt():
            return value
        try:
            return encrypt_app_secret(value)
        except Exception as exc:
            error_msg = str(exc) or type(exc).__name__
            raise ValidationError(_('Failed to encrypt field value: %s') % error_msg) from exc

    def decrypt_value(self, encrypted_value: str | None) -> str | None:
        """Decrypt a stored string value."""
        if encrypted_value is None or encrypted_value == '':
            return encrypted_value
        if not self.should_encrypt():
            return encrypted_value
        try:
            return decrypt_app_secret(encrypted_value)
        except Exception as exc:
            error_msg = str(exc) or type(exc).__name__
            raise ValidationError(_('Failed to decrypt field value: %s') % error_msg) from exc

    def from_db_value(self, value: Any, expression: Any, connection: Any) -> str | None:  # noqa: ARG002
        """Convert the database representation to a Python string."""
        if value is None:
            return value
        return self.decrypt_value(str(value))

    def to_python(self, value: Any) -> str | None:
        """Normalize incoming values to strings."""
        if isinstance(value, str) or value is None:
            return value
        return str(value)

    @staticmethod
    def is_valid_ciphertext(value: str) -> bool:
        """Return whether a value is decryptable ciphertext from this backend."""
        if not value.startswith(CIPHERTEXT_PREFIX):
            return False
        try:
            payload = base64.b64decode(value[len(CIPHERTEXT_PREFIX) :].encode('ascii'), validate=True)
        except (ValueError, UnicodeEncodeError):
            return False
        if len(payload) < 12 + 16:
            return False
        try:
            decrypt_app_secret(value)
        except Exception:  # noqa: BLE001 - malformed or foreign text must be encrypted as plaintext
            return False
        return True

    def validate_plaintext_value(self, value: str) -> None:
        """Validate a plaintext value before it is encrypted."""

    def get_prep_value(self, value: Any) -> str | None:
        """Convert the Python representation to the database representation."""
        if value is None:
            return value
        if isinstance(value, str) and self.is_valid_ciphertext(value):
            # Values written by dumpdata are already ciphertext; do not encrypt twice.
            return value
        plaintext = str(value)
        self.validate_plaintext_value(plaintext)
        return self.encrypt_value(plaintext)

    def value_to_string(self, obj: Any) -> str:
        """Serialize the stored ciphertext so dumpdata does not expose plaintext."""
        value = self.value_from_object(obj)  # type: ignore[attr-defined]
        if value is None:
            return ''
        serialized = self.get_prep_value(value)
        return serialized if serialized is not None else ''


class EncryptedTextField(_EncryptedFieldMixin, models.TextField[str, str]):
    """Text field whose value is encrypted via the app-secret subsystem."""

    description = 'Encrypted text field using Trustpoint application secrets'


class EncryptedCharField(_EncryptedFieldMixin, models.CharField[str, str]):
    """Char field whose value is encrypted via the app-secret subsystem."""

    description = 'Encrypted char field using Trustpoint application secrets'

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Store the plaintext byte budget while keeping the DB column large enough for ciphertext."""
        self._plaintext_max_length = kwargs.get('max_length')
        super().__init__(*args, **kwargs)

    @staticmethod
    def _calculate_encrypted_length(plaintext_max_length: int) -> int:
        """Calculate the database column size needed for prefixed base64 AES-GCM ciphertext."""
        payload_length = plaintext_max_length + 12 + 16
        base64_length = 4 * math.ceil(payload_length / 3)
        return len(CIPHERTEXT_PREFIX) + base64_length

    def validate_plaintext_value(self, value: str) -> None:
        """Limit plaintext to the UTF-8 byte budget covered by the existing column size."""
        if self._plaintext_max_length is None:
            return
        if len(value.encode('utf-8')) > self._plaintext_max_length:
            raise ValidationError(
                _('Ensure this value has at most %(max)d bytes (UTF-8).') % {'max': self._plaintext_max_length}
            )

    def validate(self, value: Any, model_instance: Any) -> None:
        """Validate character length and the UTF-8 byte budget for ciphertext storage."""
        super().validate(value, model_instance)
        if isinstance(value, str) and value:
            self.validate_plaintext_value(value)

    def deconstruct(self) -> tuple[str, str, list[Any], dict[str, Any]]:
        """Persist the plaintext max length in migrations."""
        name, path, args, kwargs = super().deconstruct()
        if self._plaintext_max_length is not None:
            kwargs['max_length'] = self._plaintext_max_length
        return name, path, list(args), kwargs

    def db_type(self, connection: Any) -> str:
        """Use a column size that fits encrypted values rather than plaintext."""
        if self._plaintext_max_length is None:
            db_type_result = super().db_type(connection)
            if db_type_result is None:
                return 'text'
            return db_type_result
        encrypted_length = self._calculate_encrypted_length(self._plaintext_max_length)
        return f'varchar({encrypted_length})'


class EncryptedJSONField(_EncryptedFieldMixin, models.TextField[Any, Any]):
    """JSON field whose serialized value is encrypted via the app-secret subsystem."""

    description = 'Encrypted JSON field using Trustpoint application secrets'

    def from_db_value(self, value: Any, expression: Any, connection: Any) -> Any:
        """Decrypt the stored text and parse it as JSON."""
        plaintext = _EncryptedFieldMixin.from_db_value(self, value, expression, connection)
        return self._parse_json(plaintext)

    def to_python(self, value: Any) -> Any:
        """Accept a Python value, a JSON string, or ciphertext from loaddata."""
        if value is None or isinstance(value, (dict, list, bool, int, float)):
            return value
        if isinstance(value, str) and self.is_valid_ciphertext(value):
            return value
        return self._parse_json(value)

    def get_prep_value(self, value: Any) -> str | None:
        """Serialize the value as JSON and encrypt it for storage."""
        if value is None or value == {}:
            return None
        serialized = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(',', ':'))
        return super().get_prep_value(serialized)

    def formfield(self, **kwargs: Any) -> forms.Field | None:
        """Render the field as a JSON textarea in model forms."""
        defaults: dict[str, Any] = {
            'form_class': forms.JSONField,
            'required': False,
            'widget': forms.Textarea(attrs={'rows': 8, 'class': 'form-control font-monospace', 'spellcheck': 'false'}),
        }
        defaults.update(kwargs)
        return super().formfield(**defaults)

    @staticmethod
    def _parse_json(value: Any) -> Any:
        """Parse a JSON string, preserving the field's validation error type."""
        if value in (None, ''):
            return None
        try:
            return json.loads(str(value))
        except (TypeError, ValueError) as exc:
            msg = _('Failed to decode encrypted JSON field value.')
            raise ValidationError(msg) from exc
