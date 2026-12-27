# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the logger module."""

import logging

import pytest

from trustpoint.logger import LoggerMixin, MultiprocessRotatingFileHandler


@pytest.fixture
def sample_class():
    """Fixture providing a sample class that uses LoggerMixin."""

    class SampleClass(LoggerMixin):
        pass

    return SampleClass


class TestLoggerMixin:
    """Pytest-based test suite for LoggerMixin."""

    def test_logger_initialization(self, sample_class):
        """Verify that LoggerMixin initializes a logger correctly."""
        assert hasattr(sample_class, 'logger'), "LoggerMixin should add a 'logger' attribute"
        assert isinstance(sample_class.logger, logging.Logger), 'Logger should be an instance of logging.Logger'

    def test_logger_hierarchy(self, sample_class):
        """Verify that the logger hierarchy is set up correctly."""
        expected_logger_name = f'trustpoint.{sample_class.__module__}.{sample_class.__name__}'
        logger_name = sample_class.logger.name
        assert logger_name == expected_logger_name, (
            f"Expected logger name '{expected_logger_name}', but got '{logger_name}'"
        )

    def test_logger_different_classes_have_different_loggers(self, sample_class):
        """Ensure that separate classes using LoggerMixin have distinct loggers."""

        class AnotherSampleClass(LoggerMixin):
            pass

        logger_1 = sample_class.logger
        logger_2 = AnotherSampleClass.logger

        assert logger_1 != logger_2, f'Loggers should be distinct for separate classes. Found the same: {logger_1.name}'
        assert logger_1.name != logger_2.name, (
            f'Logger names should differ for distinct classes. Found: {logger_1.name} and {logger_2.name}'
        )

    def test_logger_correct_in_nested_modules(self):
        """Verify proper logger hierarchy in nested modules."""

        class MockModule:
            class SampleClass(LoggerMixin):
                pass

        expected_logger_name = f'trustpoint.{MockModule.SampleClass.__module__}.{MockModule.SampleClass.__name__}'
        assert MockModule.SampleClass.logger.name == expected_logger_name, (
            f"Expected logger name '{expected_logger_name}', but got '{MockModule.SampleClass.logger.name}'"
        )


def test_multiprocess_rotating_handler_preserves_records(tmp_path):
    """Two handlers sharing one path must rotate without losing or duplicating records."""
    log_path = tmp_path / 'trustpoint.log'
    formatter = logging.Formatter('%(message)s')
    handlers = [
        MultiprocessRotatingFileHandler(log_path, maxBytes=120, backupCount=50, encoding='utf8') for _ in range(2)
    ]
    for handler in handlers:
        handler.setFormatter(formatter)
    for index in range(30):
        record = logging.LogRecord('test', logging.INFO, __file__, 1, f'message-{index:03d}', (), None)
        handlers[index % 2].emit(record)
    for handler in handlers:
        handler.close()

    files = [
        path
        for path in tmp_path.glob('trustpoint.log*')
        if path.name == 'trustpoint.log'
        or (path.name.startswith('trustpoint.log.') and not path.name.endswith('.lock'))
    ]
    lines = [line for path in files for line in path.read_text(encoding='utf8').splitlines()]
    assert sorted(lines) == [f'message-{index:03d}' for index in range(30)]


def test_rotating_handler_reopens_a_deleted_log_file(tmp_path):
    """Deleting the log file must not stop later log records."""
    log_path = tmp_path / 'trustpoint.log'
    handler = MultiprocessRotatingFileHandler(log_path, maxBytes=1024, backupCount=2, encoding='utf8')
    handler.setFormatter(logging.Formatter('%(message)s'))
    record = logging.LogRecord('test', logging.INFO, __file__, 1, 'before-delete', (), None)
    handler.emit(record)
    log_path.unlink()
    handler.emit(logging.LogRecord('test', logging.INFO, __file__, 1, 'after-delete', (), None))
    handler.close()

    assert 'after-delete' in log_path.read_text(encoding='utf8')
