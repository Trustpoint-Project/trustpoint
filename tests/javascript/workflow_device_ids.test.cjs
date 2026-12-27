// Copyright (c) 2026 The Trustpoint Project Authors
// SPDX-License-Identifier: MIT

const assert = require('node:assert/strict');
const test = require('node:test');

test('workflow editor preserves numeric and text device IDs from saved shortcuts', async () => {
    const { normalizeDeviceIds } = await import('../../trustpoint/workflows2/frontend/src/workflow_editor/shared/utils.js');
    assert.deepEqual(normalizeDeviceIds([42, '42', ' 17 ', 'device-1', false, null, '']), ['42', '17', 'device-1']);
    assert.deepEqual(normalizeDeviceIds(null), []);
});
