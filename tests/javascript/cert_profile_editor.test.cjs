// Copyright (c) 2026 The Trustpoint Project Authors
// SPDX-License-Identifier: MIT

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const script = readFileSync(path.join(__dirname, '../../trustpoint/static/js/cert-profile-editor.js'), 'utf8');

function makeElement(value = '') {
    const listeners = {};
    return {
        value,
        dataset: {},
        textContent: '',
        addEventListener(type, listener) {
            (listeners[type] ||= []).push(listener);
        },
        dispatch(type) {
            (listeners[type] || []).forEach(listener => listener({ type }));
        },
        dispatchEvent(event) {
            this.dispatch(event.type);
            return true;
        },
    };
}

function load({ editorValue, starters = [] }) {
    const elements = {
        'certificate-profile-form': makeElement(),
        'json-editor': makeElement(editorValue),
        'id_display_name': makeElement(''),
        'id_credential_type': makeElement('application'),
        'profile-template-select': makeElement(''),
        'profile-validation': makeElement(),
        'profile-preview': makeElement(),
        'profile-preview-body': makeElement(),
        'profile-id': makeElement('42'),
        'profile-starters': { textContent: JSON.stringify(starters) },
    };
    const form = elements['certificate-profile-form'];
    form.querySelector = () => ({ value: 'csrf-token' });
    const context = {
        document: {
            activeElement: null,
            getElementById: id => elements[id] || null,
        },
        window: {
            setTimeout: () => 1,
            clearTimeout() {},
        },
        Event: class {
            constructor(type) {
                this.type = type;
            }
        },
        FormData,
        JSON,
        console,
    };
    vm.runInNewContext(script, context);
    return elements;
}

test('starter without credential type resets select to application', () => {
    const elements = load({
        editorValue: JSON.stringify({ type: 'cert_profile', credential_type: 'ca' }),
        starters: [{ key: 'user_client', profile: { type: 'cert_profile' } }],
    });
    assert.equal(elements['id_credential_type'].value, 'ca');

    elements['profile-template-select'].value = 'user_client';
    elements['profile-template-select'].dispatch('change');

    assert.equal(elements['id_credential_type'].value, 'application');
    assert.equal(elements['id_display_name'].value, '');
    assert.deepEqual(JSON.parse(elements['json-editor'].value), { type: 'cert_profile' });
});

test('metadata fields update the profile JSON', () => {
    const elements = load({ editorValue: JSON.stringify({ type: 'cert_profile' }) });
    const editor = elements['json-editor'];

    elements['id_display_name'].value = 'Updated Display';
    elements['id_display_name'].dispatch('change');
    assert.equal(JSON.parse(editor.value).display_name, 'Updated Display');

    elements['id_credential_type'].value = 'ca';
    elements['id_credential_type'].dispatch('change');
    assert.equal(JSON.parse(editor.value).credential_type, 'ca');

    elements['id_display_name'].value = '';
    elements['id_display_name'].dispatch('change');
    assert.equal('display_name' in JSON.parse(editor.value), false);
});
