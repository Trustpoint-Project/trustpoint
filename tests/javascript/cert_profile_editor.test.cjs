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
        className: '',
        hidden: false,
        children: [],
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
        replaceChildren() {
            this.children = [];
        },
        appendChild(child) {
            this.children.push(child);
            return child;
        },
    };
}

function load({ editorValue, displayName = '', starters = [], fetchImpl, runTimers = false }) {
    const elements = {
        'certificate-profile-form': makeElement(),
        'json-editor': makeElement(editorValue),
        'id_display_name': makeElement(displayName),
        'id_credential_type': makeElement('application'),
        'profile-template-select': makeElement(''),
        'profile-validation': makeElement(),
        'profile-id': makeElement('42'),
        'profile-starters': { textContent: JSON.stringify(starters) },
    };
    const form = elements['certificate-profile-form'];
    form.dataset.validateUrl = '/pki/cert-profiles/validate/';
    form.querySelector = () => ({ value: 'csrf-token' });
    const context = {
        document: {
            activeElement: null,
            getElementById: id => elements[id] || null,
            createElement: () => makeElement(),
        },
        window: {
            setTimeout: (callback) => {
                if (runTimers) callback();
                return 1;
            },
            clearTimeout() {},
        },
        fetch: fetchImpl || (() => Promise.reject(new Error('unexpected fetch'))),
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

test('clone retains column-only metadata until explicitly cleared', () => {
    const fields = load({editorValue: '{"type":"cert_profile"}', displayName: 'Starter Source'});
    const name = fields.id_display_name;
    assert.equal(name.value, 'Starter Source');
    assert.equal(JSON.parse(fields['json-editor'].value).display_name, name.value);
    name.value = '';
    name.dispatch('change');
    assert.equal('display_name' in JSON.parse(fields['json-editor'].value), false);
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

test('validation request sends profile id and shows valid status', async () => {
    const calls = [];
    const fetchImpl = async (url, options) => {
        calls.push({ url, options });
        return {
            ok: true,
            status: 200,
            json: async () => ({ valid: true, errors: [] }),
        };
    };
    const elements = load({
        editorValue: JSON.stringify({ type: 'cert_profile' }),
        fetchImpl,
        runTimers: true,
    });
    await new Promise(resolve => setImmediate(resolve));

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/pki/cert-profiles/validate/');
    assert.equal(calls[0].options.method, 'POST');
    const entries = Object.fromEntries(Array.from(calls[0].options.body.entries()));
    assert.equal(entries.profile_json, elements['json-editor'].value);
    assert.equal(entries.profile_id, '42');
    assert.equal(entries.csrfmiddlewaretoken, 'csrf-token');
    assert.equal(elements['profile-validation'].children.length, 1);
    assert.equal(elements['profile-validation'].children[0].textContent, 'Profile is valid.');
});
