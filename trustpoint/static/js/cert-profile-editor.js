/* Copyright (c) 2026 The Trustpoint Project Authors. SPDX-License-Identifier: MIT */
(function () {
    const form = document.getElementById('certificate-profile-form');
    const editor = document.getElementById('json-editor');
    if (!form || !editor) return;

    const validateUrl = form.dataset.validateUrl;
    const displayNameInput = document.getElementById('id_display_name');
    const credentialTypeSelect = document.getElementById('id_credential_type');
    const templateSelect = document.getElementById('profile-template-select');
    const validationBox = document.getElementById('profile-validation');
    const previewBox = document.getElementById('profile-preview');
    const previewBody = document.getElementById('profile-preview-body');
    const csrfToken = form.querySelector('input[name="csrfmiddlewaretoken"]');
    const profileIdInput = document.getElementById('profile-id');
    const initialEditorValue = editor.value;
    const initialDisplayName = displayNameInput ? displayNameInput.value : '';
    const initialCredentialType = credentialTypeSelect ? credentialTypeSelect.value : '';

    let validationTimer = null;
    let requestSequence = 0;

    const starterElement = document.getElementById('profile-starters');
    const starters = starterElement ? JSON.parse(starterElement.textContent) : [];
    const startersByKey = {};
    starters.forEach((starter) => { startersByKey[starter.key] = starter; });

    function parseEditor() {
        try {
            const data = JSON.parse(editor.value);
            return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
        } catch (_error) {
            return null;
        }
    }

    function syncInputsFromJson() {
        const data = parseEditor();
        if (!data) return;
        if (displayNameInput && document.activeElement !== displayNameInput) {
            displayNameInput.value = typeof data.display_name === 'string' ? data.display_name : '';
        }
        if (credentialTypeSelect && document.activeElement !== credentialTypeSelect) {
            credentialTypeSelect.value = data.credential_type || 'application';
        }
    }

    function applyMetadataToJson() {
        const data = parseEditor();
        if (!data) return false;
        if (displayNameInput) {
            const displayName = displayNameInput.value.trim();
            if (displayName) {
                data.display_name = displayName;
            } else {
                delete data.display_name;
            }
        }
        if (credentialTypeSelect && credentialTypeSelect.value) {
            data.credential_type = credentialTypeSelect.value;
        }
        editor.value = JSON.stringify(data, null, 2);
        return true;
    }

    function renderValidation(result) {
        if (!validationBox) return;
        validationBox.replaceChildren();
        if (previewBox && previewBody) {
            previewBox.hidden = true;
            previewBody.replaceChildren();
        }

        if (result.valid) {
            const status = document.createElement('p');
            status.className = 'tp-valid mb-0';
            status.textContent = validationBox.dataset.validLabel || 'Profile is valid.';
            validationBox.appendChild(status);
            if (previewBox && previewBody) {
                (result.summary || []).forEach((item) => {
                    const row = document.createElement('div');
                    const key = document.createElement('div');
                    const value = document.createElement('div');
                    key.textContent = item.label;
                    value.textContent = item.value;
                    row.appendChild(key);
                    row.appendChild(value);
                    previewBody.appendChild(row);
                });
                previewBox.hidden = false;
            }
            return;
        }

        const heading = document.createElement('p');
        heading.className = 'tp-critical mb-1 fw-semibold';
        heading.textContent = validationBox.dataset.invalidLabel || 'Profile is invalid.';
        validationBox.appendChild(heading);
        const list = document.createElement('ul');
        list.className = 'mb-0';
        (result.errors || []).forEach((message) => {
            const item = document.createElement('li');
            item.className = 'tp-critical';
            item.textContent = message;
            list.appendChild(item);
        });
        validationBox.appendChild(list);
    }

    async function validateNow() {
        if (!validateUrl) return;
        const sequence = ++requestSequence;
        if (validationBox) {
            validationBox.replaceChildren();
            const checking = document.createElement('p');
            checking.className = 'tp-relation mb-0';
            checking.textContent = validationBox.dataset.checkingLabel || 'Checking profile…';
            validationBox.appendChild(checking);
        }
        try {
            const body = new FormData();
            body.append('profile_json', editor.value);
            if (profileIdInput && profileIdInput.value) body.append('profile_id', profileIdInput.value);
            if (csrfToken) body.append('csrfmiddlewaretoken', csrfToken.value);
            const response = await fetch(validateUrl, {
                method: 'POST',
                body: body,
                credentials: 'same-origin',
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
            });
            if (!response.ok) throw new Error('HTTP ' + response.status);
            const result = await response.json();
            if (sequence !== requestSequence) return;
            renderValidation(result);
        } catch (_error) {
            if (sequence !== requestSequence) return;
            if (!validationBox) return;
            validationBox.replaceChildren();
            const status = document.createElement('p');
            status.className = 'tp-critical mb-0';
            status.textContent = validationBox.dataset.errorLabel || 'Could not validate the profile.';
            validationBox.appendChild(status);
        }
    }

    function scheduleValidation(delay) {
        if (validationTimer) window.clearTimeout(validationTimer);
        validationTimer = window.setTimeout(validateNow, delay === undefined ? 350 : delay);
    }

    if (displayNameInput) displayNameInput.addEventListener('change', () => {
        if (applyMetadataToJson()) scheduleValidation(0);
    });
    if (credentialTypeSelect) credentialTypeSelect.addEventListener('change', () => {
        if (applyMetadataToJson()) {
            editor.dispatchEvent(new Event('input', { bubbles: true }));
            scheduleValidation(0);
        }
    });
    editor.addEventListener('input', () => {
        syncInputsFromJson();
        scheduleValidation();
    });
    editor.addEventListener('change', () => {
        if (applyMetadataToJson()) scheduleValidation();
    });
    form.addEventListener('submit', () => {
        applyMetadataToJson();
    });

    if (templateSelect) {
        templateSelect.addEventListener('change', () => {
            const starter = startersByKey[templateSelect.value];
            if (!starter) {
                editor.value = initialEditorValue;
                if (displayNameInput) displayNameInput.value = initialDisplayName;
                if (credentialTypeSelect) credentialTypeSelect.value = initialCredentialType;
            } else {
                editor.value = JSON.stringify(starter.profile, null, 2);
                syncInputsFromJson();
            }
            editor.dispatchEvent(new Event('input', { bubbles: true }));
            scheduleValidation(0);
        });
    }

    syncInputsFromJson();
    scheduleValidation(0);
})();
