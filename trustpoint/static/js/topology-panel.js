// The hash identifies an existing authorized control. Form values stay in the dialog.
(() => {
    const panel = document.querySelector('.tp-panel');
    if (!panel?.showModal) return;
    const discard = document.querySelector('.tp-discard');
    const fields = panel.querySelector('[data-panel-fields]');
    const title = panel.querySelector('h2');
    const loading = panel.querySelector('[role="status"]');
    const error = panel.querySelector('[role="alert"]');
    const full = panel.querySelector('[data-full-config]');
    const save = panel.querySelector('[type=submit]');
    const main = document.querySelector('.tp-main');
    let trigger, pending, initial;
    let saving = false;
    let refresh = false;
    let created;
    function opener(control) {
        return control.closest('.dropdown')?.querySelector('[data-bs-toggle]') || control;
    }

    function snapshot() {
        const form = fields.querySelector('form');
        return form && JSON.stringify([...new FormData(form)]
            .filter(([name]) => name !== 'csrfmiddlewaretoken')
            .map(([name, value]) => [name, value instanceof File ? value.name : value]));
    }

    function dirty() {
        return initial != null && snapshot() !== initial;
    }

    function confirmLeave(action) {
        if (saving || discard.open) return;
        if (!dirty()) return action();
        discard.returnValue = 'keep';
        discard.addEventListener('close', () => {
            if (discard.returnValue === 'discard') action();
        }, {once: true});
        discard.showModal();
    }

    function close() {
        pending?.abort();
        initial = null;
        panel.close();
        fields.replaceChildren();
        opener(trigger).focus({preventScroll: true});
        if (created) {
            const url = new URL(location.href);
            url.searchParams.set(trigger.hasAttribute('data-child') ? 'child' : 'focus', created);
            history.replaceState({...history.state, gear: null}, '', url);
        }
        if (refresh) location.reload();
    }

    function leave() {
        initial = null;
        if (history.state?.panel) {
            history.back();
        } else {
            history.replaceState(history.state, '', location.pathname + location.search);
            close();
        }
    }

    function showError(text) {
        error.textContent = text || error.dataset.failure;
        error.hidden = false;
        error.focus();
    }

    async function request(form) {
        const controller = new AbortController();
        pending = controller;
        saving = Boolean(form);
        save.disabled = true;
        error.hidden = true;
        loading.hidden = saving;
        if (saving) fields.inert = true;
        try {
            const response = await fetch(trigger.dataset.panel, {
                headers: {'X-Topology-Panel': '1'},
                method: saving ? 'POST' : 'GET',
                body: form ? new FormData(form) : undefined,
                redirect: 'error', signal: controller.signal, cache: 'no-store'
            });
            if ([201, 204].includes(response.status) && saving) {
                if (response.status === 201) created = (await response.json()).created;
                refresh = true;
                leave();
                return;
            }
            if ([403, 404].includes(response.status)) {
                initial = null;
                fields.replaceChildren();
                history.replaceState(null, '', location.pathname + location.search);
                location.reload();
                return;
            }
            if (response.status === 422 && response.headers.get('content-type')?.includes('application/json')) {
                const {fields: issues, errors} = await response.json();
                if (issues) {
                    const messages = [];
                    for (const [name, problems] of Object.entries(issues)) {
                        const field = [...form.elements].find(item => item.name === name && !item.disabled);
                        const text = problems.map(problem => problem.message).join(' ');
                        if (!field) {
                            messages.push(text);
                            continue;
                        }
                        field.setAttribute('aria-invalid', 'true');
                        const hint = document.createElement('p');
                        hint.className = 'tp-critical';
                        hint.dataset.issue = name;
                        hint.id = 'issue-' + name;
                        field.setAttribute('aria-errormessage', hint.id);
                        hint.textContent = text;
                        field.after(hint);
                    }
                    if (messages.length) showError(messages.join(' '));
                    fields.inert = false;
                    form.querySelector('[aria-invalid=true]')?.focus();
                } else showError(errors.join(' '));
                return;
            }
            if (!response.ok && response.status !== 422) throw new Error();
            const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
            const bound = doc.querySelector('.tp-panel-form');
            if (!bound) throw new Error();
            if (controller.signal.aborted) return;
            bound.id = 'tp-panel-form';
            fields.replaceChildren(bound);
            fields.inert = false;
            if (trigger.hasAttribute('data-create')) bound.dispatchEvent(new Event('change', {bubbles:true}));
            if (!form) initial = snapshot();
            else (bound.querySelector('[aria-invalid=true]') || bound.querySelector('input:not([type=hidden])'))?.focus();
        } catch {
            if (!controller.signal.aborted) showError();
        } finally {
            if (!controller.signal.aborted) {
                saving = false;
                fields.inert = false;
                loading.hidden = true;
                save.disabled = !fields.firstChild;
            }
        }
    }

    function open(control) {
        trigger = control;
        title.textContent = control.getAttribute('aria-label');
        full.hidden = control.hasAttribute('data-create');
        full.href = control.href;
        save.textContent = full.hidden ? save.dataset.createLabel : save.dataset.saveLabel;
        panel.showModal();
        title.focus();
        request();
    }

    function push(control) {
        history.pushState({...history.state, panel: control.id}, '', '#panel-' + control.id);
    }

    function fromLocation() {
        if (!location.hash.startsWith('#panel-')) return;
        const control = document.getElementById(location.hash.slice(7));
        if (control?.dataset.panel) open(control);
    }

    for (const control of document.querySelectorAll('a[data-panel]')) {
        control.addEventListener('click', event => {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            history.replaceState({...history.state, gear: control.id, scroll: main.scrollTop}, '');
            push(control);
            open(control);
        });
    }
    panel.addEventListener('cancel', event => {
        event.preventDefault();
        confirmLeave(leave);
    });
    panel.addEventListener('click', event => {
        if (event.target !== panel) return;
        const rect = panel.getBoundingClientRect();
        if (event.clientX >= rect.left && event.clientX <= rect.right
            && event.clientY >= rect.top && event.clientY <= rect.bottom) return;
        confirmLeave(leave);
    });
    panel.querySelectorAll('[data-close-panel]').forEach(button => {
        button.addEventListener('click', () => confirmLeave(leave));
    });
    full.addEventListener('click', event => {
        event.preventDefault();
        confirmLeave(() => {
            initial = null;
            location.assign(full.href);
        });
    });
    panel.addEventListener('submit', event => {
        event.preventDefault();
        if (saving) return;
        fields.querySelectorAll('[data-issue]').forEach(item => item.remove());
        fields.querySelectorAll('[aria-errormessage]').forEach(item => {
            item.removeAttribute('aria-invalid');
            item.removeAttribute('aria-errormessage');
        });
        request(event.target);
    });
    panel.addEventListener('topology-refresh', () => confirmLeave(() => {
        refresh = true;
        leave();
    }));
    document.addEventListener('topology-denied', () => {
        initial = null;
        pending?.abort();
        fields.replaceChildren();
    });
    window.addEventListener('beforeunload', event => {
        if (dirty()) {
            event.preventDefault();
            event.returnValue = true;
        }
    });
    window.addEventListener('popstate', () => {
        if (!panel.open) return fromLocation();
        if (dirty() || saving) {
            push(trigger);
            confirmLeave(leave);
        } else close();
    });
    if (history.state?.gear) {
        main.scrollTop = history.state.scroll;
        const previous = document.getElementById(history.state.gear);
        if (previous) opener(previous).focus({preventScroll: true});
    }
    fromLocation();
})();
