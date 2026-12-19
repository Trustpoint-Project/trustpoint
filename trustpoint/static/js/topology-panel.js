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

    function snapshot() {
        const form = fields.querySelector('form');
        return form && JSON.stringify([...new FormData(form)].filter(([name]) => name !== 'csrfmiddlewaretoken'));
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
        trigger?.focus({preventScroll: true});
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
                method: saving ? 'POST' : 'GET',
                body: form ? new FormData(form) : undefined,
                redirect: 'error', signal: controller.signal, cache: 'no-store'
            });
            if (response.status === 204 && saving) {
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
                showError((await response.json()).errors.join(' '));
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
        full.href = control.href;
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
        if (!saving) request(event.target);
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
        document.getElementById(history.state.gear)?.focus({preventScroll: true});
    }
    fromLocation();
})();
