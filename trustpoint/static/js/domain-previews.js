// Each preview reuses the dedicated domain's permission checks, filters and disclosure links.
(() => {
    const collapse = document.querySelector('[data-collapse-domains]');
    const buttons = [...document.querySelectorAll('.tp-domain-heading button')];

    const saved = {...history.state?.previews};
    const restoring = [];

    function remember(id, changes) {
        saved[id] = {...saved[id], ...changes};
        history.replaceState({...history.state, previews: saved}, '');
    }

    function expand(button, open) {
        button.setAttribute('aria-expanded', String(open));
        document.getElementById(button.getAttribute('aria-controls')).hidden = !open;
        collapse.hidden = buttons.filter(item => item.getAttribute('aria-expanded') === 'true').length < 2;
    }

    collapse.addEventListener('click', () => {
        buttons.find(button => button.getAttribute('aria-expanded') === 'true')?.focus();
        buttons.forEach(button => expand(button, false));
        for (const id of Object.keys(saved)) saved[id].open = false;
        history.replaceState({...history.state, previews: saved}, '');
    });

    for (const button of buttons) {
        const panel = document.getElementById(button.getAttribute('aria-controls'));
        const content = panel.querySelector('.tp-preview-content');
        const loading = panel.querySelector('[role="status"]');
        const error = panel.querySelector('[role="alert"]');
        const domain = button.parentElement.querySelector('.tp-domain-link');
        const original = new URL(domain.href);
        if (saved[panel.id]?.search) original.search = saved[panel.id].search;
        let current = original.href;
        let pending;

        async function load(url, focusSearch = false) {
            pending?.abort();
            const controller = new AbortController();
            pending = controller;
            current = url;
            loading.hidden = false;
            error.hidden = true;
            try {
                const response = await fetch(url, {
                    headers: {'X-Topology-Read': '1'}, signal: controller.signal, redirect: 'error'
                });
                if (!response.ok) throw new Error();
                const page = new DOMParser().parseFromString(await response.text(), 'text/html');
                const list = page.querySelector('.tp-device-list');
                if (!list) throw new Error();
                if (controller.signal.aborted) return;
                content.replaceChildren(list);
                panel.dataset.source = url;
                remember(panel.id, {search: new URL(url).search});
                if (focusSearch && !panel.hidden) list.querySelector('[name="q"]').focus();
            } catch {
                if (controller.signal.aborted) return;
                content.replaceChildren();
                error.hidden = false;
            } finally {
                if (!controller.signal.aborted) loading.hidden = true;
            }
        }

        button.hidden = false;
        if (saved[panel.id]?.open) {
            expand(button, true);
            restoring.push(load(current));
        }
        button.addEventListener('click', () => {
            expand(button, panel.hidden);
            remember(panel.id, {open: !panel.hidden});
            if (!panel.hidden && !content.firstChild && loading.hidden) load(current);
        });
        error.querySelector('button').addEventListener('click', () => load(current, true));
        content.addEventListener('submit', event => {
            event.preventDefault();
            const url = new URL(domain.href);
            url.search = new URLSearchParams(new FormData(event.target));
            load(url.href, true);
        });
        content.addEventListener('click', event => {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            const clear = event.target.closest('.tp-search a');
            if (clear) {
                event.preventDefault();
                load(clear.href, true);
                return;
            }
            const view = event.target.closest('[data-device-view]');
            if (view) {
                event.preventDefault();
                load(view.href);
            }
        });
    }
    if (restoring.length) Promise.all(restoring).then(() => {
        document.dispatchEvent(new Event('previews-restored'));
    });
})();
