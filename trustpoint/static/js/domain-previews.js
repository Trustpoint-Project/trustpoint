// Each preview reuses the dedicated domain's permission checks, filters and disclosure links.
(() => {
    const collapse = document.querySelector('[data-collapse-domains]');
    const buttons = [...document.querySelectorAll('.tp-domain-heading button')];

    function expand(button, open) {
        button.setAttribute('aria-expanded', String(open));
        document.getElementById(button.getAttribute('aria-controls')).hidden = !open;
        collapse.hidden = buttons.filter(item => item.getAttribute('aria-expanded') === 'true').length < 2;
    }

    collapse.addEventListener('click', () => {
        buttons.find(button => button.getAttribute('aria-expanded') === 'true')?.focus();
        buttons.forEach(button => expand(button, false));
    });

    for (const button of buttons) {
        const panel = document.getElementById(button.getAttribute('aria-controls'));
        const content = panel.querySelector('.tp-preview-content');
        const loading = panel.querySelector('[role="status"]');
        const error = panel.querySelector('[role="alert"]');
        const domain = button.parentElement.querySelector('.tp-domain-link');
        let current = domain.href;
        let pending;

        async function load(url, focusSearch = false) {
            pending?.abort();
            const controller = new AbortController();
            pending = controller;
            current = url;
            loading.hidden = false;
            error.hidden = true;
            try {
                const response = await fetch(url, { signal: controller.signal, redirect: 'error' });
                if (!response.ok) throw new Error();
                const page = new DOMParser().parseFromString(await response.text(), 'text/html');
                const list = page.querySelector('.tp-device-list');
                if (!list) throw new Error();
                if (controller.signal.aborted) return;
                content.replaceChildren(list);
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
        button.addEventListener('click', () => {
            expand(button, panel.hidden);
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
            const clear = event.target.closest('.tp-search a');
            if (!clear || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            load(domain.href, true);
        });
    }
})();
